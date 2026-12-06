package app.airadar.vpn

import android.net.VpnService
import android.util.Log
import app.airadar.net.PacketInfo
import app.airadar.net.TcpPackets
import app.airadar.net.TcpPackets.ACK
import app.airadar.net.TcpPackets.FIN
import app.airadar.net.TcpPackets.PSH
import app.airadar.net.TcpPackets.RST
import app.airadar.net.TcpPackets.SYN
import app.airadar.net.Transport
import app.airadar.net.UdpPacketBuilder
import java.io.FileOutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.DatagramChannel
import java.nio.channels.SelectionKey
import java.nio.channels.Selector
import java.nio.channels.SocketChannel
import java.util.concurrent.ConcurrentLinkedQueue
import kotlin.concurrent.thread
import kotlin.random.Random

/**
 * Minimal userspace TCP/UDP relay ("deep mode").
 *
 * Apps think they talk to the server; in fact every IPv4 TCP connection ends
 * inside this class, and we open a real socket (excluded from the VPN with
 * protect()) to the server and copy bytes both ways. That lets us see sizes,
 * timing and the unencrypted TLS handshake — never the encrypted content.
 *
 * Design: the TUN reader thread only enqueues packets; ONE selector thread owns
 * all session state, so there is no locking on sessions.
 *
 * Deliberate simplifications (the TUN link is local and lossless):
 *  - no retransmission timers, no SACK, no window scaling (we never offer it)
 *  - data to the app is paced by the app's advertised window
 *  - UDP 443 (QUIC) is dropped so apps fall back to TCP+TLS, which we can inspect
 */
class Netstack(
    private val vpn: VpnService,
    private val tun: FileOutputStream,
    private val observer: Observer,
) {
    interface Observer {
        /** Called once per TCP connection when it opens. Return a tag object kept with the session. */
        fun onTcpOpen(local: String, lport: Int, remote: String, rport: Int): Any?
        fun onTcpData(tag: Any?, upstream: Boolean, data: ByteArray, off: Int, len: Int, nowMs: Long)
        fun onTcpClose(tag: Any?, nowMs: Long)
    }

    private class Tcp(
        val key: String, val appIp: ByteArray, val appPort: Int, val dstIp: ByteArray, val dstPort: Int,
        val channel: SocketChannel, var appSeq: Long, var ourSeq: Long, val tag: Any?,
    ) {
        var established = false
        var ourAcked = ourSeq
        var appWindow = 65535
        var appFin = false
        var serverFin = false
        var lastActive = System.currentTimeMillis()
        val toServer = ArrayDeque<ByteBuffer>()
        var selKey: SelectionKey? = null
    }

    private class Udp(val key: String, val appIp: ByteArray, val appPort: Int, val dstIp: ByteArray, val dstPort: Int, val channel: DatagramChannel) {
        var lastActive = System.currentTimeMillis()
    }

    private val selector = Selector.open()
    private val inbox = ConcurrentLinkedQueue<Pair<ByteArray, PacketInfo>>()
    private val tcp = HashMap<String, Tcp>()
    private val udp = HashMap<String, Udp>()
    @Volatile private var running = true
    private val readBuf = ByteBuffer.allocate(TcpPackets.MSS)
    private val udpBuf = ByteBuffer.allocate(65535)

    init { thread(name = "radar-netstack") { loop() } }

    /** Called from the TUN reader thread. [raw] must be a private copy. */
    fun submit(raw: ByteArray, p: PacketInfo) {
        inbox.add(raw to p)
        selector.wakeup()
    }

    fun shutdown() {
        running = false
        selector.wakeup()
    }

    // ---------------------------------------------------------------- loop

    private fun loop() {
        var lastSweep = 0L
        try {
            while (running) {
                selector.select(1_000)
                while (true) { val (raw, p) = inbox.poll() ?: break; fromApp(raw, p) }
                val it = selector.selectedKeys().iterator()
                while (it.hasNext()) {
                    val k = it.next(); it.remove()
                    if (!k.isValid) continue
                    when (val s = k.attachment()) {
                        is Tcp -> onTcpKey(s, k)
                        is Udp -> onUdpReadable(s)
                    }
                }
                val now = System.currentTimeMillis()
                if (now - lastSweep > 10_000) { lastSweep = now; sweep(now) }
            }
        } catch (e: Exception) {
            Log.w(TAG, "netstack loop", e)
        } finally {
            tcp.values.toList().forEach { closeTcp(it, sendRst = true) }
            udp.values.toList().forEach { runCatching { it.channel.close() } }
            runCatching { selector.close() }
        }
    }

    private fun fromApp(raw: ByteArray, p: PacketInfo) {
        if (p.ipVersion != 4) return
        when (p.transport) {
            Transport.TCP -> tcpFromApp(raw, p)
            Transport.UDP -> if (p.dstPort != 443) udpFromApp(raw, p)   // drop QUIC → TCP fallback
            else -> Unit
        }
    }

    // ---------------------------------------------------------------- TCP

    private fun tcpFromApp(raw: ByteArray, p: PacketInfo) {
        val h = TcpPackets.header(raw, TcpPackets.tcpOffsetV4(raw))
        val key = "${ip(p.src)}:${p.srcPort}>${ip(p.dst)}:${p.dstPort}"
        val s = tcp[key]

        if (s == null) {
            if (h.flags and SYN != 0 && h.flags and ACK == 0) openTcp(key, p, h.seq)
            // Unknown connection: reset it, except for a bare ACK (e.g. the app's last ACK after we already closed).
            else if (h.flags and RST == 0 && (p.payloadLength > 0 || h.flags and FIN != 0)) writeTun(TcpPackets.ipv4Tcp(p.dst, p.dstPort, p.src, p.srcPort,
                seq = h.ack, ack = TcpPackets.add(h.seq, p.payloadLength.toLong()), flags = RST or ACK, window = 0))
            return
        }
        s.lastActive = System.currentTimeMillis()

        if (h.flags and RST != 0) { closeTcp(s, sendRst = false); return }
        if (h.flags and SYN != 0) return                       // retransmitted SYN while connecting

        if (h.flags and ACK != 0) {
            if (!s.established && h.ack == s.ourSeq) s.established = true
            if (TcpPackets.dist(s.ourAcked, h.ack) in 1..0x7FFFFFFF) s.ourAcked = h.ack
            s.appWindow = h.window
            updateInterest(s)
        }

        if (p.payloadLength > 0) {
            if (h.seq == s.appSeq) {
                val data = raw.copyOfRange(p.payloadOffset, p.payloadOffset + p.payloadLength)
                s.toServer.addLast(ByteBuffer.wrap(data))
                s.appSeq = TcpPackets.add(s.appSeq, p.payloadLength.toLong())
                observer.onTcpData(s.tag, true, data, 0, data.size, s.lastActive)
                flushToServer(s)
            }
            sendAck(s)                                          // in-order: ack it; otherwise dup-ack
        }

        if (h.flags and FIN != 0 && TcpPackets.add(h.seq, p.payloadLength.toLong()) == s.appSeq && !s.appFin) {
            s.appFin = true
            s.appSeq = TcpPackets.add(s.appSeq, 1)
            sendAck(s)
            flushToServer(s)
            if (s.serverFin) closeTcp(s, sendRst = false)
        }
    }

    private fun openTcp(key: String, p: PacketInfo, appIsn: Long) {
        val ch = try {
            SocketChannel.open().also {
                if (!vpn.protect(it.socket())) { it.close(); return }
                it.configureBlocking(false)
                it.connect(InetSocketAddress(InetAddress.getByAddress(p.dst), p.dstPort))
            }
        } catch (e: Exception) {
            writeTun(TcpPackets.ipv4Tcp(p.dst, p.dstPort, p.src, p.srcPort, 0, TcpPackets.add(appIsn, 1), RST or ACK, 0))
            return
        }
        val tag = observer.onTcpOpen(ip(p.src), p.srcPort, ip(p.dst), p.dstPort)
        val s = Tcp(key, p.src.copyOf(), p.srcPort, p.dst.copyOf(), p.dstPort, ch,
            appSeq = TcpPackets.add(appIsn, 1), ourSeq = Random.nextLong(0, 0xFFFFFFFFL), tag = tag)
        s.ourAcked = s.ourSeq
        tcp[key] = s
        s.selKey = ch.register(selector, SelectionKey.OP_CONNECT, s)
    }

    private fun onTcpKey(s: Tcp, k: SelectionKey) {
        try {
            if (k.isConnectable) {
                s.channel.finishConnect()
                // SYN-ACK to the app; our SYN consumes one sequence number.
                writeTun(TcpPackets.ipv4Tcp(s.dstIp, s.dstPort, s.appIp, s.appPort, s.ourSeq, s.appSeq, SYN or ACK, mssOption = true))
                s.ourSeq = TcpPackets.add(s.ourSeq, 1)
                updateInterest(s)
                return
            }
            if (k.isWritable) flushToServer(s)
            if (k.isReadable) readFromServer(s)
        } catch (e: Exception) {
            closeTcp(s, sendRst = true)
        }
    }

    private fun readFromServer(s: Tcp) {
        val inFlight = TcpPackets.dist(s.ourAcked, s.ourSeq)
        val allowed = (s.appWindow - inFlight).coerceAtMost(TcpPackets.MSS.toLong())
        if (allowed <= 0) { updateInterest(s); return }
        readBuf.clear(); readBuf.limit(allowed.toInt())
        val n = s.channel.read(readBuf)
        if (n < 0) {
            if (!s.serverFin) {
                s.serverFin = true
                writeTun(TcpPackets.ipv4Tcp(s.dstIp, s.dstPort, s.appIp, s.appPort, s.ourSeq, s.appSeq, FIN or ACK))
                s.ourSeq = TcpPackets.add(s.ourSeq, 1)
            }
            if (s.appFin) closeTcp(s, sendRst = false) else updateInterest(s)
            return
        }
        if (n == 0) return
        val data = readBuf.array()
        writeTun(TcpPackets.ipv4Tcp(s.dstIp, s.dstPort, s.appIp, s.appPort, s.ourSeq, s.appSeq, PSH or ACK,
            payload = data, payloadOff = 0, payloadLen = n))
        s.ourSeq = TcpPackets.add(s.ourSeq, n.toLong())
        s.lastActive = System.currentTimeMillis()
        observer.onTcpData(s.tag, false, data, 0, n, s.lastActive)
        updateInterest(s)
    }

    private fun flushToServer(s: Tcp) {
        if (!s.channel.isConnected) return
        try {
            while (s.toServer.isNotEmpty()) {
                val b = s.toServer.first()
                s.channel.write(b)
                if (b.hasRemaining()) break
                s.toServer.removeFirst()
            }
            if (s.toServer.isEmpty() && s.appFin && !s.channel.socket().isOutputShutdown) s.channel.shutdownOutput()
        } catch (e: Exception) {
            closeTcp(s, sendRst = true); return
        }
        updateInterest(s)
    }

    private fun updateInterest(s: Tcp) {
        val k = s.selKey ?: return
        if (!k.isValid || !s.channel.isConnected) return
        var ops = 0
        val inFlight = TcpPackets.dist(s.ourAcked, s.ourSeq)
        if (!s.serverFin && s.appWindow - inFlight > 0) ops = ops or SelectionKey.OP_READ
        if (s.toServer.isNotEmpty()) ops = ops or SelectionKey.OP_WRITE
        k.interestOps(ops)
    }

    private fun sendAck(s: Tcp) =
        writeTun(TcpPackets.ipv4Tcp(s.dstIp, s.dstPort, s.appIp, s.appPort, s.ourSeq, s.appSeq, ACK))

    private fun closeTcp(s: Tcp, sendRst: Boolean) {
        if (tcp.remove(s.key) == null) return
        if (sendRst) writeTun(TcpPackets.ipv4Tcp(s.dstIp, s.dstPort, s.appIp, s.appPort, s.ourSeq, s.appSeq, RST or ACK, 0))
        runCatching { s.selKey?.cancel() }
        runCatching { s.channel.close() }
        observer.onTcpClose(s.tag, System.currentTimeMillis())
    }

    // ---------------------------------------------------------------- UDP

    private fun udpFromApp(raw: ByteArray, p: PacketInfo) {
        val key = "${ip(p.src)}:${p.srcPort}>${ip(p.dst)}:${p.dstPort}"
        val s = udp[key] ?: try {
            val ch = DatagramChannel.open()
            if (!vpn.protect(ch.socket())) { ch.close(); return }
            ch.configureBlocking(false)
            ch.connect(InetSocketAddress(InetAddress.getByAddress(p.dst), p.dstPort))
            Udp(key, p.src.copyOf(), p.srcPort, p.dst.copyOf(), p.dstPort, ch).also {
                udp[key] = it
                ch.register(selector, SelectionKey.OP_READ, it)
            }
        } catch (e: Exception) { return }
        s.lastActive = System.currentTimeMillis()
        runCatching { s.channel.write(ByteBuffer.wrap(raw, p.payloadOffset, p.payloadLength)) }
    }

    private fun onUdpReadable(s: Udp) {
        try {
            while (true) {
                udpBuf.clear()
                val n = s.channel.read(udpBuf)
                if (n <= 0) break
                writeTun(UdpPacketBuilder.ipv4Udp(s.dstIp, s.dstPort, s.appIp, s.appPort, udpBuf.array(), n))
            }
            s.lastActive = System.currentTimeMillis()
        } catch (e: Exception) {
            udp.remove(s.key); runCatching { s.channel.close() }
        }
    }

    // ---------------------------------------------------------------- misc

    private fun sweep(now: Long) {
        tcp.values.filter { now - it.lastActive > 5 * 60_000 || (it.appFin && it.serverFin) }.forEach { closeTcp(it, sendRst = !(it.appFin && it.serverFin)) }
        udp.values.filter { now - it.lastActive > 60_000 }.forEach { udp.remove(it.key); runCatching { it.channel.close() } }
    }

    private fun writeTun(packet: ByteArray) {
        try { synchronized(tun) { tun.write(packet) } } catch (e: Exception) { Log.w(TAG, "tun write", e) }
    }

    private fun ip(a: ByteArray) = a.joinToString(".") { (it.toInt() and 0xFF).toString() }

    companion object { private const val TAG = "AiRadar" }
}
