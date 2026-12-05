package app.airadar.vpn

import android.net.VpnService
import app.airadar.net.DnsAnswers
import app.airadar.net.PacketInfo
import app.airadar.net.UdpPacketBuilder
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.SocketTimeoutException
import java.util.concurrent.Executors

/**
 * DNS-only mode: apps send DNS queries to our fake resolver (10.111.0.53) inside
 * the TUN. We copy the query to a real resolver over a socket that is excluded
 * from the VPN (VpnService.protect), then wrap the answer in an IPv4/UDP packet
 * that looks like it came from 10.111.0.53 and write it back to the TUN.
 */
class DnsForwarder(
    private val vpn: VpnService,
    private val tunOut: FileOutputStream,
    private val upstream: InetAddress = InetAddress.getByName("1.1.1.1"),
    private val onAnswer: (List<DnsAnswers.Record>) -> Unit = {},
) {
    private val pool = Executors.newFixedThreadPool(4)

    fun forward(raw: ByteArray, p: PacketInfo) {
        if (p.ipVersion != 4) return
        val query = raw.copyOfRange(p.payloadOffset, p.payloadOffset + p.payloadLength)
        val appIp = p.src.copyOf()
        val appPort = p.srcPort
        val fakeResolver = p.dst.copyOf()

        pool.execute {
            DatagramSocket().use { s ->
                if (!vpn.protect(s)) return@execute          // otherwise the query would loop back into the TUN
                s.soTimeout = 3_000
                try {
                    s.send(DatagramPacket(query, query.size, upstream, 53))
                    val buf = ByteArray(4_096)
                    val resp = DatagramPacket(buf, buf.size)
                    s.receive(resp)
                    onAnswer(DnsAnswers.parse(buf, 0, resp.length))
                    val packet = UdpPacketBuilder.ipv4Udp(fakeResolver, 53, appIp, appPort, buf, resp.length)
                    synchronized(tunOut) { tunOut.write(packet) }
                } catch (_: SocketTimeoutException) {
                    // app will retry; nothing to write back
                }
            }
        }
    }

    fun shutdown() = pool.shutdownNow()
}
