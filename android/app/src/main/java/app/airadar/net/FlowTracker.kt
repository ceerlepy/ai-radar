package app.airadar.net

import app.airadar.detect.StreamingDetector

/**
 * Keeps per-flow state (5-tuple), byte counters, SNI/DNS host and a bounded
 * event timeline for the streaming detector.
 */
class FlowTracker(private val maxEventsPerFlow: Int = 512) {

    data class Key(val proto: Transport, val local: String, val lport: Int, val remote: String, val rport: Int)

    class Flow(val key: Key, val firstSeenMs: Long) {
        var uid: Int = -1
        var host: String? = null
        var upBytes = 0L
        var downBytes = 0L
        var lastSeenMs = firstSeenMs
        val events = ArrayDeque<StreamingDetector.Event>()
    }

    private val flows = HashMap<Key, Flow>()
    private val dnsCache = HashMap<String, String>() // remote ip -> hostname (filled from DNS answers later)

    fun onPacket(p: PacketInfo, outbound: Boolean, nowMs: Long, raw: ByteArray): Flow {
        val local = ip(if (outbound) p.src else p.dst)
        val remote = ip(if (outbound) p.dst else p.src)
        val key = Key(p.transport, local, if (outbound) p.srcPort else p.dstPort, remote, if (outbound) p.dstPort else p.srcPort)
        val f = flows.getOrPut(key) { Flow(key, nowMs).also { it.host = dnsCache[remote] } }
        f.lastSeenMs = nowMs
        if (outbound) f.upBytes += p.payloadLength else f.downBytes += p.payloadLength

        if (outbound && f.host == null && p.transport == Transport.TCP && p.payloadLength > 0) {
            PacketParser.extractSni(raw, p.payloadOffset, p.payloadLength)?.let { f.host = it }
        }
        if (p.payloadLength > 0) {
            if (f.events.size >= maxEventsPerFlow) f.events.removeFirst()
            f.events.addLast(StreamingDetector.Event(nowMs, if (outbound) StreamingDetector.Dir.UP else StreamingDetector.Dir.DOWN, p.payloadLength))
        }
        return f
    }

    fun rememberDns(ip: String, host: String) { dnsCache[ip] = host }

    fun expire(nowMs: Long, idleMs: Long = 60_000): List<Flow> {
        val dead = flows.values.filter { nowMs - it.lastSeenMs > idleMs }
        dead.forEach { flows.remove(it.key) }
        return dead
    }

    private fun ip(a: ByteArray): String =
        if (a.size == 4) a.joinToString(".") { (it.toInt() and 0xFF).toString() }
        else a.toList().chunked(2).joinToString(":") { "%02x%02x".format(it[0], it[1]) }
}
