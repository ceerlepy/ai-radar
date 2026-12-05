package app.airadar.net

/**
 * Minimal, allocation-light parser for packets read from the VpnService TUN fd.
 * Pure Kotlin (no Android deps) so it can be unit-tested on the JVM.
 */

enum class Transport { TCP, UDP, OTHER }

data class PacketInfo(
    val ipVersion: Int,
    val src: ByteArray,
    val dst: ByteArray,
    val transport: Transport,
    val srcPort: Int,
    val dstPort: Int,
    val totalLength: Int,
    val payloadOffset: Int,
    val payloadLength: Int,
)

object PacketParser {

    fun parse(buf: ByteArray, len: Int): PacketInfo? {
        if (len < 1) return null
        return when ((buf[0].toInt() shr 4) and 0xF) {
            4 -> parseV4(buf, len)
            6 -> parseV6(buf, len)
            else -> null
        }
    }

    private fun parseV4(b: ByteArray, len: Int): PacketInfo? {
        if (len < 20) return null
        val ihl = (b[0].toInt() and 0x0F) * 4
        val total = u16(b, 2).coerceAtMost(len)
        val proto = b[9].toInt() and 0xFF
        val src = b.copyOfRange(12, 16)
        val dst = b.copyOfRange(16, 20)
        return transport(b, total, ihl, proto, 4, src, dst)
    }

    private fun parseV6(b: ByteArray, len: Int): PacketInfo? {
        if (len < 40) return null
        val total = (40 + u16(b, 4)).coerceAtMost(len)
        val next = b[6].toInt() and 0xFF // extension headers not handled in v0
        val src = b.copyOfRange(8, 24)
        val dst = b.copyOfRange(24, 40)
        return transport(b, total, 40, next, 6, src, dst)
    }

    private fun transport(
        b: ByteArray, total: Int, off: Int, proto: Int, ver: Int, src: ByteArray, dst: ByteArray,
    ): PacketInfo? = when (proto) {
        6 -> { // TCP
            if (total < off + 20) null else {
                val dataOff = ((b[off + 12].toInt() shr 4) and 0xF) * 4
                val p = off + dataOff
                PacketInfo(ver, src, dst, Transport.TCP, u16(b, off), u16(b, off + 2), total, p, (total - p).coerceAtLeast(0))
            }
        }
        17 -> { // UDP
            if (total < off + 8) null else
                PacketInfo(ver, src, dst, Transport.UDP, u16(b, off), u16(b, off + 2), total, off + 8, total - off - 8)
        }
        else -> PacketInfo(ver, src, dst, Transport.OTHER, 0, 0, total, off, total - off)
    }

    /**
     * Extracts SNI from a TLS ClientHello at [off]. Returns null if not a ClientHello
     * or SNI absent (e.g. ECH). Handles only a ClientHello contained in one segment.
     */
    fun extractSni(b: ByteArray, off: Int, len: Int): String? {
        val end = off + len
        var p = off
        if (len < 43 || b[p].toInt() != 0x16) return null          // TLS handshake record
        p += 5
        if (b[p].toInt() != 0x01) return null                       // ClientHello
        p += 4 + 2 + 32                                             // hs header, version, random
        if (p >= end) return null
        p += 1 + (b[p].toInt() and 0xFF)                            // session id
        if (p + 2 > end) return null
        p += 2 + u16(b, p)                                          // cipher suites
        if (p >= end) return null
        p += 1 + (b[p].toInt() and 0xFF)                            // compression
        if (p + 2 > end) return null
        val extEnd = (p + 2 + u16(b, p)).coerceAtMost(end)
        p += 2
        while (p + 4 <= extEnd) {
            val type = u16(b, p)
            val extLen = u16(b, p + 2)
            p += 4
            if (type == 0x0000 && p + 5 <= extEnd) {                // server_name
                val nameLen = u16(b, p + 3)
                if (b[p + 2].toInt() == 0 && p + 5 + nameLen <= extEnd) {
                    return String(b, p + 5, nameLen, Charsets.US_ASCII).lowercase()
                }
                return null
            }
            p += extLen
        }
        return null
    }

    /** Extracts the first QNAME from a DNS query payload. */
    fun extractDnsQuestion(b: ByteArray, off: Int, len: Int): String? {
        if (len < 13) return null
        val end = off + len
        var p = off + 12
        val sb = StringBuilder()
        while (p < end) {
            val l = b[p].toInt() and 0xFF
            if (l == 0) return if (sb.isEmpty()) null else sb.toString().lowercase()
            if (l and 0xC0 != 0 || p + 1 + l > end) return null
            if (sb.isNotEmpty()) sb.append('.')
            sb.append(String(b, p + 1, l, Charsets.US_ASCII))
            p += 1 + l
        }
        return null
    }

    private fun u16(b: ByteArray, i: Int) = ((b[i].toInt() and 0xFF) shl 8) or (b[i + 1].toInt() and 0xFF)
}
