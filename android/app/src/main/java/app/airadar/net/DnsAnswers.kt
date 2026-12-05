package app.airadar.net

/**
 * Reads A/AAAA records from a DNS response so we can later map
 * remote IP -> hostname for flows that have no SNI (e.g. ECH, QUIC).
 */
object DnsAnswers {

    data class Record(val name: String, val ip: String)

    fun parse(b: ByteArray, off: Int, len: Int): List<Record> {
        if (len < 12) return emptyList()
        val end = off + len
        val qd = u16(b, off + 4)
        val an = u16(b, off + 6)
        var p = off + 12
        var qname = ""
        repeat(qd) {
            val (name, next) = readName(b, off, p, end) ?: return emptyList()
            if (qname.isEmpty()) qname = name
            p = next + 4
        }
        val out = ArrayList<Record>()
        repeat(an) {
            val (_, next) = readName(b, off, p, end) ?: return out
            p = next
            if (p + 10 > end) return out
            val type = u16(b, p)
            val rdLen = u16(b, p + 8)
            p += 10
            if (p + rdLen > end) return out
            when {
                type == 1 && rdLen == 4 -> out += Record(qname, (0 until 4).joinToString(".") { (b[p + it].toInt() and 0xFF).toString() })
                type == 28 && rdLen == 16 -> out += Record(qname, (0 until 8).joinToString(":") { "%02x%02x".format(b[p + 2 * it], b[p + 2 * it + 1]) })
            }
            p += rdLen
        }
        return out
    }

    /** Returns (name, offset after the name in the original position). Follows compression pointers. */
    private fun readName(b: ByteArray, msgStart: Int, start: Int, end: Int): Pair<String, Int>? {
        val sb = StringBuilder()
        var p = start
        var after = -1
        var jumps = 0
        while (p < end) {
            val l = b[p].toInt() and 0xFF
            when {
                l == 0 -> return sb.toString().lowercase() to (if (after >= 0) after else p + 1)
                l and 0xC0 == 0xC0 -> {
                    if (p + 1 >= end || ++jumps > 16) return null
                    if (after < 0) after = p + 2
                    p = msgStart + (((l and 0x3F) shl 8) or (b[p + 1].toInt() and 0xFF))
                }
                else -> {
                    if (p + 1 + l > end) return null
                    if (sb.isNotEmpty()) sb.append('.')
                    sb.append(String(b, p + 1, l, Charsets.US_ASCII))
                    p += 1 + l
                }
            }
        }
        return null
    }

    private fun u16(b: ByteArray, i: Int) = ((b[i].toInt() and 0xFF) shl 8) or (b[i + 1].toInt() and 0xFF)
}
