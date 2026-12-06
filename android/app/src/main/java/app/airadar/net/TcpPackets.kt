package app.airadar.net

/**
 * Builds IPv4/TCP packets that the netstack writes back into the TUN, and
 * reads the TCP fields we need from packets coming out of it.
 * Pure Kotlin so it can be unit-tested on the JVM.
 */
object TcpPackets {
    const val FIN = 0x01
    const val SYN = 0x02
    const val RST = 0x04
    const val PSH = 0x08
    const val ACK = 0x10

    /** MSS we announce to apps and use for segments we send them (fits a 1500 MTU). */
    const val MSS = 1360

    data class Header(val seq: Long, val ack: Long, val flags: Int, val window: Int)

    fun header(b: ByteArray, tcpOff: Int): Header = Header(
        seq = u32(b, tcpOff + 4),
        ack = u32(b, tcpOff + 8),
        flags = b[tcpOff + 13].toInt() and 0x3F,
        window = u16(b, tcpOff + 14),
    )

    /** Offset of the TCP header inside an IPv4 packet. */
    fun tcpOffsetV4(b: ByteArray): Int = (b[0].toInt() and 0x0F) * 4

    fun ipv4Tcp(
        src: ByteArray, srcPort: Int, dst: ByteArray, dstPort: Int,
        seq: Long, ack: Long, flags: Int, window: Int = 65535,
        payload: ByteArray? = null, payloadOff: Int = 0, payloadLen: Int = 0,
        mssOption: Boolean = false,
    ): ByteArray {
        val optLen = if (mssOption) 4 else 0
        val tcpLen = 20 + optLen + payloadLen
        val total = 20 + tcpLen
        val p = ByteArray(total)

        p[0] = 0x45
        put16(p, 2, total)
        put16(p, 6, 0x4000)
        p[8] = 64
        p[9] = 6
        src.copyInto(p, 12)
        dst.copyInto(p, 16)
        put16(p, 10, UdpPacketBuilder.checksum(p, 0, 20, 0))

        val t = 20
        put16(p, t, srcPort)
        put16(p, t + 2, dstPort)
        put32(p, t + 4, seq)
        put32(p, t + 8, ack)
        p[t + 12] = (((20 + optLen) / 4) shl 4).toByte()
        p[t + 13] = flags.toByte()
        put16(p, t + 14, window.coerceIn(0, 65535))
        if (mssOption) { p[t + 20] = 2; p[t + 21] = 4; put16(p, t + 22, MSS) }
        if (payloadLen > 0) payload!!.copyInto(p, t + 20 + optLen, payloadOff, payloadOff + payloadLen)

        val pseudo = sum4(src) + sum4(dst) + 6 + tcpLen
        put16(p, t + 16, UdpPacketBuilder.checksum(p, t, tcpLen, pseudo))
        return p
    }

    /** Sequence arithmetic modulo 2^32. */
    fun add(seq: Long, n: Long): Long = (seq + n) and 0xFFFFFFFFL
    /** Bytes from [from] to [to] going forward (mod 2^32). */
    fun dist(from: Long, to: Long): Long = (to - from) and 0xFFFFFFFFL

    private fun sum4(a: ByteArray): Long =
        (((a[0].toLong() and 0xFF) shl 8) or (a[1].toLong() and 0xFF)) + (((a[2].toLong() and 0xFF) shl 8) or (a[3].toLong() and 0xFF))
    private fun u16(b: ByteArray, i: Int) = ((b[i].toInt() and 0xFF) shl 8) or (b[i + 1].toInt() and 0xFF)
    private fun u32(b: ByteArray, i: Int): Long =
        ((b[i].toLong() and 0xFF) shl 24) or ((b[i + 1].toLong() and 0xFF) shl 16) or ((b[i + 2].toLong() and 0xFF) shl 8) or (b[i + 3].toLong() and 0xFF)
    private fun put16(b: ByteArray, i: Int, v: Int) { b[i] = (v shr 8).toByte(); b[i + 1] = v.toByte() }
    private fun put32(b: ByteArray, i: Int, v: Long) { for (k in 0..3) b[i + k] = (v shr (24 - 8 * k)).toByte() }
}
