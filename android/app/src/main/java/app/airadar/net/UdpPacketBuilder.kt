package app.airadar.net

/**
 * Builds IPv4/UDP packets to write back into the TUN interface
 * (e.g. a DNS answer that pretends to come from our fake resolver).
 * Pure Kotlin so it can be unit-tested on the JVM.
 */
object UdpPacketBuilder {

    fun ipv4Udp(src: ByteArray, srcPort: Int, dst: ByteArray, dstPort: Int, payload: ByteArray, payloadLen: Int = payload.size): ByteArray {
        require(src.size == 4 && dst.size == 4) { "IPv4 only" }
        val udpLen = 8 + payloadLen
        val total = 20 + udpLen
        val p = ByteArray(total)

        // IPv4 header
        p[0] = 0x45                       // version 4, IHL 5
        put16(p, 2, total)
        put16(p, 4, 0)                    // identification
        put16(p, 6, 0x4000)               // don't fragment
        p[8] = 64                         // TTL
        p[9] = 17                         // UDP
        src.copyInto(p, 12)
        dst.copyInto(p, 16)
        put16(p, 10, checksum(p, 0, 20, 0))

        // UDP header + payload
        put16(p, 20, srcPort)
        put16(p, 22, dstPort)
        put16(p, 24, udpLen)
        payload.copyInto(p, 28, 0, payloadLen)
        val pseudo = sum(src, 0, 4) + sum(dst, 0, 4) + 17 + udpLen
        var c = checksum(p, 20, udpLen, pseudo)
        if (c == 0) c = 0xFFFF
        put16(p, 26, c)
        return p
    }

    fun checksum(b: ByteArray, off: Int, len: Int, initial: Long): Int {
        var s = initial + sum(b, off, len)
        while (s shr 16 != 0L) s = (s and 0xFFFF) + (s shr 16)
        return (s.inv() and 0xFFFF).toInt()
    }

    private fun sum(b: ByteArray, off: Int, len: Int): Long {
        var s = 0L
        var i = off
        while (i + 1 < off + len) { s += ((b[i].toLong() and 0xFF) shl 8) or (b[i + 1].toLong() and 0xFF); i += 2 }
        if (i < off + len) s += (b[i].toLong() and 0xFF) shl 8
        return s
    }

    private fun put16(b: ByteArray, i: Int, v: Int) { b[i] = (v shr 8).toByte(); b[i + 1] = v.toByte() }
}
