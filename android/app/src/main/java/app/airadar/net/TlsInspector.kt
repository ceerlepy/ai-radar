package app.airadar.net

import java.security.MessageDigest

/**
 * Reads the unencrypted TLS handshake messages at the start of a connection:
 *  - ClientHello (app → server): SNI, offered key-exchange groups (post-quantum?),
 *    ALPN, and the JA4 fingerprint of the TLS library that built it.
 *  - ServerHello (server → app): which group the server actually picked.
 * Nothing after the handshake is (or can be) read: it is encrypted.
 */
object TlsInspector {

    /** Hybrid post-quantum key exchange groups (IANA TLS Supported Groups). */
    val PQ_GROUPS = mapOf(
        0x11EC to "X25519MLKEM768",
        0x11EB to "SecP256r1MLKEM768",
        0x11ED to "SecP384r1MLKEM1024",
        0x6399 to "X25519Kyber768Draft00",
    )

    data class ClientHello(
        val sni: String?,
        val ciphers: List<Int>,
        val extensions: List<Int>,
        val groups: List<Int>,
        val keyShares: List<Int>,
        val sigAlgs: List<Int>,
        val alpn: List<String>,
        val maxVersion: Int,
    ) {
        /** PQ group offered in supported_groups. */
        val pqOffered: String? get() = groups.firstOrNull { it in PQ_GROUPS }?.let { PQ_GROUPS[it] }
        /** PQ key share actually sent in this ClientHello (strongest signal). */
        val pqKeyShare: String? get() = keyShares.firstOrNull { it in PQ_GROUPS }?.let { PQ_GROUPS[it] }
    }

    fun isGrease(v: Int) = (v and 0x0F0F) == 0x0A0A && (v shr 8) == (v and 0xFF)

    /**
     * Parses a ClientHello from the first bytes the app sent on a TCP connection.
     * Returns null if not a ClientHello or if more bytes are needed.
     */
    fun parseClientHello(b: ByteArray, len: Int): ClientHello? {
        val hs = handshakeBody(b, len, 0x01) ?: return null
        var p = hs.first + 2 + 32                     // legacy_version + random
        val end = hs.second
        if (p >= end) return null
        p += 1 + (b[p].toInt() and 0xFF)              // session id
        if (p + 2 > end) return null
        val csLen = u16(b, p); p += 2
        if (p + csLen > end) return null
        val ciphers = (0 until csLen / 2).map { u16(b, p + 2 * it) }
        p += csLen
        if (p >= end) return null
        p += 1 + (b[p].toInt() and 0xFF)              // compression
        var sni: String? = null
        val exts = ArrayList<Int>(); val groups = ArrayList<Int>(); val shares = ArrayList<Int>()
        val sigs = ArrayList<Int>(); val alpn = ArrayList<String>()
        var maxVer = 0x0303
        if (p + 2 <= end) {
            val extEnd = minOf(end, p + 2 + u16(b, p)); p += 2
            while (p + 4 <= extEnd) {
                val type = u16(b, p); val l = u16(b, p + 2); val d = p + 4
                if (d + l > extEnd) break
                exts += type
                when (type) {
                    0x0000 -> if (l >= 5 && b[d + 2].toInt() == 0) {
                        val n = u16(b, d + 3); if (d + 5 + n <= d + l) sni = String(b, d + 5, n, Charsets.US_ASCII).lowercase()
                    }
                    0x000A -> { val n = u16(b, d); for (i in 0 until n / 2) if (d + 2 + 2 * i + 2 <= d + l) groups += u16(b, d + 2 + 2 * i) }
                    0x000D -> { val n = u16(b, d); for (i in 0 until n / 2) if (d + 2 + 2 * i + 2 <= d + l) sigs += u16(b, d + 2 + 2 * i) }
                    0x0010 -> {
                        var q = d + 2
                        while (q < d + l) { val n = b[q].toInt() and 0xFF; if (q + 1 + n > d + l) break; alpn += String(b, q + 1, n, Charsets.US_ASCII); q += 1 + n }
                    }
                    0x002B -> { val n = b[d].toInt() and 0xFF; for (i in 0 until n / 2) { val v = u16(b, d + 1 + 2 * i); if (!isGrease(v) && v > maxVer) maxVer = v } }
                    0x0033 -> {
                        var q = d + 2
                        while (q + 4 <= d + l) { shares += u16(b, q); q += 4 + u16(b, q + 2) }
                    }
                }
                p = d + l
            }
        }
        return ClientHello(sni, ciphers, exts, groups, shares, sigs, alpn, maxVer)
    }

    /** Returns the key-exchange group the server selected, or null (not a ServerHello / not complete / TLS 1.2). */
    fun parseServerHelloGroup(b: ByteArray, len: Int): Int? {
        val hs = handshakeBody(b, len, 0x02) ?: return null
        var p = hs.first + 2 + 32
        val end = hs.second
        if (p >= end) return null
        p += 1 + (b[p].toInt() and 0xFF)              // session id
        p += 2 + 1                                    // cipher + compression
        if (p + 2 > end) return null
        val extEnd = minOf(end, p + 2 + u16(b, p)); p += 2
        while (p + 4 <= extEnd) {
            val type = u16(b, p); val l = u16(b, p + 2)
            if (type == 0x0033 && l >= 2) return u16(b, p + 4)
            p += 4 + l
        }
        return null
    }

    /** JA4 TLS client fingerprint (https://github.com/FoxIO-LLC/ja4), TCP variant. */
    fun ja4(h: ClientHello): String {
        val ciphers = h.ciphers.filterNot(::isGrease)
        val exts = h.extensions.filterNot(::isGrease)
        val ver = when (h.maxVersion) { 0x0304 -> "13"; 0x0303 -> "12"; 0x0302 -> "11"; 0x0301 -> "10"; else -> "00" }
        val alpn = h.alpn.firstOrNull()?.takeIf { it.isNotEmpty() }?.let { "${it.first()}${it.last()}" } ?: "00"
        val a = "t$ver${if (h.sni != null) "d" else "i"}${"%02d".format(minOf(ciphers.size, 99))}${"%02d".format(minOf(exts.size, 99))}$alpn"
        val b = if (ciphers.isEmpty()) "000000000000" else sha12(ciphers.sorted().joinToString(",") { hex4(it) })
        val extPart = exts.filter { it != 0x0000 && it != 0x0010 }.sorted().joinToString(",") { hex4(it) }
        val sigPart = h.sigAlgs.filterNot(::isGrease).joinToString(",") { hex4(it) }
        val c = if (extPart.isEmpty()) "000000000000" else sha12(if (sigPart.isEmpty()) extPart else "${extPart}_$sigPart")
        return "${a}_${b}_$c"
    }

    /** (body start, body end) of the first handshake message of [type] in the first TLS record. */
    private fun handshakeBody(b: ByteArray, len: Int, type: Int): Pair<Int, Int>? {
        if (len < 9 || b[0].toInt() != 0x16) return null
        val recEnd = 5 + u16(b, 3)
        if (b[5].toInt() != type) return null
        val hsLen = ((b[6].toInt() and 0xFF) shl 16) or u16(b, 7)
        val end = 9 + hsLen
        if (end > len || end > recEnd) return null   // need more bytes
        return 9 to end
    }

    private fun hex4(v: Int) = "%04x".format(v)
    private fun sha12(s: String): String =
        MessageDigest.getInstance("SHA-256").digest(s.toByteArray()).joinToString("") { "%02x".format(it) }.take(12)
    private fun u16(b: ByteArray, i: Int) = ((b[i].toInt() and 0xFF) shl 8) or (b[i + 1].toInt() and 0xFF)
}
