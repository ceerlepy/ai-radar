package app.airadar.detect

import app.airadar.net.PacketParser

/** Dependency-free checks (runnable with plain kotlinc); port to JUnit when the Gradle project is wired. */
fun main() {
    var fails = 0
    fun check(name: String, ok: Boolean) { println((if (ok) "PASS " else "FAIL ") + name); if (!ok) fails++ }

    // AiEndpoints
    check("openai api matches", AiEndpoints.match("api.openai.com")?.name == "OpenAI")
    check("gemini matches", AiEndpoints.match("generativelanguage.googleapis.com")?.name == "Google Gemini")
    check("lookalike does not match", AiEndpoints.match("notopenai.com") == null)
    check("plain google not AI", AiEndpoints.match("www.google.com") == null)

    // StreamingDetector: LLM-like stream
    val sd = StreamingDetector()
    val llm = buildList {
        add(StreamingDetector.Event(0, StreamingDetector.Dir.UP, 1800))
        var t = 700L
        repeat(60) { add(StreamingDetector.Event(t, StreamingDetector.Dir.DOWN, 90 + (it % 5) * 20)); t += 60 + (it % 3) * 30 }
    }
    check("llm stream detected", sd.evaluate(llm).isLlmStream)

    // Bulk download: big packets back to back
    val bulk = buildList {
        add(StreamingDetector.Event(0, StreamingDetector.Dir.UP, 400))
        repeat(200) { add(StreamingDetector.Event(100L + it, StreamingDetector.Dir.DOWN, 1400)) }
    }
    check("bulk download not llm", !sd.evaluate(bulk).isLlmStream)

    // MediaSizeMatcher
    val m = MediaSizeMatcher()
    val shot = MediaSizeMatcher.Media("1", "screenshot", 10_000, 2_300_000)
    val ups = listOf(
        MediaSizeMatcher.Upload("com.gallery", "api.openai.com", 13_000, (2_300_000 * 4.0 / 3).toLong() + 900),
        MediaSizeMatcher.Upload("com.chat", "x.com", 12_000, 50_000),
        MediaSizeMatcher.Upload("com.late", "a.com", 60_000, 2_300_500),
    )
    val r = m.match(shot, ups)
    check("base64 screenshot upload matched", r.size == 1 && r[0].upload.packageName == "com.gallery")

    // DNS question parsing
    val q = byteArrayOf(0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
        3, 'a'.code.toByte(), 'p'.code.toByte(), 'i'.code.toByte(),
        6) + "openai".toByteArray() + byteArrayOf(3) + "com".toByteArray() + byteArrayOf(0, 0, 1, 0, 1)
    check("dns qname", PacketParser.extractDnsQuestion(q, 0, q.size) == "api.openai.com")

    // SNI parsing from a synthetic ClientHello
    val host = "api.anthropic.com".toByteArray()
    val sniExt = byteArrayOf(0, 0) + be16(host.size + 5) + be16(host.size + 3) + byteArrayOf(0) + be16(host.size) + host
    val body = byteArrayOf(3, 3) + ByteArray(32) + byteArrayOf(0) + be16(2) + byteArrayOf(0x13, 0x01) +
        byteArrayOf(1, 0) + be16(sniExt.size) + sniExt
    val hs = byteArrayOf(1, 0) + be16(body.size) + body
    val rec = byteArrayOf(0x16, 3, 1) + be16(hs.size) + hs
    check("tls sni", PacketParser.extractSni(rec, 0, rec.size) == "api.anthropic.com")

    // UdpPacketBuilder: DNS answer packet round-trips through the parser with valid checksums
    val payload = byteArrayOf(1, 2, 3, 4, 5)
    val pkt = app.airadar.net.UdpPacketBuilder.ipv4Udp(byteArrayOf(10, 111, 0, 53), 53, byteArrayOf(10, 111, 0, 1), 40000, payload)
    val parsed = PacketParser.parse(pkt, pkt.size)
    check("udp packet parses", parsed != null && parsed.srcPort == 53 && parsed.dstPort == 40000 && parsed.payloadLength == 5)
    check("ipv4 header checksum valid", app.airadar.net.UdpPacketBuilder.checksum(pkt, 0, 20, 0) == 0)
    val pseudo = (10 shl 8 or 111).toLong() + 53 + (10 shl 8 or 111).toLong() + 1 + 17 + (8 + 5)
    check("udp checksum valid", app.airadar.net.UdpPacketBuilder.checksum(pkt, 20, 13, pseudo) == 0)

    // DnsAnswers: response with compression pointer and one A record
    val resp = byteArrayOf(0x12, 0x34, 0x81.toByte(), 0x80.toByte(), 0, 1, 0, 1, 0, 0, 0, 0,
        3, 'a'.code.toByte(), 'p'.code.toByte(), 'i'.code.toByte(), 6) + "openai".toByteArray() + byteArrayOf(3) +
        "com".toByteArray() + byteArrayOf(0, 0, 1, 0, 1) +
        byteArrayOf(0xC0.toByte(), 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 104, 18, 33, 45)
    val recs = app.airadar.net.DnsAnswers.parse(resp, 0, resp.size)
    check("dns answer A record", recs.size == 1 && recs[0].name == "api.openai.com" && recs[0].ip == "104.18.33.45")

    // ApkSignatures: finds SDK class descriptors and endpoint strings in a fake dex blob
    val dex = ByteArray(4096) { (it % 7).toByte() }
    "Lcom/aallam/openai/client/OpenAI;".toByteArray().copyInto(dex, 100)
    "https://generativelanguage.googleapis.com/v1beta".toByteArray().copyInto(dex, 900)
    "api.openai.co".toByteArray().copyInto(dex, 3000) // truncated, must not match
    val hits = ApkSignatures.scan(dex)
    check("apk scan finds openai-kotlin sdk", hits.any { it.label == "openai-kotlin" && it.kind == ApkSignatures.Kind.SDK })
    check("apk scan finds gemini endpoint", hits.any { it.provider == "Google Gemini" && it.kind == ApkSignatures.Kind.ENDPOINT })
    check("apk scan ignores partial endpoint", hits.none { it.label == "api.openai.com" })
    check("apk scan encode/decode providers", ApkSignatures.providersOf(ApkSignatures.encode(hits)) == setOf("OpenAI", "Google Gemini"))
    check("apk scan clean blob", ApkSignatures.scan(ByteArray(2048)).isEmpty())

    // TcpPackets: SYN-ACK with MSS option has valid checksums and round-trips through the parser
    val syn = app.airadar.net.TcpPackets.ipv4Tcp(byteArrayOf(1, 2, 3, 4), 443, byteArrayOf(10, 111, 0, 1), 50000,
        seq = 0xFFFFFFF0L, ack = 1234, flags = app.airadar.net.TcpPackets.SYN or app.airadar.net.TcpPackets.ACK, mssOption = true)
    val sp = PacketParser.parse(syn, syn.size)!!
    val th = app.airadar.net.TcpPackets.header(syn, 20)
    check("tcp parse ports", sp.srcPort == 443 && sp.dstPort == 50000 && sp.payloadLength == 0)
    check("tcp header fields", th.seq == 0xFFFFFFF0L && th.ack == 1234L && th.flags == 0x12)
    check("tcp ip checksum", app.airadar.net.UdpPacketBuilder.checksum(syn, 0, 20, 0) == 0)
    val tcpPseudo = (1 shl 8 or 2).toLong() + (3 shl 8 or 4) + (10 shl 8 or 111) + 1 + 6 + 24
    check("tcp checksum", app.airadar.net.UdpPacketBuilder.checksum(syn, 20, 24, tcpPseudo) == 0)
    check("seq wrap", app.airadar.net.TcpPackets.add(0xFFFFFFF0L, 0x20) == 0x10L && app.airadar.net.TcpPackets.dist(0xFFFFFFF0L, 0x10L) == 0x20L)

    // TlsInspector: ClientHello with GREASE + X25519MLKEM768 key share, ALPN h2
    fun u16(v: Int) = byteArrayOf((v shr 8).toByte(), v.toByte())
    fun ext(type: Int, body: ByteArray) = u16(type) + u16(body.size) + body
    val sniName = "api.openai.com".toByteArray()
    val exts = ext(0x0a0a, ByteArray(0)) +
        ext(0x0000, u16(sniName.size + 3) + byteArrayOf(0) + u16(sniName.size) + sniName) +
        ext(0x000a, u16(6) + u16(0x1a1a) + u16(0x11EC) + u16(0x001d)) +
        ext(0x000d, u16(4) + u16(0x0403) + u16(0x0804)) +
        ext(0x0010, u16(3) + byteArrayOf(2) + "h2".toByteArray()) +
        ext(0x002b, byteArrayOf(4) + u16(0x0304) + u16(0x0303)) +
        ext(0x0033, u16(8 + 4 + 4) + u16(0x11EC) + u16(4) + ByteArray(4) + u16(0x001d) + u16(4) + ByteArray(4))
    val chBody = u16(0x0303) + ByteArray(32) + byteArrayOf(0) + u16(6) + u16(0x2a2a) + u16(0x1301) + u16(0x1302) +
        byteArrayOf(1, 0) + u16(exts.size) + exts
    val ch = byteArrayOf(0x16, 3, 1) + u16(chBody.size + 4) + byteArrayOf(1, 0) + u16(chBody.size) + chBody
    val hello = app.airadar.net.TlsInspector.parseClientHello(ch, ch.size)
    check("tls clienthello parsed", hello != null && hello.sni == "api.openai.com" && hello.alpn == listOf("h2"))
    check("tls pq offered + key share", hello?.pqOffered == "X25519MLKEM768" && hello.pqKeyShare == "X25519MLKEM768")
    val ja4 = hello?.let { app.airadar.net.TlsInspector.ja4(it) } ?: ""
    check("ja4 format ($ja4)", Regex("^t13d0206h2_[0-9a-f]{12}_[0-9a-f]{12}$").matches(ja4))
    check("tls incomplete -> null", app.airadar.net.TlsInspector.parseClientHello(ch, ch.size - 10) == null)

    // ServerHello selecting X25519MLKEM768
    val shExts = ext(0x002b, u16(0x0304)) + ext(0x0033, u16(0x11EC) + u16(4) + ByteArray(4))
    val shBody = u16(0x0303) + ByteArray(32) + byteArrayOf(0) + u16(0x1301) + byteArrayOf(0) + u16(shExts.size) + shExts
    val sh = byteArrayOf(0x16, 3, 3) + u16(shBody.size + 4) + byteArrayOf(2, 0) + u16(shBody.size) + shBody
    check("serverhello pq group", app.airadar.net.TlsInspector.parseServerHelloGroup(sh, sh.size) == 0x11EC)

    println(if (fails == 0) "ALL PASS" else "$fails FAILED")
    if (fails > 0) kotlin.system.exitProcess(1)
}

private fun be16(v: Int) = byteArrayOf(((v shr 8) and 0xFF).toByte(), (v and 0xFF).toByte())
