package app.airadar.vpn

import android.content.Context
import android.os.PowerManager
import android.util.Log
import app.airadar.attribution.AppResolver
import app.airadar.data.DeepStore
import app.airadar.data.FindingsStore
import app.airadar.data.RadarSettings
import app.airadar.data.RadarSettings.Flag
import app.airadar.detect.AiEndpoints
import app.airadar.detect.MediaSizeMatcher
import app.airadar.detect.StreamingDetector
import app.airadar.net.TlsInspector
import java.util.concurrent.ConcurrentHashMap

/**
 * Runs the deep-mode detectors on connections handed over by [Netstack].
 * All callbacks arrive on the netstack thread, except [matchMedia].
 */
class DeepObserver(
    private val ctx: Context,
    private val apps: AppResolver,
    private val dnsNames: ConcurrentHashMap<String, String>,
    private val versionOf: (String, Long) -> Long,
) : Netstack.Observer {

    private val findings = FindingsStore.get(ctx)
    private val deep = DeepStore.get(ctx)
    private val power = ctx.getSystemService(PowerManager::class.java)
    private val pq = RadarSettings.active(ctx, Flag.PQ)
    private val ja4On = RadarSettings.active(ctx, Flag.JA4)
    private val hiddenOn = RadarSettings.active(ctx, Flag.HIDDEN_AI)
    private val mediaOn = RadarSettings.active(ctx, Flag.MEDIA)
    private val streaming = StreamingDetector()
    private val matcher = MediaSizeMatcher()

    class Conn(val pkg: String, var host: String, val remote: String, val startMs: Long) {
        var hello = ByteArray(0)
        var helloDone = false
        var server = ByteArray(0)
        var serverDone = false
        var pqOffered = false
        var pqUsed = -1
        var ja4 = ""
        var reported = false
        val events = ArrayList<StreamingDetector.Event>()
        // Upstream byte log for media matching (time, bytes), bounded.
        val upT = LongArray(UP_LOG); val upN = IntArray(UP_LOG); var upCount = 0
        @Volatile var closedMs = 0L
    }

    /** Live and recently closed connections, for media matching. */
    private val recent = ConcurrentHashMap.newKeySet<Conn>()

    override fun onTcpOpen(local: String, lport: Int, remote: String, rport: Int): Any {
        if (mediaOn && recent.size > 500) {
            val now = System.currentTimeMillis()
            recent.removeIf { it.closedMs != 0L && now - it.closedMs > 2 * 60_000 }
        }
        val uid = apps.uidFor(true, local, lport, remote, rport)
        return Conn(apps.packageFor(uid), dnsNames[remote] ?: remote, remote, System.currentTimeMillis()).also { if (mediaOn) recent += it }
    }

    override fun onTcpData(tag: Any?, upstream: Boolean, data: ByteArray, off: Int, len: Int, nowMs: Long) {
        val c = tag as? Conn ?: return
        if (upstream) {
            if (mediaOn) synchronized(c) { val i = c.upCount % UP_LOG; c.upT[i] = nowMs; c.upN[i] = len; c.upCount++ }
            if (!c.helloDone) {
                c.hello = append(c.hello, data, off, len)
                val h = TlsInspector.parseClientHello(c.hello, c.hello.size)
                if (h != null || c.hello.size >= HELLO_MAX || c.hello.isNotEmpty() && c.hello[0].toInt() != 0x16) {
                    c.helloDone = true
                    if (h != null) {
                        h.sni?.let { c.host = it }
                        c.pqOffered = h.pqKeyShare != null || h.pqOffered != null
                        if (ja4On) c.ja4 = TlsInspector.ja4(h)
                    }
                    c.hello = ByteArray(0)
                    recordAiConnection(c, nowMs)
                }
            }
        } else if (pq && !c.serverDone && c.helloDone) {
            c.server = append(c.server, data, off, len)
            val g = TlsInspector.parseServerHelloGroup(c.server, c.server.size)
            if (g != null) { c.pqUsed = if (g in TlsInspector.PQ_GROUPS) 1 else 0; c.serverDone = true; c.server = ByteArray(0) }
            else if (c.server.size >= HELLO_MAX) { c.pqUsed = 0; c.serverDone = true; c.server = ByteArray(0) }
        }
        if (hiddenOn && len > 0 && c.events.size < MAX_EVENTS) {
            c.events += StreamingDetector.Event(nowMs, if (upstream) StreamingDetector.Dir.UP else StreamingDetector.Dir.DOWN, len)
        }
    }

    override fun onTcpClose(tag: Any?, nowMs: Long) {
        val c = tag as? Conn ?: return
        c.closedMs = nowMs
        try {
            if ((pq || ja4On) && c.helloDone && (c.pqOffered || c.ja4.isNotEmpty() || c.serverDone)) {
                deep.addTls(c.pkg, c.host, c.pqOffered, if (pq) c.pqUsed else -1, c.ja4, nowMs)
            }
            if (hiddenOn && AiEndpoints.match(c.host) == null && c.events.size >= 15) {
                val v = streaming.evaluate(c.events)
                if (v.isLlmStream) deep.addHidden(c.pkg, c.host, v.score, nowMs)
            }
        } catch (e: Exception) { Log.w("AiRadar", "deep close", e) }
        c.events.clear()
        if (!mediaOn) recent -= c
    }

    /** In deep mode the connection itself (via SNI) is the source of truth for AI findings, so DNS caching can't hide apps. */
    private fun recordAiConnection(c: Conn, nowMs: Long) {
        if (c.reported) return
        val provider = AiEndpoints.match(c.host) ?: return
        c.reported = true
        findings.add(c.pkg, provider.name, c.host, nowMs, background = !power.isInteractive, versionCode = versionOf(c.pkg, nowMs))
    }

    /** Called ~15 s after a new screenshot/photo/recording appeared. */
    fun matchMedia(m: MediaSizeMatcher.Media) {
        val now = System.currentTimeMillis()
        recent.removeIf { it.closedMs != 0L && now - it.closedMs > 2 * 60_000 }
        val uploads = recent.mapNotNull { c ->
            synchronized(c) {
                var sum = 0L; var first = Long.MAX_VALUE
                val n = minOf(c.upCount, UP_LOG)
                for (i in 0 until n) {
                    val t = c.upT[i]
                    if (t >= m.createdMs && t - m.createdMs <= 15_000) { sum += c.upN[i]; if (t < first) first = t }
                }
                if (sum > 0) MediaSizeMatcher.Upload(c.pkg, c.host, first, sum) else null
            }
        }
        for (hit in matcher.match(m, uploads)) {
            deep.addMedia(hit.upload.packageName, hit.upload.host ?: "", m.kind, hit.upload.upBytes, hit.delayMs, now)
            Log.i("AiRadar", "media ${m.kind} ${m.sizeBytes}B → ${hit.upload.packageName} ${hit.upload.host}")
        }
    }

    private fun append(a: ByteArray, b: ByteArray, off: Int, len: Int): ByteArray {
        val n = minOf(len, HELLO_MAX - a.size).coerceAtLeast(0)
        return if (n == 0) a else a + b.copyOfRange(off, off + n)
    }

    companion object {
        private const val HELLO_MAX = 16 * 1024
        private const val MAX_EVENTS = 2_000
        private const val UP_LOG = 4_096
    }
}
