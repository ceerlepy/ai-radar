package app.airadar.vpn

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.text.format.DateUtils
import android.util.Log
import app.airadar.attribution.AppResolver
import app.airadar.data.ApkScanner
import app.airadar.data.DeepStore
import app.airadar.data.FindingsStore
import app.airadar.data.RadarSettings
import app.airadar.detect.AiEndpoints
import app.airadar.net.FlowTracker
import app.airadar.net.PacketInfo
import app.airadar.net.PacketParser
import app.airadar.net.Transport
import java.io.FileInputStream
import java.io.FileOutputStream
import java.util.concurrent.ConcurrentHashMap
import kotlin.concurrent.thread

/**
 * Two modes:
 *  - DNS-only (default, safe): only the fake resolver 10.111.0.53 is routed into
 *    the TUN. Everything else goes straight to the network.
 *  - Deep ("Derin analiz", opt-in): all IPv4 traffic goes through [Netstack],
 *    which enables the post-quantum, JA4, hidden-AI and media detectors.
 *    IPv6 is routed in and dropped so apps fall back to IPv4 (which we can see).
 *
 * Known gap: Android "Private DNS" in strict mode bypasses our resolver; the UI warns.
 */
class RadarVpnService : VpnService() {

    private var tun: ParcelFileDescriptor? = null
    @Volatile private var running = false
    private val flows = FlowTracker()
    private lateinit var apps: AppResolver
    private lateinit var store: FindingsStore
    private lateinit var power: PowerManager
    private var dns: DnsForwarder? = null
    private var netstack: Netstack? = null
    private var media: MediaWatcher? = null
    private var deepMode = false
    private val dnsNames = ConcurrentHashMap<String, String>()
    private val versions = ConcurrentHashMap<String, Pair<Long, Long>>() // pkg -> (versionCode, cachedAt)
    private var readerThread: Thread? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> { stop(); stopSelf(); return START_NOT_STICKY }
            ACTION_RELOAD -> { if (!running) return START_NOT_STICKY; stop() }
            else -> if (running) return START_STICKY
        }

        apps = AppResolver(this)
        store = FindingsStore.get(this)
        power = getSystemService(PowerManager::class.java)
        val cutoff = System.currentTimeMillis() - 30 * DateUtils.DAY_IN_MILLIS
        store.prune(cutoff)
        DeepStore.get(this).prune(cutoff)
        deepMode = RadarSettings.deep(this)

        val b = Builder()
            .setSession(if (deepMode) "AI Radar (derin analiz)" else "AI Radar")
            .setMtu(1500)
            .addAddress(TUN_ADDR, 32)
            .addDnsServer(FAKE_DNS)
            .addDisallowedApplication(packageName)
            .setBlocking(true)
        if (deepMode) {
            b.addRoute("0.0.0.0", 0)
            b.addAddress(TUN_ADDR6, 128)
            b.addRoute("::", 0)
        } else {
            b.addRoute(FAKE_DNS, 32)          // only DNS is routed into the TUN
        }
        val fd = b.establish() ?: return START_NOT_STICKY
        tun = fd
        val out = FileOutputStream(fd.fileDescriptor)
        dns = DnsForwarder(this, out, onAnswer = { recs ->
            if (dnsNames.size > 20_000) dnsNames.clear()
            recs.forEach { dnsNames[it.ip] = it.name }
        })
        if (deepMode) {
            val observer = DeepObserver(this, apps, dnsNames, ::versionOf)
            netstack = Netstack(this, out, observer)
            if (RadarSettings.active(this, RadarSettings.Flag.MEDIA) && hasMediaPermission()) {
                media = MediaWatcher(this) { observer.matchMedia(it) }.also { it.start() }
            }
        }
        running = true
        isRunning = true
        isDeep = deepMode
        readerThread = thread(name = "radar-tun") { loop(FileInputStream(fd.fileDescriptor)) }
        return START_STICKY
    }

    private fun loop(input: FileInputStream) {
        val buf = ByteArray(32_767)
        var lastExpire = 0L
        while (running) {
            val n = try { input.read(buf) } catch (e: Exception) { if (running) Log.w(TAG, "tun read", e); break }
            if (n <= 0) continue
            val p = PacketParser.parse(buf, n) ?: continue
            val now = System.currentTimeMillis()

            val isOurDns = p.transport == Transport.UDP && p.dstPort == 53 && p.ipVersion == 4 &&
                (p.dst[0].toInt() and 0xFF) == 10 && (p.dst[1].toInt() and 0xFF) == 111 && (p.dst[3].toInt() and 0xFF) == 53
            if (isOurDns) {
                handleDns(buf, n, p, now)
            } else if (deepMode) {
                netstack?.submit(buf.copyOf(n), p)
            }
            if (now - lastExpire > 60_000) { lastExpire = now; synchronized(flows) { flows.expire(now) } }
        }
    }

    private fun handleDns(buf: ByteArray, n: Int, p: PacketInfo, now: Long) {
        // In deep mode findings come from the connections themselves (SNI), which DNS caching can't hide.
        if (!deepMode) {
            val f = synchronized(flows) { flows.onPacket(p, outbound = true, nowMs = now, raw = buf) }
            if (f.uid < 0) f.uid = apps.uidFor(false, f.key.local, f.key.lport, f.key.remote, f.key.rport)
            val q = PacketParser.extractDnsQuestion(buf, p.payloadOffset, p.payloadLength)
            AiEndpoints.match(q)?.let { provider ->
                val pkg = apps.packageFor(f.uid)
                Log.i(TAG, "$pkg -> ${provider.name} ($q)")
                // Screen off = the app reached an AI service while the user wasn't using the phone.
                store.add(pkg, provider.name, q!!, now, background = !power.isInteractive, versionCode = versionOf(pkg, now))
            }
        }
        dns?.forward(buf.copyOf(n), p)
    }

    private fun versionOf(pkg: String, now: Long): Long {
        if (pkg.startsWith("uid:")) return 0
        val cached = versions[pkg]
        if (cached != null && now - cached.second < 10 * 60_000) return cached.first
        val v = ApkScanner.versionCode(packageManager, pkg)
        versions[pkg] = v to now
        return v
    }

    private fun hasMediaPermission(): Boolean {
        val perm = if (Build.VERSION.SDK_INT >= 33) Manifest.permission.READ_MEDIA_IMAGES else Manifest.permission.READ_EXTERNAL_STORAGE
        return checkSelfPermission(perm) == PackageManager.PERMISSION_GRANTED
    }

    private fun stop() {
        running = false
        isRunning = false
        isDeep = false
        media?.stop(); media = null
        netstack?.shutdown(); netstack = null
        dns?.shutdown(); dns = null
        tun?.close(); tun = null
        readerThread?.join(1_000); readerThread = null
    }

    override fun onRevoke() { stop(); super.onRevoke() }   // user switched to another VPN
    override fun onDestroy() { stop(); super.onDestroy() }

    companion object {
        private const val TAG = "AiRadar"
        const val TUN_ADDR = "10.111.0.1"
        const val TUN_ADDR6 = "fd00:a1:ad::1"
        const val FAKE_DNS = "10.111.0.53"
        const val ACTION_STOP = "app.airadar.STOP"
        const val ACTION_RELOAD = "app.airadar.RELOAD"
        @Volatile var isRunning = false
            private set
        @Volatile var isDeep = false
            private set
    }
}
