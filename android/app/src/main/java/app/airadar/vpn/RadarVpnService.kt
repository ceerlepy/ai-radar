package app.airadar.vpn

import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.text.format.DateUtils
import android.util.Log
import app.airadar.attribution.AppResolver
import app.airadar.data.ApkScanner
import app.airadar.data.FindingsStore
import app.airadar.detect.AiEndpoints
import app.airadar.net.FlowTracker
import app.airadar.net.PacketParser
import app.airadar.net.Transport
import java.io.FileInputStream
import java.io.FileOutputStream
import kotlin.concurrent.thread

/**
 * DNS-only mode (Phase 1).
 *
 * Only traffic to our fake resolver 10.111.0.53 enters the TUN; everything else
 * goes straight to the network as usual. So the phone keeps working, and we see
 * every DNS question plus which app asked it.
 *
 * Known gap: if the user has Android "Private DNS" set to a hostname (strict
 * mode), the system uses DNS-over-TLS and bypasses our resolver. The UI warns.
 */
class RadarVpnService : VpnService() {

    private var tun: ParcelFileDescriptor? = null
    @Volatile private var running = false
    private val flows = FlowTracker()
    private lateinit var apps: AppResolver
    private lateinit var store: FindingsStore
    private var dns: DnsForwarder? = null
    private lateinit var power: PowerManager
    private val versions = HashMap<String, Pair<Long, Long>>() // pkg -> (versionCode, cachedAt)

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) { stop(); stopSelf(); return START_NOT_STICKY }
        if (running) return START_STICKY

        apps = AppResolver(this)
        store = FindingsStore.get(this)
        power = getSystemService(PowerManager::class.java)
        store.prune(System.currentTimeMillis() - 30 * DateUtils.DAY_IN_MILLIS)

        val fd = Builder()
            .setSession("AI Radar")
            .addAddress(TUN_ADDR, 32)
            .addDnsServer(FAKE_DNS)
            .addRoute(FAKE_DNS, 32)          // only DNS is routed into the TUN
            .addDisallowedApplication(packageName)
            .setBlocking(true)
            .establish() ?: return START_NOT_STICKY
        tun = fd
        val out = FileOutputStream(fd.fileDescriptor)
        dns = DnsForwarder(this, out, onAnswer = { recs -> synchronized(flows) { recs.forEach { flows.rememberDns(it.ip, it.name) } } })
        running = true
        isRunning = true
        thread(name = "radar-tun") { loop(FileInputStream(fd.fileDescriptor)) }
        return START_STICKY
    }

    private fun loop(input: FileInputStream) {
        val buf = ByteArray(32_767)
        var lastExpire = 0L
        while (running) {
            val n = try { input.read(buf) } catch (e: Exception) { if (running) Log.w(TAG, "tun read", e); break }
            if (n <= 0) continue
            val p = PacketParser.parse(buf, n) ?: continue
            if (p.transport != Transport.UDP || p.dstPort != 53) continue

            val now = System.currentTimeMillis()
            val f = synchronized(flows) { flows.onPacket(p, outbound = true, nowMs = now, raw = buf) }
            if (f.uid < 0) f.uid = apps.uidFor(false, f.key.local, f.key.lport, f.key.remote, f.key.rport)

            val q = PacketParser.extractDnsQuestion(buf, p.payloadOffset, p.payloadLength)
            AiEndpoints.match(q)?.let { provider ->
                val pkg = apps.packageFor(f.uid)
                Log.i(TAG, "$pkg -> ${provider.name} ($q)")
                // Screen off = the app reached an AI service while the user wasn't using the phone.
                store.add(pkg, provider.name, q!!, now, background = !power.isInteractive, versionCode = versionOf(pkg, now))
            }
            dns?.forward(buf.copyOf(n), p)
            if (now - lastExpire > 60_000) { lastExpire = now; synchronized(flows) { flows.expire(now) } }
        }
    }

    private fun versionOf(pkg: String, now: Long): Long {
        if (pkg.startsWith("uid:")) return 0
        val cached = versions[pkg]
        if (cached != null && now - cached.second < 10 * 60_000) return cached.first
        val v = ApkScanner.versionCode(packageManager, pkg)
        versions[pkg] = v to now
        return v
    }

    private fun stop() {
        running = false
        isRunning = false
        dns?.shutdown()
        dns = null
        tun?.close()
        tun = null
    }

    override fun onRevoke() { stop(); super.onRevoke() }   // user switched to another VPN
    override fun onDestroy() { stop(); super.onDestroy() }

    companion object {
        private const val TAG = "AiRadar"
        const val TUN_ADDR = "10.111.0.1"
        const val FAKE_DNS = "10.111.0.53"
        const val ACTION_STOP = "app.airadar.STOP"
        @Volatile var isRunning = false
            private set
    }
}
