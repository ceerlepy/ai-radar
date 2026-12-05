package app.airadar.vpn

import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.util.Log
import app.airadar.attribution.AppResolver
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
 * mode), the system uses DNS-over-TLS and bypasses our resolver.
 */
class RadarVpnService : VpnService() {

    private var tun: ParcelFileDescriptor? = null
    @Volatile private var running = false
    private val flows = FlowTracker()
    private lateinit var apps: AppResolver
    private var dns: DnsForwarder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        apps = AppResolver(this)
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
        dns = DnsForwarder(this, out, onAnswer = { recs -> recs.forEach { flows.rememberDns(it.ip, it.name) } })
        running = true
        thread(name = "radar-tun") { loop(FileInputStream(fd.fileDescriptor)) }
        return START_STICKY
    }

    private fun loop(input: FileInputStream) {
        val buf = ByteArray(32_767)
        while (running) {
            val n = try { input.read(buf) } catch (e: Exception) { if (running) Log.w(TAG, "tun read", e); break }
            if (n <= 0) continue
            val p = PacketParser.parse(buf, n) ?: continue
            if (p.transport != Transport.UDP || p.dstPort != 53) continue

            val f = flows.onPacket(p, outbound = true, nowMs = System.currentTimeMillis(), raw = buf)
            if (f.uid < 0) f.uid = apps.uidFor(false, f.key.local, f.key.lport, f.key.remote, f.key.rport)

            val q = PacketParser.extractDnsQuestion(buf, p.payloadOffset, p.payloadLength)
            AiEndpoints.match(q)?.let { provider ->
                // TODO(phase1): persist Finding(package, provider, host, time) to Room and show in UI
                Log.i(TAG, "${apps.packageFor(f.uid)} -> ${provider.name} ($q)")
            }
            dns?.forward(buf.copyOf(n), p)
        }
    }

    override fun onDestroy() {
        running = false
        dns?.shutdown()
        tun?.close()
        super.onDestroy()
    }

    companion object {
        private const val TAG = "AiRadar"
        const val TUN_ADDR = "10.111.0.1"
        const val FAKE_DNS = "10.111.0.53"
    }
}
