package app.airadar.vpn

import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import app.airadar.attribution.AppResolver
import app.airadar.detect.AiEndpoints
import app.airadar.net.FlowTracker
import app.airadar.net.PacketParser
import java.io.FileInputStream
import kotlin.concurrent.thread

/**
 * Phase 0 skeleton.
 *
 * IMPORTANT: this reads packets but does NOT forward them yet. Running it as-is
 * will cut connectivity for routed traffic. Forwarding (DNS-only first, then a
 * userspace netstack) is the Phase 0 spike — see docs/ARCHITECTURE.md.
 */
class RadarVpnService : VpnService() {

    private var tun: ParcelFileDescriptor? = null
    @Volatile private var running = false
    private val flows = FlowTracker()
    private lateinit var apps: AppResolver

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        apps = AppResolver(this)
        tun = Builder()
            .setSession("AI Radar")
            .addAddress("10.111.0.1", 32)
            .addDnsServer("10.111.0.53")     // DNS-only mode: route just our fake resolver
            .addRoute("10.111.0.53", 32)
            .addDisallowedApplication(packageName)
            .setBlocking(true)
            .establish()
        running = true
        thread(name = "radar-tun") { loop() }
        return START_STICKY
    }

    private fun loop() {
        val fd = tun ?: return
        val input = FileInputStream(fd.fileDescriptor)
        val buf = ByteArray(32_767)
        while (running) {
            val n = input.read(buf)
            if (n <= 0) continue
            val p = PacketParser.parse(buf, n) ?: continue
            val f = flows.onPacket(p, outbound = true, nowMs = System.currentTimeMillis(), raw = buf)
            if (f.uid < 0) {
                f.uid = apps.uidFor(p.transport.name == "TCP", f.key.local, f.key.lport, f.key.remote, f.key.rport)
            }
            if (p.dstPort == 53) {
                val q = PacketParser.extractDnsQuestion(buf, p.payloadOffset, p.payloadLength)
                AiEndpoints.match(q)?.let { provider ->
                    // TODO: persist Finding(package, provider, host, time) to Room
                    android.util.Log.i("AiRadar", "${apps.packageFor(f.uid)} -> ${provider.name} ($q)")
                }
                // TODO: forward query to the real resolver and write the answer back to the TUN
            }
        }
    }

    override fun onDestroy() {
        running = false
        tun?.close()
        super.onDestroy()
    }
}
