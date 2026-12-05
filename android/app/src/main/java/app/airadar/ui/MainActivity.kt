package app.airadar.ui

import android.app.Activity
import android.content.Intent
import android.graphics.Typeface
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.format.DateUtils
import android.view.View
import android.net.Uri
import android.widget.Button
import android.widget.CheckBox
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import app.airadar.data.FindingsStore
import app.airadar.data.Sharing
import app.airadar.vpn.RadarVpnService

/**
 * Single screen, built in code (no XML/AppCompat) to keep v0 dependency-free:
 *  - prominent disclosure (required by Play VpnService policy)
 *  - start / stop
 *  - Private DNS warning
 *  - 7-day per-app report
 */
class MainActivity : Activity() {

    private lateinit var status: TextView
    private lateinit var toggle: Button
    private lateinit var warning: TextView
    private lateinit var list: LinearLayout
    private val ui = Handler(Looper.getMainLooper())
    private val refresher = object : Runnable {
        override fun run() { render(); ui.postDelayed(this, 5_000) }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val pad = (16 * resources.displayMetrics.density).toInt()
        val root = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(pad, pad, pad, pad) }

        root.addView(TextView(this).apply { text = "AI Radar"; textSize = 26f; setTypeface(typeface, Typeface.BOLD) })
        root.addView(TextView(this).apply {
            text = "Telefonundaki hangi uygulamaların AI servislerine bağlandığını gösterir.\n\n" +
                "Bunun için telefonda yerel bir VPN açar. Sadece DNS sorguları (hangi adrese gidildiği) bu VPN'den geçer. " +
                "Trafiğin şifresi çözülmez, içerik okunmaz, hiçbir veri telefondan dışarı gönderilmez.\n\n" +
                "Not: Android aynı anda tek VPN'e izin verir. Başka bir VPN açıksa kapanır."
            setPadding(0, pad / 2, 0, pad)
        })
        status = TextView(this).apply { textSize = 16f }
        root.addView(status)
        toggle = Button(this).apply { setOnClickListener { onToggle() } }
        root.addView(toggle)
        warning = TextView(this).apply { setTextColor(0xFFB00020.toInt()); setPadding(0, pad / 2, 0, pad / 2) }
        root.addView(warning)
        root.addView(TextView(this).apply {
            text = "Son 7 gün"; textSize = 18f; setTypeface(typeface, Typeface.BOLD); setPadding(0, pad, 0, pad / 2)
        })
        list = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        root.addView(list)

        root.addView(TextView(this).apply {
            text = "Herkese açık liste"; textSize = 18f; setTypeface(typeface, Typeface.BOLD); setPadding(0, pad, 0, pad / 2)
        })
        root.addView(CheckBox(this).apply {
            text = "Anonim istatistik paylaş: sadece uygulama adı, AI şirketi ve gün. " +
                "Adres, IP, içerik ya da kimlik gönderilmez. 'Verini AI'ya gönderen uygulamalar' listesine katkı sağlar."
            isChecked = Sharing.isEnabled(this@MainActivity)
            setOnCheckedChangeListener { _, on -> Sharing.setEnabled(this@MainActivity, on) }
        })
        root.addView(Button(this).apply {
            text = "Listeyi gör"
            setOnClickListener { startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(Sharing.BASE_URL))) }
        })

        setContentView(ScrollView(this).apply { addView(root) })
    }

    override fun onResume() { super.onResume(); ui.post(refresher); Sharing.uploadIfDue(this) }
    override fun onPause() { super.onPause(); ui.removeCallbacks(refresher) }

    private fun onToggle() {
        if (RadarVpnService.isRunning) {
            startService(Intent(this, RadarVpnService::class.java).setAction(RadarVpnService.ACTION_STOP))
            ui.postDelayed({ render() }, 300)
            return
        }
        val consent = VpnService.prepare(this)
        if (consent != null) @Suppress("DEPRECATION") startActivityForResult(consent, REQ_VPN) else startVpn()
    }

    @Deprecated("Activity result API needs androidx; fine for v0")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        @Suppress("DEPRECATION") super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQ_VPN && resultCode == RESULT_OK) startVpn()
    }

    private fun startVpn() {
        startService(Intent(this, RadarVpnService::class.java))
        ui.postDelayed({ render() }, 300)
    }

    private fun render() {
        val on = RadarVpnService.isRunning
        status.text = if (on) "Durum: izleniyor" else "Durum: kapalı"
        toggle.text = if (on) "Durdur" else "Başlat"
        warning.text = privateDnsWarning() ?: ""
        warning.visibility = if (warning.text.isEmpty()) View.GONE else View.VISIBLE

        list.removeAllViews()
        val rows = FindingsStore.get(this).summary(System.currentTimeMillis() - 7 * DateUtils.DAY_IN_MILLIS)
        if (rows.isEmpty()) {
            list.addView(TextView(this).apply { text = "Henüz bir şey yok. İzlemeyi başlat ve telefonu normal kullan." })
            return
        }
        for (r in rows) {
            list.addView(TextView(this).apply {
                val ago = DateUtils.getRelativeTimeSpanString(r.lastSeenMs)
                text = "${label(r.packageName)}  →  ${r.provider}\n${r.count} bağlantı · son: $ago\n${r.hosts}"
                setPadding(0, 12, 0, 12)
            })
        }
    }

    private fun label(pkg: String): String = when {
        pkg.startsWith("uid:") -> "Belirlenemeyen uygulama ($pkg)"
        else -> try {
            packageManager.getApplicationLabel(packageManager.getApplicationInfo(pkg, 0)).toString()
        } catch (e: Exception) { pkg }
    }

    /** Strict Private DNS (a hostname set in settings) bypasses our resolver. */
    private fun privateDnsWarning(): String? {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return null
        // When our VPN is up, activeNetwork is the VPN itself, so look at every network.
        @Suppress("DEPRECATION")
        val name = cm.allNetworks.firstNotNullOfOrNull { cm.getLinkProperties(it)?.privateDnsServerName } ?: return null
        return "Özel DNS açık ($name). AI Radar DNS sorgularını göremiyor. Ayarlar > Ağ > Özel DNS'i 'Otomatik' veya 'Kapalı' yap."
    }

    companion object { private const val REQ_VPN = 1 }
}
