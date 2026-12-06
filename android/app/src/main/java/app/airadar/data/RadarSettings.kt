package app.airadar.data

import android.content.Context

/**
 * Feature flags.
 * "Derin analiz" (deep mode) is the master switch: it routes all traffic through
 * the netstack. The detectors below only run when it is on; each can be turned
 * off on its own.
 */
object RadarSettings {

    enum class Flag(val key: String, val title: String, val subtitle: String) {
        PQ("f_pq", "Post-quantum kontrolü",
            "Uygulamanın bağlantılarında kuantum sonrası şifreleme (ML-KEM) kullanılıp kullanılmadığını gösterir."),
        HIDDEN_AI("f_hidden", "Gizli AI tespiti",
            "Uygulama AI'yı kendi sunucusunun arkasına saklasa bile, AI cevaplarının tipik akış desenini yakalar. Tahmindir."),
        MEDIA("f_media", "Ekran görüntüsü / medya eşleştirme",
            "Yeni bir ekran görüntüsü, fotoğraf ya da ses kaydından hemen sonra aynı boyutta veri yükleyen uygulamayı bulur. Fotoğraf izni ister."),
        JA4("f_ja4", "TLS parmak izi (JA4)",
            "Bağlantıyı hangi kütüphanenin kurduğunu gösteren parmak izi. Uygulama içine gömülü SDK'ları ayırt etmeye yarar."),
    }

    private fun prefs(ctx: Context) = ctx.getSharedPreferences("settings", Context.MODE_PRIVATE)

    fun deep(ctx: Context) = prefs(ctx).getBoolean("deep", false)
    fun setDeep(ctx: Context, on: Boolean) = prefs(ctx).edit().putBoolean("deep", on).apply()

    /** Sub-features default to on, so enabling deep mode turns them all on. */
    fun flag(ctx: Context, f: Flag) = prefs(ctx).getBoolean(f.key, f != Flag.MEDIA)
    fun setFlag(ctx: Context, f: Flag, on: Boolean) = prefs(ctx).edit().putBoolean(f.key, on).apply()

    /** Effective: master on AND sub-flag on. */
    fun active(ctx: Context, f: Flag) = deep(ctx) && flag(ctx, f)
}
