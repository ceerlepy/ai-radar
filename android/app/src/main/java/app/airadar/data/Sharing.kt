package app.airadar.data

import android.content.Context
import android.text.format.DateUtils
import android.util.Log
import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.util.UUID
import kotlin.concurrent.thread

/**
 * Opt-in anonymous sharing for the public leaderboard.
 * Sent: random install id (never tied to the user), package name, AI provider, day, count.
 * Not sent: hostnames, IPs, times of day, anything about content.
 */
object Sharing {
    /** Change after deploying the worker (see backend/README.md). */
    const val BASE_URL = "https://ai-radar.veyseltosun-vt.workers.dev"

    private const val PREFS = "sharing"
    private const val KEY_ON = "enabled"
    private const val KEY_INSTALL = "install_id"
    private const val KEY_LAST = "last_upload"

    private fun prefs(ctx: Context) = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun isEnabled(ctx: Context) = prefs(ctx).getBoolean(KEY_ON, false)

    fun setEnabled(ctx: Context, on: Boolean) {
        prefs(ctx).edit().putBoolean(KEY_ON, on).apply()
        if (on) uploadIfDue(ctx, force = true)
    }

    private fun installId(ctx: Context): String {
        val p = prefs(ctx)
        return p.getString(KEY_INSTALL, null) ?: UUID.randomUUID().toString().also { p.edit().putString(KEY_INSTALL, it).apply() }
    }

    fun uploadIfDue(ctx: Context, force: Boolean = false) {
        if (!isEnabled(ctx)) return
        val now = System.currentTimeMillis()
        if (!force && now - prefs(ctx).getLong(KEY_LAST, 0) < DateUtils.DAY_IN_MILLIS) return
        val app = ctx.applicationContext
        thread(name = "radar-share") {
            try {
                val rows = FindingsStore.get(app).daily(now - 7 * DateUtils.DAY_IN_MILLIS)
                if (rows.isEmpty()) return@thread
                val body = JSONObject()
                    .put("install", installId(app))
                    .put("items", JSONArray().apply {
                        rows.take(200).forEach {
                            put(JSONObject().put("day", it.day).put("pkg", it.packageName).put("provider", it.provider).put("hits", it.hits))
                        }
                    })
                val conn = (URL("$BASE_URL/v1/report").openConnection() as HttpURLConnection).apply {
                    requestMethod = "POST"
                    connectTimeout = 10_000
                    readTimeout = 10_000
                    doOutput = true
                    setRequestProperty("content-type", "application/json")
                }
                conn.outputStream.use { it.write(body.toString().toByteArray()) }
                val code = conn.responseCode
                conn.disconnect()
                if (code in 200..299) prefs(app).edit().putLong(KEY_LAST, now).apply()
                Log.i("AiRadar", "share upload: $code (${rows.size} rows)")
            } catch (e: Exception) {
                Log.w("AiRadar", "share upload failed", e)
            }
        }
    }
}
