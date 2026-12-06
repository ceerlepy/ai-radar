package app.airadar.vpn

import android.content.Context
import android.database.ContentObserver
import android.net.Uri
import android.os.Handler
import android.os.HandlerThread
import android.provider.MediaStore
import android.util.Log
import app.airadar.detect.MediaSizeMatcher

/**
 * Watches MediaStore for new screenshots, photos and audio recordings. Only
 * metadata is read (size, time, type) — never the file contents.
 * Each new item is handed to [onNew] 15 s later, so uploads have time to happen.
 */
class MediaWatcher(private val ctx: Context, private val onNew: (MediaSizeMatcher.Media) -> Unit) {

    private val thread = HandlerThread("radar-media").apply { start() }
    private val handler = Handler(thread.looper)
    private val seen = HashSet<String>()
    private val observers = ArrayList<ContentObserver>()

    fun start() {
        for ((uri, kind) in listOf(
            MediaStore.Images.Media.EXTERNAL_CONTENT_URI to "image",
            MediaStore.Audio.Media.EXTERNAL_CONTENT_URI to "audio",
        )) {
            val o = object : ContentObserver(handler) {
                override fun onChange(selfChange: Boolean, changed: Uri?) { check(uri, kind) }
            }
            try { ctx.contentResolver.registerContentObserver(uri, true, o); observers += o }
            catch (e: SecurityException) { Log.w("AiRadar", "media observer not allowed", e) }
        }
    }

    fun stop() {
        observers.forEach { runCatching { ctx.contentResolver.unregisterContentObserver(it) } }
        observers.clear()
        thread.quitSafely()
    }

    private fun check(uri: Uri, kind: String) {
        val nowSec = System.currentTimeMillis() / 1000
        try {
            ctx.contentResolver.query(
                uri,
                arrayOf(MediaStore.MediaColumns._ID, MediaStore.MediaColumns.SIZE, MediaStore.MediaColumns.DATE_ADDED, MediaStore.MediaColumns.RELATIVE_PATH),
                "${MediaStore.MediaColumns.DATE_ADDED} >= ?", arrayOf((nowSec - 60).toString()),
                "${MediaStore.MediaColumns.DATE_ADDED} DESC",
            )?.use { c ->
                while (c.moveToNext()) {
                    val id = "$kind:${c.getLong(0)}"
                    val size = c.getLong(1)
                    if (size <= 0 || !seen.add(id)) continue
                    val path = c.getString(3) ?: ""
                    val label = when {
                        kind == "image" && path.contains("Screenshot", ignoreCase = true) -> "ekran görüntüsü"
                        kind == "image" -> "fotoğraf"
                        else -> "ses kaydı"
                    }
                    // DATE_ADDED has 1 s resolution; use detection time minus a small margin.
                    val m = MediaSizeMatcher.Media(id, label, System.currentTimeMillis() - 2_000, size)
                    handler.postDelayed({ onNew(m) }, 15_000)
                }
            }
        } catch (e: Exception) {
            Log.w("AiRadar", "media query", e)
        }
    }
}
