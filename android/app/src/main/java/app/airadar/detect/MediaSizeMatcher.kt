package app.airadar.detect

/**
 * Correlates newly created media (screenshot, photo, voice note) with
 * upstream byte volume of app flows shortly afterwards.
 *
 * Upload size is never exactly the file size: HTTP/TLS overhead adds bytes,
 * multipart adds a bit, base64 (common for LLM APIs) adds ~33%, and apps may
 * re-encode images. We therefore accept a few candidate ratios.
 */
class MediaSizeMatcher(
    private val windowMs: Long = 15_000,
    private val tolerance: Double = 0.08,
    private val ratios: List<Double> = listOf(1.0, 4.0 / 3.0), // raw, base64
) {
    data class Media(val id: String, val kind: String, val createdMs: Long, val sizeBytes: Long)
    data class Upload(val packageName: String, val host: String?, val startMs: Long, val upBytes: Long)
    data class Match(val media: Media, val upload: Upload, val ratio: Double, val delayMs: Long)

    fun match(media: Media, uploads: List<Upload>): List<Match> =
        uploads.asSequence()
            .filter { it.startMs >= media.createdMs && it.startMs - media.createdMs <= windowMs }
            .mapNotNull { up ->
                ratios.firstOrNull { r ->
                    val expected = media.sizeBytes * r
                    up.upBytes >= expected * (1 - tolerance) && up.upBytes <= expected * (1 + tolerance) + 4_096
                }?.let { Match(media, up, it, up.startMs - media.createdMs) }
            }
            .sortedBy { it.delayMs }
            .toList()
}
