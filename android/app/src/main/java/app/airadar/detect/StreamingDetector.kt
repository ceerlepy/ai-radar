package app.airadar.detect

/**
 * Heuristic detector for LLM token streaming on a single flow, using only
 * packet direction, size and timing.
 *
 * Shape we look for:
 *   1. an upstream request burst (the prompt),
 *   2. a short wait (time to first token),
 *   3. many small downstream records arriving at short, fairly regular
 *      intervals for several seconds.
 *
 * This deliberately classifies only "is this LLM-like streaming", never the
 * topic of the conversation.
 */
class StreamingDetector(
    private val minStreamPackets: Int = 15,
    private val maxSmallPacketBytes: Int = 600,
    private val maxGapMs: Long = 400,
    private val minStreamDurationMs: Long = 1_500,
    private val minSmallRatio: Double = 0.7,
) {
    enum class Dir { UP, DOWN }
    data class Event(val tMs: Long, val dir: Dir, val bytes: Int)

    data class Verdict(val isLlmStream: Boolean, val score: Double, val reason: String)

    fun evaluate(events: List<Event>): Verdict {
        if (events.isEmpty()) return Verdict(false, 0.0, "empty")
        val firstUp = events.indexOfFirst { it.dir == Dir.UP && it.bytes > 0 }
        if (firstUp < 0) return Verdict(false, 0.0, "no request")

        // Downstream payload-bearing packets after the request.
        val down = events.drop(firstUp + 1).filter { it.dir == Dir.DOWN && it.bytes > 0 }
        if (down.size < minStreamPackets) return Verdict(false, 0.0, "too few downstream packets (${down.size})")

        val small = down.count { it.bytes <= maxSmallPacketBytes }
        val smallRatio = small.toDouble() / down.size
        val gaps = down.zipWithNext { a, b -> b.tMs - a.tMs }
        val shortGaps = gaps.count { it in 0..maxGapMs }
        val gapRatio = if (gaps.isEmpty()) 0.0 else shortGaps.toDouble() / gaps.size
        val duration = down.last().tMs - down.first().tMs

        // Bulk downloads look like few large packets back-to-back (tiny gaps, big sizes);
        // streaming looks like many small packets spread over seconds.
        val score = 0.4 * smallRatio + 0.4 * gapRatio + 0.2 * (duration.coerceAtMost(5_000) / 5_000.0)
        val ok = smallRatio >= minSmallRatio && gapRatio >= 0.7 && duration >= minStreamDurationMs
        return Verdict(ok, score, "down=${down.size} small=${"%.2f".format(smallRatio)} gaps=${"%.2f".format(gapRatio)} dur=${duration}ms")
    }
}
