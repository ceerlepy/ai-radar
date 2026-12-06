package app.airadar.detect

/**
 * Static signatures of AI SDKs and AI API endpoints, searched for in an app's
 * dex files. Dex stores class names as "Lcom/example/Foo;" and string
 * constants as plain UTF-8 (MUTF-8), so a byte search finds both.
 *
 * Pure Kotlin, JVM-testable. One pass over the bytes for all patterns.
 */
object ApkSignatures {

    enum class Kind { SDK, ENDPOINT }
    data class Sig(val provider: String, val kind: Kind, val label: String, val pattern: ByteArray)

    private fun sdk(provider: String, label: String, classPrefix: String) =
        Sig(provider, Kind.SDK, label, classPrefix.toByteArray(Charsets.US_ASCII))
    private fun ep(provider: String, host: String) =
        Sig(provider, Kind.ENDPOINT, host, host.toByteArray(Charsets.US_ASCII))

    val all: List<Sig> = listOf(
        // SDKs (dex type descriptors)
        sdk("OpenAI", "openai-java", "Lcom/openai/"),
        sdk("OpenAI", "openai-kotlin", "Lcom/aallam/openai/"),
        sdk("OpenAI", "openai-java (theokanning)", "Lcom/theokanning/openai/"),
        sdk("Anthropic", "anthropic-java", "Lcom/anthropic/"),
        sdk("Google Gemini", "Google AI client SDK", "Lcom/google/ai/client/generativeai/"),
        sdk("Google Gemini", "Firebase Vertex AI", "Lcom/google/firebase/vertexai/"),
        sdk("Google Gemini", "Firebase AI Logic", "Lcom/google/firebase/ai/"),
        sdk("Google Gemini", "ML Kit GenAI", "Lcom/google/mlkit/genai/"),
        sdk("LangChain4j", "LangChain4j", "Ldev/langchain4j/"),
        // Endpoints (string constants)
        ep("OpenAI", "api.openai.com"),
        ep("Anthropic", "api.anthropic.com"),
        ep("Google Gemini", "generativelanguage.googleapis.com"),
        ep("Mistral", "api.mistral.ai"),
        ep("Cohere", "api.cohere.ai"),
        ep("Cohere", "api.cohere.com"),
        ep("Perplexity", "api.perplexity.ai"),
        ep("xAI", "api.x.ai"),
        ep("DeepSeek", "api.deepseek.com"),
        ep("Groq", "api.groq.com"),
        ep("Together", "api.together.xyz"),
        ep("Replicate", "api.replicate.com"),
        ep("Hugging Face", "api-inference.huggingface.co"),
        ep("ElevenLabs", "api.elevenlabs.io"),
        ep("OpenRouter", "openrouter.ai/api"),
        ep("Azure OpenAI", "openai.azure.com"),
        ep("AWS Bedrock", "bedrock-runtime."),
    )

    // Index patterns by first byte so a single pass checks only relevant candidates.
    private val byFirst: Array<List<Sig>> = Array(256) { b -> all.filter { (it.pattern[0].toInt() and 0xFF) == b } }

    /** Returns every signature found in [data]. */
    fun scan(data: ByteArray, len: Int = data.size): Set<Sig> {
        val found = HashSet<Sig>()
        val remaining = all.size
        var i = 0
        while (i < len) {
            val cands = byFirst[data[i].toInt() and 0xFF]
            if (cands.isNotEmpty()) {
                for (s in cands) {
                    if (s in found) continue
                    val p = s.pattern
                    if (i + p.size <= len && matches(data, i, p)) {
                        found += s
                        if (found.size == remaining) return found
                    }
                }
            }
            i++
        }
        return found
    }

    private fun matches(d: ByteArray, at: Int, p: ByteArray): Boolean {
        for (k in 1 until p.size) if (d[at + k] != p[k]) return false
        return true
    }

    /** Compact, stable encoding for storage: "provider|KIND|label;…" sorted. */
    fun encode(sigs: Collection<Sig>): String =
        sigs.map { "${it.provider}|${it.kind}|${it.label}" }.distinct().sorted().joinToString(";")

    fun providersOf(encoded: String): Set<String> =
        if (encoded.isBlank()) emptySet() else encoded.split(';').map { it.substringBefore('|') }.toSet()
}
