package app.airadar.detect

/**
 * Known AI service hosts. Shipped as a default; later refreshed from the backend.
 * Matching is by suffix so "eu.api.openai.com" matches "openai.com".
 */
object AiEndpoints {

    data class Provider(val name: String, val suffixes: List<String>)

    val providers = listOf(
        Provider("OpenAI", listOf("openai.com", "chatgpt.com", "oaiusercontent.com")),
        Provider("Anthropic", listOf("anthropic.com", "claude.ai")),
        Provider("Google Gemini", listOf("generativelanguage.googleapis.com", "aiplatform.googleapis.com", "gemini.google.com")),
        Provider("Mistral", listOf("mistral.ai")),
        Provider("Cohere", listOf("cohere.ai", "cohere.com")),
        Provider("Perplexity", listOf("perplexity.ai")),
        Provider("xAI", listOf("x.ai")),
        Provider("DeepSeek", listOf("deepseek.com")),
        Provider("Groq", listOf("groq.com")),
        Provider("Together", listOf("together.xyz", "together.ai")),
        Provider("Replicate", listOf("replicate.com")),
        Provider("Hugging Face", listOf("huggingface.co", "hf.space")),
        Provider("ElevenLabs", listOf("elevenlabs.io")),
        Provider("OpenRouter", listOf("openrouter.ai")),
        Provider("Azure OpenAI", listOf("openai.azure.com")),
        Provider("AWS Bedrock", listOf("bedrock-runtime.amazonaws.com")),
    )

    fun match(host: String?): Provider? {
        if (host.isNullOrEmpty()) return null
        val h = host.lowercase().trimEnd('.')
        return providers.firstOrNull { p -> p.suffixes.any { h == it || h.endsWith(".$it") } }
    }
}
