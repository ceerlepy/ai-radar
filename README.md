# AI Radar

**Which apps on your phone are sending your data to AI?**

AI Radar is an Android app that watches your phone's network traffic **on the device** and tells you, in plain language, which apps talk to AI services — and roughly *what* they send (a screenshot, a voice note, a photo, text) — without ever decrypting anything.

> "Last 7 days: 6 apps sent data to 4 AI companies. Your keyboard app uploaded 41 times while you were typing. A screenshot you took at 14:02 was likely uploaded to an AI service 3 seconds later by *Some Gallery App*."

## Why this is different from a domain list

Generic network monitors (Apple App Privacy Report, AppChk, Network Sniffer) show *which domains* apps contact. AI Radar goes further using metadata only:

| Signal | What it tells us |
|---|---|
| Known AI endpoints (SNI/DNS) | App calls OpenAI / Anthropic / Gemini / etc. directly |
| **LLM streaming fingerprint** | One upload, then seconds of small downstream packets → app uses an LLM *even through its own backend* |
| **Media size matching** | New screenshot/photo/voice note of N bytes, then ~N bytes uploaded seconds later → "your screenshot probably went to AI" |
| Background behaviour | Steady upload with screen off (mic-like), bulk uploads at night |
| TLS ClientHello fingerprint (JA4) | Which SDK opened the connection |
| Static APK scan | Embedded AI SDKs inside installed apps |
| Crowd intelligence (opt-in, anonymous) | "This app started sending screenshots to AI after its last update" |

## Principles

1. **Never decrypt.** No root CA, no MITM. Metadata only.
2. **Everything on device by default.** Crowd reports are opt-in, anonymised, aggregate.
3. **Never profile the user.** We never infer *what the user talked about* (cf. Whisper Leak). We only attribute *app behaviour*.
4. **Free to run.** Backend (crowd intel) on Cloudflare Workers + D1 within the existing $5/month plan.

## Status

Phase 1 (DNS-only "who talks to AI" + opt-in public leaderboard). See [docs/ROADMAP.md](docs/ROADMAP.md).

**Try it:** download `ai-radar-debug.apk` from the [latest-debug release](../../releases/tag/latest-debug) on your Android phone and install it. Built automatically by GitHub Actions on every push.

**Leaderboard backend:** see [backend/README.md](backend/README.md).

## Docs

- [Architecture](docs/ARCHITECTURE.md)
- [Google Play policy notes](docs/PLAY_POLICY.md)
- [Roadmap](docs/ROADMAP.md)
