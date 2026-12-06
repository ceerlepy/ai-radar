# Roadmap

## Phase 0 — spike (now)
- [x] Design docs
- [x] Pure-Kotlin parser + detectors with unit tests
- [ ] Android Studio project wired to these sources
- [x] DNS-only forwarding (DnsForwarder) — needs on-device test
- [ ] Validate `getConnectionOwnerUid` attribution on a real device (Pixel + Samsung)

## Phase 1 — "Who talks to AI" (DNS-only)
- [x] Per-app list of AI endpoints contacted, 7-day report (code written, not built yet)
- Block AI connections per app
- Closed testing with 10–15 people → do they care? (the real test)

## Phase 2 — differentiators (full netstack)
- LLM streaming fingerprint (catch AI behind app backends)
- [~] Background detector: DNS-level done (screen-off/night lookups); byte-level needs netstack
- JA4 fingerprint
- [x] Static APK SDK scan (moved earlier: works without netstack)

## Phase 3 — "what was sent"
- Media size matching (opt-in, policy-dependent)

## Phase 4 — crowd intel
- Cloudflare Worker + D1, anonymous aggregates
- [~] "Behaviour changed after update" alerts: local version done; crowd version later
