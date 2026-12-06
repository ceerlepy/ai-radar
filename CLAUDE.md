# AI Radar — context for Claude

Owner: Veysel (ceerlepy). Talk to him in informal Turkish, be direct and honest, back claims with sources.

## What this is
Android app that shows which apps on the phone send data to AI services, using only on-device network metadata (never decrypting). See README.md and docs/.

## How we got here (decisions so far)
- Started from "Cloudflare-style AI protection for people at home with phones".
- Dropped: generic agent firewall (Norton 360 AI Agent Protection, AIR, Superagent etc. already there), agent virtual cards (Visa Intelligent Commerce, Mastercard Agent Pay, Privacy.com), in-call screen-share scam warning (Android already does it).
- Chosen: "AI Radar". Differentiators beyond a domain list: LLM streaming fingerprint, media size matching, background upload detection, JA4, static APK SDK scan, crowd intel.
- Never infer what the user talked about (Whisper Leak style) — we only attribute app behaviour.
- Backend (crowd intel, later) must stay free: Cloudflare Workers + D1 on his existing $5/month account. No paid API keys.
- Veysel works at Cloudflare (NetDev). Keep this project clearly separate from Cloudflare products; he should check his employment contract's IP/side-project clause.

## Current state
- Phase 1 DNS-only mode: only the fake resolver 10.111.0.53 is routed into the TUN; DnsForwarder sends queries to 1.1.1.1 via a protected socket and writes answers back.
- Pure-Kotlin parser/detectors have checks in android/app/src/test/.../DetectorChecks.kt (29/29 pass). Run them with the Kotlin compiler; JUnit not wired yet.
- Phase 1 app code written: MainActivity (disclosure, start/stop, Private DNS warning, 7-day per-app report), FindingsStore (plain SQLite), service stores findings and handles stop/revoke. UI in Jetpack Compose.
- Android builds in GitHub Actions (.github/workflows/android.yml) — green. Every push to android/ publishes the APK to the `latest-debug` release. No local SDK needed; check runs with `gh run list -R ceerlepy/ai-radar` (gh GraphQL is blocked here, use `gh api` REST).
- Public leaderboard backend in backend/ (Worker + D1, plain JS, tests with `node --test backend/test/logic.test.mjs`). Deploy workflow skips until repo secrets CLOUDFLARE_API_TOKEN, CLOUDFLARE_ACCOUNT_ID, AI_RADAR_SALT exist. App posts to Sharing.BASE_URL = https://ai-radar.veyseltosun-vt.workers.dev (his workers.dev subdomain, same as Realify). Realify repo already has CLOUDFLARE_API_TOKEN / CLOUDFLARE_ACCOUNT_ID secrets; same values work here.
- UI uses the same components/layout as Realify (Compose + Material3, Card/Chip/SectionTitle in ui/Theme.kt) but the brand colour is RED (#C62832, gradient #E5484D→#8C1A22) at Veysel's request — logo, icon, splash and leaderboard page too.
- Done of the 8 differentiators: (1) AI endpoint detection via DNS, (4) background/night lookups (screen state + local hour per finding), (6) static APK scan for AI SDKs/endpoints (ApkSignatures + ApkScanner, cached per versionCode), (7) public leaderboard (needs secrets), (8) 'changed after update' alerts (local, from network findings and APK scans by versionCode).
- Deep mode ('Derin analiz', RadarSettings.deep, off by default) routes all IPv4 through vpn/Netstack.kt (userspace TCP/UDP relay, QUIC dropped, IPv6 routed+dropped). Sub-flags (RadarSettings.Flag): PQ, HIDDEN_AI, MEDIA, JA4 — only active when deep is on; UI greys them out otherwise; VPN reloads (ACTION_RELOAD) on change. Detectors in vpn/DeepObserver.kt, results in data/DeepStore.kt. In deep mode AI findings come from SNI per connection (fixes DNS-cache misses).
- Post-quantum: TlsInspector reads ClientHello groups/key_share and ServerHello selected group (X25519MLKEM768 etc.).
- Netstack is NOT tested on a device yet: no retransmission/SACK/window scaling by design. If connectivity breaks in deep mode, debug here first.
- App has opt-in anonymous sharing (Sharing.kt) and a "Listeyi gör" link.

## Next steps
1. Install the APK from the latest-debug release on a real phone and test; add the Cloudflare secrets to deploy the leaderboard.
2. Verify getConnectionOwnerUid attribution for DNS packets (may return a system uid because of netd — if so, fall back to per-app flows in the netstack phase).
3. Test deep mode on a device (browsing, video, app stores, WhatsApp calls); tune StreamingDetector thresholds with real traffic.
4. Closed test with 10–15 people.

## Known limitations
- Android allows only one active VPN: AI Radar disconnects Norton/other VPNs and vice versa.
- Private DNS (strict mode) bypasses our resolver.
- Play policy: VpnService + QUERY_ALL_PACKAGES declarations; media permissions are high risk (docs/PLAY_POLICY.md).
