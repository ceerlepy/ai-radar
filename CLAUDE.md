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
- Pure-Kotlin parser/detectors have checks in android/app/src/test/.../DetectorChecks.kt (13/13 pass). Run them with the Kotlin compiler; JUnit not wired yet.
- Phase 1 app code written: MainActivity (disclosure, start/stop, Private DNS warning, 7-day per-app report), FindingsStore (plain SQLite), service stores findings and handles stop/revoke. UI in Jetpack Compose.
- Android builds in GitHub Actions (.github/workflows/android.yml) — green. Every push to android/ publishes the APK to the `latest-debug` release. No local SDK needed; check runs with `gh run list -R ceerlepy/ai-radar` (gh GraphQL is blocked here, use `gh api` REST).
- Public leaderboard backend in backend/ (Worker + D1, plain JS, tests with `node --test backend/test/logic.test.mjs`). Deploy workflow skips until repo secrets CLOUDFLARE_API_TOKEN, CLOUDFLARE_ACCOUNT_ID, AI_RADAR_SALT exist. App posts to Sharing.BASE_URL = https://ai-radar.veyseltosun-vt.workers.dev (his workers.dev subdomain, same as Realify). Realify repo already has CLOUDFLARE_API_TOKEN / CLOUDFLARE_ACCOUNT_ID secrets; same values work here.
- UI uses the same design system as Realify (Compose + Material3, palette and Card/Chip/SectionTitle components in ui/Theme.kt), radar adaptive icon.
- App has opt-in anonymous sharing (Sharing.kt) and a "Listeyi gör" link.

## Next steps
1. Install the APK from the latest-debug release on a real phone and test; add the Cloudflare secrets to deploy the leaderboard.
2. Verify getConnectionOwnerUid attribution for DNS packets (may return a system uid because of netd — if so, fall back to per-app flows in the netstack phase).
3. Remaining differentiators: APK SDK scan (works without netstack), then full netstack for streaming fingerprint, size matching, background, JA4.
4. Closed test with 10–15 people.

## Known limitations
- Android allows only one active VPN: AI Radar disconnects Norton/other VPNs and vice versa.
- Private DNS (strict mode) bypasses our resolver.
- Play policy: VpnService + QUERY_ALL_PACKAGES declarations; media permissions are high risk (docs/PLAY_POLICY.md).
