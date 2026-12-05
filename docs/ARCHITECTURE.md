# Architecture

```
 ┌──────────────── Android device ─────────────────────────────────────┐
 │                                                                     │
 │  apps ──packets──▶ TUN (VpnService) ──▶ Forwarder ──▶ real network │
 │                         │                                           │
 │                         ▼                                           │
 │                   PacketParser (IP/TCP/UDP, TLS SNI, DNS)           │
 │                         │                                           │
 │                         ▼                                           │
 │                   FlowTracker  ◀── AppResolver (uid → package)      │
 │                         │                                           │
 │        ┌────────────────┼──────────────────┬──────────────┐         │
 │        ▼                ▼                  ▼              ▼         │
 │  AiEndpoints    StreamingDetector   MediaSizeMatcher  Background    │
 │  (domain list)  (LLM fingerprint)   (MediaStore obs.) Detector      │
 │        └────────────────┴─────────┬────────┴──────────────┘         │
 │                                   ▼                                 │
 │                            Findings DB (Room)                       │
 │                                   │                                 │
 │                     UI: per-app report, alerts, block toggle        │
 └───────────────────────────────────┼─────────────────────────────────┘
                                     │ opt-in, anonymised aggregates
                                     ▼
                     Cloudflare Worker + D1 ("crowd intel")
```

## Components

### VpnService + Forwarder
A local VPN: traffic never leaves to our server. The hard part is **forwarding** — a VpnService gets raw IP packets and must hand them back to the network. Options (decide in Phase 0 spike):

| Option | Pros | Cons |
|---|---|---|
| Userspace TCP/IP stack (tun2socks-style, e.g. a Go/Rust netstack via JNI) | Full visibility: sizes, timing, all flows | Most work; battery |
| NetGuard-style forwarding (study only — GPLv3, don't copy code) | Proven approach | Licence; complexity |
| DNS-only tunnel (route only a fake DNS IP) | Very simple, light | No packet sizes/timing → kills streaming + size matching |

Recommendation: start DNS-only to ship the "who talks to AI" report in weeks, then move to a full netstack for the differentiating detectors.

### PacketParser
Pure Kotlin, no Android deps → unit-testable. Parses IPv4/IPv6, TCP/UDP headers, TLS ClientHello SNI, DNS questions.

### AppResolver
`ConnectivityManager.getConnectionOwnerUid(protocol, local, remote)` (API 29+) → uid → `PackageManager.getPackagesForUid`.

### Detectors
- **AiEndpoints** — curated list of AI API hosts (versioned, updatable from backend).
- **StreamingDetector** — per flow: short upstream burst, then ≥N small downstream records with sub-second gaps over ≥T seconds. Pattern of SSE token streaming. Heuristic first, small on-device classifier later.
- **MediaSizeMatcher** — `ContentObserver` on MediaStore (screenshots, images, audio). When a new item of size S appears, look for an upstream flow of ≈S (± TLS/HTTP overhead, ± re-encoding) within a window. Needs `READ_MEDIA_*` only for metadata (size, time) — check Play policy; fallback: screenshot detection via `Activity.ScreenCaptureCallback` is only for own app, so MediaStore is the realistic path.
- **BackgroundDetector** — `PowerManager.isInteractive` + upload rate over time.

### Crowd intel (later)
Worker receives `(package, versionCode, signal, endpointCategory, day)` — no IPs, no user ids. Returns per-app reputation and "behaviour changed after update" alerts.

## Explicit non-goals
- Inferring prompt topics or reconstructing content (Whisper Leak style) — that would be surveilling our own user.
- Decrypting traffic.
- iOS in v1 (no per-app attribution for third-party network extensions).
