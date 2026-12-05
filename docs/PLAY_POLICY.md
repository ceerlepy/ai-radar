# Google Play policy notes

## VpnService
- Every app using VpnService must complete the **VpnService declaration** in Play Console.
- If VPN is not the core function, the app must fall into a permitted category. Relevant ones: **device security apps (anti-virus, firewall)**, **app usage tracking**. AI Radar = device security / app usage tracking.
- Local on-device filtering is covered by the same policy.
- Must not: redirect or manipulate traffic for monetisation, interfere with ads, or collect personal data without prominent disclosure + consent.

What this means for us:
- Store listing + onboarding must say clearly: "AI Radar uses a local VPN to see which apps connect where. Traffic stays on your phone and is not decrypted."
- Prominent disclosure screen before `VpnService.prepare()`.
- No ad blocking features (avoid the ad-interference rule).

## QUERY_ALL_PACKAGES (needed for app list + APK scan)
- Permitted uses include **antivirus apps** — we qualify as a security scanner, but must justify it in the Permissions Declaration Form and show it as core functionality.

## READ_MEDIA_IMAGES / AUDIO (for size matching)
- Restricted: only if system pickers aren't enough. Our use (watch new screenshots' size/time) is not a picker use case → declaration needed, rejection risk is real. Keep MediaSizeMatcher behind an opt-in and be ready to ship without it.

## Risk summary
| Feature | Risk |
|---|---|
| Local VPN for security/monitoring | Low–medium (declaration) |
| App list / APK scan | Medium (declaration, antivirus category) |
| Media size matching | **High** — design for fallback |
| Crowd upload | Low if anonymised + disclosed |
