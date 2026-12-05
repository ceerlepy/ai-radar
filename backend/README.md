# AI Radar backend (Cloudflare Worker + D1)

Public leaderboard at `/`, JSON at `/v1/top`, app uploads to `POST /v1/report`.
Runs on the Workers free/paid plan, D1 free tier is plenty.

## Deploy via GitHub Actions (no local tools needed)
Add three repo secrets (GitHub → Settings → Secrets and variables → Actions):

| Secret | Where to get it |
|---|---|
| `CLOUDFLARE_API_TOKEN` | Cloudflare dashboard → My Profile → API Tokens → Create Token → "Edit Cloudflare Workers" template, plus **Account → D1 → Edit** |
| `CLOUDFLARE_ACCOUNT_ID` | Cloudflare dashboard → Workers & Pages → right sidebar "Account ID" |
| `AI_RADAR_SALT` | Any long random string (e.g. a password generator, 40+ chars) |

Then Actions → "Backend (Cloudflare Worker)" → Run workflow. It creates the D1 database, applies the schema and deploys.

The URL will be `https://ai-radar.<your-workers-subdomain>.workers.dev`. If it differs from
`Sharing.BASE_URL` in the app, change that constant and push.

## Privacy
- Install id is a random UUID, HMAC'd with `AI_RADAR_SALT` before storage.
- Stored: day, hashed device, package, provider, count. No IP, hostnames or time of day.
- An app appears publicly only after 5 distinct devices report it.

## Test
`node --test backend/test/logic.test.mjs`
