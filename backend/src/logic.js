// Pure logic, no Cloudflare APIs — unit-tested with node (backend/test).

export const PROVIDERS = new Set([
  "OpenAI", "Anthropic", "Google Gemini", "Mistral", "Cohere", "Perplexity", "xAI",
  "DeepSeek", "Groq", "Together", "Replicate", "Hugging Face", "ElevenLabs",
  "OpenRouter", "Azure OpenAI", "AWS Bedrock",
]);

// An app is shown publicly only once this many distinct devices reported it.
export const MIN_DEVICES = 5;

const PKG_RE = /^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z0-9_]+)+$/;
const DAY_RE = /^\d{4}-\d{2}-\d{2}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Validates a report body; returns {ok, install, items} or {ok:false, error}. */
export function validateReport(body, today = new Date()) {
  if (!body || typeof body !== "object") return { ok: false, error: "body" };
  if (typeof body.install !== "string" || !UUID_RE.test(body.install)) return { ok: false, error: "install" };
  if (!Array.isArray(body.items) || body.items.length === 0 || body.items.length > 200) return { ok: false, error: "items" };

  const todayMs = Date.UTC(today.getUTCFullYear(), today.getUTCMonth(), today.getUTCDate());
  const items = [];
  for (const it of body.items) {
    if (!it || typeof it.pkg !== "string" || it.pkg.length > 200 || !PKG_RE.test(it.pkg)) continue;
    if (!PROVIDERS.has(it.provider)) continue;
    if (typeof it.day !== "string" || !DAY_RE.test(it.day)) continue;
    const dayMs = Date.parse(it.day + "T00:00:00Z");
    if (Number.isNaN(dayMs) || dayMs > todayMs || todayMs - dayMs > 8 * 86400000) continue; // last 7 days only
    const hits = Math.min(Math.max(1, Math.floor(Number(it.hits) || 1)), 100000);
    items.push({ pkg: it.pkg, provider: it.provider, day: it.day, hits });
  }
  if (items.length === 0) return { ok: false, error: "no valid items" };
  return { ok: true, install: body.install.toLowerCase(), items };
}

export function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

/** rows: [{pkg, devices, hits, providers}] already filtered by MIN_DEVICES. */
export function renderLeaderboard(rows, totalDevices, generatedAt = new Date()) {
  const body = rows.length === 0
    ? `<p class="empty">Henüz yeterli veri yok. Bir uygulama en az ${MIN_DEVICES} farklı cihazdan raporlandığında burada görünür.</p>`
    : `<ol>${rows.map((r, i) => `
      <li>
        <span class="rank">${i + 1}</span>
        <div class="app">
          <div class="pkg">${escapeHtml(r.pkg)}</div>
          <div class="prov">${escapeHtml(r.providers)}</div>
        </div>
        <div class="num"><b>${r.devices}</b><small>cihaz</small></div>
      </li>`).join("")}</ol>`;

  return `<!DOCTYPE html>
<html lang="tr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>AI Radar — Verini AI'ya gönderen uygulamalar</title>
<meta name="description" content="AI Radar kullanıcılarının telefonlarında, AI servislerine en çok bağlanan Android uygulamaları. Son 30 gün, anonim.">
<style>
  :root{color-scheme:light dark;--fg:#111;--mut:#666;--bg:#fafafa;--card:#fff;--acc:#d9480f}
  @media (prefers-color-scheme:dark){:root{--fg:#eee;--mut:#999;--bg:#111;--card:#1b1b1b}}
  body{margin:0;font:16px/1.5 system-ui,-apple-system,sans-serif;background:var(--bg);color:var(--fg)}
  main{max-width:720px;margin:0 auto;padding:24px 16px}
  h1{font-size:28px;margin:0 0 4px}
  .sub{color:var(--mut);margin:0 0 24px}
  ol{list-style:none;padding:0;margin:0}
  li{display:flex;align-items:center;gap:12px;background:var(--card);border-radius:12px;padding:12px 16px;margin-bottom:8px}
  .rank{font-weight:700;color:var(--acc);min-width:28px}
  .app{flex:1;min-width:0}.pkg{font-weight:600;overflow-wrap:anywhere}.prov{color:var(--mut);font-size:14px}
  .num{text-align:right}.num b{display:block;font-size:20px}.num small{color:var(--mut)}
  .empty{background:var(--card);padding:16px;border-radius:12px}
  footer{color:var(--mut);font-size:13px;margin-top:24px}
</style></head>
<body><main>
  <h1>Verini AI'ya gönderen uygulamalar</h1>
  <p class="sub">Son 30 günde, AI Radar kullanan ${totalDevices} cihazda, AI servislerine bağlandığı görülen Android uygulamaları. Sıralama, uygulamanın raporlandığı farklı cihaz sayısına göre.</p>
  ${body}
  <footer>
    Veriler anonimdir: sadece uygulama paket adı, AI şirketi ve gün paylaşılır. İçerik, IP adresi ya da kimlik toplanmaz.
    Bir uygulama en az ${MIN_DEVICES} cihazdan raporlanmadan listelenmez. Bir AI servisine bağlanmak tek başına kötü bir şey değildir; bu liste şeffaflık içindir.
    <br>Güncellendi: ${generatedAt.toISOString().slice(0, 16).replace("T", " ")} UTC · <a href="/v1/top">JSON</a>
  </footer>
</main></body></html>`;
}
