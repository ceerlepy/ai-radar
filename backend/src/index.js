import { MIN_DEVICES, renderLeaderboard, validateReport } from "./logic.js";

const JSON_HEADERS = { "content-type": "application/json; charset=utf-8" };

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    if (request.method === "POST" && url.pathname === "/v1/report") return report(request, env);
    if (request.method === "GET" && url.pathname === "/v1/top") {
      const data = await top(env);
      return new Response(JSON.stringify(data), { headers: { ...JSON_HEADERS, "cache-control": "public, max-age=600" } });
    }
    if (request.method === "GET" && url.pathname === "/") {
      const cache = caches.default;
      const hit = await cache.match(request);
      if (hit) return hit;
      const data = await top(env);
      const res = new Response(renderLeaderboard(data.apps, data.devices), {
        headers: { "content-type": "text/html; charset=utf-8", "cache-control": "public, max-age=600" },
      });
      ctx.waitUntil(cache.put(request, res.clone()));
      return res;
    }
    return new Response("not found", { status: 404 });
  },
};

async function report(request, env) {
  if ((request.headers.get("content-length") | 0) > 64_000) return new Response("too large", { status: 413 });
  let body;
  try { body = await request.json(); } catch { return new Response("bad json", { status: 400 }); }
  const v = validateReport(body);
  if (!v.ok) return new Response(JSON.stringify({ error: v.error }), { status: 400, headers: JSON_HEADERS });

  const device = await hmac(env.SALT, v.install);
  const stmt = env.DB.prepare(
    `INSERT INTO reports (day, device, pkg, provider, hits) VALUES (?1, ?2, ?3, ?4, ?5)
     ON CONFLICT(day, device, pkg, provider) DO UPDATE SET hits = MAX(hits, excluded.hits)`,
  );
  await env.DB.batch(v.items.map((it) => stmt.bind(it.day, device, it.pkg, it.provider, it.hits)));
  return new Response(JSON.stringify({ ok: true, stored: v.items.length }), { headers: JSON_HEADERS });
}

async function top(env) {
  const since = new Date(Date.now() - 30 * 86400000).toISOString().slice(0, 10);
  const { results } = await env.DB.prepare(
    `SELECT pkg,
            COUNT(DISTINCT device) AS devices,
            SUM(hits) AS hits,
            GROUP_CONCAT(DISTINCT provider) AS providers
     FROM reports WHERE day >= ?1
     GROUP BY pkg HAVING COUNT(DISTINCT device) >= ?2
     ORDER BY devices DESC, hits DESC LIMIT 50`,
  ).bind(since, MIN_DEVICES).all();
  const total = await env.DB.prepare(`SELECT COUNT(DISTINCT device) AS n FROM reports WHERE day >= ?1`).bind(since).first();
  return {
    since,
    devices: total?.n ?? 0,
    apps: results.map((r) => ({ ...r, providers: String(r.providers ?? "").split(",").join(", ") })),
  };
}

async function hmac(secret, msg) {
  if (!secret) throw new Error("SALT secret is not set");
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(msg));
  return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
