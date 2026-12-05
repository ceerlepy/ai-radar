import assert from "node:assert/strict";
import { test } from "node:test";
import { escapeHtml, renderLeaderboard, validateReport } from "../src/logic.js";

const install = "123e4567-e89b-42d3-a456-426614174000";
const today = new Date("2026-12-06T10:00:00Z");

test("accepts a valid report", () => {
  const v = validateReport({ install, items: [{ pkg: "com.example.app", provider: "OpenAI", day: "2026-12-05", hits: 3 }] }, today);
  assert.equal(v.ok, true);
  assert.equal(v.items.length, 1);
});

test("drops bad packages, unknown providers, old or future days", () => {
  const v = validateReport({ install, items: [
    { pkg: "uid:1051", provider: "OpenAI", day: "2026-12-05" },
    { pkg: "com.a.b", provider: "EvilCorp", day: "2026-12-05" },
    { pkg: "com.a.b", provider: "OpenAI", day: "2026-11-01" },
    { pkg: "com.a.b", provider: "OpenAI", day: "2026-12-07" },
    { pkg: "com.a.b", provider: "Anthropic", day: "2026-12-06", hits: 1e9 },
  ] }, today);
  assert.equal(v.ok, true);
  assert.deepEqual(v.items, [{ pkg: "com.a.b", provider: "Anthropic", day: "2026-12-06", hits: 100000 }]);
});

test("rejects missing install id and empty items", () => {
  assert.equal(validateReport({ items: [] }, today).ok, false);
  assert.equal(validateReport({ install: "x", items: [{}] }, today).ok, false);
  assert.equal(validateReport({ install, items: [] }, today).ok, false);
});

test("leaderboard escapes html", () => {
  const html = renderLeaderboard([{ pkg: "com.x<script>", devices: 7, hits: 9, providers: "OpenAI" }], 10);
  assert.ok(!html.includes("<script>"));
  assert.ok(html.includes("com.x&lt;script&gt;"));
  assert.equal(escapeHtml(`"'&`), "&quot;&#39;&amp;");
});

test("empty leaderboard explains threshold", () => {
  assert.match(renderLeaderboard([], 0), /en az 5 farklı cihaz/);
});
