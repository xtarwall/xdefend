// Writes conformance/released.json: the block-mode answer of an ALREADY RELEASED version for a fixed set of requests.
// scripts/gen-conformance.mjs (run in CI with --check) then holds the current rules to it: whatever the released version
// let through is not refused and never counted, and whatever it refused is still refused, by the same rule. Every port
// answers the same requests through conformance/cases.json.
// Run once per release, against an unpacked copy of it:  node conformance/test/gen-released-answers.mjs <path to the release>
// The requests: the release's own conformance cases, conformance/ordinary.json (texts and list addresses real users
// send) and 500 generated ones (fixed seed) with money names under random parents, depths, arrays and methods.
import { readFileSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { resolve } from "node:path";

const root = new URL("../../", import.meta.url);

/** mulberry32: a small seeded generator, so the 500 requests are the same on every run */
function seeded(a) {
  return () => { a = (a + 0x6d2b79f5) | 0; let t = Math.imul(a ^ (a >>> 15), 1 | a); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
}
export function generated(count = 500, seed = 20261231) {
  const rnd = seeded(seed), pick = (a) => a[Math.floor(rnd() * a.length)], int = (n) => Math.floor(rnd() * n);
  const LEAF = ["amount", "price", "unit_price", "unitPrice", "quantity", "qty", "total", "subtotal", "tip", "gratuity", "seats", "seat_count", "Price", "TOTAL"];
  const PARENT = ["sort", "sortBy", "sort_by", "$sort", "order", "orderBy", "order_by", "filter", "filters", "where", "min", "max", "range", "gte", "having", "columns", "items", "cart", "data", "query", "options", "aggs", "facets", "view"];
  const word = () => Array.from({ length: 2 + int(7) }, () => "abcdefghijklmnopqrstuvwxyz_"[int(27)]).join("");
  const VALUE = [() => "-1", () => "-1", () => `-${1 + int(999)}`, () => `-${int(99)}.${10 + int(89)}`, () => `-${1 + int(9)}e${int(4)}`, () => `-${1 + int(20)} items`, () => String(int(500))];
  const METHOD = ["GET", "GET", "GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"];
  const part = () => { const r = rnd(); return r < 0.2 ? String(int(12)) : r < 0.7 ? pick(PARENT) : word(); };
  const out = [];
  while (out.length < count) {
    const depth = int(6), segs = Array.from({ length: depth }, part), method = pick(METHOD), value = pick(VALUE)();
    const mutation = !["GET", "HEAD", "OPTIONS"].includes(method);
    if (mutation && rnd() < 0.4) {
      let v = rnd() < 0.5 && /^-?[0-9.e]+$/.test(value) ? Number(value) : value;
      if (rnd() < 0.3) v = [1, v];
      let body = { [pick(LEAF)]: v, note: "ok" };
      for (const s of segs) body = /^[0-9]+$/.test(s) ? [body] : { [s]: body };
      out.push({ source: "generated", method, url: `/api/${word()}`, headers: {}, body });
      continue;
    }
    const all = [...segs, pick(LEAF)], dots = rnd() < 0.3;
    let key = all[0];
    for (const s of all.slice(1)) key += dots ? `.${s}` : `[${s}]`;
    if (rnd() < 0.25) key += pick(["[]", "[0]", "[1]"]);
    const enc = rnd() < 0.3 ? encodeURIComponent(key) : key;
    const more = rnd() < 0.5 ? `&page=${1 + int(9)}` : "";
    out.push({ source: "generated", method, url: `/${word()}?${rnd() < 0.3 ? "limit=20&" : ""}${enc}=${encodeURIComponent(value)}${more}`, headers: {} });
  }
  return out;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const dir = process.argv[2];
  if (!dir) { console.error("usage: node conformance/test/gen-released-answers.mjs <path to an unpacked release>"); process.exit(1); }
  const from = pathToFileURL(resolve(dir) + "/");
  const { createLiveGuard } = await import(new URL("guard.js", from));
  const pkg = JSON.parse(readFileSync(new URL("package.json", from), "utf8"));
  const own = JSON.parse(readFileSync(new URL("conformance/cases.json", from), "utf8"));
  const ordinary = JSON.parse(readFileSync(new URL("conformance/ordinary.json", root), "utf8"));
  const cases = [], seen = new Set();
  const add = async (source, r) => {
    const request = { method: r.method ?? "GET", url: r.url, headers: r.headers ?? {}, ...(r.body !== undefined ? { body: r.body } : {}) };
    const k = JSON.stringify(request); if (seen.has(k)) return; seen.add(k);
    const d = await createLiveGuard({ mode: "block", hints: false }).decide({ ...request, ip: "198.51.100.1" });
    cases.push({ source, request, status: d.respond ? d.respond.status : 200, rule: d.rule ?? null });
  };
  for (const c of own.requests) if (typeof c.request.url === "string") await add("release", c.request);
  for (const r of ordinary) await add(r.source, r);
  for (const r of generated()) await add(r.source, r);
  const text = `{"release":${JSON.stringify(pkg.version)},"cases":[\n${cases.map((c) => JSON.stringify(c)).join(",\n")}\n]}\n`;
  writeFileSync(new URL("conformance/released.json", root), text);
  const n = (f) => cases.filter(f).length;
  console.log(`wrote conformance/released.json: ${cases.length} requests, ${n((c) => c.status !== 200)} refused by ${pkg.version}, ${n((c) => c.source === "generated")} generated (${n((c) => c.source === "generated" && c.status !== 200)} refused)`);
}
