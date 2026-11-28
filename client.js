// Xtarwall decoy guard (DEF-2): the piece the CUSTOMER adds to THEIR OWN app. Plain JavaScript, no dependencies,
// Web Crypto + fetch only, so the same file runs in Node 20+ (Express or plain node:http) and in a Cloudflare Worker.
// Copy it into your app as-is. Guide: README.md.
//
// What it does, and nothing more:
//   - a request to one of YOUR decoy routes gets an ordinary 404 and is reported;
//   - a request that presents one of YOUR canary keys (Authorization / x-api-key, or a header you name) gets a 401
//     and is reported;
//   - your code calls recordRead(ref, req) when it reads one of YOUR honey records, and that read is reported;
//   - optional (blockSeconds > 0, off by default): the IP that touched a decoy gets a 403 from THIS guard, in THIS
//     process, for that long (held in memory: not shared between instances, lost on restart). Nothing is sent
//     anywhere except the signed report to your console. It never contacts the intruder.
//   - a report the console answers 429 or 5xx (or cannot be reached) is kept and retried with backoff, re-signed each
//     time with the same trip id (the console records it once): at most 4 retries within about 20 seconds, at most
//     100 reports waiting at once; past that the report is dropped and onError is called.
// Ordinary requests never match: a decoy route is a path your pages never link to, a canary is compared by sha256
// against the exact values you planted, and a honey record is a row your code never returns to a real user.
// The report carries ids, time and the request's IP / ASN / country / user agent / method / path (no query string,
// never a body). The trip key stays on your server: never ship it to a browser.

const enc = new TextEncoder();
const hex = (buf) => Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, "0")).join("");
function b64urlToBytes(s) {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
/** sha256 hex of a string (use it once to turn a planted canary value into the hash you configure). */
export async function canarySha256(value) { return hex(await crypto.subtle.digest("SHA-256", enc.encode(String(value)))); }

function headerOf(headers, name) {
  if (!headers) return undefined;
  if (typeof headers.get === "function") return headers.get(name) ?? undefined;
  const v = headers[name] ?? headers[name.toLowerCase()];
  return Array.isArray(v) ? v[0] : v;
}
function pathOnly(url) {
  const s = String(url || "/");
  const p = s.startsWith("http://") || s.startsWith("https://") ? new URL(s).pathname : s.split(/[?#]/, 1)[0];
  return p || "/";
}
/** the credential strings a request presents in the configured headers (Bearer value, Basic user and password). */
function credentialsOf(headers, names) {
  const out = [];
  for (const n of names) {
    const v = headerOf(headers, n);
    if (typeof v !== "string" || v.length === 0 || v.length > 4096) continue;
    const m = /^(Bearer|Token)\s+(.+)$/i.exec(v);
    if (m) { out.push(m[2].trim()); continue; }
    const b = /^Basic\s+([A-Za-z0-9+/=]+)$/i.exec(v);
    if (b) { try { const [u, ...rest] = atob(b[1]).split(":"); out.push(u, rest.join(":")); } catch { /* not base64 */ } continue; }
    out.push(v.trim());
  }
  return out.filter((x) => x.length > 0);
}

/**
 * @param {{ reportUrl: string, orgId: string, tripKey: string,
 *   routes?: {decoyId: string, path: string}[], canaries?: {decoyId: string, sha256: string}[],
 *   records?: {decoyId: string, ref: string}[], credentialHeaders?: string[], blockSeconds?: number,
 *   fetch?: typeof fetch, now?: () => number, onError?: (e: unknown) => void,
 *   maxRetries?: number, sleep?: (ms: number) => Promise<void> }} opts
 */
export function createDecoyGuard(opts) {
  if (!opts || !/^https?:\/\//.test(opts.reportUrl || "")) throw new Error("decoy guard: reportUrl is required");
  if (!/^[0-9a-f-]{36}$/.test(opts.orgId || "")) throw new Error("decoy guard: orgId is required");
  const keyBytes = b64urlToBytes(String(opts.tripKey || ""));
  if (keyBytes.length < 32) throw new Error("decoy guard: tripKey is required (base64url, from the mint response)");
  const routes = new Map((opts.routes || []).map((r) => [r.path, r.decoyId]));
  const canaries = new Map((opts.canaries || []).map((c) => [String(c.sha256).toLowerCase(), c.decoyId]));
  const records = new Map((opts.records || []).map((r) => [String(r.ref), r.decoyId]));
  const credHeaders = opts.credentialHeaders || ["authorization", "x-api-key"];
  const blockMs = Math.max(0, Math.min(Number(opts.blockSeconds) || 0, 86_400)) * 1000;
  const doFetch = opts.fetch || ((...a) => fetch(...a));
  const now = opts.now || (() => Date.now());
  const onError = opts.onError || (() => {});
  const sleep = opts.sleep || ((ms) => new Promise((r) => setTimeout(r, ms)));
  const maxRetries = Math.max(0, Math.min(Number.isInteger(opts.maxRetries) ? opts.maxRetries : 4, 4));
  const RETRY_BUDGET_MS = 20_000, RETRY_MAX_WAIT_MS = 8_000, MAX_WAITING = 100;
  let waiting = 0;
  const blocked = new Map(); // ip -> until (ms)
  let keyP = null;
  const key = () => (keyP ??= crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]));

  /** @returns {Promise<{decoyId: string, kind: "route"|"canary"} | null>} */
  async function inspect(req) {
    const p = pathOnly(req.path ?? req.url);
    const r = routes.get(p) ?? (p.length > 1 && p.endsWith("/") ? routes.get(p.slice(0, -1)) : undefined);
    if (r) return { decoyId: r, kind: "route" };
    if (canaries.size) {
      for (const c of credentialsOf(req.headers, credHeaders)) {
        const id = canaries.get(await canarySha256(c));
        if (id) return { decoyId: id, kind: "canary" };
      }
    }
    return null;
  }
  function isBlocked(ip) {
    if (!ip || !blockMs) return false;
    const until = blocked.get(ip);
    if (until === undefined) return false;
    if (until <= now()) { blocked.delete(ip); return false; }
    return true;
  }
  /** report one touch (signed); resolves to the console's HTTP status, or 0 when it could not be reached. */
  async function report(decoyId, req) {
    if (req.ip && blockMs) { if (blocked.size > 10_000) blocked.clear(); blocked.set(req.ip, now() + blockMs); }
    const body = JSON.stringify({
      v: 1, orgId: opts.orgId, decoyId, tripId: crypto.randomUUID(), observedAt: new Date(now()).toISOString(),
      source: {
        ip: req.ip || undefined, asn: typeof req.asn === "number" ? req.asn : undefined, country: req.country || undefined,
        userAgent: headerOf(req.headers, "user-agent") || undefined, method: req.method || undefined, path: pathOnly(req.path ?? req.url),
      },
    });
    // one attempt: signed afresh (a new t), same body and trip id, so the console records the touch once
    async function attempt() {
      const t = Math.floor(now() / 1000);
      const mac = hex(await crypto.subtle.sign("HMAC", await key(), enc.encode(`${t}.${body}`)));
      try {
        const res = await doFetch(opts.reportUrl, { method: "POST", headers: { "content-type": "application/json", "x-xtarwall-signature": `t=${t},v1=${mac}` }, body });
        const ra = Number(typeof res.headers?.get === "function" ? res.headers.get("retry-after") : NaN);
        return { status: res.status, retryAfterMs: Number.isFinite(ra) && ra >= 0 ? ra * 1000 : null };
      } catch (e) { onError(e); return { status: 0, retryAfterMs: null }; }
    }
    let r = await attempt(), spent = 0;
    for (let i = 0; i < maxRetries && (r.status === 429 || r.status === 0 || r.status >= 500); i++) {
      const backoff = Math.min(1000 * 2 ** i, RETRY_MAX_WAIT_MS);
      const wait = Math.min(Math.max(r.retryAfterMs ?? 0, backoff) + Math.floor(Math.random() * 250), RETRY_MAX_WAIT_MS + 250);
      if (spent + wait > RETRY_BUDGET_MS) break;
      if (waiting >= MAX_WAITING) { onError(new Error("decoy guard: too many reports waiting to retry; this one is dropped")); break; }
      waiting++;
      try { await sleep(wait); } finally { waiting--; }
      spent += wait;
      r = await attempt();
    }
    if (r.status === 429 || r.status === 0 || r.status >= 500) onError(new Error(`decoy guard: report not accepted (status ${r.status})`));
    return r.status;
  }
  /** call when your code reads a row; reports when `ref` is one of your honey records. */
  async function recordRead(ref, req) {
    const id = records.get(String(ref));
    if (!id) return false;
    await report(id, req || {});
    return true;
  }

  /** Express / Connect / node:http middleware: (req, res, next). Set Express's "trust proxy" for a correct req.ip. */
  function express() {
    return (req, res, next) => {
      const info = { method: req.method, url: req.originalUrl || req.url, headers: req.headers, ip: req.ip || req.socket?.remoteAddress };
      if (isBlocked(info.ip)) { res.statusCode = 403; res.end("Forbidden"); return; }
      inspect(info).then((hit) => {
        if (!hit) { next(); return; }
        report(hit.decoyId, info).catch(onError);
        res.statusCode = hit.kind === "route" ? 404 : 401;
        res.setHeader?.("content-type", "text/plain");
        res.end(hit.kind === "route" ? "Not Found" : "Unauthorized");
      }, (e) => { onError(e); next(); });
    };
  }
  /** Cloudflare Worker: export default { fetch: guard.worker(yourHandler) }. */
  function worker(handler) {
    return async (request, env, ctx) => {
      const info = { method: request.method, url: request.url, headers: request.headers, ip: request.headers.get("cf-connecting-ip") || undefined, asn: request.cf?.asn, country: request.cf?.country };
      if (isBlocked(info.ip)) return new Response("Forbidden", { status: 403 });
      const hit = await inspect(info);
      if (!hit) return handler(request, env, ctx);
      const p = report(hit.decoyId, info).catch(onError);
      if (ctx && typeof ctx.waitUntil === "function") ctx.waitUntil(p);
      return hit.kind === "route" ? new Response("Not Found", { status: 404 }) : new Response("Unauthorized", { status: 401 });
    };
  }
  return { inspect, report, recordRead, isBlocked, express, worker };
}
