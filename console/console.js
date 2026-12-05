// Xtarwall console plug-in for the in-app guard: the ONLY part of the guard that talks to the network, kept in its
// own package (@xtarwall/xdefend-console) so the guard itself (guard.js, rules.js, client.js) has no network code at
// all. Plain JavaScript, no dependencies, Web Crypto + fetch only: Node 20+ and Cloudflare Workers.
//
// Two reporters, each passed into the guard that uses it (dependency injection):
//   createConsoleReporter({ consoleUrl, orgId, tripKey })   ->  createLiveGuard({ reporter })
//     - each rule match the guard hands over becomes a minimal signed event (rule id, action, count, method, path
//       without query, IP / ASN / country, user agent, time) POSTed to <console>/api/defend/event;
//     - every pullSeconds (default 30; 0 = never) it POSTs a signed pull to <console>/api/defend/pull;
//     - the console's answers are HMAC-signed. An answer is handed to the guard ONLY when its signature verifies (over
//       the exact body, inside +-5 minutes, with the key derived from your trip key) and it names your org; anything
//       else is ignored, so the console URL cannot be used by anyone else to switch your guard to block mode or to get
//       a user blocked. The guard then bounds what it applies (mode, toggles, block list size and length, and the
//       optional slam list, passed through untouched: only a guard created with trap.slam applies it; this plug-in
//       never creates a slam).
//     - trap(kind, info): each slam action the guard hands over (rule_slammed: a slam applied; slam_blocked: a request
//       a slam denied) becomes a minimal signed event (kind, the slam id, count, IP / ASN / country, user agent,
//       method, path, time; never a session, user or credential reference) POSTed to <console>/api/defend/trap; at
//       most 256 waiting, each retried at most 3 times with the same event id.
//     - it never sits in the request path: every call has a timeout (timeoutMs), at most maxInFlight run at once,
//       repeats of one (rule, action, source) within coalesceMs ride along as one event with a count (at most 5,000
//       sources waiting), and a 429 / 5xx / unreachable console is retried at most 3 times, then dropped (onError).
//   createDecoyReporter({ reportUrl, orgId, tripKey })      ->  createDecoyGuard({ reporter })
//     - each decoy touch becomes a signed report (ids, time, IP / ASN / country / user agent / method / path; no query
//       string, never a body) POSTed to reportUrl; a 429 / 5xx / unreachable answer is retried with backoff, re-signed
//       each time with the same trip id (the console records it once): every attempt has a timeout (timeoutMs,
//       default 5 s), at most 4 retries within about 20 seconds, at most 100 reports waiting at once; past that the
//       report is dropped and onError is called.
// It never contacts the attacker or anyone else: the only traffic is to the console URL you configure. The trip key
// stays on your server: never ship it to a browser.

const enc = new TextEncoder();
const hex = (buf) => Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, "0")).join("");
function b64urlToBytes(s) {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function hexToBytes(h) { const out = new Uint8Array(h.length / 2); for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16); return out; }
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const clamp = (v, d, lo, hi) => { const n = Number(v); return Number.isFinite(n) ? Math.max(lo, Math.min(n, hi)) : d; };
/** the live-defense key: HMAC-SHA256(trip key, DEFEND_KEY_CONTEXT); every event, pull and answer is signed with it. */
export const DEFEND_KEY_CONTEXT = "dh-defend-v1";
/** the header carrying "t=<unix seconds>,v1=<hex HMAC-SHA256(key, '<t>.<body>')>" on events, pulls and answers. */
export const DEFEND_SIGNATURE_HEADER = "x-xtarwall-defend-signature";
/** the header on decoy reports: "t=<unix seconds>,v1=<hex HMAC-SHA256(trip key, '<t>.<body>')>". */
export const DECOY_SIGNATURE_HEADER = "x-xtarwall-signature";
const TOLERANCE_S = 300;
const later = (ms) => new Promise((r) => { const h = setTimeout(r, ms); if (typeof h === "object" && h && typeof h.unref === "function") h.unref(); });
/** reports and answers carry signed telemetry: https only, except plain http to this machine's own loopback names
 *  (localhost, 127.0.0.1, [::1]) for development. The host is the one the WHATWG URL parser reads (look-alike names do
 *  not pass; a URL with user-info is refused). Throws a clear error at construction otherwise. */
const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);
function requireSecureUrl(raw, who, field) {
  let u;
  try { u = new URL(raw); } catch { throw new Error(`${who}: ${field} must be https://<your console> (not a valid URL)`); }
  if (u.username || u.password) throw new Error(`${who}: ${field} must not carry a user name or password (user@host)`);
  if (u.protocol === "https:") return;
  if (u.protocol === "http:" && LOOPBACK_HOSTS.has(u.hostname)) return;
  throw new Error(`${who}: ${field} must be https:// (plain http:// is allowed only for localhost, 127.0.0.1 or [::1] in development); got ${u.protocol}//${u.hostname}`);
}

/**
 * The live guard's console reporter. consoleUrl, orgId and tripKey are all required.
 * @param {{ consoleUrl: string, orgId: string, tripKey: string, pullSeconds?: number, timeoutMs?: number,
 *   maxInFlight?: number, coalesceMs?: number, fetch?: typeof fetch, now?: () => number, onError?: (e: unknown) => void }} opts
 */
export function createConsoleReporter(opts) {
  if (!opts || typeof opts !== "object") throw new Error("console reporter: options must be an object");
  // a snapshot of the caller's OWN options on a null prototype: an inherited (polluted) property can never configure it
  const o = Object.assign(Object.create(null), opts);
  if (typeof o.consoleUrl !== "string" || !/^https?:\/\/[^\s/]+(\/[^\s]*)?$/.test(o.consoleUrl)) throw new Error("console reporter: consoleUrl must be https://<your console>");
  requireSecureUrl(o.consoleUrl, "console reporter", "consoleUrl");
  if (typeof o.orgId !== "string" || !UUID.test(o.orgId)) throw new Error("console reporter: orgId must be a UUID");
  if (typeof o.tripKey !== "string") throw new Error("console reporter: tripKey must be at least 32 bytes (base64url, from the console)");
  const tripBytes = b64urlToBytes(o.tripKey);
  if (tripBytes.length < 32) throw new Error("console reporter: tripKey must be at least 32 bytes (base64url, from the console)");
  const base = o.consoleUrl.replace(/\/+$/, "");
  const eventUrl = `${base}/api/defend/event`, pullUrl = `${base}/api/defend/pull`, trapUrl = `${base}/api/defend/trap`;
  const pullMs = clamp(o.pullSeconds, 30, 0, 3600) * 1000;
  const timeoutMs = clamp(o.timeoutMs, 3000, 100, 30_000);
  const maxInFlight = clamp(o.maxInFlight, 16, 1, 256);
  const coalesceMs = clamp(o.coalesceMs, 5000, 0, 60_000);
  const doFetch = typeof o.fetch === "function" ? o.fetch : (...a) => fetch(...a);
  // a non-finite clock reading counts as the last finite one
  const clock = typeof o.now === "function" ? o.now : () => Date.now();
  let lastNow = 0;
  const now = () => { const v = Number(clock()); if (Number.isFinite(v)) lastNow = v; return lastNow; };
  let sink = null;  // { apply, onError } from the guard this reporter is attached to
  // onError: the reporter's own, else the guard's; a throwing one is swallowed (fail open)
  const userOnError = typeof o.onError === "function" ? o.onError : null;
  const onError = (e) => { const f = userOnError ?? sink?.onError; if (typeof f === "function") try { f(e); } catch { /* fail open */ } };

  let keyP = null;
  const key = () => (keyP ??= (async () => {
    const trip = await crypto.subtle.importKey("raw", tripBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    const derived = await crypto.subtle.sign("HMAC", trip, enc.encode(DEFEND_KEY_CONTEXT));
    return crypto.subtle.importKey("raw", derived, { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
  })());

  /** verify a console answer (signature over the exact body, inside +-5 minutes, our org); hand it to the guard. */
  async function applyAnswer(res) {
    const sig = typeof res.headers?.get === "function" ? res.headers.get(DEFEND_SIGNATURE_HEADER) : null;
    const m = /^t=(\d{1,12}),v1=([0-9a-f]{64})$/.exec(sig || "");
    if (!m) return null;
    const t = Number(m[1]);
    if (Math.abs(now() / 1000 - t) > TOLERANCE_S) return null;
    if (Number(res.headers.get("content-length")) > 1_000_000) return null;  // declared too big: never read
    const text = await res.text();
    if (text.length > 1_000_000) return null;
    const ok = await crypto.subtle.verify("HMAC", await key(), hexToBytes(m[2]), enc.encode(`${t}.${text}`));
    if (!ok) return null;
    let j; try { j = JSON.parse(text); } catch { return null; }
    if (!j || typeof j !== "object" || j.orgId !== o.orgId) return null;
    if (sink) sink.apply({ mode: j.mode, disable: j.disable, block: j.block, blockSeconds: j.blockSeconds, slam: j.slam });
    return j;
  }
  /** one signed POST to the console; resolves to its status (0 = unreachable / timed out). Never throws. */
  async function post(url, obj) {
    const body = JSON.stringify(obj);
    const t = Math.floor(now() / 1000);
    try {
      const mac = hex(await crypto.subtle.sign("HMAC", await key(), enc.encode(`${t}.${body}`)));
      const signal = typeof AbortSignal !== "undefined" && AbortSignal.timeout ? AbortSignal.timeout(timeoutMs) : undefined;
      const res = await doFetch(url, { method: "POST", headers: { "content-type": "application/json", [DEFEND_SIGNATURE_HEADER]: `t=${t},v1=${mac}` }, body, signal });
      if (res.status === 200) { try { await applyAnswer(res); } catch (e) { onError(e); } }
      return res.status;
    } catch (e) { onError(e); return 0; }
  }

  const entries = new Map();  // rule|action|ip -> coalescing entry
  let inFlight = 0, lastPull = -Infinity, pulling = null;
  /** send `n` events of entry `e` now; on 429 / 5xx / unreachable the count goes back to the entry (up to 3 times). */
  async function send(e, n) {
    if (inFlight >= maxInFlight) { e.pending += n; schedule(e); return; }
    inFlight++;
    let status = 0;
    try {
      status = await post(eventUrl, {
        v: 1, orgId: o.orgId, eventId: crypto.randomUUID(), ruleId: e.ruleId, action: e.action, count: n, observedAt: new Date(e.firstAt).toISOString(),
        source: { ip: e.info.ip || undefined, asn: typeof e.info.asn === "number" ? e.info.asn : undefined, country: e.info.country || undefined, userAgent: e.info.userAgent || undefined, method: e.info.method || undefined, path: e.info.path },
      });
    } finally { inFlight--; }
    if (status === 429 || status === 0 || status >= 500) {
      if (++e.retries <= 3) { e.pending += n; schedule(e, 1000 * 2 ** e.retries); } else onError(new Error(`console reporter: event not accepted (status ${status}); ${n} dropped`));
    } else if (status !== 200) onError(new Error(`console reporter: event refused (status ${status})`));
  }
  function schedule(e, minMs = 0) {
    if (e.timer) return e.timer;
    const wait = Math.max(minMs, e.sentAt + coalesceMs - now(), 0);
    e.timer = later(wait).then(() => { e.timer = null; return flush(e); });
    return e.timer;
  }
  function flush(e) {
    if (e.pending > 0) { const n = e.pending; e.pending = 0; e.sentAt = now(); e.firstAt = e.sentAt; return send(e, n).then(() => schedule(e)); }
    entries.delete(e.k);
    return undefined;
  }
  /** report one match: the first of a (rule, action, source) is sent at once, repeats within coalesceMs ride along later as a count. */
  function event(ruleId, action, info) {
    if (!info || typeof info !== "object") return undefined;
    const k = `${ruleId}|${action}|${info.ip || "-"}`;
    let e = entries.get(k);
    if (!e) {
      if (entries.size >= 5000) { onError(new Error("console reporter: too many distinct sources waiting; event dropped")); return undefined; }
      e = { k, ruleId: String(ruleId), action: String(action), info, pending: 0, retries: 0, timer: null, sentAt: now(), firstAt: now() };
      entries.set(k, e);
      return send(e, 1).then(() => schedule(e));  // closes the entry (or flushes what came in meanwhile) after coalesceMs
    }
    e.pending++;
    return schedule(e);
  }
  function maybePull() {
    if (!pullMs || pulling || now() - lastPull < pullMs) return undefined;
    lastPull = now();
    pulling = post(pullUrl, { v: 1, orgId: o.orgId, kind: "pull" }).finally(() => { pulling = null; });
    return pulling;
  }
  const TRAP_KINDS = new Set(["rule_slammed", "slam_blocked"]);
  const traps = new Set();  // trap reports waiting or in flight (drain waits for them)
  /** one signed slam event; same event id on every retry (the console seals it once). Never throws. */
  function trap(kind, info) {
    if (!TRAP_KINDS.has(kind) || !info || typeof info !== "object") return undefined;
    if (traps.size >= 256) { onError(new Error("console reporter: too many trap events waiting; event dropped")); return undefined; }
    const str = (v, n) => (typeof v === "string" && v.length ? v.slice(0, n) : undefined);
    const body = {
      v: 1, orgId: o.orgId, eventId: crypto.randomUUID(), kind, ref: typeof info.ref === "string" && UUID.test(info.ref) ? info.ref : null,
      count: Math.floor(clamp(info.count, 1, 1, 100_000)), observedAt: new Date(now()).toISOString(),
      source: { ip: str(info.ip, 64), asn: typeof info.asn === "number" ? info.asn : undefined, country: str(info.country, 8), userAgent: str(info.userAgent, 512), method: str(info.method, 16), path: str(info.path, 512) },
    };
    const p = (async () => {
      for (let i = 0; i <= 3; i++) {
        const status = await post(trapUrl, body);
        if (!(status === 429 || status === 0 || status >= 500)) { if (status !== 200) onError(new Error(`console reporter: trap event refused (status ${status})`)); return status; }
        if (i < 3) await later(1000 * 2 ** i);
      }
      onError(new Error("console reporter: trap event not accepted; dropped"));
      return 0;
    })();
    traps.add(p);
    p.finally(() => traps.delete(p));
    return p;
  }
  return Object.freeze({
    /** called once by the guard it is passed to; the guard hands over the only way to apply a verified answer. */
    attach(s) {
      if (sink) throw new Error("console reporter: already attached to a guard (create one reporter per guard)");
      if (!s || typeof s.apply !== "function") throw new Error("console reporter: attach needs { apply }");
      sink = s;
    },
    event,
    /** called by the guard on each request: pulls when one is due. */
    tick: () => maybePull(),
    /** pull now, whatever pullSeconds says. */
    pull: () => { lastPull = -Infinity; return maybePull() ?? pulling; },
    /** wait for every report still queued or in flight (tests; a graceful shutdown). */
    async drain() { for (let i = 0; i < 50 && (entries.size || inFlight || pulling || traps.size); i++) { await Promise.all([...entries.values()].map((e) => e.timer).concat(pulling ? [pulling] : [], [...traps])); await later(5); } },
    /** optional; the guard calls it only when present (older guards never do). Slam events only. */
    trap,
  });
}

function headerOf(headers, name) {
  if (!headers) return undefined;
  if (typeof headers.get === "function") return headers.get(name) ?? undefined;
  const v = headers[name] ?? headers[name.toLowerCase()];
  return Array.isArray(v) ? v[0] : v;
}
function pathOnly(url) {
  const s = String(url || "/");
  let p;
  if (s.startsWith("http://") || s.startsWith("https://")) { try { p = new URL(s).pathname; } catch { p = "/"; } } else p = s.split(/[?#]/, 1)[0];
  return p || "/";
}

/**
 * The decoy guard's reporter. reportUrl, orgId and tripKey are all required.
 * @param {{ reportUrl: string, orgId: string, tripKey: string, timeoutMs?: number, fetch?: typeof fetch, now?: () => number,
 *   onError?: (e: unknown) => void, maxRetries?: number, sleep?: (ms: number) => Promise<void> }} opts
 */
export function createDecoyReporter(opts) {
  if (!opts || typeof opts !== "object") throw new Error("decoy reporter: options must be an object");
  const o = Object.assign(Object.create(null), opts);
  if (typeof o.reportUrl !== "string" || !/^https?:\/\//.test(o.reportUrl)) throw new Error("decoy reporter: reportUrl is required");
  requireSecureUrl(o.reportUrl, "decoy reporter", "reportUrl");
  if (typeof o.orgId !== "string" || !/^[0-9a-f-]{36}$/.test(o.orgId)) throw new Error("decoy reporter: orgId is required");
  const keyBytes = b64urlToBytes(String(o.tripKey || ""));
  if (keyBytes.length < 32) throw new Error("decoy reporter: tripKey is required (base64url, from the mint response)");
  const doFetch = typeof o.fetch === "function" ? o.fetch : (...a) => fetch(...a);
  const now = typeof o.now === "function" ? o.now : () => Date.now();
  const userOnError = typeof o.onError === "function" ? o.onError : null;
  const onError = (e) => { if (userOnError) try { userOnError(e); } catch { /* fail open */ } };
  const sleep = typeof o.sleep === "function" ? o.sleep : (ms) => new Promise((r) => setTimeout(r, ms));
  const timeoutMs = clamp(o.timeoutMs, 5000, 100, 30_000);
  const maxRetries = Math.max(0, Math.min(Number.isInteger(o.maxRetries) ? o.maxRetries : 4, 4));
  const RETRY_BUDGET_MS = 20_000, RETRY_MAX_WAIT_MS = 8_000, MAX_WAITING = 100;
  let waiting = 0;
  let keyP = null;
  const key = () => (keyP ??= crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]));

  /** report one touch (signed); resolves to the console's HTTP status, or 0 when it could not be reached. */
  async function trip(decoyId, req = {}) {
    const body = JSON.stringify({
      v: 1, orgId: o.orgId, decoyId, tripId: crypto.randomUUID(), observedAt: new Date(now()).toISOString(),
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
        const signal = typeof AbortSignal !== "undefined" && AbortSignal.timeout ? AbortSignal.timeout(timeoutMs) : undefined;
        const res = await doFetch(o.reportUrl, { method: "POST", headers: { "content-type": "application/json", [DECOY_SIGNATURE_HEADER]: `t=${t},v1=${mac}` }, body, signal });
        const ra = Number(typeof res.headers?.get === "function" ? res.headers.get("retry-after") : NaN);
        return { status: res.status, retryAfterMs: Number.isFinite(ra) && ra >= 0 ? ra * 1000 : null };
      } catch (e) { onError(e); return { status: 0, retryAfterMs: null }; }
    }
    let r = await attempt(), spent = 0;
    for (let i = 0; i < maxRetries && (r.status === 429 || r.status === 0 || r.status >= 500); i++) {
      const backoff = Math.min(1000 * 2 ** i, RETRY_MAX_WAIT_MS);
      const wait = Math.min(Math.max(r.retryAfterMs ?? 0, backoff) + Math.floor(Math.random() * 250), RETRY_MAX_WAIT_MS + 250);
      if (spent + wait > RETRY_BUDGET_MS) break;
      if (waiting >= MAX_WAITING) { onError(new Error("decoy reporter: too many reports waiting to retry; this one is dropped")); break; }
      waiting++;
      try { await sleep(wait); } finally { waiting--; }
      spent += wait;
      r = await attempt();
    }
    if (r.status === 429 || r.status === 0 || r.status >= 500) onError(new Error(`decoy reporter: report not accepted (status ${r.status})`));
    return r.status;
  }
  return Object.freeze({ trip });
}
