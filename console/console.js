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
//     - it never sits in the request path: every call has a timeout (timeoutMs), at most maxInFlight run at once
//       (events and trap events share maxInFlight - 1 slots in one queue; the pull keeps the last one, or the head
//       of the queue with maxInFlight 1), repeats of one (rule, action, source key) within coalesceMs ride along as one
//       event with a count (at most 5,000 sources waiting, 312 per IPv4 /24 or IPv6 /48, 500 per /16 or /32), and a
//       429 / 5xx / unreachable console is retried at most 3 times with the same event id, then dropped (onError);
//       drops at a cap reach onError once a second with a count.
//   createDecoyReporter({ reportUrl, orgId, tripKey })      ->  createDecoyGuard({ reporter })
//     - each decoy touch becomes a signed report (ids, time, IP / ASN / country / user agent / method / path; no query
//       string, never a body) POSTed to reportUrl; a 429 / 5xx / unreachable answer is retried with backoff, re-signed
//       each time with the same trip id (the console records it once): every attempt has a timeout (timeoutMs,
//       default 5 s), at most 4 retries within about 20 seconds, at most 100 reports waiting to retry and 256
//       outstanding; past that the report is dropped and onError is called.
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
// the coalescing table: at most MAX_SOURCES (rule, action, source) entries waiting, at most NET_SHARE of them from one
// IPv4 /24 or IPv6 /48 and WIDE_SHARE from one IPv4 /16 or IPv6 /32 (every non-IP source one bucket): one network can
// never fill the table, nor many /48s of one /32
const MAX_SOURCES = 5000, NET_SHARE = 312, WIDE_SHARE = 500;
/** decoy touches outstanding at once (queued, in flight or waiting to retry); past it a touch is dropped (onError). */
const MAX_DECOY_OUTSTANDING = 256;
const IP_RE = /^[0-9a-fA-F:.]{2,45}$/;
const v4Keys = (s) => { const o = s.split("."); return [s, `${o[0]}.${o[1]}.${o[2]}.0/24`, `${o[0]}.${o[1]}.0.0/16`]; };
/** the guard's sourceKeys (guard.js), copied so this package keeps no runtime dependency: the source key and its two
 *  networks, IPv4 /32, /24, /16; IPv6 /64, /48, /32; IPv4-mapped IPv6 as IPv4. A test keeps the copy equal to the core. */
export function sourceKeys(ip) {
  if (typeof ip !== "string" || !IP_RE.test(ip)) return undefined;
  const s = ip.toLowerCase();
  if (!s.includes(":")) return /^\d{1,3}(?:\.\d{1,3}){3}$/.test(s) ? v4Keys(s) : undefined;
  const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/.exec(s);
  if (mapped) return v4Keys(mapped[1]);
  let v = s;
  const tail = /:(\d{1,3}(?:\.\d{1,3}){3})$/.exec(v);
  if (tail) { const o = tail[1].split(".").map(Number); v = v.slice(0, tail.index + 1) + ((o[0] << 8) | o[1]).toString(16) + ":" + ((o[2] << 8) | o[3]).toString(16); }
  const halves = v.split("::");
  if (halves.length > 2) return undefined;
  const head = halves[0] ? halves[0].split(":") : [];
  const rest = halves.length === 2 ? (halves[1] ? halves[1].split(":") : []) : [];
  const groups = halves.length === 2 ? [...head, ...Array(Math.max(0, 8 - head.length - rest.length)).fill("0"), ...rest] : head;
  if (groups.length !== 8 || groups.some((g) => !/^[0-9a-f]{1,4}$/.test(g))) return undefined;
  if (groups.slice(0, 6).every((g, i) => (i < 5 ? /^0+$/.test(g) : g === "ffff"))) {
    const a = parseInt(groups[6], 16), b = parseInt(groups[7], 16);
    return v4Keys(`${a >> 8}.${a & 255}.${b >> 8}.${b & 255}`);
  }
  const g = groups.map((x) => parseInt(x, 16).toString(16));
  return [g.slice(0, 4).join(":") + "::/64", g.slice(0, 3).join(":") + "::/48", g.slice(0, 2).join(":") + "::/32"];
}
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

  let newestT = -Infinity;  // the signed time of the newest answer applied
  /** verify a console answer (signature over the exact body, inside +-5 minutes, our org, not older than the newest
   *  applied); hand it to the guard. */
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
    // never apply an answer older (signed time) than the newest one applied: the async checks above can finish out of
    // order, so the compare, the record and the apply run here in one synchronous step (no await between them); the
    // same signed second re-applies (a re-sent answer is idempotent)
    if (t < newestT) return null;
    newestT = t;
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

  // ---- in-flight slots: events and trap events share evCap; the pull keeps its own -----------------------------------
  // one slot is kept for the pull (a policy update never waits behind events or trap events an attacker can queue);
  // with maxInFlight 1 the pull takes the shared slot or the head of the FIFO
  const evCap = maxInFlight > 1 ? maxInFlight - 1 : 1;
  let inFlight = 0;
  const waitQ = [];  // work waiting for a slot; a finishing POST hands its slot to the head (never a timer re-arm)
  const work = new Set();  // background promises (drain waits for them)
  const track = (p) => { work.add(p); p.then(() => work.delete(p), () => work.delete(p)); return p; };
  /** run f off the caller's stack (the request path), its failure told to onError. */
  const defer = (f) => track(Promise.resolve().then(f).catch((e) => onError(e)));
  const acquire = (f, front = false) => { if (inFlight < evCap) { inFlight++; return true; } if (front) waitQ.unshift(f); else waitQ.push(f); return false; };
  const release = () => { const f = waitQ.shift(); if (f) defer(f); else inFlight--; };
  // events dropped at a cap: counted, and told to onError at most once a second with the count, never on the request path
  const drops = new Map();
  let dropTimer = null;
  const drop = (why) => {
    drops.set(why, (drops.get(why) ?? 0) + 1);
    dropTimer ??= track(later(1000).then(() => {
      const d = [...drops]; drops.clear(); dropTimer = null;
      for (const [w, n] of d) onError(new Error(`console reporter: ${w}; ${n} events dropped`));
    }));
  };

  // ---- events (coalesced per rule, action and the guard's source key) -------------------------------------------------
  const entries = new Map();  // rule|action|source key -> coalescing entry
  const nets = new Map(), wides = new Map();  // /24 or /48 -> entries (312 at most); /16 or /32 -> entries (500)
  const dec = (m, k) => { const n = (m.get(k) ?? 1) - 1; if (n > 0) m.set(k, n); else m.delete(k); };
  const retryable = (s) => s === 429 || s === 0 || s >= 500;
  /** the next batch of e: the failed one as it was (same event id, count and time), else what is pending as a new batch. */
  function take(e, t) {
    if (e.retry) { const b = e.retry; e.retry = null; e.sentAt = t; return b; }
    const b = { id: crypto.randomUUID(), n: e.pending, first: t, sent: false };
    e.pending = 0; e.sentAt = t; e.firstAt = t;
    return b;
  }
  /** post batch b of e now when a slot is free; with every slot taken it waits in e (and e once in the FIFO). */
  function send(e, b) {
    if (inFlight >= evCap) {
      if (b.sent) e.retry = b; else e.pending += b.n;  // a retry waits as it was; an unsent batch's matches form the next one
      if (!e.waiting) { e.waiting = true; waitQ.push(() => sendHeld(e)); }
      return Promise.resolve();
    }
    inFlight++; e.sending++;
    return postEvent(e, b);
  }
  /** runs holding a slot a finishing POST handed over: sends what e collected while it waited, or passes the slot on. */
  async function sendHeld(e) {
    e.waiting = false;
    const t = now();
    if ((e.pending <= 0 && !e.retry) || t < e.notBefore) { release(); schedule(e); return; }
    const b = take(e, t);
    e.sending++;
    await postEvent(e, b);
    schedule(e);
  }
  /** post batch b holding a slot. A 429 / 5xx / unreachable console: b goes back as it was (same event id, so a send that
   *  timed out but landed is counted once) after 2, 4, 8 s; an answer resets the retries for the next batch. */
  async function postEvent(e, b) {
    let status = 0;
    try {
      status = await post(eventUrl, { v: 1, orgId: o.orgId, eventId: b.id, ruleId: e.ruleId, action: e.action, count: b.n, observedAt: new Date(b.first).toISOString(), source: e.source });
    } finally { e.sending--; release(); }
    if (retryable(status)) {
      if (++e.retries <= 3) { b.sent = true; e.retry = b; e.notBefore = now() + 1000 * 2 ** e.retries; schedule(e); }
      else { e.retries = 0; onError(new Error(`console reporter: event not accepted (status ${status}); ${b.n} dropped`)); }
    } else {
      e.retries = 0;
      if (status !== 200) onError(new Error(`console reporter: event refused (status ${status})`));
    }
  }
  function schedule(e) {
    if (e.timer || e.waiting) return e.timer ?? undefined;
    const t = now();
    const wait = Math.max(e.sentAt + coalesceMs - t, e.notBefore - t, 0);
    e.timer = track(later(wait).then(() => { e.timer = null; return flush(e); }));
    return e.timer;
  }
  function flush(e) {
    if (e.pending <= 0 && !e.retry) {
      if (!e.sending && entries.get(e.k) === e) { entries.delete(e.k); dec(nets, e.net); dec(wides, e.wide); }
      return undefined;
    }
    const t = now();
    if (t < e.notBefore) return schedule(e);  // a timer armed before a failed send fired early: keep the backoff
    return send(e, take(e, t)).then(() => schedule(e));
  }
  const cut = (v, n) => (typeof v === "string" && v.length ? v.slice(0, n) : undefined);
  /** report one match: the first of a (rule, action, source) is sent at once, repeats within coalesceMs ride along later as a count. */
  function event(ruleId, action, info) {
    if (!info || typeof info !== "object") return undefined;
    const ip = cut(info.ip, 64);
    // the guard's source key (IPv6 by its /64, IPv4-mapped as IPv4) and its two networks; every non-IP source one bucket
    const keys = sourceKeys(ip);
    const k = `${ruleId}|${action}|${keys?.[0] ?? "-"}`, net = keys?.[1] ?? "-", wide = keys?.[2] ?? "-";
    let e = entries.get(k);
    if (!e) {
      if (entries.size >= MAX_SOURCES) { drop("too many distinct sources waiting"); return undefined; }
      if ((nets.get(net) ?? 0) >= NET_SHARE) { drop("too many sources waiting from one network"); return undefined; }
      if ((wides.get(wide) ?? 0) >= WIDE_SHARE) { drop("too many sources waiting from one wide network"); return undefined; }
      const t = now();
      e = { k, net, wide, ruleId: String(ruleId), action: String(action), pending: 0, retries: 0, retry: null, timer: null, waiting: false, sending: 0, notBefore: 0, sentAt: t, firstAt: t,
        // every string cut before serialising (ip 64, country 8, userAgent 512, method 16, path 512)
        source: { ip, asn: typeof info.asn === "number" ? info.asn : undefined, country: cut(info.country, 8), userAgent: cut(info.userAgent, 512), method: cut(info.method, 16), path: typeof info.path === "string" ? info.path.slice(0, 512) : info.path } };
      entries.set(k, e);
      nets.set(net, (nets.get(net) ?? 0) + 1); wides.set(wide, (wides.get(wide) ?? 0) + 1);
      const b = { id: crypto.randomUUID(), n: 1, first: t, sent: false };
      // resolves once the first send is done (a Worker's waitUntil keeps it); the closing timer (it flushes what came in
      // meanwhile, or ends the entry, after coalesceMs) is not awaited here: repeats return their own timer promise
      return defer(() => send(e, b).then(() => { schedule(e); }));
    }
    e.pending++;
    return schedule(e);
  }

  // ---- pulls --------------------------------------------------------------------------------------------------------
  let lastPull = -Infinity, pulling = null;
  function maybePull() {
    if (!pullMs || pulling || now() - lastPull < pullMs) return undefined;
    lastPull = now();
    const reserved = maxInFlight > 1;
    let done;
    pulling = new Promise((r) => { done = r; });
    const run = async () => {
      try { return await post(pullUrl, { v: 1, orgId: o.orgId, kind: "pull" }); } finally { if (!reserved) release(); pulling = null; done(); }
    };
    if (reserved || acquire(run, true)) defer(run);
    return pulling;
  }

  // ---- trap events (slam) -------------------------------------------------------------------------------------------
  const TRAP_KINDS = new Set(["rule_slammed", "slam_blocked"]);
  let traps = 0;  // trap events outstanding (queued, in flight, waiting to retry): at most 256
  /** one signed slam event; same event id on every retry (the console seals it once). Never throws. */
  function trap(kind, info) {
    if (!TRAP_KINDS.has(kind) || !info || typeof info !== "object") return undefined;
    if (traps >= 256) { drop("too many trap events waiting"); return undefined; }
    traps++;
    const body = {
      v: 1, orgId: o.orgId, eventId: crypto.randomUUID(), kind, ref: typeof info.ref === "string" && UUID.test(info.ref) ? info.ref : null,
      count: Math.floor(clamp(info.count, 1, 1, 100_000)), observedAt: new Date(now()).toISOString(),
      source: { ip: cut(info.ip, 64), asn: typeof info.asn === "number" ? info.asn : undefined, country: cut(info.country, 8), userAgent: cut(info.userAgent, 512), method: cut(info.method, 16), path: cut(info.path, 512) },
    };
    let done;
    const p = new Promise((r) => { done = r; });
    const postTrap = async (i) => {  // holding a slot
      let status = 0;
      try { status = await post(trapUrl, body); } finally { release(); }
      if (retryable(status) && i < 3) { track(later(1000 * 2 ** i).then(() => attempt(i + 1))); return; }
      if (retryable(status)) onError(new Error("console reporter: trap event not accepted; dropped"));
      else if (status !== 200) onError(new Error(`console reporter: trap event refused (status ${status})`));
      traps--; done(retryable(status) ? 0 : status);
    };
    const attempt = (i) => { const go = () => postTrap(i); if (acquire(go)) defer(go); };  // a slot like every event
    attempt(0);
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
    /** pull now, whatever pullSeconds says (a pull already running counts; pullSeconds 0 = never). */
    pull: () => { lastPull = -Infinity; return maybePull() ?? pulling ?? undefined; },
    /** wait for every report still queued, waiting to retry or in flight (tests; a graceful shutdown). */
    async drain() {
      // the reporter's own timers are unref'd (they never keep a process alive); a drain does, until it returns
      const keep = setInterval(() => {}, 1000);
      try {
        for (let i = 0; i < 200 && (entries.size || inFlight || waitQ.length || pulling || traps || work.size); i++) {
          await Promise.all([...work].concat(pulling ? [pulling] : []));
          await later(5);
        }
      } finally { clearInterval(keep); }
    },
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
  let waiting = 0, open = 0;
  let keyP = null;
  const key = () => (keyP ??= crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]));
  const cut = (v, n) => (typeof v === "string" && v.length ? v.slice(0, n) : undefined);

  /** report one touch (signed); resolves to the console's HTTP status, or 0 when it could not be reached or was dropped
   *  (at most 256 outstanding: queued, in flight or waiting to retry, counted from the call). */
  async function trip(decoyId, req = {}) {
    if (open >= MAX_DECOY_OUTSTANDING) { onError(new Error("decoy reporter: too many reports outstanding; this one is dropped")); return 0; }
    open++;
    try { return await tripOne(decoyId, req && typeof req === "object" ? req : {}); } finally { open--; }
  }
  async function tripOne(decoyId, req) {
    // every source string cut before serialising (ip 64, country 8, userAgent 512, method 16, path 512)
    const body = JSON.stringify({
      v: 1, orgId: o.orgId, decoyId, tripId: crypto.randomUUID(), observedAt: new Date(now()).toISOString(),
      source: {
        ip: cut(req.ip, 64), asn: typeof req.asn === "number" ? req.asn : undefined, country: cut(req.country, 8),
        userAgent: cut(headerOf(req.headers, "user-agent"), 512), method: cut(req.method, 16), path: pathOnly(req.path ?? req.url).slice(0, 512),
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
