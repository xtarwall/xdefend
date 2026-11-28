// Xtarwall live-defense guard: the piece the CUSTOMER mounts in THEIR OWN app. Plain JavaScript, no
// dependencies, Web Crypto + fetch only: the same file runs in Node 20+ (Express, Connect, node:http) and in a
// Cloudflare Worker. Copy guard.js and rules.js into your app (and client.js if you also plant decoys).
// Guide: README.md.
//
// What it does, and nothing more:
//   - every request is checked HERE, against the rules in rules.js, inside the same request. No request body ever
//     leaves your app.
//   - a match in "block" mode is answered 403 on that request (your handler never runs); in "observe" mode (the
//     default) the request goes through untouched. Either way, when a console is configured, a minimal signed event
//     (rule id, action, count, method, path without query, IP / ASN / country, user agent, time) goes to your console,
//     which groups events by source into incidents, seals new incidents into your ledger and mails your owners and
//     admins.
//   - in block mode, a source that keeps matching (rateLimit, default 10 matches in 60 s) gets 429 on every request
//     for holdSeconds (default 60), and a source that touched one of your decoys (client.js), or that your console
//     lists in its signed pull (decoy touchers and sources another of your guards blocked), gets 403 for
//     blockSeconds (default 600). One ordinary rule match never locks a source out.
//   - it never contacts the attacker or anyone else: the only traffic is your guard talking to your console.
// Local-only mode: leave out consoleUrl, orgId and tripKey, all three (giving only some of them is an error). Rule
// matching, observe and block, the 403 and 429 answers, the local block and rate-limit tables and decoys you pass in
// work as described here, and the guard makes NO network call of any kind: no event, no pull, and it never calls
// decoys.report. The mode is your local `mode` option alone (observe unless you set it); nothing can switch it from
// outside. guard.local is true in this mode. With a console configured, everything below holds as written.
// Failure of the console never breaks your app: reports and pulls never sit in the request path (fire and forget,
// waitUntil in a Worker), every call has a timeout, at most maxInFlight run at once, repeats are coalesced into one
// event with a count, and any error inside the guard lets the request through (onError is told).
// The console's answers are HMAC-signed; an answer that does not verify is ignored, so the console URL cannot be used
// by anyone else to switch your guard to block mode or to get a user blocked. allowBlock: false = never block, whatever
// the console says. The source IP is req.ip (Express: the socket address unless YOU set "trust proxy", ideally as a hop
// count), else the socket address; on a Worker, Cloudflare's own cf-connecting-ip. X-Forwarded-For is read only when you
// set proxyHops (the number of proxies you run in front of the app), and then from the RIGHT: the address your
// outermost proxy saw, never the left-most entry a client can write. IPv6 sources are blocked and counted per /64
// (one host owns a whole /64), IPv4-mapped IPv6 as the IPv4 address. A full block table never drops existing blocks:
// the block that expires soonest makes room, found in O(log n) through an expiry-ordered heap.
// The rate-limit table: one fixed-size table of exact sources (maxSources, default 50,000), each entry HELD
// (until a time) or COUNTING (a sliding window). Invariants (README.md, tested in test/defend-guard.test.js):
//   1. a hold answers only the exact source that itself reached the limit; nothing is ever held by network;
//   2. a hold is never evicted and never ends before its time;
//   3. a full table makes room by evicting its least-recently-used COUNTING entry (O(1)); a network at its cap
//      (64 per /24 or IPv6 /48, 1,024 per /16 or /32) evicts its OWN least-recently-used entry, so a new source is
//      always counted and one network cannot crowd the others out;
//   4. only when every entry is HELD, sources not in the table share one overflow token bucket: their matches drain
//      it, and while it is empty they get 429 (slowed, never held); it never touches a source in the table.

import { RULES, CONSOLE_TOGGLES, requestContext, matchRules } from "./rules.js";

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
const IP_RE = /^[0-9a-fA-F:.]{2,45}$/;
/** the key a source is blocked and counted by: IPv4 as is; IPv4-mapped IPv6 as its IPv4; other IPv6 as its /64. */
export function sourceKey(ip) { return sourceKeys(ip)?.[0]; }
const v4Keys = (s) => { const o = s.split("."); return [s, `${o[0]}.${o[1]}.${o[2]}.0/24`, `${o[0]}.${o[1]}.0.0/16`]; };
/** the source key and its two networks: IPv4 /32, /24, /16; IPv6 /64, /48, /32. The networks only cap how
 *  many COUNTING entries one network may take (NET_CAP, WIDE_CAP); nothing is ever held by network. */
export function sourceKeys(ip) {
  if (typeof ip !== "string" || !IP_RE.test(ip)) return undefined;
  const s = ip.toLowerCase();
  if (!s.includes(":")) return /^\d{1,3}(?:\.\d{1,3}){3}$/.test(s) ? v4Keys(s) : undefined;
  const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/.exec(s);
  if (mapped) return v4Keys(mapped[1]);
  let v = s;
  const tail = /:(\d{1,3}(?:\.\d{1,3}){3})$/.exec(v);  // an embedded IPv4 tail counts as two groups
  if (tail) { const o = tail[1].split(".").map(Number); v = v.slice(0, tail.index + 1) + ((o[0] << 8) | o[1]).toString(16) + ":" + ((o[2] << 8) | o[3]).toString(16); }
  const halves = v.split("::");
  if (halves.length > 2) return undefined;
  const head = halves[0] ? halves[0].split(":") : [];
  const rest = halves.length === 2 ? (halves[1] ? halves[1].split(":") : []) : [];
  const groups = halves.length === 2 ? [...head, ...Array(Math.max(0, 8 - head.length - rest.length)).fill("0"), ...rest] : head;
  if (groups.length !== 8 || groups.some((g) => !/^[0-9a-f]{1,4}$/.test(g))) return undefined;
  if (groups.slice(0, 6).every((g, i) => (i < 5 ? /^0+$/.test(g) : g === "ffff"))) {  // ::ffff:a9fe:a9fe written in hex
    const a = parseInt(groups[6], 16), b = parseInt(groups[7], 16);
    return v4Keys(`${a >> 8}.${a & 255}.${b >> 8}.${b & 255}`);
  }
  const g = groups.map((x) => parseInt(x, 16).toString(16));
  return [g.slice(0, 4).join(":") + "::/64", g.slice(0, 3).join(":") + "::/48", g.slice(0, 2).join(":") + "::/32"];
}
/** a binary min-heap of { r (rank), k } nodes for the block table (blocks have different lengths): O(log n)
 *  push and pop. A node whose block changed or left the table is stale and skipped when it reaches the top. */
class MinHeap {
  constructor() { this.a = []; }
  get size() { return this.a.length; }
  peek() { return this.a[0]; }
  push(n) {
    const a = this.a; let i = a.length; a.push(n);
    while (i > 0) { const p = (i - 1) >> 1; if (a[p].r <= n.r) break; a[i] = a[p]; i = p; }
    a[i] = n;
  }
  pop() {
    const a = this.a, top = a[0], last = a.pop();
    if (a.length) {
      let i = 0;
      for (;;) { let c = 2 * i + 1; if (c >= a.length) break; if (c + 1 < a.length && a[c + 1].r < a[c].r) c++; if (a[c].r >= last.r) break; a[i] = a[c]; i = c; }
      a[i] = last;
    }
    return top;
  }
}
export const DEFEND_KEY_CONTEXT = "dh-defend-v1";
export const DEFEND_SIGNATURE_HEADER = "x-xtarwall-defend-signature";
const TOLERANCE_S = 300;
const NET_CAP = 64;       // at most this many COUNTING entries per /24 (IPv6: /64s per /48) ...
const WIDE_CAP = 1024;    // ... and per /16 (IPv6 /32); past it, the network's own least-recently-used entry makes room
const clamp = (v, d, lo, hi) => { const n = Number(v); return Number.isFinite(n) ? Math.max(lo, Math.min(n, hi)) : d; };

/**
 * consoleUrl, orgId and tripKey: all three (console mode) or none (local-only mode, no network call of any kind).
 * @param {{ consoleUrl?: string, orgId?: string, tripKey?: string, mode?: "observe"|"block", allowBlock?: boolean,
 *   disable?: string[], rules?: object[], decoys?: { inspect: Function, report: Function },
 *   blockSeconds?: number, rateLimit?: { matches: number, perSeconds: number, holdSeconds: number } | false,
 *   pullSeconds?: number, timeoutMs?: number, maxInFlight?: number, coalesceMs?: number,
 *   inspectBody?: boolean, ipOf?: (req: any) => string | undefined, workerInspectBody?: boolean, maxBody?: number,
 *   fetch?: typeof fetch, now?: () => number, onError?: (e: unknown) => void }} opts
 */
export function createLiveGuard(opts = {}) {
  if (!opts || typeof opts !== "object") throw new Error("live guard: options must be an object");
  // a snapshot of the caller's OWN options on a null prototype: an inherited (polluted) property can never configure
  // a console, switch the mode or replace a callback
  const o = Object.assign(Object.create(null), opts);
  // the console settings go together: all three = console mode, none = local-only mode. Only undefined / null count as
  // left out, so an empty value (an unset variable read as "") is refused rather than silently meaning local-only.
  const given = ["consoleUrl", "orgId", "tripKey"].filter((k) => o[k] !== undefined && o[k] !== null);
  if (given.length !== 0 && given.length !== 3) throw new Error(`live guard: consoleUrl, orgId and tripKey go together (got only ${given.join(", ")}); give all three for a console, or none for local-only mode`);
  const local = given.length === 0;
  let tripBytes = null, eventUrl = null, pullUrl = null;
  if (!local) {
    if (typeof o.consoleUrl !== "string" || !/^https?:\/\/[^\s/]+(\/[^\s]*)?$/.test(o.consoleUrl)) throw new Error("live guard: consoleUrl must be https://<your console>");
    if (typeof o.orgId !== "string" || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(o.orgId)) throw new Error("live guard: orgId must be a UUID");
    tripBytes = b64urlToBytes(String(o.tripKey));
    if (tripBytes.length < 32) throw new Error("live guard: tripKey must be at least 32 bytes (base64url, from the console)");
    const base = o.consoleUrl.replace(/\/+$/, "");
    eventUrl = `${base}/api/defend/event`; pullUrl = `${base}/api/defend/pull`;
  }
  const localMode = o.mode === "block" ? "block" : "observe";
  const allowBlock = o.allowBlock !== false;
  const off = new Set(o.disable || []);
  const rules = (o.rules || RULES).filter((r) => !off.has(r.id));
  const decoys = o.decoys || null;
  const blockMs = clamp(o.blockSeconds, 600, 0, 86_400) * 1000;
  const rl = o.rateLimit === false ? null : { matches: clamp(o.rateLimit?.matches, 10, 2, 10_000), perMs: clamp(o.rateLimit?.perSeconds, 60, 1, 3600) * 1000, holdMs: clamp(o.rateLimit?.holdSeconds, 60, 1, 3600) * 1000 };
  const pullMs = clamp(o.pullSeconds, 30, 0, 3600) * 1000;
  const timeoutMs = clamp(o.timeoutMs, 3000, 100, 30_000);
  const maxInFlight = clamp(o.maxInFlight, 16, 1, 256);
  const coalesceMs = clamp(o.coalesceMs, 5000, 0, 60_000);
  const bodyOpts = { inspectBody: o.inspectBody !== false, maxBody: o.maxBody };
  const workerBodyOpts = { inspectBody: o.workerInspectBody === true, maxBody: o.maxBody };
  // local-only mode never fetches: no fetch function is even kept
  const doFetch = local ? null : (o.fetch || ((...a) => fetch(...a)));
  // a non-finite clock reading counts as the last finite one, so NaN can never end a hold
  const clock = o.now || (() => Date.now());
  let lastNow = 0;
  const now = () => { const v = Number(clock()); if (Number.isFinite(v)) lastNow = v; return lastNow; };
  // onError can never break fail-open: a non-function is ignored and a throwing one is swallowed
  const userOnError = typeof o.onError === "function" ? o.onError : null;
  const onError = (e) => { if (userOnError) try { userOnError(e); } catch { /* fail open */ } };
  // the source IP: req.ip (Express with "trust proxy" set), else the socket peer (plain node:http with no proxy). Behind
  // a proxy without "trust proxy", both are the proxy's address: pass ipOf(req) so a block never hits every user.
  // proxyHops = how many proxies YOU run in front of the app: X-Forwarded-For is then read from the right (the entry
  // your outermost proxy appended), never from the left, which any client can write. 0 (default) never reads it.
  const proxyHops = clamp(o.proxyHops, 0, 0, 10);
  const maxSources = clamp(o.maxSources, 50_000, 100, 1_000_000);
  const fromXff = (req) => {
    const h = req.headers?.["x-forwarded-for"];
    const parts = (Array.isArray(h) ? h.join(",") : String(h ?? "")).split(",").map((x) => x.trim()).filter(Boolean);
    const ip = parts[parts.length - proxyHops];
    return ip && IP_RE.test(ip) ? ip : undefined;
  };
  const ipOf = typeof o.ipOf === "function" ? (req) => { try { return o.ipOf(req) || undefined; } catch (e) { onError(e); return undefined; } }
    : proxyHops > 0 ? (req) => fromXff(req) || req.socket?.remoteAddress
    : (req) => req.ip || req.socket?.remoteAddress;
  const safe = (p) => Promise.resolve(p).catch((e) => { onError(e); });

  let consoleMode = null;           // the mode from the last VERIFIED console answer
  let consoleOff = new Set();        // the rules the org switched off in its console (CONSOLE_TOGGLES only), last VERIFIED pull
  const blocked = new Map();         // source key -> until (decoy touchers, the console's pull)
  const blockHeap = new MinHeap();   // { r: until, k }: the block that expires soonest on top
  // block mode, repeat matches: ONE table of exact source keys, at most maxSources entries in all, each in
  // exactly one of two maps. Both are kept in Map insertion order, which is all the ordering they need:
  //   holds:  key -> until. Every hold lasts holdMs and a held source is answered 429 before any rule runs (its hold is
  //           never extended), so insertion order is expiry order: expired holds leave from the front, O(1) each.
  //   counts: key -> { ws, prev, cur, nets }, least recently matched first (a match moves its key to the back).
  // nets: network -> Set of its COUNTING keys, least recently matched first (the per-network caps). A key leaves a
  // Set when it leaves counts, and an empty Set is deleted, so nets never outgrows counts.
  const holds = new Map();
  const counts = new Map();
  const nets = new Map();
  const bucket = { tokens: 0, at: 0 };  // the overflow bucket (invariant 4), filled on first use
  const entries = new Map();         // rule|action|ip -> coalescing entry
  let inFlight = 0, lastPull = -Infinity, pulling = null;

  let keyP = null;
  const key = () => (keyP ??= (async () => {
    const trip = await crypto.subtle.importKey("raw", tripBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    const derived = await crypto.subtle.sign("HMAC", trip, enc.encode(DEFEND_KEY_CONTEXT));
    return crypto.subtle.importKey("raw", derived, { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
  })());

  const mode = () => (!allowBlock ? "observe" : (consoleMode ?? localMode));
  /** room for one new block in a full table (never wipe the table; O(log n), no scan): an expired
   *  block goes first, else the block that expires soonest, but only when it expires before `until`. false = no room. */
  function blockRoom(k, until) {
    if (blocked.has(k) || blocked.size < maxSources) return true;
    const t = now();
    while (blockHeap.size) {
      const top = blockHeap.peek();
      if (blocked.get(top.k) !== top.r) { blockHeap.pop(); continue; }  // stale node
      if (top.r <= t || top.r < until) { blockHeap.pop(); blocked.delete(top.k); return true; }
      return false;
    }
    return false;
  }
  function blockIp(ip, ms) {
    const k = sourceKey(ip);
    if (!k || ms <= 0) return;
    const until = now() + ms;
    if ((blocked.get(k) ?? 0) >= until) return;
    if (!blockRoom(k, until)) { onError(new Error("live guard: block table full of longer blocks; block not added")); return; }
    blocked.set(k, until);
    blockHeap.push({ r: until, k });
    if (blockHeap.size > 4 * blocked.size + 1024) { blockHeap.a = []; for (const [key, u] of blocked) blockHeap.push({ r: u, k: key }); }
  }
  function isBlocked(ip) { const k = sourceKey(ip); if (!k) return false; const u = blocked.get(k); if (u === undefined) return false; if (u <= now()) { blocked.delete(k); return false; } return true; }
  /** drop expired holds from the front (invariant 2: only once their time has come). */
  function purgeHolds(t) {
    for (const [k, until] of holds) { if (until > t) return; holds.delete(k); }
  }
  /** every removal from counts goes through here, so the per-network Sets stay exact. */
  function uncount(k) {
    const w = counts.get(k);
    if (!w) return;
    counts.delete(k);
    for (const p of w.nets) { const set = nets.get(p); if (!set) continue; set.delete(k); if (!set.size) nets.delete(p); }
  }
  /** the overflow bucket: rl.matches tokens, refilled at rl.matches per perSeconds (all overflow sources together get
   *  the allowance of one source). */
  function refill(t) {
    if (!bucket.at) { bucket.tokens = rl.matches; bucket.at = t; }
    if (t > bucket.at) { bucket.tokens = Math.min(rl.matches, bucket.tokens + ((t - bucket.at) * rl.matches) / rl.perMs); bucket.at = t; }
    return bucket.tokens;
  }
  /** block mode: note one match for ip; once ITS sliding-window count reaches rl.matches it is held for holdMs. */
  function noteMatch(ip) {
    const keys = sourceKeys(ip);
    if (!rl || !keys) return;
    const t = now(), k = keys[0];
    purgeHolds(t);
    const h = holds.get(k);
    if (h !== undefined) { if (h > t) return; holds.delete(k); }  // still held: nothing to count (decide answers 429 first)
    let w = counts.get(k);
    if (w) {  // known: move it to the back of the LRU order (the table and its networks)
      counts.delete(k); counts.set(k, w);
      for (const p of w.nets) { const set = nets.get(p); set.delete(k); set.add(k); }
    } else {
      // invariant 3: a network at its cap makes room from its own entries first (narrow, then wide) ...
      for (let i = 1; i <= 2; i++) { const set = nets.get(keys[i]); if (set && set.size >= (i === 1 ? NET_CAP : WIDE_CAP)) uncount(set.values().next().value); }
      // ... then a full table evicts its least-recently-used COUNTING entry; a HELD entry is never evicted
      if (counts.size + holds.size >= maxSources) {
        if (!counts.size) { refill(t); bucket.tokens = Math.max(0, bucket.tokens - 1); return; }  // invariant 4
        uncount(counts.keys().next().value);
      }
      w = { ws: t, prev: 0, cur: 0, nets: [keys[1], keys[2]] };
      counts.set(k, w);
      for (const p of w.nets) { let set = nets.get(p); if (!set) nets.set(p, (set = new Set())); set.add(k); }
    }
    // the sliding window: this window's count plus the last one's, weighted by how much of it is still inside perMs
    const d = t - w.ws;
    if (d >= 2 * rl.perMs) { w.prev = 0; w.cur = 0; w.ws = t; }
    else if (d >= rl.perMs) { w.prev = w.cur; w.cur = 0; w.ws += rl.perMs; }
    w.cur++;
    const inside = Math.min(1, Math.max(0, 1 - (t - w.ws) / rl.perMs));
    if (w.prev * inside + w.cur >= rl.matches) { uncount(k); holds.delete(k); holds.set(k, t + rl.holdMs); }  // HELD now (same slot)
  }
  /** ms this source must wait (0 = not limited): its own hold (never its network's), or, only while every entry is
   *  HELD, the overflow bucket's wait for a source that is not in the table. */
  function limitedFor(ip) {
    if (!rl) return 0;
    const k = sourceKey(ip);
    if (!k) return 0;
    const t = now();
    const h = holds.get(k);
    if (h !== undefined) { if (h > t) return h - t; holds.delete(k); }
    if (counts.has(k)) return 0;
    if (holds.size < maxSources) return 0;
    purgeHolds(t);
    if (holds.size < maxSources) return 0;
    const tokens = refill(t);
    return tokens >= 1 ? 0 : Math.ceil(((1 - tokens) * rl.perMs) / rl.matches);
  }

  /** verify a console answer (signature over the exact body, inside ±5 minutes, our org) and apply it. */
  async function applyAnswer(res) {
    const sig = typeof res.headers?.get === "function" ? res.headers.get(DEFEND_SIGNATURE_HEADER) : null;
    const m = /^t=(\d{1,12}),v1=([0-9a-f]{64})$/.exec(sig || "");
    if (!m) return null;
    const t = Number(m[1]);
    if (Math.abs(now() / 1000 - t) > TOLERANCE_S) return null;
    const text = await res.text();
    if (text.length > 1_000_000) return null;
    const ok = await crypto.subtle.verify("HMAC", await key(), hexToBytes(m[2]), enc.encode(`${t}.${text}`));
    if (!ok) return null;
    let j; try { j = JSON.parse(text); } catch { return null; }
    if (!j || j.orgId !== o.orgId) return null;
    if (j.mode === "observe" || j.mode === "block") consoleMode = j.mode;
    if (Array.isArray(j.disable)) consoleOff = new Set(j.disable.filter((id) => CONSOLE_TOGGLES.includes(id)));
    if (Array.isArray(j.block)) {
      const ms = clamp(j.blockSeconds, 600, 1, 86_400) * 1000;
      for (const ip of j.block.slice(0, 1000)) if (typeof ip === "string") blockIp(ip, ms);
    }
    return j;
  }
  /** one signed POST to the console; resolves to its status (0 = unreachable / timed out). Never throws. */
  async function post(url, obj) {
    if (local) return 0;  // unreachable in local-only mode (queue and maybePull return first); kept as a second wall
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

  const later = (ms) => new Promise((r) => { const h = setTimeout(r, ms); if (typeof h === "object" && h && typeof h.unref === "function") h.unref(); });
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
      if (++e.retries <= 3) { e.pending += n; schedule(e, 1000 * 2 ** e.retries); } else onError(new Error(`live guard: event not accepted (status ${status}); ${n} dropped`));
    } else if (status !== 200) onError(new Error(`live guard: event refused (status ${status})`));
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
  function queue(ruleId, action, info) {
    if (local) return undefined;  // local-only mode: no events
    const k = `${ruleId}|${action}|${info.ip || "-"}`;
    let e = entries.get(k);
    if (!e) {
      if (entries.size >= 5000) { onError(new Error("live guard: too many distinct sources waiting; event dropped")); return undefined; }
      e = { k, ruleId, action, info, pending: 0, retries: 0, timer: null, sentAt: now(), firstAt: now() };
      entries.set(k, e);
      const p = send(e, 1);
      return p.then(() => schedule(e));  // closes the entry (or flushes what came in meanwhile) after coalesceMs
    }
    e.pending++;
    return schedule(e);
  }
  function maybePull() {
    if (local || !pullMs || pulling || now() - lastPull < pullMs) return undefined;
    lastPull = now();
    pulling = post(pullUrl, { v: 1, orgId: o.orgId, kind: "pull" }).finally(() => { pulling = null; });
    return pulling;
  }

  /** decide one request. info = { method, url, headers, ip, asn?, country?, body? }. Never throws.
   *  @returns {Promise<{ respond: null | { status: number, text: string, headers?: object }, tasks: Promise<unknown>[], rule: string | null }>} */
  async function decide(info, bodyOpt = bodyOpts) {
    const tasks = [];
    try {
      const p = maybePull(); if (p) tasks.push(safe(p));
      const blocking = mode() === "block";
      if (blocking && isBlocked(info.ip)) return { respond: { status: 403, text: "Forbidden" }, tasks, rule: null };
      const wait = blocking ? limitedFor(info.ip) : 0;
      if (wait > 0) return { respond: { status: 429, text: "Too Many Requests", headers: { "retry-after": String(Math.ceil(wait / 1000)) } }, tasks, rule: null };
      if (decoys) {
        let hit = null;
        try { hit = await decoys.inspect(info); } catch (e) { onError(e); }
        if (hit) {
          blockIp(info.ip, blockMs);
          if (!local) tasks.push(safe(decoys.report(hit.decoyId, info)));  // local-only mode: nothing is reported
          return { respond: hit.kind === "route" ? { status: 404, text: "Not Found" } : { status: 401, text: "Unauthorized" }, tasks, rule: null };
        }
      }
      const ctx = requestContext(info, bodyOpt);
      const r = matchRules(ctx, consoleOff.size ? rules.filter((x) => !consoleOff.has(x.id)) : rules);
      if (!r) return { respond: null, tasks, rule: null };
      const action = blocking ? "blocked" : "observed";
      const path = (ctx.path.startsWith("/") ? ctx.path : "/").replace(/[^!-~]/g, "").slice(0, 512) || "/";
      const q = queue(r.id, action, { ip: info.ip, asn: info.asn, country: info.country, userAgent: ctx.header("user-agent").slice(0, 512), method: ctx.method, path });
      if (q) tasks.push(safe(q));
      if (!blocking) return { respond: null, tasks, rule: r.id };
      noteMatch(info.ip);
      return { respond: { status: 403, text: "Forbidden" }, tasks, rule: r.id };
    } catch (e) { onError(e); return { respond: null, tasks, rule: null }; }
  }

  /** Express / Connect / node:http middleware: (req, res, next). Mount it after your body parser to inspect parsed bodies. */
  function express() {
    return (req, res, next) => {
      const info = { method: req.method, url: req.originalUrl || req.url, headers: req.headers, ip: ipOf(req), body: req.body };
      decide(info).then((d) => {
        if (!d.respond) { next(); return; }
        res.statusCode = d.respond.status;
        res.setHeader?.("content-type", "text/plain");
        for (const [k, v] of Object.entries(d.respond.headers || {})) res.setHeader?.(k, v);
        res.end(d.respond.text);
      }, (e) => { onError(e); next(); });
    };
  }
  /** Cloudflare Worker: export default { fetch: guard.worker(yourHandler) }. Body inspection is off unless workerInspectBody. */
  function worker(handler) {
    return async (request, env, ctx) => {
      let d;
      try {
        const info = { method: request.method, url: request.url, headers: request.headers, ip: request.headers.get("cf-connecting-ip") || undefined, asn: request.cf?.asn, country: request.cf?.country };
        if (workerBodyOpts.inspectBody && /^application\/json\b/i.test(request.headers.get("content-type") || "") && Number(request.headers.get("content-length") || "0") <= (workerBodyOpts.maxBody || 16_384)) {
          try { info.body = (await request.clone().text()).slice(0, workerBodyOpts.maxBody || 16_384); } catch (e) { onError(e); }
        }
        d = await decide(info, workerBodyOpts);
        if (d.tasks.length && ctx && typeof ctx.waitUntil === "function") ctx.waitUntil(Promise.all(d.tasks));
      } catch (e) { onError(e); d = null; }
      if (!d || !d.respond) return handler(request, env, ctx);
      return new Response(d.respond.text, { status: d.respond.status, headers: { "content-type": "text/plain", ...(d.respond.headers || {}) } });
    };
  }
  /** wait for every report still queued or in flight (tests; a graceful shutdown). */
  async function drain() { for (let i = 0; i < 50 && (entries.size || inFlight || pulling); i++) { await Promise.all([...entries.values()].map((e) => e.timer).concat(pulling ? [pulling] : [])); await later(5); } }
  return { local, decide, express, worker, mode, isBlocked, consoleDisabled: () => [...consoleOff], pull: () => { lastPull = -Infinity; return maybePull() ?? pulling; }, drain,
    sources: () => ({ blocked: blocked.size, held: holds.size, counting: counts.size, networks: nets.size, heapNodes: blockHeap.size, overflowTokens: bucket.tokens }),
    isHeld: (ip) => { const k = sourceKey(ip); const h = k ? holds.get(k) : undefined; return h !== undefined && h > now(); },
    rules: rules.map((r) => r.id) };
}
