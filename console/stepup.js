// The approval gate and the shrinking read limit behind ./approvals.js. Pure logic: node:crypto only, no network. Most apps
// want createApprovals() from approvals.js, which connects this gate to your Xtarwall console.
//
//   createStepUpGate   a request that matches one of YOUR dangerous rules must carry an approval made for exactly that
//                      identity, that action and that request (your app's name, the host, the tenant when you name one, method,
//                      raw path, raw query and a digest of the parsed body).
//                      An approval is HMAC-signed, works once and lapses in at most 15 minutes. mode "observe" (the default)
//                      never refuses; "block" does. In block mode it FAILS CLOSED: no valid approval, a store error or a
//                      timeout means refused. An address that cannot be read safely (double slash, backslash, dot segments,
//                      control bytes, bad percent-encoding) is read every way a server might read it: refused when one of
//                      them is dangerous, let through when none is. A request whose address was rewritten before the gate
//                      is checked under both addresses: if either is dangerous it is refused.
//   createDriftCap     a ceiling on reads per identity and window. Each warning sign halves it, down to a floor. It grows
//                      back only after driftMemoryMs (24 hours) with no new sign. It FAILS OPEN on an internal error.
//
// Both are off unless enabled: true. Identities appear in evidence only as keyed tags (HMAC), never as raw ids.
//
// Mount the gate AFTER your body parser. A body it cannot read (multipart or any uploaded file, a raw stream nobody parsed, an
// empty {} left by a parser that skipped the type; a real JSON {} has one) has no digest, so no approval can match it and block mode refuses the request.
import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
export const STEPUP_VERSION = "xsu1";
export const STEPUP_HEADER = "x-xtarwall-step-up";
export const STEPUP_MAX_TTL_S = 900;
export const ACTION_RE = /^[a-z][a-z0-9_.:-]{0,63}$/;
export const APP_RE = /^[a-z0-9][a-z0-9_.-]{0,63}$/;
const HEX32 = /^[0-9a-f]{32}$/;
const hmac = (key, msg) => createHmac("sha256", key).update(msg).digest();
const sha256hex = (s) => createHash("sha256").update(s).digest("hex");
export const UNREADABLE_ACTION = "path.unreadable";
export function createMemoryGrantStore(max = 100_000) {
  const spent = new Map();
  return {
    async spend(grantId, _h, _a, expiresAtMs, nowMs) {
      if (spent.has(grantId)) return false;
      if (spent.size >= max) { for (const [k, exp] of spent) if (exp <= nowMs) spent.delete(k); }
      if (spent.size >= max) throw new Error("step-up: grant store full");
      spent.set(grantId, expiresAtMs);
      return true;
    },
  };
}
function header(h, name) {
  if (!h) return null;
  const g = (h).get;
  const v = typeof g === "function" ? g.call(h, name) : (h)[name] ?? (h)[name.toLowerCase()];
  if (Array.isArray(v)) return null;
  return typeof v === "string" ? v : null;
}
const hasHeader = (h, name) => !!h && ((typeof h.get === "function" ? h.get(name) : h[name] ?? h[name.toLowerCase()]) ?? null) !== null;
/** the customer or workspace a request is for, as the approver will read it: 1 to 100 characters on one line, else null. */
export function tenantName(v) {
  const s = typeof v === "number" && Number.isFinite(v) ? String(v) : v;
  return typeof s === "string" && s.trim() !== "" && s.length <= 100 && !/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Cs}]/u.test(s) ? s : null;
}
const HOST = /^(?:[a-z0-9._-]{1,253}|\[[0-9a-f:.]{2,45}\])(?::\d{1,5})?$/;
const DOT_SEG = /(^|\/)\.\.?(\/|$)/;
const ORIGIN = /^https?:\/\/([^/?#]*)/i;
/** the address your router uses now: the mount path a framework took off (baseUrl) put back in front of url. */
export function rawTargetOf(req) {
  if (typeof req.baseUrl === "string" && req.baseUrl) {
    if (typeof req.url !== "string") return null;
    const o = ORIGIN.exec(req.url)?.[0] ?? "";
    return o + req.baseUrl + req.url.slice(o.length);
  }
  if (typeof req.url === "string" && req.url) return req.url;
  if (typeof req.path === "string" && req.path) return req.path;
  return typeof req.originalUrl === "string" && req.originalUrl ? req.originalUrl : "/";
}
const hostName = (h) => h.trim().toLowerCase().replace(/:(80|443)$/, "");
/** the request's address read every way it can be: { now, asked, host, same }; null = it cannot be read safely. asked is the
 *  address as it arrived (originalUrl). same = false when something rewrote it before the gate, so the two differ. */
function addressOf(req) {
  const raw = rawTargetOf(req), first = typeof req.originalUrl === "string" && req.originalUrl ? req.originalUrl : raw;
  const now = parseTarget(raw), asked = parseTarget(first);
  if (!now || !asked) return null;
  // HTTP/2 can carry both :authority and host, and a full address (http://host/path) names one too: all of them must agree
  const h = req.headers;
  let host = null;
  for (const v of h ? (typeof h.get === "function" ? [h.get("host")] : [h[":authority"], h.host]) : []) {
    if (v === undefined || v === null) continue;
    const name = typeof v === "string" ? hostName(v) : "";
    if (!HOST.test(name) || (host !== null && name !== host)) return null;
    host = name;
  }
  for (const t of [raw, first]) {
    const m = ORIGIN.exec(t);
    if (!m) continue;
    if (host !== null && hostName(m[1]) !== host) return null;
    host = hostName(m[1]);
  }
  return { now, asked, host: host ?? "", same: now.path === asked.path && now.query === asked.query };
}
export function parseTarget(raw) {
  if (typeof raw !== "string" || raw.length > 8192 || /[^\x21-\x7e]/.test(raw) || raw.includes("\\")) return null;
  let t = raw;
  if (!t.startsWith("/")) {
    const abs = /^https?:\/\/[A-Za-z0-9.-]{1,253}(?::\d{1,5})?(?=[/?#]|$)/i.exec(t);
    if (!abs) return null;
    const port = /:(\d+)$/.exec(abs[0]); if (port && Number(port[1]) > 65535) return null;
    t = t.slice(abs[0].length); if (t === "" || t[0] === "?") t = "/" + t;
  }
  if (t.includes("#")) return null;
  const q = t.indexOf("?"); const p = q >= 0 ? t.slice(0, q) : t; const query = q >= 0 ? t.slice(q + 1) : "";
  if (!p.startsWith("/") || p.startsWith("//") || /;|\/\//.test(p) || DOT_SEG.test(p)) return null;
  let d;
  try { d = decodeURIComponent(p); } catch { return null; }
  if (/%|\\|\/\/|;|[\x00-\x1f\x7f]/.test(d) || DOT_SEG.test(d) || !d.startsWith("/")) return null;
  return { path: d.length > 1 && d.endsWith("/") ? d.slice(0, -1) : d, rawPath: p, query };
}
const ANY_ORIGIN = /^[a-z][a-z0-9+.-]*:\/\/[^/\\?#]*/i;
const decodeOnce = (s) => s.replace(/(?:%[0-9a-f]{2})+/gi, (m) => { try { return decodeURIComponent(m); } catch { return m.replace(/%(..)/g, (_, x) => String.fromCharCode(parseInt(x, 16))); } });
function withoutDots(p) {
  const out = [];
  for (const s of p.split("/")) { if (s === "..") out.pop(); else if (s !== ".") out.push(s); }
  return out.join("/");
}
/** every path a server behind this one might read in an address parseTarget cannot: decoded again, without ;parameters, with
 *  slashes merged, dot segments resolved, control characters dropped. Used only to find out whether one of them is dangerous. */
export function readingsOf(raw) {
  const out = new Set(), start = raw.split(/[?#]/)[0];
  let level = new Set([start, start.replace(ANY_ORIGIN, ""), start.replace(/^[/\\]{2,}[^/\\]*/, "")]);
  for (let i = 0; i < 6 && level.size; i++) {
    const next = new Set();
    for (const s of level) {
      const d = decodeOnce(s), slashed = s.replace(/\\/g, "/");
      if (d !== s) next.add(d);
      for (const a of new Set([slashed, slashed.replace(/[\x00-\x20\x7f]/g, ""), slashed.split("\0")[0], slashed.split(/[?#]/)[0]]))
        for (const b of new Set([a, a.replace(/;[^/]*/g, ""), a.split(";")[0]]))
          for (const c of new Set([b, b.replace(/\/{2,}/g, "/")]))
            for (const e of new Set([c, withoutDots(c)])) out.add(e.startsWith("/") ? e : `/${e}`);
    }
    level = next;
  }
  return [...out];
}
const isPlain = (v) => { const pr = Object.getPrototypeOf(v); return pr === Object.prototype || pr === null; };
function canonJson(v, depth = 0) {
  if (depth > 32) throw new Error("step-up: body too deep");
  if (v === null || typeof v === "string" || typeof v === "boolean") return JSON.stringify(v);
  if (typeof v === "number") { if (!Number.isFinite(v)) throw new Error("step-up: body number"); return JSON.stringify(v); }
  if (typeof v !== "object") throw new Error("step-up: body value");
  if (Array.isArray(v)) { if (Object.getPrototypeOf(v) !== Array.prototype) throw new Error("step-up: body array"); return `[${v.map((x) => canonJson(x, depth + 1)).join(",")}]`; }
  if (!isPlain(v)) throw new Error("step-up: body object");
  return `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canonJson((v)[k], depth + 1)}`).join(",")}}`;
}
const JSON_TYPE = /^application\/(?:[\w.!#$&^+-]+\+)?json\s*(?:;|$)/i;
const holdsFiles = (f) => f !== undefined && f !== null && !((Array.isArray(f) || (typeof f === "object" && isPlain(f))) && Object.keys(f).length === 0);
function bodyDigestOf(req) {
  const b = req.body, type = header(req.headers, "content-type");
  // an uploaded file is not in the parsed body, so an approval could not say which file it is for
  if (holdsFiles(req.file) || holdsFiles(req.files) || (type === null ? hasHeader(req.headers, "content-type") : /multipart\//i.test(type))) return null;
  const emptyObj = b !== null && typeof b === "object" && !Array.isArray(b) && !(b instanceof Uint8Array) && isPlain(b) && Object.keys(b).length === 0;
  if (b === undefined || b === null || emptyObj) {
    const len = header(req.headers, "content-length"), te = header(req.headers, "transfer-encoding");
    if (te !== null) return null;
    if (len !== null && len.trim() === "0") return "-";
    // two bytes of JSON that were parsed to {}: a real, empty body. Any other length is a body the parser skipped
    if (len !== null) return emptyObj && len.trim() === "2" && type !== null && JSON_TYPE.test(type.trim()) ? sha256hex("j|{}") : null;
    if (req.httpVersionMajor === 1) return "-";
    if (req.stream?.endAfterHeaders === true) return "-";   // HTTP/2: the request ended with its headers
    return null;
  }
  if (typeof b === "string") return sha256hex(`s|${b}`);
  if (b instanceof Uint8Array) return createHash("sha256").update("b|").update(b).digest("hex");
  if (typeof b === "object") return sha256hex(`j|${canonJson(b)}`);
  return null;
}
export function describeStepUpScope(req, o = {}) {
  const a = addressOf(req);
  if (!a?.same) return null;
  const t = a.now;
  const method = String(req.method || "GET").toUpperCase();
  let bodyDigest;
  try { bodyDigest = bodyDigestOf(req); } catch { return null; }
  if (bodyDigest === null) return null;
  const decodedPath = o.caseSensitive ? t.path : t.path.toLowerCase(), tenant = o.tenant ?? "";
  return { method, path: t.rawPath, decodedPath, query: t.query, bodyDigest, host: a.host, tenant, scope: JSON.stringify([o.app ?? "", a.host, method, t.rawPath, t.query, bodyDigest, tenant]) };
}
function ruleMatches(r, method, path) {
  if (r.methods && !r.methods.includes(method) && !(method === "HEAD" && r.methods.includes("GET"))) return false;
  return path === r.path || path.startsWith(r.path.endsWith("/") ? r.path : r.path + "/");
}
function isDefaultScope(s, app) {
  try { const v = JSON.parse(s); return Array.isArray(v) && v.length === 7 && v.every((x) => typeof x === "string") && v[0] === app && /^[A-Z]{1,20}$/.test(v[2]) && v[3].startsWith("/") && /^(-|[0-9a-f]{64})$/.test(v[5]); } catch { return false; }
}
export function createStepUpGate(o = {}) {
  if (o.enabled !== true) {
    return Object.freeze({ enabled: false, ruleFor: () => null, issue: () => { throw new Error("step-up gate is off"); }, check: async () => ({ ok: true, action: null }), scopeOf: () => null, describeScope: () => null, movedTo: () => false });
  }
  if (o.tenant !== undefined && typeof o.tenant !== "function") throw new Error("step-up: tenant must be a function (req) => the customer or workspace the request is for");
  if (!Buffer.isBuffer(o.secret) || o.secret.length < 32) throw new Error("step-up: secret must be >= 32 bytes");
  if (typeof o.app !== "string" || !APP_RE.test(o.app)) throw new Error('step-up: app is required: a name for this app and environment, such as "shop-production" (lowercase letters, digits and _ . -)');
  const secret = o.secret;
  const cs = o.caseSensitive === true, fold = (p) => (cs ? p : p.toLowerCase());
  const rules = (o.rules ?? []).map((r) => {
    if (!r || typeof r.action !== "string" || !ACTION_RE.test(r.action) || r.action === UNREADABLE_ACTION) throw new Error("step-up: rule action must match " + ACTION_RE + " (and is not " + UNREADABLE_ACTION + ")");
    const plain = r.path?.length > 1 ? r.path.replace(/\/$/, "") : r.path;
    if (typeof r.path !== "string" || !r.path.startsWith("/") || r.path.includes("?") || parseTarget(r.path)?.path !== plain) throw new Error("step-up: rule path must be a plain absolute path");
    return Object.freeze({ action: r.action, path: fold(plain), methods: r.methods?.map((m) => String(m).toUpperCase()) });
  });
  if ((o.mode === "block" || typeof o.mode === "function") && !o.store) throw new Error("step-up: block mode needs an explicit grant store (createMemoryGrantStore() only for one process)");
  const ttlMs = Math.min(STEPUP_MAX_TTL_S, Math.max(30, Math.floor(Number(o.ttlSeconds ?? 300)) || 300)) * 1000;
  const store = o.store ?? createMemoryGrantStore();
  const storeTimeoutMs = Math.min(10_000, Math.max(50, Number(o.storeTimeoutMs ?? 750) || 750));
  const now = o.now ?? Date.now, onError = o.onError ?? (() => {}), onEvidence = o.onEvidence ?? (() => {});
  const block = () => { const m = typeof o.mode === "function" ? o.mode() : o.mode; return m === "block"; };
  const key = hmac(secret, `${STEPUP_VERSION}|key`);
  const tagOf = (identity) => hmac(secret, `${STEPUP_VERSION}|id|${identity}`).toString("hex");
  const scopeHash = (scope) => sha256hex(`${STEPUP_VERSION}|scope|${scope}`);
  const macOf = (gid, exp, tag, action, sh) => hmac(key, `${STEPUP_VERSION}|${gid}|${exp}|${tag}|${action}|${sh}`).toString("base64url");
  const tenantOf = (req) => { try { return tenantName(o.tenant(req)); } catch (e) { onError(e); return null; } };
  const describeScope = (req) => {
    const tenant = o.tenant ? tenantOf(req) : "";
    return tenant === null ? null : describeStepUpScope(req, { app: o.app, tenant, caseSensitive: cs });
  };
  const scopeOf = (req) => {
    if (!o.scopeOf) return describeScope(req)?.scope ?? null;
    try { const v = o.scopeOf(req); return typeof v === "string" && v ? v : null; } catch (e) { onError(e); return null; }
  };
  const UNREADABLE = Object.freeze({ action: UNREADABLE_ACTION, path: "/" });
  const identityOf = (req) => {
    let id;
    try { id = o.identify?.(req); } catch (e) { onError(e); return null; }
    const u = id?.userId, s = id?.sessionId;
    if (typeof u === "string" && u) return `u:${u}`; if (typeof u === "number" && Number.isFinite(u)) return `u:${u}`;
    if (typeof s === "string" && s) return `s:${s}`;
    return null;
  };
  function ruleFor(req) {
    if (!rules.length) return null;
    const raw = rawTargetOf(req), first = typeof req.originalUrl === "string" && req.originalUrl ? req.originalUrl : raw, method = String(req.method || "GET").toUpperCase();
    if (raw === null) return UNREADABLE;   // not a request a server would hand over
    const hit = reaches(raw, method) ?? (first === raw ? null : reaches(first, method));
    // dangerous, but it cannot be read safely, or it was rewritten before the gate and which address was approved cannot be told
    return hit && !addressOf(req)?.same ? UNREADABLE : hit;
  }
  /** the rule an address falls under, read every way it can be; null = nothing marks it as dangerous. */
  function reaches(raw, method) {
    const t = parseTarget(raw), paths = (t ? [t.path] : readingsOf(raw)).map(fold);
    return rules.find((r) => paths.some((p) => ruleMatches(r, method, p))) ?? null;
  }
  /** after the gate let `req` through: does this new address or method need an approval of its own? */
  function movedTo(req, to) {
    const o = ORIGIN.exec(to.url)?.[0] ?? "", raw = o + (to.baseUrl ?? "") + to.url.slice(o.length), method = String(to.method || "GET").toUpperCase();
    if (!rules.length || !reaches(raw, method)) return false;
    const a = addressOf(req), t = parseTarget(raw);
    return !(a?.same && t && method === String(req.method || "GET").toUpperCase() && t.path === a.now.path && t.query === a.now.query);
  }
  function issue(a) {
    if (typeof a.identity !== "string" || !a.identity) throw new Error("step-up: identity required");
    if (!ACTION_RE.test(a.action) || !rules.some((r) => r.action === a.action)) throw new Error("step-up: unknown action");
    if (typeof a.scope !== "string" || !a.scope) throw new Error("step-up: scope required");
    if (!o.scopeOf && !isDefaultScope(a.scope, o.app)) throw new Error("step-up: scope must be the JSON array scope from the refusal (verdict.scope) or gate.scopeOf");
    const gid = randomBytes(16).toString("hex");
    const exp = (a.nowMs ?? now()) + ttlMs;
    const token = `${STEPUP_VERSION}.${gid}.${exp.toString(36)}.${macOf(gid, exp, tagOf(a.identity), a.action, scopeHash(a.scope))}`;
    return { token, grantId: gid, expiresAtMs: exp };
  }
  const ev = (action, payload) => { try { onEvidence({ action, payload: { v: 1, ...payload } }); } catch (e) { onError(e); } };
  async function check(req) {
    const rule = ruleFor(req);
    if (!rule) return { ok: true, action: null };
    const t = now();
    const verdict = (reason, tag) => {
      if (!block()) { ev("defend.stepup.would_refuse", { action: rule.action, reason, identityTag: tag, at: new Date(t).toISOString() }); return { ok: true, action: rule.action, observed: reason }; }
      ev("defend.stepup.refused", { action: rule.action, reason, identityTag: tag, at: new Date(t).toISOString() });
      const scope = rule === UNREADABLE || reason === "no_identity" ? null : scopeOf(req);
      return { ok: false, status: 403, action: rule.action, reason, scope };
    };
    if (rule === UNREADABLE) return verdict("approval_invalid", null);
    const identity = identityOf(req);
    if (!identity) return verdict("no_identity", null);
    const tag = tagOf(identity);
    if (o.tenant && tenantOf(req) === null) return verdict("no_tenant", tag);
    const tok = header(req.headers, STEPUP_HEADER);
    if (!tok) return verdict("approval_required", tag);
    const parts = tok.split(".");
    if (parts.length !== 4 || parts[0] !== STEPUP_VERSION || !HEX32.test(parts[1]) || !/^[0-9a-z]{1,12}$/.test(parts[2])) return verdict("approval_invalid", tag);
    const exp = parseInt(parts[2], 36);
    const scope = scopeOf(req);
    if (scope === null) return verdict("approval_invalid", tag);
    const want = Buffer.from(macOf(parts[1], exp, tag, rule.action, scopeHash(scope)));
    const got = Buffer.from(parts[3]);
    if (got.length !== want.length || !timingSafeEqual(got, want)) return verdict("approval_invalid", tag);
    if (exp <= t || exp > t + ttlMs + 60_000) return verdict("approval_expired", tag);
    let first;
    try {
      first = await Promise.race([
        store.spend(parts[1], tag, rule.action, exp, t),
        new Promise((_, rej) => setTimeout(() => rej(new Error("step-up: store timeout")), storeTimeoutMs).unref?.()),
      ]);
    } catch (e) { onError(e); return verdict("store_error", tag); }
    if (!first) return verdict("approval_used", tag);
    ev("defend.stepup.approved_use", { action: rule.action, identityTag: tag, grantId: parts[1], at: new Date(t).toISOString() });
    return { ok: true, action: rule.action };
  }
  return Object.freeze({ enabled: true, ruleFor, issue, check, scopeOf, describeScope, movedTo });
}
export const DRIFT_KINDS = ["owner_scope_miss", "bait_brush", "canary", "route", "record"];
export function createDriftCap(o = {}) {
  if (o.enabled !== true) return Object.freeze({ enabled: false, drift: () => Infinity, take: () => ({ ok: true, ceiling: Infinity, remaining: Infinity }), ceilingOf: () => Infinity });
  if (!Buffer.isBuffer(o.secret) || o.secret.length < 32) throw new Error("drift cap: secret must be >= 32 bytes");
  const secret = o.secret;
  const base = Math.max(1, Math.floor(Number(o.base ?? 300)) || 300);
  const windowMs = Math.max(1000, Math.floor(Number(o.windowMs ?? 3_600_000)) || 3_600_000);
  const shrink = Number.isFinite(o.shrink) && (o.shrink) > 0 && (o.shrink) < 1 ? (o.shrink) : 0.5;
  const floor = Math.max(0, Math.min(base, Math.floor(Number(o.floor ?? 5))));
  const memMs = Math.max(windowMs, Math.floor(Number(o.driftMemoryMs ?? 86_400_000)) || 86_400_000);
  const max = Math.max(16, Math.floor(Number(o.maxIdentities ?? 50_000)) || 50_000);
  const now = o.now ?? Date.now, onError = o.onError ?? (() => {});
  const ev = (action, payload) => { try { o.onEvidence?.({ action, payload: { v: 1, ...payload } }); } catch (e) { onError(e); } };
  const tagOf = (identity) => hmac(secret, `xw-cap-v1|id|${identity}`).toString("hex");
  const table = new Map();
  const ceil = (e, t) => {
    if (!e || e.drifts === 0 || t - e.lastDrift >= memMs) return base;
    return Math.max(floor, Math.floor(base * Math.pow(shrink, Math.min(e.drifts, 64))));
  };
  function entry(tag, t) {
    let e = table.get(tag);
    if (e) { if (e.drifts && t - e.lastDrift >= memMs) e.drifts = 0; return e; }
    if (table.size >= max) {
      let victim = null, oldest = Infinity, soonest = null, soonestAt = Infinity;
      for (const [k, x] of table) {
        const drifted = x.drifts > 0 && t - x.lastDrift < memMs;
        if (!drifted && x.seen < oldest) { oldest = x.seen; victim = k; }
        if (drifted && x.lastDrift < soonestAt) { soonestAt = x.lastDrift; soonest = k; }
      }
      if (victim === null) { victim = soonest; ev("defend.cap.table_full", { size: table.size }); }
      if (victim !== null) table.delete(victim);
    }
    e = { winAt: t, used: 0, drifts: 0, lastDrift: 0, seen: t };
    table.set(tag, e);
    return e;
  }
  function drift(identity, kind) {
    try {
      if (typeof identity !== "string" || !identity || !DRIFT_KINDS.includes(kind)) return base;
      const t = now(), tag = tagOf(identity), e = entry(tag, t);
      const before = ceil(e, t);
      e.drifts++; e.lastDrift = t; e.seen = t;
      const after = ceil(e, t);
      ev("defend.cap.shrunk", { identityTag: tag, kind, from: before, to: after, drifts: e.drifts, at: new Date(t).toISOString() });
      return after;
    } catch (err) { onError(err); return base; }
  }
  function take(identity, n = 1) {
    try {
      if (typeof identity !== "string" || !identity) return { ok: true, ceiling: base, remaining: base };
      const k = Math.max(1, Math.floor(n) || 1);
      const t = now(), tag = tagOf(identity), e = entry(tag, t);
      e.seen = t;
      if (t - e.winAt >= windowMs) { e.winAt = t; e.used = 0; }
      const c = ceil(e, t);
      if (e.used + k > c) { ev("defend.cap.reached", { identityTag: tag, ceiling: c, used: e.used, at: new Date(t).toISOString() }); return { ok: false, ceiling: c, remaining: Math.max(0, c - e.used) }; }
      e.used += k;
      return { ok: true, ceiling: c, remaining: c - e.used };
    } catch (err) { onError(err); return { ok: true, ceiling: base, remaining: base }; }
  }
  return Object.freeze({ enabled: true, drift, take, ceilingOf: (identity) => { const t = now(); return ceil(table.get(tagOf(identity)), t); } });
}
