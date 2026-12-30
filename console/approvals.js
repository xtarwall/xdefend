// @xtarwall/xdefend-console/approvals: a dangerous action waits for one yes from an owner or admin of your organization.
// Node 20+ (node:crypto). Not loaded by index.js.
//
// You say which actions are dangerous and who is signed in. When one is asked for, this asks your Xtarwall console whether an
// owner or admin approved exactly this request by exactly this person. If not, the request waits there and (in block mode)
// your app answers 403. Once approved, the person repeats the same request and it goes through once.
//
// What leaves your server, signed with the key derived from your trip key: a keyed tag of the user id and of the request, the
// action name, the method, the path without its query, whether there was a query or a body, and the note your own describe()
// returns. Never the user id, the session, the query, the body, a header or the IP.
//
// Off unless enabled: true. Off (and says so once) without a console connection, or when the console says, in a signed
// answer, that the organization is not on XDefeat. An unreachable or unsigned console never switches it off: in block mode
// a dangerous action is then refused (fail closed); in observe mode nothing is ever refused or delayed.
import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { createDriftCap, createStepUpGate, STEPUP_HEADER, STEPUP_VERSION, UNREADABLE_ACTION } from "./stepup.js";
import { DEFEND_KEY_CONTEXT, DEFEND_SIGNATURE_HEADER, requireSecureUrl } from "./console.js";
export { createDriftCap, createMemoryGrantStore, createStepUpGate } from "./stepup.js";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const PLAN_MS = 60_000, REPEAT_MS = 2_000, WATCH_REPEAT_MS = 300_000, MAX_REMEMBERED = 2_000, MAX_ASKS = 64;
const hmac = (key, s) => createHmac("sha256", key).update(s);
const WORDS = {
  approval_required: "This action needs approval. An owner or admin has been asked. Try again once it is approved.",
  refused: "An owner or admin refused this action.",
  approval_used: "This approval was already used. Ask again if you need to repeat the action.",
  too_many_requests: "Too many approval requests. Try again later.",
  no_identity: "Sign in to do this.",
  unreadable_request: "This request cannot be checked for approval.",
  read_limit: "Read limit reached. Try again later.",
};

/** user id first (it survives a new sign-in), else the session id; the same reading as the gate's. */
function identityOf(id) {
  if (typeof id === "string" || typeof id === "number") id = { userId: id };
  const u = id?.userId, s = id?.sessionId;
  if ((typeof u === "string" && u) || (typeof u === "number" && Number.isFinite(u))) return `u:${u}`;
  return typeof s === "string" && s ? `s:${s}` : null;
}
/** a one-line note of at most 200 characters; control, bidi and zero-width characters become spaces. */
function noteOf(v) {
  if (typeof v !== "string") return null;
  let out = "";
  for (const ch of v.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Cs}]/gu, " ").trim()) { if (out.length + ch.length > 200) break; out += ch; }
  return out || null;
}
/** what the gate reads, taken once: the same request is asked about, approved and spent. Only the two body-length headers are
 *  kept, so an approval header a client sends is never looked at. */
function viewOf(req) {
  const h = req.headers, get = (n) => (typeof h?.get === "function" ? h.get(n) : h?.[n]) ?? undefined;
  return { method: req.method, url: req.url, originalUrl: req.originalUrl, baseUrl: req.baseUrl, path: req.path, body: req.body, httpVersionMajor: req.httpVersionMajor,
    stream: req.stream ? { endAfterHeaders: req.stream.endAfterHeaders } : undefined, headers: { "content-length": get("content-length"), "transfer-encoding": get("transfer-encoding") } };
}
function answer(res, status, reason, extra) {
  res.statusCode = status;
  res.setHeader("content-type", "application/json; charset=utf-8");
  res.setHeader("cache-control", "no-store");
  res.end(JSON.stringify({ error: WORDS[reason] ?? "This action could not be checked for approval. Try again.", reason, ...extra }));
}

export function createApprovals(o = {}) {
  const onStatus = typeof o.onStatus === "function" ? o.onStatus : (m) => console.warn(`[xdefend approvals] ${m}`);
  const onError = (e) => { try { o.onError?.(e); } catch { /* a throwing onError changes nothing */ } };
  const said = new Set();
  const say = (m) => { if (!said.has(m)) { said.add(m); try { onStatus(m); } catch (e) { onError(e); } } };
  const off = (why) => {
    say(why);
    const through = () => (_req, _res, next) => next();
    return Object.freeze({ enabled: false, check: async () => ({ held: false, action: null }), middleware: through, hold: through, reads: through, drift: () => {}, tag: () => null });
  };
  if (o.enabled !== true) return off("off: enabled is not true");
  if (![o.consoleUrl, o.orgId, o.tripKey].some(Boolean)) return off("off: no console connection (consoleUrl, orgId and tripKey are not set)");

  const mode = o.mode ?? "observe", block = mode === "block";
  if (mode !== "observe" && mode !== "block") throw new Error('approvals: mode must be "observe" or "block"');
  requireSecureUrl(o.consoleUrl, "approvals", "consoleUrl");
  if (typeof o.orgId !== "string" || !UUID.test(o.orgId)) throw new Error("approvals: orgId must be your organization id (a lowercase UUID)");
  const tripKey = typeof o.tripKey === "string" && /^[A-Za-z0-9_-]+={0,2}$/.test(o.tripKey) ? Buffer.from(o.tripKey, "base64url") : Buffer.alloc(0);
  if (tripKey.length < 32) throw new Error("approvals: tripKey must be base64url and at least 32 bytes");
  if (typeof o.identify !== "function") throw new Error("approvals: identify(req) is required: return the signed-in user, { userId } or { sessionId }");
  const url = `${String(o.consoleUrl).replace(/\/+$/, "")}/api/defend/stepup`;
  const timeoutMs = Math.min(9_000, Math.max(200, Number(o.timeoutMs ?? 3_000) || 3_000));
  const doFetch = o.fetch ?? fetch, now = o.now ?? Date.now;
  const wireKey = hmac(tripKey, DEFEND_KEY_CONTEXT).digest(), secret = hmac(tripKey, "xw-stepup-tags-v1").digest();
  const tagOf = (who) => hmac(secret, `${STEPUP_VERSION}|id|${who}`).digest("hex");

  /** one signed call; resolves only with an answer that is signed, fresh and made for this very call (nonce). */
  async function call(kind, fields) {
    const nonce = randomBytes(16).toString("hex"), body = JSON.stringify({ v: 1, orgId: o.orgId, kind, nonce, ...fields }), t = Math.floor(now() / 1000);
    const res = await doFetch(url, { method: "POST", body, redirect: "error", signal: AbortSignal.timeout(timeoutMs),
      headers: { "content-type": "application/json", [DEFEND_SIGNATURE_HEADER]: `t=${t},v1=${hmac(wireKey, `${t}.${body}`).digest("hex")}` } });
    const text = await res.text(), m = /^t=(\d{1,12}),v1=([0-9a-f]{64})$/.exec(res.headers.get(DEFEND_SIGNATURE_HEADER) ?? "");
    if (!m || Math.abs(now() / 1000 - Number(m[1])) > 300 || !timingSafeEqual(hmac(wireKey, `${m[1]}.${text}`).digest(), Buffer.from(m[2], "hex"))) throw new Error(`approvals: no signed answer from the console (HTTP ${res.status})`);
    const a = JSON.parse(text);
    if (a?.orgId !== o.orgId || a.kind !== kind || a.nonce !== nonce || typeof a.state !== "string") throw new Error("approvals: the console's answer is not for this call");
    if (a.state === "off") say("off: this organization is not on XDefeat, so dangerous actions are not held");
    plan = { state: a.state === "off" ? "off" : "on", at: now() };
    return a;
  }
  // the last SIGNED word on the plan; an unreachable console never changes it
  let plan = { state: "unknown", at: 0 }, planCall = null;
  const planFresh = () => plan.state !== "unknown" && now() - plan.at < PLAN_MS;
  const planOff = () => plan.state === "off" && planFresh();
  async function planNow() {
    if (!planFresh()) await (planCall ??= call("status", {}).catch(onError).finally(() => { planCall = null; }));
    return planOff();
  }

  const ids = new WeakMap(), grants = new Map();
  const store = { async spend(grantId, identityTag, action) {
    const g = grants.get(grantId);
    if (!g) return false;
    const a = await call("spend", { requestId: g.requestId, identityTag, action, scopeTag: g.scopeTag });
    if (a.state !== "spent" && a.state !== "not_spent") throw new Error("approvals: the approval could not be used");
    return a.state === "spent";
  } };
  const gateFor = (rules) => createStepUpGate({ enabled: true, mode, secret, rules, store, storeTimeoutMs: timeoutMs + 500, identify: (v) => ids.get(v), caseSensitive: o.caseSensitive === true, onEvidence: o.onEvidence, onError, now });
  const paths = gateFor(o.dangerous ?? []);
  const cap = createDriftCap({ enabled: !!o.readLimit, secret, base: o.readLimit?.perHour, onEvidence: o.onEvidence, onError, now });

  // the last answer for one person + action + request, for a moment: a client in a retry loop is not a call each time
  const recent = new Map();
  const remember = (k, a, ms) => { if (recent.size >= MAX_REMEMBERED) recent.delete(recent.keys().next().value); recent.delete(k); recent.set(k, { a, until: now() + ms }); };
  const remembered = (k) => { const r = recent.get(k); return r && r.until > now() ? r.a : null; };
  const pending = new Map();
  /** the console's word on one request; the same request asked twice at once is one call. */
  function ask(gate, view, who, action, scope, req) {
    const identityTag = tagOf(who), scopeTag = hmac(secret, `${STEPUP_VERSION}|scope|${scope}`).digest("hex"), k = `${identityTag}|${action}|${scopeTag}`;
    const known = remembered(k) ?? pending.get(k);
    if (known) return known;
    if (pending.size >= MAX_ASKS) return { state: "busy" };
    const d = gate.describeScope(view);
    let note = null;
    try { note = noteOf(o.describe?.(req, action)); } catch (e) { onError(e); }
    const p = (async () => {
      const a = { ...(await call("ask", { identityTag, action, scopeTag, method: d.method, path: d.path.length > 512 ? `${d.path.slice(0, 509)}...` : d.path, note, hasQuery: d.query !== "", hasBody: d.bodyDigest !== "-", observed: !block })), scopeTag };
      if (a.state !== "approved" && a.state !== "off") remember(k, a, block ? REPEAT_MS : WATCH_REPEAT_MS);
      return a;
    })().finally(() => pending.delete(k));
    pending.set(k, p);
    return p;
  }

  async function run(gate, req) {
    const view = viewOf(req), rule = gate.ruleFor(view);
    if (!rule || planOff()) return { held: false, action: null };
    const action = rule.action, who = signedIn(req), free = { held: false, action };
    if (who) ids.set(view, who.startsWith("u:") ? { userId: who.slice(2) } : { sessionId: who.slice(2) });
    const scope = who && action !== UNREADABLE_ACTION ? gate.scopeOf(view) : null;
    if (!block) {
      // never awaited: observe mode adds no delay and refuses nothing
      void (async () => { if (scope ? (await ask(gate, view, who, action, scope, req)).state !== "off" : !(await planNow())) await gate.check(view); })().catch(onError);
      return free;
    }
    const held = (reason, a) => ({ held: true, status: 403, action, reason, requestId: a?.requestId ?? null });
    if (!scope) {
      if (await planNow()) return free;
      const v = await gate.check(view);
      return held(v.reason === "no_identity" ? "no_identity" : "unreadable_request");
    }
    let a;
    try { a = await ask(gate, view, who, action, scope, req); } catch (e) { onError(e); return held("store_error"); }
    if (a.state === "off") return free;
    if (a.state !== "approved") {
      await gate.check(view);  // no approval on it: refused, with its evidence
      return held(a.state === "refused" ? "refused" : a.state === "busy" ? "too_many_requests" : "approval_required", a);
    }
    // approved in the console: mint the one-use token here and let the gate check and spend it like any other
    const t = gate.issue({ identity: who, action, scope }), withToken = { ...view, headers: { ...view.headers, [STEPUP_HEADER]: t.token } };
    ids.set(withToken, ids.get(view));
    grants.set(t.grantId, a);
    try { const v = await gate.check(withToken); return v.ok ? { ...free, requestId: a.requestId } : held(v.reason, a); } finally { grants.delete(t.grantId); }
  }
  function signedIn(req) { try { return identityOf(o.identify(req)); } catch (e) { onError(e); return null; } }
  const mount = (gate) => (req, res, next) => {
    run(gate, req).catch((e) => { onError(e); return block ? { held: true, status: 403, action: null, reason: "store_error", requestId: null } : { held: false }; })
      .then((v) => (v.held ? answer(res, v.status, v.reason, { action: v.action, requestId: v.requestId }) : next()));
  };
  return Object.freeze({
    enabled: true,
    check: (req) => run(paths, req),
    middleware: () => mount(paths),
    // "/" covers every path: the route it is mounted on is the rule
    hold: (action) => mount(gateFor([{ action, path: "/" }])),
    reads: () => (req, res, next) => {
      if (cap.enabled && !planFresh()) void planNow();
      const who = cap.enabled && plan.state === "on" ? signedIn(req) : null;
      if (who && !cap.take(who).ok && block) return answer(res, 429, "read_limit");
      next();
    },
    drift: (who, kind) => { const id = identityOf(who); if (id) cap.drift(id, kind); },
    tag: (who) => { const id = identityOf(who); return id ? tagOf(id).slice(0, 12) : null; },
  });
}
