// @xtarwall/xdefend-console/approvals: a dangerous action waits for one yes from an owner or admin of your organization.
// Node 20+ (node:crypto). Not loaded by index.js.
//
// You wrap the handler that does it: approvals.hold("customers.export", exportCustomers). The check runs right before your own
// code, whichever address, alias or rewrite led there. It asks your Xtarwall console whether an owner or admin approved exactly
// this request by exactly this person. If not, the request waits there and (in block mode) your app answers 403 and the handler
// does not run. Once approved, the person repeats the same request and it goes through once.
//
// Nothing here changes, wraps or freezes the request. A request that reaches no hold is never refused, delayed or answered.
//
// What leaves your server, signed with the key derived from your trip key: a keyed tag of the user id and of the request, the
// app name you set, the action name, the method, the host, the path without its query (both paths when your app rewrote it),
// whether there was a query or a body, the tenant your own tenant() returns and the note your own describe() returns. Never the
// user id, the session, the query, the body, a header or the IP.
//
// Off unless enabled: true. Off (and says so once) without a console connection, or when the console says, in a signed
// answer, that the organization is not on XDefeat: every handler then runs as if this were not there. An unreachable or
// unsigned console never changes the last signed word: in block mode a held action is then refused (fail closed); in observe
// mode nothing is ever refused or delayed.
import { createHmac } from "node:crypto";
import { APP_RE, askedTargetOf, createDriftCap, createStepUpGate, rawTargetOf, shownPath, STEPUP_HEADER, STEPUP_VERSION, tenantName, validAction } from "./stepup.js";
import { DEFEND_KEY_CONTEXT, requireSecureUrl, safely } from "./console.js";
import { createSignedCall, readConnection } from "./signed-call.js";
export { createDriftCap, createMemoryGrantStore, createStepUpGate } from "./stepup.js";

const PLAN_MS = 60_000, REPEAT_MS = 2_000, WATCH_REPEAT_MS = 300_000, MAX_REMEMBERED = 2_000, MAX_ASKS = 64, MAX_ASKS_EACH = 8;
const hmac = (key, s) => createHmac("sha256", key).update(s);
const WORDS = {
  approval_required: "This action needs approval. An owner or admin has been asked. Try again once it is approved.",
  refused: "An owner or admin refused this action.",
  approval_used: "This approval was already used. Ask again if you need to repeat the action.",
  too_many_requests: "Too many approval requests. Try again later.",
  no_identity: "Sign in to do this.",
  no_tenant: "This request does not say which customer it is for, so it cannot be approved.",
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
/** what the gate reads, taken once: the same request is asked about, approved and spent. Only the host and the headers that say
 *  whether there is a body are kept, so an approval header a client sends is never looked at. */
function viewOf(req) {
  const h = req.headers, get = (n) => (typeof h?.get === "function" ? h.get(n) : h?.[n]) ?? undefined;
  return { method: req.method, url: req.url, originalUrl: req.originalUrl, baseUrl: req.baseUrl, path: req.path, body: req.body, file: req.file, files: req.files, httpVersionMajor: req.httpVersionMajor,
    stream: req.stream ? { endAfterHeaders: req.stream.endAfterHeaders } : undefined, headers: { host: get("host"), ":authority": typeof h?.get === "function" ? undefined : h?.[":authority"], "content-type": get("content-type"), "content-length": get("content-length"), "transfer-encoding": get("transfer-encoding") } };
}
/** the request that opened a websocket, with no message in it: it stays the same for as long as the connection lives. */
function opensSocket(req) {
  const h = req.headers, up = typeof h?.get === "function" ? h.get("upgrade") : h?.upgrade, b = req.body;
  return /websocket/i.test(String(up ?? "")) && (b === undefined || b === null || (typeof b === "object" && Object.keys(b).length === 0));
}
/** the one answer a held request gets. Somebody else may have answered already (a timeout): then nothing is written twice. */
function answer(res, status, reason, extra) {
  if (res.headersSent) { if (!res.writableEnded) res.end(); return; }
  res.statusCode = status;
  res.setHeader("content-type", "application/json; charset=utf-8");
  res.setHeader("cache-control", "no-store");
  res.end(JSON.stringify({ error: WORDS[reason] ?? "This action could not be checked for approval. Try again.", reason, ...extra }));
}
/** your list of dangerous addresses, only to notice one that no hold covers: (address, method) => action or null. */
function readAddressRules(list, caseSensitive) {
  const plain = (a) => { let p = shownPath(a) ?? ""; try { p = decodeURIComponent(p); } catch { /* read as written */ } p = p.replace(/\/{2,}/g, "/").replace(/(.)\/$/, "$1"); return caseSensitive ? p : p.toLowerCase(); };
  const rules = list.map((r) => {
    validAction(r?.action);
    if (typeof r.path !== "string" || !/^\/[^?#]*$/.test(r.path)) throw new Error('approvals: the path of a dangerous address must be a plain one, such as "/api/export"');
    const path = plain(r.path);
    return { action: r.action, path, below: path.endsWith("/") ? path : `${path}/`, methods: r.methods?.map((m) => String(m).toUpperCase()) };
  });
  const match = (address, method) => {
    const p = plain(address), m = method === "HEAD" ? "GET" : method;
    return rules.find((r) => (!r.methods || r.methods.includes(method) || r.methods.includes(m)) && (p === r.path || p.startsWith(r.below)))?.action ?? null;
  };
  return { actions: [...new Set(rules.map((r) => r.action))], match };
}

export function createApprovals(o = {}) {
  const onStatus = typeof o.onStatus === "function" ? o.onStatus : (m) => console.warn(`[xdefend approvals] ${m}`);
  const onError = (e) => { safely(() => o.onError?.(e)); };   // a failing onError changes nothing
  const said = new Set();
  const say = (m) => { if (!said.has(m)) { said.add(m); safely(() => onStatus(m), onError); } };
  const off = (why) => {
    say(why);
    const through = () => (_req, _res, next) => next();
    return Object.freeze({ enabled: false, check: async () => ({ held: false, action: null }), middleware: through, hold: (_action, handler) => handler ?? through(), reads: through, drift: () => {}, tag: () => null });
  };
  if (o.enabled !== true) return off("off: enabled is not true");
  if (![o.consoleUrl, o.orgId, o.tripKey].some(Boolean)) return off("off: no console connection (consoleUrl, orgId and tripKey are not set)");

  const mode = o.mode ?? "observe", block = mode === "block";
  if (mode !== "observe" && mode !== "block") throw new Error('approvals: mode must be "observe" or "block"');
  requireSecureUrl(o.consoleUrl, "approvals", "consoleUrl");
  const { tripKey, base, timeoutMs, doFetch, now } = readConnection(o, "approvals");
  if (typeof o.identify !== "function") throw new Error("approvals: identify(req) is required: return the signed-in user, { userId } or { sessionId }");
  if (typeof o.app !== "string" || !APP_RE.test(o.app)) throw new Error('approvals: app is required: a name for this app and environment, such as "shop-production" (lowercase letters, digits and _ . -). The approver sees it');
  if (o.tenant !== undefined && typeof o.tenant !== "function") throw new Error("approvals: tenant must be a function (req) => the customer or workspace the request is for");
  const wireKey = hmac(tripKey, DEFEND_KEY_CONTEXT).digest(), secret = hmac(tripKey, "xw-stepup-tags-v1").digest();
  const tagOf = (who) => hmac(secret, `${STEPUP_VERSION}|id|${who}`).digest("hex");

  const signedCall = createSignedCall({ url: `${base}/api/defend/stepup`, orgId: o.orgId, wireKey, timeoutMs, doFetch, now, name: "approvals" });
  async function call(kind, fields) {
    const n = ++asked, a = await signedCall(kind, fields), off = a.state === "off";
    if (n < plan.asked) return a;   // a later call was answered first: its word stands
    plan = { state: off ? "off" : "on", at: now(), asked: n };
    if (off) say("off: this organization is not on XDefeat, so dangerous actions are not held");
    else if (lost) say("the console answers again: held actions are checked as usual");
    lost = false;
    return a;
  }
  // the last SIGNED word on the plan; an unreachable console never changes it
  let plan = { state: "unknown", at: 0, asked: 0 }, planCall = null, asked = 0, lost = false;
  const planFresh = () => plan.state !== "unknown" && now() - plan.at < PLAN_MS;
  const planNow = () => (planCall ??= call("status", {}).catch((e) => {
    if (block && plan.state === "unknown") { lost = true; say("block mode: the console cannot be reached, so held actions are refused until it answers, also if you are not on XDefeat"); }
    onError(e);
  }).finally(() => { planCall = null; }));
  /** about once a minute, also without traffic, so a plan you have just bought is in force before the next dangerous request. */
  const again = () => { setTimeout(() => { again(); void planNow(); }, PLAN_MS * (0.8 + 0.4 * Math.random())).unref?.(); };
  again();
  /** the last signed word is "not on XDefeat": stand aside at once and look again behind the request, at most once a minute. */
  function planOff() {
    if (plan.state !== "off") return false;
    if (!planFresh()) void planNow();
    return true;
  }

  const ids = new WeakMap(), grants = new Map();
  const store = { async spend(grantId, identityTag, action) {
    const g = grants.get(grantId);
    if (!g) return false;
    const a = await call("spend", { requestId: g.requestId, identityTag, action, scopeTag: g.scopeTag });
    if (a.state !== "spent" && a.state !== "not_spent") throw new Error("approvals: the approval could not be used");
    return a.state === "spent";
  } };
  const gate = createStepUpGate({ enabled: true, app: o.app, mode, secret, store, storeTimeoutMs: timeoutMs + 500, identify: (v) => ids.get(v), tenant: o.tenant && ((v) => v.tenant), onEvidence: o.onEvidence, onError, now });
  const listed = readAddressRules(o.dangerous ?? [], o.caseSensitive === true);
  const cap = createDriftCap({ enabled: !!o.readLimit, secret, base: o.readLimit?.perHour, onEvidence: o.onEvidence, onError, now });

  // the last answer for one person + action + request, for a moment: a client in a retry loop is not a call each time
  const recent = new Map();
  const remember = (k, a, ms) => { if (recent.size >= MAX_REMEMBERED) recent.delete(recent.keys().next().value); recent.delete(k); recent.set(k, { a, until: now() + ms }); };
  const remembered = (k) => { const r = recent.get(k); return r && r.until > now() ? r.a : null; };
  const pending = new Map(), asking = new Map();   // asking: how many of the pending ones are one person's
  /** the console's word on one request; the same request asked twice at once is one call. observed: it is only listed there.
   *  noHold: a listed address that no hold covers. unread: its body could not be read, view is the request without it. */
  function ask(view, who, action, scope, req, observed, noHold = false, unread = false) {
    const identityTag = tagOf(who), scopeTag = hmac(secret, `${STEPUP_VERSION}|scope|${scope}`).digest("hex"), kind = noHold ? "nohold" : observed ? "watched" : "held", k = `${kind}|${identityTag}|${action}|${scopeTag}`, person = `${kind}|${identityTag}`;
    const known = remembered(k) ?? pending.get(k);
    if (known) return known;
    const mine = asking.get(person) ?? 0;
    // what is only listed never takes the last places of what is held
    if (pending.size >= (observed ? MAX_ASKS / 2 : MAX_ASKS) || mine >= MAX_ASKS_EACH) return { state: "busy" };
    const d = gate.describeScope(view), cut = (p, n) => (p.length > n ? `${p.slice(0, n - 3)}...` : p);
    let note = direct("describe", () => o.describe?.(req, action));
    note = noteOf([unread && `Its body could not be read (an upload, or no parser before the hold).${noHold ? "" : " Block mode refuses it."}`, d.askedPath && `Asked for as ${cut(d.askedPath, 90)}.`, typeof note === "string" ? note : ""].filter(Boolean).join(" "));
    asking.set(person, mine + 1);
    const p = (async () => {
      const a = { ...(await call("ask", { app: o.app, host: d.host || null, tenant: d.tenant || null, identityTag, action, scopeTag, method: d.method, path: cut(d.path, 512), note, hasQuery: d.hasQuery, hasBody: unread || d.bodyDigest !== "-", observed, noHold })), scopeTag };
      if (a.state !== "approved" && a.state !== "off") remember(k, a, observed ? WATCH_REPEAT_MS : REPEAT_MS);
      return a;
    })().finally(() => { pending.delete(k); const n = asking.get(person) - 1; if (n > 0) asking.set(person, n); else asking.delete(person); });
    pending.set(k, p);
    return p;
  }

  /** who, for which customer and exactly what: read once, before anything waits. */
  function read(req) {
    const view = viewOf(req), who = signedIn(req);
    if (who) ids.set(view, who.startsWith("u:") ? { userId: who.slice(2) } : { sessionId: who.slice(2) });
    if (o.tenant) view.tenant = tenantFor(req);
    return { view, who, scope: who ? gate.scopeOf(view) : null };
  }
  /** a request that cannot be read, without its body. null = the body is not the reason, or nobody is signed in. */
  function withoutBody(view, who) {
    if (!who) return null;
    const bare = { ...view, body: undefined, file: undefined, files: undefined, headers: { host: view.headers.host, ":authority": view.headers[":authority"], "content-length": "0" } };
    ids.set(bare, ids.get(view));
    const scope = gate.scopeOf(bare);
    return scope && { view: bare, scope: `unreadable|${scope}` };
  }
  const sayUnread = (action) => say(`"${action}" got a body that cannot be read (an upload, or no parser before the hold): block mode refuses it`);
  /** never awaited and never throws: the console lists what happened, nothing is refused or delayed. */
  function watch(req, action, noHold = false) {
    try {
      const { view, who, scope } = read(req);
      void (async () => {
        const bare = scope ? null : withoutBody(view, who);
        if (scope && (await ask(view, who, action, scope, req, true, noHold)).state === "off") return;
        if (bare && (await ask(bare.view, who, action, bare.scope, req, true, noHold, true)).state === "off") return;
        if (noHold) return;
        if (bare) sayUnread(action);
        await gate.check(view, action);
      })().catch(onError);
    } catch (e) { onError(e); }
  }
  // two holds of the same action on one route are one approval: what this very HTTP request already passed. Never for check(),
  // whose object can live as long as a connection: there one approval is one call
  const reached = new WeakSet(), passed = new WeakMap();
  /** block mode: is this action approved for this request? */
  async function decide(req, action, byHold) {
    const { view, who, scope } = read(req), free = { held: false, action };
    const held = (reason, a) => ({ held: true, status: 403, action, reason, requestId: a?.requestId ?? null });
    // without the plan nothing here may count or refuse, so it is known before anything else
    if (plan.state === "unknown" || (!scope && !planFresh())) await planNow();
    if (plan.state === "off") return free;
    if (plan.state === "unknown") throw new Error("approvals: the console has not answered yet, so the action is refused");
    if (!byHold && opensSocket(req)) return held("unreadable_request");
    if (!scope) {
      if (withoutBody(view, who)) sayUnread(action);
      return held((await gate.check(view, action)).reason);
    }
    const done = (byHold && passed.get(req)) || new Set(), key = `${action}|${who}|${scope}`;
    if (done.has(key)) return free;
    const a = await ask(view, who, action, scope, req, false);
    if (a.state === "off") return free;
    if (a.state !== "approved") {
      await gate.check(view, action);  // no approval on it: refused, with its evidence
      return held(a.state === "refused" ? "refused" : a.state === "busy" ? "too_many_requests" : "approval_required", a);
    }
    // approved in the console: mint the one-use token here and let the gate check and spend it like any other
    const t = gate.issue({ identity: who, action, scope }), withToken = { ...view, headers: { ...view.headers, [STEPUP_HEADER]: t.token } };
    ids.set(withToken, ids.get(view));
    grants.set(t.grantId, a);
    try {
      const v = await gate.check(withToken, action);
      if (!v.ok) return held(v.reason, a);
      if (byHold) passed.set(req, done.add(key));
      return { ...free, requestId: a.requestId };
    } finally { grants.delete(t.grantId); }
  }
  /** decide, with an answer in any case: an error or no answer in time is a refusal, except when the last signed word is off. */
  async function decideInTime(req, action, byHold) {
    let timer;
    const late = new Promise((_, no) => { timer = setTimeout(no, 3 * timeoutMs + 500, new Error("approvals: the console did not answer in time")); });
    try { return await Promise.race([decide(req, action, byHold), late]); }
    catch (e) { onError(e); return plan.state === "off" ? { held: false, action } : { held: true, status: 403, action, reason: "store_error", requestId: null }; }
    finally { clearTimeout(timer); }
  }
  /** true = the action goes on now: nothing to wait for. */
  function goesOn(req, action) {
    reached.add(req);
    if (planOff()) return true;
    if (!block) watch(req, action);
    return !block;
  }
  /** what one of your functions returns, now. A promise is no answer: said once, and its failure can never end the app. */
  function direct(name, f) {
    const v = safely(f, onError);
    if (typeof v?.then !== "function") return v;
    say(`${name} returned a promise: it must return its value directly`);
    return null;
  }
  const signedIn = (req) => identityOf(direct("identify", () => o.identify(req)));
  /** null = the request does not name one; in block mode a dangerous action is then refused. */
  const tenantFor = (req) => tenantName(direct("tenant", () => o.tenant(req)));
  const holds = new Set();
  const named = (action) => { holds.add(validAction(action)); return action; };
  function hold(action, handler) {
    named(action);
    if (handler !== undefined && typeof handler !== "function") throw new Error("approvals: hold(action, handler): handler must be a function");
    return (req, res, next) => {
      const go = () => (handler ? handler(req, res, next) : next());
      if (goesOn(req, action)) return go();
      return decideInTime(req, action, true).then((v) => {
        if (v.held) return safely(() => answer(res, v.status, v.reason, { action: v.action, requestId: v.requestId }), onError);
        // your handler's own error goes where your framework takes errors, as it would without the wait
        return handler && typeof next === "function" ? Promise.resolve().then(go).catch((e) => next(e ?? new Error("the held handler failed"))) : go();
      });
    };
  }

  /** a listed address was answered and no hold ran: say so and list it. It has been answered already, so nothing is refused. */
  function unheld(req, res, arrived) {
    try {
      const s = res.statusCode;
      if (reached.has(req) || !res.headersSent || s === 304 || s >= 400 || planOff()) return;
      if (s >= 300 && !signedIn(req)) return;   // a form app answers a done action with a redirect; signed out, it leads to the sign-in page
      const action = arrived ?? listed.match(rawTargetOf(req) ?? "", req.method);   // a rewrite after this middleware
      if (!action) return;
      say(`"${action}" was reached without a hold, so nothing can stop it. Wrap its handler: approvals.hold("${action}", handler)`);
      watch(req, action, true);
    } catch (e) { onError(e); }
  }
  // said once, when the routes are there: at the first request, or a second after the start
  let started = !block || !listed.actions.length;
  function start() {
    if (started) return;
    started = true;
    const missing = listed.actions.filter((a) => !holds.has(a));
    if (missing.length) say(`${holds.size ? "" : "mode is block but nothing is blocked. "}Addresses in dangerous are only watched. No approvals.hold() for: ${missing.join(", ")}`);
  }
  if (!started) setTimeout(start, 1_000).unref?.();
  if (block) void planNow();   // so an organization without the plan does not wait at its first held action

  return Object.freeze({
    enabled: true,
    hold,
    check: async (req, action) => {
      const v = goesOn(req, named(action)) ? { held: false, action } : await decideInTime(req, action, false);
      if (plan.state === "on" && opensSocket(req)) say(`check("${action}") got the request that opened a websocket. It does not say what a message asks for, so block mode refuses it. Pass an object for each message: { method, url, headers, body: the message }`);
      return v;
    },
    middleware: () => (req, res, next) => {
      if (listed.actions.length) {
        try {
          start();
          const arrived = listed.match(askedTargetOf(req) ?? "", req.method);
          res.once("close", () => unheld(req, res, arrived));
        } catch (e) { onError(e); }
      }
      next();
    },
    reads: () => (req, res, next) => {
      if (cap.enabled && !planFresh()) void planNow();
      // counted unless the console's last signed word is that the plan is off: not knowing yet is no reason to skip the limit
      const who = cap.enabled && plan.state !== "off" ? signedIn(req) : null;
      if (who && !cap.take(who).ok && block) return answer(res, 429, "read_limit");
      next();
    },
    drift: (who, kind) => { const id = identityOf(who); if (id) cap.drift(id, kind); },
    tag: (who) => { const id = identityOf(who); return id ? tagOf(id).slice(0, 12) : null; },
  });
}
