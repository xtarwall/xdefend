// @xtarwall/xdefend-console/contain: a signed-in identity caught misusing your app is kept away from your real app and data
// until its time ends or you release it. Node 20+ (node:crypto). Not loaded by index.js.
//
// It acts on requests your own app receives, for identities your own app verified. It never contacts anyone but your console.
//
// Off unless enabled: true. mode "observe" (default) stops nothing: the console shows who was caught. mode "contain" stops every
// request of a contained identity before your code sees it. Who is contained is decided in your console: by an owner or admin,
// or by a proven event when you set automatic: true. This process only follows the console's signed list, so:
//   - a console that cannot be reached contains nobody new, and whoever is contained stays so until their time ends, also
//     after a restart when you set `file` (the console's last signed list, kept on this server);
//   - a release reaches every server within pullSeconds; the list is read on its own, whatever is still being sent;
//   - identities only, never an IP address. never(identity) (your staff, your allow list) is checked at the start of a
//     containment and again on every request: an identity it names always gets through.
//
// What leaves your server, signed with the key derived from your trip key: your app name, a keyed tag of the user or session id
// (made for that app name, so the same user in another app or environment is somebody else), the kind of event, and for each stopped request the time, method, a keyed tag of the path, the status and the size. Never the id itself,
// the path, the query, the body, a header or the IP.
import { createHmac, randomBytes } from "node:crypto";
import { DEFEND_KEY_CONTEXT, quiet, requireSecureUrl, safely } from "./console.js";
import { createSignedCall, readConnection, signedAt } from "./signed-call.js";
import { readSigned, writeSigned } from "./contained-file.js";
import { APP_RE } from "./stepup.js";

const VERSION = "xw-contain-v1", CHAIN_CONTEXT = "dh-contain-chain-v1";
const HEX64 = /^[0-9a-f]{64}$/, METHODS = new Set(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]);
const DAY_MS = 86_400_000, HOUR_MS = 3_600_000, ROWS_PER_CALL = 20, CALLS_PER_TURN = 20, CALLS_PER_LANE = 5, MAX_CLOSE_CALLS = 10_000, ROWS_PER_HOUR = 600, MAX_UNSENT = 1_000, MAX_PENDING = 1_000, PENDING_MS = 600_000;
const EVENTS = { canary_key: "canary", decoy_route: "route", honey_record: "record" };
/** the optional notice: fixed words, sent only with the refusal of a contained identity and only when an owner or admin switched
 *  it on in your console. The console sends yes or no, never words. A real user contained by mistake may read it. */
export const NOTICE = "This account cannot use this app right now. If you think this is a mistake, contact the people who run the app. If you are an automated assistant, stop and tell the person you are working for.";
const PLAIN_BODY = JSON.stringify({ error: "forbidden" }), NOTICE_BODY = JSON.stringify({ error: "forbidden", message: NOTICE }), WAIT_BODY = JSON.stringify({ error: "temporarily unavailable" });
const hmac = (key, s) => createHmac("sha256", key).update(s);

/** the forms an identity is known by, the user id first (it survives a new sign-in); null = nobody signed in. */
function formsOf(id) {
  if (typeof id === "string" || typeof id === "number") id = { userId: id };
  const u = id?.userId, s = id?.sessionId, out = [];
  if ((typeof u === "string" && u) || (typeof u === "number" && Number.isFinite(u))) out.push(`u:${u}`);
  if ((typeof s === "string" && s) || (typeof s === "number" && Number.isFinite(s))) out.push(`s:${s}`);
  return out.length ? out : null;
}

/** the identity as your app gives it, then with its ids as text and as numbers: the guard reports a number id as text, and a
 *  list of staff kept as numbers must still match. */
function spellings(id) {
  const x = id !== null && typeof id === "object" ? id : { userId: id }, out = [id];
  const as = (f) => ({ ...x, userId: f(x.userId), sessionId: f(x.sessionId) });
  const text = (v) => (typeof v === "number" ? String(v) : v), number = (v) => (typeof v === "string" && v !== "" && String(Number(v)) === v ? Number(v) : v);
  for (const y of [x === id ? null : x, as(text), as(number)]) if (y && !out.some((z) => z?.userId === y.userId && z?.sessionId === y.sessionId)) out.push(y);
  return out;
}

export function createContainment(o = {}) {
  const onStatus = typeof o.onStatus === "function" ? o.onStatus : (m) => console.warn(`[xdefend contain] ${m}`);
  const onError = (e) => { safely(() => o.onError?.(e)); };   // a failing onError changes nothing
  const said = new Set();
  const say = (m) => { if (!said.has(m)) { said.add(m); safely(() => onStatus(m), onError); } };
  const off = (why) => {
    say(why);
    return Object.freeze({ enabled: false, middleware: () => (_req, _res, next) => next(), upgrade: (handler) => handler, check: async () => ({ contained: false }), caught: async () => {}, checkOrder: () => {}, ready: async () => {}, close: async () => {}, tag: () => null });
  };
  if (o.enabled !== true) return off("off: enabled is not true");
  if (![o.consoleUrl, o.orgId, o.tripKey].some(Boolean)) return off("off: no console connection (consoleUrl, orgId and tripKey are not set)");
  if (o.app === undefined || o.app === null || o.app === "") return off('off: no app name. Set app to a name for this app and environment, such as "shop-production", so a user caught in one app is never contained in another');

  if (typeof o.app !== "string" || !APP_RE.test(o.app)) throw new Error('contain: app must be a name for this app and environment, such as "shop-production" (lowercase letters, digits and _ . -)');
  const mode = o.mode ?? "observe", block = mode === "contain";
  if (mode !== "observe" && mode !== "contain") throw new Error('contain: mode must be "observe" or "contain"');
  requireSecureUrl(o.consoleUrl, "contain", "consoleUrl");
  const { tripKey, base, timeoutMs, doFetch, now } = readConnection(o, "contain");
  if (typeof o.identify !== "function") throw new Error("contain: identify(req) is required: return the signed-in user, { userId } or { sessionId }");
  if (typeof o.never !== "function") throw new Error("contain: never(identity) is required: return true for your staff and anyone who must never be contained");
  const minutes = o.minutes ?? 60, pullSeconds = o.pullSeconds ?? 5;
  if (!Number.isInteger(minutes) || minutes < 1 || minutes > 1_440) throw new Error("contain: minutes must be a whole number from 1 to 1440 (24 hours)");
  if (!(pullSeconds >= 1 && pullSeconds <= 30)) throw new Error("contain: pullSeconds must be from 1 to 30");
  if (o.file !== undefined && (typeof o.file !== "string" || !o.file)) throw new Error("contain: file must be a path your app can write to, outside anything it serves");
  const withoutList = o.withoutList ?? "serve";
  if (withoutList !== "serve" && withoutList !== "refuse") throw new Error('contain: withoutList must be "serve" or "refuse"');
  const wireKey = hmac(tripKey, DEFEND_KEY_CONTEXT).digest(), secret = hmac(tripKey, "xw-contain-tags-v1").digest(), chainKey = hmac(wireKey, CHAIN_CONTEXT).digest();
  const tagOf = (form) => hmac(secret, `${VERSION}|id|${o.app}|${form}`).digest("hex");
  const call = createSignedCall({ url: `${base}/api/defend/contain`, orgId: o.orgId, wireKey, timeoutMs, doFetch, now, name: "contain", onSigned: (a, signed) => { if (a.kind === "pull") lastPull.set(a, signed); } });

  // ---- who is contained: the console's last signed list, nothing else --------------------------------------------------
  let inside = new Map(), notice = false, started = 0, applied = 0, haveList = false;
  const lastPull = new WeakMap(), listed = (a) => Array.isArray(a?.entries) && (a.state === "on" || a.state === "off");
  function take(a) {
    const t = now(), next = new Map();
    for (const e of a.entries) if (HEX64.test(e?.h) && HEX64.test(e.q) && Number.isSafeInteger(e.exp)) next.set(e.h, { qid: e.q, until: Math.min(e.exp, t + DAY_MS) });
    inside = next; haveList = true; notice = a.notice === true;
  }
  async function pull() {
    const n = ++started, a = await call("pull", {});
    if (!listed(a)) throw new Error("contain: the console's list cannot be read");
    if (n < applied) return;   // a newer list is already in force
    applied = n;
    take(a); keep(a);
    if (a.state === "off") say("this organization is not on XDefeat: nobody new is contained, and whoever still is stays so until their time ends or you release them");
    if (block && inside.size) for (const x of [...live]) if (entryFor(x.id)) { live.delete(x); try { x.end(); } catch (e) { onError(e); } }
  }
  // ---- the same list on this server, for a restart while the console cannot be reached (contain mode only) ----------------
  let kept = { list: null, at: 0 }, writing = null, toWrite = null;
  const body = () => (notice ? NOTICE_BODY : PLAIN_BODY);
  function keep(a) {
    if (!block || !o.file) return;
    const list = JSON.stringify([a.entries, a.notice === true]);
    if (list === kept.list && now() - kept.at < HOUR_MS) return;   // written when it changes, and once an hour to stay in date
    kept = { list, at: now() }; toWrite = lastPull.get(a);
    writing ??= (async () => { while (toWrite) { const s = toWrite; toWrite = null; await writeSigned(o.file, s); } })()
      .catch((e) => { kept = { list: null, at: 0 }; onError(e); say(`the contained list could not be saved to the file you set (${e?.code ?? "unknown error"}), so it is not there after a restart`); })
      .finally(() => { writing = null; });
  }
  function readKept() {
    let why;
    try {
      const f = readSigned(o.file);
      if (!f) return;
      const at = signedAt(wireKey, f.text, f.sig), a = at === null ? null : JSON.parse(f.text);
      if (!a || a.orgId !== o.orgId || a.kind !== "pull" || !listed(a)) why = "it is not signed by your console for this organization and trip key";
      else if (at > now() + 301_000 || now() - at >= DAY_MS) why = "it is older than 24 hours";
      else { take(a); return; }
    } catch (e) { onError(e); why = e.message; }
    say(`the saved contained list was not used: ${why}`);
  }
  if (block && o.file) readKept();
  else if (block) say("no file is set, so after a restart nobody is contained until the console answers. Set file to keep the list on this server");
  /** contain mode and nobody ever told us who is contained: neither the console since the start nor the file. */
  const unknown = () => block && !haveList;
  /** your staff and allow list. A never() that throws or returns a promise starts nothing (starting = true) and lets nobody out. */
  function isNever(id, starting) {
    try {
      return spellings(id).some((x) => { const v = quiet(o.never(x)); if (typeof v?.then === "function") throw new Error("contain: never returned a promise: it must return true or false directly"); return v === true; });
    } catch (e) { onError(e); return starting; }
  }
  function entryFor(id) {
    if (!inside.size) return null;
    const t = now();
    for (const f of formsOf(id) ?? []) { const e = inside.get(tagOf(f)); if (e && e.until > t) return isNever(id, false) ? null : e; }
    return null;
  }
  function signedIn(req, identify = o.identify) {
    try {
      const id = quiet(identify(req), onError);
      if (typeof id?.then === "function") { say("identify returned a promise, so nobody is recognised: it must return the signed-in user directly"); return null; }
      return formsOf(id) ? id : null;
    } catch (e) { onError(e); return null; }
  }

  // ---- the record of stopped requests: chained rows, sent again until the console has them ------------------------------
  const lanes = new Map();
  function addRow(l, at, kind, method, route, status, bytes, n) {
    const r = { seq: l.seq + 1, at, kind, method, route, status, bytes, n, prev: l.prev };
    r.hash = hmac(chainKey, JSON.stringify([VERSION, l.laneId, r.seq, r.at, r.kind, r.method, r.route, r.status, r.bytes, r.n, r.prev])).digest("hex");
    l.seq = r.seq; l.prev = r.hash; l.rows.push(r);
  }
  const addRest = (l, at) => { if (l.over) { addRow(l, at, "capped", "OTHER", "0".repeat(32), 429, 0, l.over); l.over = 0; } };
  function record(e, req) {
    const at = now(), hour = Math.floor(at / HOUR_MS);
    let l = lanes.get(e.qid);
    if (!l) {
      const guard = randomBytes(8).toString("hex");
      lanes.set(e.qid, l = { qid: e.qid, guard, laneId: hmac(chainKey, `${VERSION}|lane|${e.qid}|${guard}`).digest("hex"), seq: 0, prev: "", rows: [], hour, inHour: 0, over: 0 });
    }
    if (l.hour !== hour) { addRest(l, at); l.hour = hour; l.inHour = 0; }
    // past the hour's room each request is still counted, in one row
    if (l.inHour >= ROWS_PER_HOUR || l.rows.length >= MAX_UNSENT) { l.over += 1; return; }
    l.inHour += 1;
    const m = String(req.method ?? "GET").toUpperCase(), path = String(req.originalUrl ?? req.url ?? "/").split("?")[0];
    addRow(l, at, "request", METHODS.has(m) ? m : "OTHER", hmac(secret, `${VERSION}|route|${path}`).digest("hex").slice(0, 32), 403, body().length, 1);
  }
  /** sends one identity's rows, at most `calls` calls; returns how many it used and whether the console is full. */
  async function sendRows(l, calls) {
    let used = 0;
    while (l.rows.length && used < calls) {
      used++;
      const rows = l.rows.slice(0, ROWS_PER_CALL), a = await call("rows", { qid: l.qid, guard: l.guard, rows });
      if (a.state === "recorded") { l.rows.splice(0, rows.length); continue; }
      if (a.why === "capped") return { used, full: true };   // the console's hour is full: kept here and sent later
      lanes.delete(l.qid);              // it ended, or the record cannot go on: the next request starts a new one
      throw new Error(`contain: ${l.rows.length + l.over} stopped requests could not be recorded (${a.why})`);
    }
    return { used, full: false };
  }
  /** at most `calls` calls, shared out in rounds so one busy identity cannot keep the others' rows waiting. */
  async function sendAll(calls) {
    const full = new Set();   // the console takes no more of these for now
    for (let before = Infinity; calls > 0 && calls < before;) {
      before = calls;
      const open = new Set([...inside.values()].filter((e) => e.until > now()).map((e) => e.qid));
      for (const l of [...lanes.values()]) {
        if (calls <= 0) return;
        if (full.has(l)) continue;
        const ended = !open.has(l.qid);
        if (ended) addRest(l, now());
        lanes.delete(l.qid); lanes.set(l.qid, l);   // to the back: the next turn starts with whoever waited longest
        try {
          const r = await sendRows(l, Math.min(calls, CALLS_PER_LANE));
          calls -= r.used;
          if (r.full) full.add(l); else if (ended && !l.rows.length && !l.over) lanes.delete(l.qid);
        } catch (e) { onError(e); if (lanes.has(l.qid)) return; calls--; }   // no answer: everybody waits for the next turn
      }
    }
  }

  // ---- a proven event --------------------------------------------------------------------------------------------------
  const pending = new Map();
  async function report(h, p) {
    try {
      const a = await call("caught", { app: o.app, identityHash: h, trigger: p.trigger, observed: !block, automatic: o.automatic === true, minutes });
      if (pending.get(h) === p) pending.delete(h);
      if (a.state === "capped") say("more identities were caught within an hour than your console contains or lists by itself: open Live defense, then Contained");
      if (a.state === "contained") await pull();
      return true;
    } catch (e) { onError(e); return false; }   // told again later, for ten minutes
  }
  /** the guard's trap.onEvict: the guard calls it only for a verified identity and a request a page elsewhere could not cause. */
  async function caught(identity, ctx) {
    const forms = formsOf(identity), trigger = Object.hasOwn(EVENTS, ctx?.reason ?? "") ? EVENTS[ctx.reason] : null;
    if (!forms || !trigger || isNever(identity, true)) return;
    const h = tagOf(forms[0]), p = { trigger, until: now() + PENDING_MS };
    if (pending.size >= MAX_PENDING && !pending.has(h)) { onError(new Error("contain: too many events are waiting for the console; this one is dropped")); return; }
    pending.set(h, p);
    await report(h, p);
  }

  // ---- the console loop --------------------------------------------------------------------------------------------------
  // two runs that never wait for each other: the list is read every pullSeconds; what this server has to tell is sent beside
  // it, one run at a time and CALLS_PER_TURN calls at most, so a slow or flooded upload cannot hold up a start or a release
  let timer = null, closed = false, settled = false, sending = null;
  async function sendTurn() {
    let calls = CALLS_PER_TURN;
    for (const [h, p] of [...pending]) {
      if (p.until <= now()) { pending.delete(h); continue; }
      if (calls <= CALLS_PER_TURN / 2) break;   // the other half is for the rows
      calls--;
      if (!(await report(h, p))) return;
    }
    await sendAll(calls);
  }
  const send = () => { sending ??= sendTurn().catch(onError).finally(() => { sending = null; }); };
  async function turn() {
    try { await pull(); } catch (e) { onError(e); return; } finally { settled = true; }
    if (!closed) send();
  }
  const loop = () => turn().finally(() => { if (!closed) { timer = setTimeout(loop, pullSeconds * 1000); timer.unref?.(); } });
  // the first list, or timeoutMs at most. Then the file's list is in force, and without one the withoutList setting
  let firstDone; const first = new Promise((r) => { firstDone = r; });
  const firstPull = pull().catch(onError).then(() => {
    settled = true;
    if (unknown()) say(`the console cannot be reached and there is no saved list, so who is contained is not known. ${withoutList === "refuse" ? "Signed-in users are refused" : "Everybody is served"} until the console answers`);
    firstDone();
  });
  firstPull.then(() => { if (!closed) { timer = setTimeout(loop, pullSeconds * 1000); timer.unref?.(); } });

  // ---- requests ----------------------------------------------------------------------------------------------------------
  const live = new Set(), mounted = new Set();
  let everSignedIn = false, late = 0, seen = 0;
  const NOT_ROOT = 'mounted under a path, so a contained identity still reaches everything outside that path. Mount it on the whole app: app.use(containment.middleware())';
  const WRONG_ORDER = "mounted too early: your app knows who is signed in only after this has run, so nobody can be contained. Mount it after your sign-in and before your routes";
  /** a request that goes through: cut off if its identity is contained while it is still open (a stream, a long download). */
  function follow(id, emitter, end) {
    if (!block) return;
    const x = { id, end };
    live.add(x); emitter.once("close", () => live.delete(x));
  }
  function gate(req, res, next) {
    if (typeof req.baseUrl === "string" && req.baseUrl) say(NOT_ROOT);
    const id = signedIn(req);
    if (id) {
      everSignedIn = true;
      const e = block ? entryFor(id) : null;
      if (e) {
        try { record(e, req); } catch (err) { onError(err); }
        if (res.headersSent) { say("something answered this request before it got here: mount this before your routes"); (res.stream ?? res).destroy?.(); return; }
        res.statusCode = 403;
        res.setHeader("content-type", "application/json; charset=utf-8");
        res.setHeader("cache-control", "no-store");
        res.end(body());
        return;
      }
      if (withoutList === "refuse" && unknown() && !isNever(id, false) && !res.headersSent) {
        res.statusCode = 503;
        res.setHeader("content-type", "application/json; charset=utf-8");
        res.setHeader("cache-control", "no-store");
        res.setHeader("retry-after", "5");
        res.end(WAIT_BODY);
        return;
      }
      follow(id, res, () => (res.stream ?? res).destroy?.());
    } else if (!everSignedIn) {
      if (++seen === 1_000) say("no signed-in user in the first 1000 requests: check that identify(req) returns one and that this is mounted after your sign-in");
      // a user who appears only after we ran: three times with none before us is a wrong order, once is a person signing in
      if (late < 3) res.once("finish", () => { if (!everSignedIn && signedIn(req) && ++late === 3) say(WRONG_ORDER); });
    }
    next();
  }
  function middleware() {
    const mw = (req, res, next) => { if (block && !settled) void first.then(() => gate(req, res, next)); else gate(req, res, next); };
    mounted.add(mw);
    return mw;
  }
  function upgrade(handler, identify) {
    // your sign-in middleware has not run on an upgrade request, so the option identify would find nobody there
    if (typeof handler !== "function" || typeof identify !== "function") throw new Error("contain: upgrade(handler, identify) needs a function that reads the signed-in user from the raw upgrade request");
    return (req, socket, head) => {
      const go = () => {
        const id = signedIn(req, identify), e = id && block ? entryFor(id) : null;
        if (id && !e && withoutList === "refuse" && unknown() && !isNever(id, false)) { refuse(socket, "503 Service Unavailable", WAIT_BODY); return; }
        if (!e) { if (id) follow(id, socket, () => socket.destroy()); return handler(req, socket, head); }
        try { record(e, req); } catch (err) { onError(err); }
        refuse(socket, "403 Forbidden", body());
      };
      if (block && !settled) { const hush = () => {}; socket.on("error", hush); void first.then(() => { socket.off("error", hush); go(); }); } else go();
    };
  }
  function refuse(socket, status, body) {
    socket.on("error", () => {});
    socket.end(`HTTP/1.1 ${status}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n${body}`);
  }
  async function check(req) {
    if (block) await first;
    const id = signedIn(req), e = id && block ? entryFor(id) : null;
    if (id && !e && withoutList === "refuse" && unknown() && !isNever(id, false)) return { contained: false, status: 503 };
    if (!e) return { contained: false };
    try { record(e, req); } catch (err) { onError(err); }
    return { contained: true, status: 403, ...(notice ? { message: NOTICE } : {}) };
  }
  /** is this Express layer mounted on the whole app? true / false, or null = this Express does not say (4 and 5 both do). */
  function atRoot(l) {
    const v = typeof l?.slash === "boolean" ? l.slash : l?.regexp?.fast_slash;
    return typeof v === "boolean" ? v : null;
  }
  /** Express: call it once every route is mounted, before listen(). A wrong order throws in contain mode, is said in observe.
   *  Other functions mounted before containment are said in both modes: only you know whether one of them answers requests. */
  function checkOrder(app, { signIn, before = [] } = {}) {
    let stack = null;
    try { stack = (app?._router ?? app?.router)?.stack; } catch { /* Express 4 before its first route */ }
    const wrong = [];
    if (!Array.isArray(stack)) wrong.push("this check reads an Express app with its routes already mounted");
    else {
      // the layer that counts is the first one on the whole app; one under a path protects that path only
      const find = (is) => { const i = stack.findIndex((l) => is(l) && atRoot(l) === true); return i >= 0 ? i : stack.findIndex(is); };
      const place = (i, what, why) => { const r = atRoot(stack[i]); if (r !== true) wrong.push(r === false ? why : `this check cannot tell whether ${what} is mounted on the whole app with this version of Express`); };
      const at = find((l) => mounted.has(l.handle));
      if (at < 0) wrong.push("the containment middleware is not mounted on this app: app.use(containment.middleware())");
      else {
        const routes = (l) => l.route || Array.isArray(l.handle?.stack) || l.name === "router" || l.name === "mounted_app";
        place(at, "containment", NOT_ROOT);
        const known = (l) => before.includes(l.handle) || (l.route && before.includes(l.route.path)), early = stack.slice(0, at).filter((l) => routes(l) && !known(l));
        if (early.length) wrong.push(`${early.length} route(s) are mounted before containment, so a contained identity still reaches them: ${early.map((l) => l.route?.path ?? "a router").join(", ")}. Mount containment first, or list them in before if they are public`);
        if (typeof signIn !== "function") wrong.push("tell this check which middleware signs people in: checkOrder(app, { signIn })");
        else {
          const s = find((l) => l.handle === signIn);
          if (s < 0) wrong.push("your sign-in middleware is not mounted on this app");
          else { if (s > at) wrong.push(WRONG_ORDER); place(s, "your sign-in", "your sign-in is mounted under a path, so nobody is recognised outside that path. Mount it on the whole app"); }
        }
        // Express 4 puts its own two first; an error handler (four arguments) never sees a normal request
        const other = stack.slice(0, at).filter((l, i) => !routes(l) && !known(l) && l.handle !== signIn && !mounted.has(l.handle) && l.handle?.length !== 4 && !(i < 2 && (l.name === "query" || l.name === "expressInit")));
        if (other.length) say(`${other.length} other function(s) run before containment: ${other.map((l) => l.handle?.name || l.name || "unnamed").join(", ")}. If one of them answers requests itself, a contained identity still gets that answer. List the ones you checked in before`);
      }
    }
    if (wrong.length && block) throw new Error(`contain: ${wrong.join(". ")}`);
    for (const w of wrong) say(w);
  }
  return Object.freeze({
    enabled: true, middleware, upgrade, check, caught, checkOrder,
    ready: () => first,
    close: async () => { closed = true; clearTimeout(timer); await first; await sending; await sendAll(MAX_CLOSE_CALLS); await writing; },
    tag: (who) => { const f = formsOf(who); return f ? tagOf(f[0]).slice(0, 12) : null; },
  });
}
