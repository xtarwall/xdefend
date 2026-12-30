// @xtarwall/xdefend-console/contain: a signed-in identity caught misusing your app is kept away from your real app and data
// until its time ends or you release it. Node 20+ (node:crypto). Not loaded by index.js.
//
// It acts on requests your own app receives, for identities your own app verified. It never contacts anyone but your console.
//
// Off unless enabled: true. mode "observe" (default) stops nothing: the console shows who was caught. mode "contain" stops every
// request of a contained identity before your code sees it. Who is contained is decided in your console: by an owner or admin,
// or by a proven event when you set automatic: true. This process only follows the console's signed list, so:
//   - a console that cannot be reached contains nobody new, and whoever is contained stays so until their time ends;
//   - a release reaches every server within pullSeconds;
//   - identities only, never an IP address. never(identity) (your staff, your allow list) is checked at the start of a
//     containment and again on every request: an identity it names always gets through.
//
// What leaves your server, signed with the key derived from your trip key: a keyed tag of the user or session id, the kind of
// event, and for each stopped request the time, method, a keyed tag of the path, the status and the size. Never the id itself,
// the path, the query, the body, a header or the IP.
import { createHmac, randomBytes } from "node:crypto";
import { DEFEND_KEY_CONTEXT, requireSecureUrl } from "./console.js";
import { createSignedCall, readConnection } from "./signed-call.js";

const VERSION = "xw-contain-v1", CHAIN_CONTEXT = "dh-contain-chain-v1";
const HEX64 = /^[0-9a-f]{64}$/, METHODS = new Set(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]);
const DAY_MS = 86_400_000, HOUR_MS = 3_600_000, ROWS_PER_CALL = 20, ROWS_PER_HOUR = 600, MAX_UNSENT = 1_000, MAX_PENDING = 1_000, PENDING_MS = 600_000;
const EVENTS = { canary_key: "canary", decoy_route: "route", honey_record: "record" };
const BODY = JSON.stringify({ error: "forbidden" });
const hmac = (key, s) => createHmac("sha256", key).update(s);

/** the forms an identity is known by, the user id first (it survives a new sign-in); null = nobody signed in. */
function formsOf(id) {
  if (typeof id === "string" || typeof id === "number") id = { userId: id };
  const u = id?.userId, s = id?.sessionId, out = [];
  if ((typeof u === "string" && u) || (typeof u === "number" && Number.isFinite(u))) out.push(`u:${u}`);
  if ((typeof s === "string" && s) || (typeof s === "number" && Number.isFinite(s))) out.push(`s:${s}`);
  return out.length ? out : null;
}

export function createContainment(o = {}) {
  const onStatus = typeof o.onStatus === "function" ? o.onStatus : (m) => console.warn(`[xdefend contain] ${m}`);
  const onError = (e) => { try { o.onError?.(e); } catch { /* a throwing onError changes nothing */ } };
  const said = new Set();
  const say = (m) => { if (!said.has(m)) { said.add(m); try { onStatus(m); } catch (e) { onError(e); } } };
  const off = (why) => {
    say(why);
    return Object.freeze({ enabled: false, middleware: () => (_req, _res, next) => next(), upgrade: (handler) => handler, check: async () => ({ contained: false }), caught: async () => {}, checkOrder: () => {}, ready: async () => {}, close: async () => {}, tag: () => null });
  };
  if (o.enabled !== true) return off("off: enabled is not true");
  if (![o.consoleUrl, o.orgId, o.tripKey].some(Boolean)) return off("off: no console connection (consoleUrl, orgId and tripKey are not set)");

  const mode = o.mode ?? "observe", block = mode === "contain";
  if (mode !== "observe" && mode !== "contain") throw new Error('contain: mode must be "observe" or "contain"');
  requireSecureUrl(o.consoleUrl, "contain", "consoleUrl");
  const { tripKey, base, timeoutMs, doFetch, now } = readConnection(o, "contain");
  if (typeof o.identify !== "function") throw new Error("contain: identify(req) is required: return the signed-in user, { userId } or { sessionId }");
  if (typeof o.never !== "function") throw new Error("contain: never(identity) is required: return true for your staff and anyone who must never be contained");
  const minutes = o.minutes ?? 60, pullSeconds = o.pullSeconds ?? 5;
  if (!Number.isInteger(minutes) || minutes < 1 || minutes > 1_440) throw new Error("contain: minutes must be a whole number from 1 to 1440 (24 hours)");
  if (!(pullSeconds >= 1 && pullSeconds <= 30)) throw new Error("contain: pullSeconds must be from 1 to 30");
  const wireKey = hmac(tripKey, DEFEND_KEY_CONTEXT).digest(), secret = hmac(tripKey, "xw-contain-tags-v1").digest(), chainKey = hmac(wireKey, CHAIN_CONTEXT).digest();
  const tagOf = (form) => hmac(secret, `${VERSION}|id|${form}`).digest("hex");
  const call = createSignedCall({ url: `${base}/api/defend/contain`, orgId: o.orgId, wireKey, timeoutMs, doFetch, now, name: "contain" });

  // ---- who is contained: the console's last signed list, nothing else --------------------------------------------------
  let inside = new Map(), started = 0, applied = 0;
  async function pull() {
    const n = ++started, a = await call("pull", {});
    if (!Array.isArray(a.entries) || (a.state !== "on" && a.state !== "off")) throw new Error("contain: the console's list cannot be read");
    if (n < applied) return;   // a newer list is already in force
    applied = n;
    const t = now(), next = new Map();
    for (const e of a.entries) if (HEX64.test(e?.h) && HEX64.test(e.q) && Number.isSafeInteger(e.exp)) next.set(e.h, { qid: e.q, until: Math.min(e.exp, t + DAY_MS) });
    inside = next;
    if (a.state === "off") say("this organization is not on XDefeat: nobody new is contained, and whoever still is stays so until their time ends or you release them");
    if (block && inside.size) for (const x of [...live]) if (entryFor(x.id)) { live.delete(x); try { x.end(); } catch (e) { onError(e); } }
  }
  /** your staff and allow list. A never() that throws starts nothing (starting = true) and lets nobody out. */
  function isNever(id, starting) { try { return o.never(id) === true; } catch (e) { onError(e); return starting; } }
  function entryFor(id) {
    if (!inside.size) return null;
    const t = now();
    for (const f of formsOf(id) ?? []) { const e = inside.get(tagOf(f)); if (e && e.until > t) return isNever(id, false) ? null : e; }
    return null;
  }
  function signedIn(req, identify = o.identify) {
    try {
      const id = identify(req);
      if (typeof id?.then === "function") { id.then(undefined, () => {}); say("identify returned a promise, so nobody is recognised: it must return the signed-in user directly"); return null; }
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
      lanes.set(e.qid, l = { qid: e.qid, guard, laneId: hmac(chainKey, `${VERSION}|lane|${e.qid}|${guard}`).digest("hex"), seq: 0, prev: "", rows: [], hour, inHour: 0, over: 0, sending: null });
    }
    if (l.hour !== hour) { addRest(l, at); l.hour = hour; l.inHour = 0; }
    // past the hour's room each request is still counted, in one row
    if (l.inHour >= ROWS_PER_HOUR || l.rows.length >= MAX_UNSENT) { l.over += 1; return; }
    l.inHour += 1;
    const m = String(req.method ?? "GET").toUpperCase(), path = String(req.originalUrl ?? req.url ?? "/").split("?")[0];
    addRow(l, at, "request", METHODS.has(m) ? m : "OTHER", hmac(secret, `${VERSION}|route|${path}`).digest("hex").slice(0, 32), 403, BODY.length, 1);
  }
  const sendRows = (l) => (l.sending ??= (async () => {
    while (l.rows.length) {
      const rows = l.rows.slice(0, ROWS_PER_CALL), a = await call("rows", { qid: l.qid, guard: l.guard, rows });
      if (a.state === "recorded") { l.rows.splice(0, rows.length); continue; }
      if (a.why === "capped") return;   // the console's hour is full: kept here and sent later
      lanes.delete(l.qid);              // it ended, or the record cannot go on: the next request starts a new one
      throw new Error(`contain: ${l.rows.length + l.over} stopped requests could not be recorded (${a.why})`);
    }
  })().finally(() => { l.sending = null; }));
  async function sendAll() {
    const open = new Set([...inside.values()].filter((e) => e.until > now()).map((e) => e.qid));
    for (const l of [...lanes.values()]) {
      const ended = !open.has(l.qid);
      if (ended) addRest(l, now());
      try { await sendRows(l); if (ended && !l.rows.length && !l.over) lanes.delete(l.qid); } catch (e) { onError(e); }
    }
  }

  // ---- a proven event --------------------------------------------------------------------------------------------------
  const pending = new Map();
  async function report(h, p) {
    try {
      const a = await call("caught", { identityHash: h, trigger: p.trigger, observed: !block, automatic: o.automatic === true, minutes });
      if (pending.get(h) === p) pending.delete(h);
      if (a.state === "contained") await pull();
    } catch (e) { onError(e); }   // told again with the next pull, for ten minutes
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
  let timer = null, closed = false, settled = false;
  async function turn() {
    let ok = true;
    try { await pull(); } catch (e) { ok = false; onError(e); }
    settled = true;
    if (ok) for (const [h, p] of [...pending]) { if (p.until <= now()) pending.delete(h); else await report(h, p); }
    if (ok) await sendAll();
  }
  const loop = () => turn().finally(() => { if (!closed) { timer = setTimeout(loop, pullSeconds * 1000); timer.unref?.(); } });
  // the first list, or timeoutMs at most: a restart never lets a contained identity in for a moment
  let firstDone; const first = new Promise((r) => { firstDone = r; });
  const firstPull = pull().catch(onError).then(() => { settled = true; firstDone(); });
  firstPull.then(() => { if (!closed) { timer = setTimeout(loop, pullSeconds * 1000); timer.unref?.(); } });

  // ---- requests ----------------------------------------------------------------------------------------------------------
  const live = new Set(), mounted = new Set();
  let everSignedIn = false, late = 0, seen = 0;
  const WRONG_ORDER = "mounted too early: your app knows who is signed in only after this has run, so nobody can be contained. Mount it after your sign-in and before your routes";
  /** a request that goes through: cut off if its identity is contained while it is still open (a stream, a long download). */
  function follow(id, emitter, end) {
    if (!block) return;
    const x = { id, end };
    live.add(x); emitter.once("close", () => live.delete(x));
  }
  function gate(req, res, next) {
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
        res.end(BODY);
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
  function upgrade(handler, identify = o.identify) {
    return (req, socket, head) => {
      const go = () => {
        const id = signedIn(req, identify), e = id && block ? entryFor(id) : null;
        if (!e) { if (id) follow(id, socket, () => socket.destroy()); return handler(req, socket, head); }
        try { record(e, req); } catch (err) { onError(err); }
        socket.on("error", () => {});
        socket.end(`HTTP/1.1 403 Forbidden\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: ${BODY.length}\r\nConnection: close\r\n\r\n${BODY}`);
      };
      if (block && !settled) { const hush = () => {}; socket.on("error", hush); void first.then(() => { socket.off("error", hush); go(); }); } else go();
    };
  }
  async function check(req) {
    if (block) await first;
    const id = signedIn(req), e = id && block ? entryFor(id) : null;
    if (!e) return { contained: false };
    try { record(e, req); } catch (err) { onError(err); }
    return { contained: true, status: 403 };
  }
  /** Express: call it once every route is mounted, before listen(). A wrong order throws in contain mode, is said in observe. */
  function checkOrder(app, { signIn, before = [] } = {}) {
    let stack = null;
    try { stack = (app?._router ?? app?.router)?.stack; } catch { /* Express 4 before its first route */ }
    const wrong = [];
    if (!Array.isArray(stack)) wrong.push("this check reads an Express app with its routes already mounted");
    else {
      const at = stack.findIndex((l) => mounted.has(l.handle));
      if (at < 0) wrong.push("the containment middleware is not mounted on this app: app.use(containment.middleware())");
      else {
        const routes = (l) => l.route || Array.isArray(l.handle?.stack) || l.name === "router" || l.name === "mounted_app";
        const early = stack.slice(0, at).filter((l) => routes(l) && !before.includes(l.route?.path) && !before.includes(l.handle));
        if (early.length) wrong.push(`${early.length} route(s) are mounted before containment, so a contained identity still reaches them: ${early.map((l) => l.route?.path ?? "a router").join(", ")}. Mount containment first, or list them in before if they are public`);
        if (typeof signIn !== "function") wrong.push("tell this check which middleware signs people in: checkOrder(app, { signIn })");
        else { const s = stack.findIndex((l) => l.handle === signIn); if (s < 0 || s > at) wrong.push(s < 0 ? "your sign-in middleware is not mounted on this app" : WRONG_ORDER); }
      }
    }
    if (wrong.length && block) throw new Error(`contain: ${wrong.join(". ")}`);
    for (const w of wrong) say(w);
  }
  return Object.freeze({
    enabled: true, middleware, upgrade, check, caught, checkOrder,
    ready: () => first,
    close: async () => { closed = true; clearTimeout(timer); await first; await sendAll(); },
    tag: (who) => { const f = formsOf(who); return f ? tagOf(f[0]).slice(0, 12) : null; },
  });
}
