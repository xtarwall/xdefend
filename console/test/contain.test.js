// contain.js against a small console that checks every signature and row chain. Both ways it can go wrong: a contained identity
// whose request reaches the app, and an innocent one that is stopped.
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { createServer, request } from "node:http";
import { createHmac, randomBytes, randomUUID } from "node:crypto";
import { chmodSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as api from "../contain.js";
import { defendKey, signAnswer, DEFEND_SIGNATURE_HEADER } from "./console-helpers.js";
const { createContainment } = api;

const ORG = randomUUID(), TRIP = randomBytes(32), KEY = defendKey(TRIP), CHAIN = createHmac("sha256", KEY).update("dh-contain-chain-v1").digest();
const hex = (k, s) => createHmac("sha256", k).update(s).digest("hex"), HOUR = 3_600_000;
const until = async (f, what) => { for (let i = 0; i < 300; i++) { if (await f()) return; await new Promise((r) => setTimeout(r, 20)); } assert.fail(`timed out: ${what}`); };
const open = []; after(async () => { for (const x of open) await x(); });

function fakeConsole() {
  const c = { inside: new Map(), caught: [], rows: new Map(), raw: [], down: false, plan: true, unsigned: false, loseRowAnswers: 0, pulls: 0, full: false };
  c.contain = (h, ms = HOUR) => c.inside.set(h, { h, exp: Date.now() + ms, q: randomBytes(32).toString("hex") });
  c.fetch = async (url, init) => {
    if (c.down) throw new Error("connect ECONNREFUSED");
    assert.equal(url, "https://console.test/api/defend/contain"); assert.equal(init.redirect, "error");
    const m = /^t=(\d+),v1=([0-9a-f]{64})$/.exec(init.headers[DEFEND_SIGNATURE_HEADER]);
    assert.equal(m[2], hex(KEY, `${m[1]}.${init.body}`));
    c.raw.push(init.body);
    const b = JSON.parse(init.body); let out;
    if (b.kind === "pull") { c.pulls++; out = { state: c.plan ? "on" : "off", entries: [...c.inside.values()], ...(c.notice === undefined ? {} : { notice: c.notice }) }; }
    else if (b.kind === "caught") {
      c.caught.push(b);
      if (!c.plan) out = { state: "off" };
      else if (b.automatic && !b.observed) { c.contain(b.identityHash, b.minutes * 60_000); out = { state: "contained" }; } else out = { state: "noted" };
    } else {
      c.rowCalls = (c.rowCalls ?? 0) + 1;
      const k = `${b.qid}|${b.guard}`, lane = c.rows.get(k) ?? [], laneId = hex(CHAIN, `xw-contain-v1|lane|${k}`);
      for (const r of c.full ? [] : b.rows) {
        if (r.seq <= lane.length) continue;   // sent again
        assert.deepEqual([r.seq, r.prev], [lane.length + 1, lane.at(-1)?.hash ?? ""]);
        assert.equal(r.hash, hex(CHAIN, JSON.stringify(["xw-contain-v1", laneId, r.seq, r.at, r.kind, r.method, r.route, r.status, r.bytes, r.n, r.prev])));
        lane.push(r);
      }
      c.rows.set(k, lane);
      if (c.loseRowAnswers-- > 0) throw new Error("socket hang up");
      out = c.full ? { state: "refused", why: "capped" } : { state: "recorded" };
    }
    const text = JSON.stringify({ orgId: ORG, kind: b.kind, nonce: b.nonce, ...out });
    return new Response(text, { headers: c.unsigned ? {} : { [DEFEND_SIGNATURE_HEADER]: signAnswer(KEY, Date.now(), text) } });
  };
  c.allRows = () => [...c.rows.values()].flat();
  return c;
}
/** one app server: sign-in from a header (tests only), then containment, then a handler that counts what reaches it. */
async function app(c, o = {}) {
  const s = { reached: [], said: [] };
  s.k = createContainment({ enabled: true, app: "shop", consoleUrl: "https://console.test", orgId: ORG, tripKey: TRIP.toString("base64url"), mode: "contain", pullSeconds: 1, never: (id) => id.userId === "staff",
    identify: (r) => (r.headers["x-user"] || r.headers["x-session"] ? { userId: r.headers["x-user"], sessionId: r.headers["x-session"] } : null), onStatus: (m) => { if (!/^no file is set/.test(m)) s.said.push(m); }, fetch: c.fetch, ...o });
  const mw = s.k.middleware();
  const server = createServer((q, r) => mw(q, r, () => { s.reached.push(`${q.method} ${q.url}`); if (q.url === "/stream") { r.write("data"); s.stream = r; return; } r.end("real data"); }));
  server.on("upgrade", s.k.upgrade((q, sock) => { s.reached.push(`UPGRADE ${q.url}`); sock.write("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"); }, (q) => (q.headers["x-user"] ? { userId: q.headers["x-user"] } : null)));
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;
  open.push(async () => { c.down = false; await s.k.close(); server.closeAllConnections(); server.close(); });
  s.get = (user, path = "/orders", init = {}) => fetch(`http://127.0.0.1:${port}${path}`, { ...init, headers: { ...(user ? { "x-user": user } : {}), ...init.headers } });
  s.upgrade = (user) => new Promise((ok, no) => {
    const q = request({ port, host: "127.0.0.1", path: "/ws", headers: { connection: "Upgrade", upgrade: "websocket", "x-user": user } });
    q.on("upgrade", (r, sock) => { open.push(() => sock.destroy()); ok({ status: 101, sock }); }); q.on("response", (r) => { r.resume(); ok({ status: r.statusCode }); }); q.on("error", no); q.end();
  });
  s.tag = (user) => hex(createHmac("sha256", TRIP).update("xw-contain-tags-v1").digest(), `xw-contain-v1|id|shop|u:${user}`);
  await s.k.ready();
  return s;
}
const CANARY = { reason: "canary_key" };

test("contain.d.ts declares exactly the runtime exports", () => {
  const dts = readFileSync(new URL("../contain.d.ts", import.meta.url), "utf8");
  assert.deepEqual([...dts.matchAll(/^export declare (?:function|const) ([A-Za-z_$][\w$]*)/gm)].map((m) => m[1]).sort(), Object.keys(api).sort());
});

test("contained: no read, write, upload or websocket reaches the app; everybody else is untouched; each request is recorded", async () => {
  const c = fakeConsole(); const a = await app(c);
  c.contain(a.tag("mallory")); await until(async () => (await a.get("mallory", "/probe")).status === 403, "contained");
  a.reached.length = 0;
  const big = new FormData(); big.append("f", new Blob(["x".repeat(300_000)]), "a.bin");
  for (const [path, init] of [["/orders?q=secret-query"], ["/orders", { method: "HEAD" }], ["/orders", { method: "POST", body: "{}" }], ["/orders/1", { method: "DELETE" }], ["/upload", { method: "POST", body: big }], ["/any/new/route"]]) {
    const r = await a.get("mallory", path, init); assert.equal(r.status, 403, path); assert.doesNotMatch(await r.text(), /real data/);
  }
  assert.equal((await a.upgrade("mallory")).status, 403);
  assert.deepEqual(a.reached, []);
  for (const u of ["alice", "staff", null]) assert.equal(await (await a.get(u)).text(), "real data");
  await until(() => c.allRows().length >= 8, "rows");
  assert.ok(c.allRows().slice(-7).every((r) => r.status === 403 && r.kind === "request"));
  assert.doesNotMatch(c.raw.join(), /mallory|secret-query|\/orders|\/upload|127\.0\.0\.1/, "no id, path, query or IP leaves the app");
});

test("a new sign-in does not get out: known by the user id and by the session", async () => {
  const c = fakeConsole(), a = await app(c), secret = createHmac("sha256", TRIP).update("xw-contain-tags-v1").digest();
  c.contain(a.tag("mallory")); c.contain(hex(secret, "xw-contain-v1|id|shop|s:s1"));
  await until(async () => (await a.get("mallory")).status === 403, "contained");
  assert.equal((await a.get("mallory", "/", { headers: { "x-session": "new" } })).status, 403);
  assert.equal((await a.get("bob", "/", { headers: { "x-session": "s1" } })).status, 403, "the contained session, signed in as someone since");
  assert.equal((await a.get("bob", "/", { headers: { "x-session": "s2" } })).status, 200);
});

test("release and end of time give access back; two servers follow the same list", async () => {
  const c = fakeConsole(), a = await app(c), b = await app(c);
  c.contain(a.tag("carol"));
  await until(async () => (await a.get("carol")).status === 403 && (await b.get("carol")).status === 403, "both servers");
  const t = Date.now(); c.inside.clear();
  await until(async () => (await a.get("carol")).status === 200 && (await b.get("carol")).status === 200, "released");
  assert.ok(Date.now() - t < 3_000, "within seconds");
  c.contain(a.tag("carol"), 2_500); await until(async () => (await a.get("carol")).status === 403, "again");
  c.down = true;   // the end does not need the console
  await until(async () => (await a.get("carol")).status === 200, "time was up");
});

test("console down or unsigned: whoever is contained stays, nobody new is; the event is told once it is back", async () => {
  const c = fakeConsole(), a = await app(c, { automatic: true });
  await a.k.caught({ userId: "mallory" }, CANARY);
  assert.equal((await a.get("mallory")).status, 403, "contained at once by its proven event");
  for (const bad of ["down", "unsigned"]) {
    c[bad] = true; c.inside.clear();
    await a.k.caught({ userId: `new-${bad}` }, CANARY);
    await new Promise((r) => setTimeout(r, 1_300));
    assert.equal((await a.get("mallory")).status, 403, bad); assert.equal((await a.get(`new-${bad}`)).status, 200, bad);
    c[bad] = false; c.contain(a.tag("mallory"));
    await until(async () => (await a.get(`new-${bad}`)).status === 403, "told once the console is back");
  }
});

test("a restart waits for the first list, and starts within the timeout when the console is down", async () => {
  const c = fakeConsole(), slow = { ...c, fetch: async (...x) => { await new Promise((r) => setTimeout(r, 300)); return c.fetch(...x); } };
  const a = await app(c); c.contain(a.tag("mallory"));
  const k = createContainment({ enabled: true, app: "shop", consoleUrl: "https://console.test", orgId: ORG, tripKey: TRIP.toString("base64url"), mode: "contain", never: () => false, identify: () => ({ userId: "mallory" }), fetch: slow.fetch, onStatus: () => {} });
  assert.deepEqual(await k.check({ method: "GET", url: "/" }), { contained: true, status: 403 }); await k.close();
  c.down = true;
  const d = createContainment({ enabled: true, app: "shop", consoleUrl: "https://console.test", orgId: ORG, tripKey: TRIP.toString("base64url"), mode: "contain", never: () => false, identify: () => ({ userId: "alice" }), fetch: c.fetch, onStatus: () => {} });
  assert.deepEqual(await d.check({ method: "GET", url: "/" }), { contained: false }); await d.close();
});

test("observe changes nothing: contained in the console, still served, no wait, only told as watched", async () => {
  const c = fakeConsole(), a = await app(c, { mode: "observe", automatic: true });
  c.contain(a.tag("mallory")); await until(() => c.pulls >= 3, "pulls");
  await a.k.caught({ userId: "mallory" }, CANARY);
  assert.equal(c.caught.at(-1).observed, true);
  assert.equal(await (await a.get("mallory")).text(), "real data"); assert.equal((await a.upgrade("mallory")).status, 101);
  assert.deepEqual(await a.k.check({ headers: { "x-user": "mallory" } }), { contained: false }); assert.equal(c.allRows().length, 0);
});

test("never: staff cannot be contained by an event or from the console; a never() that throws starts nothing and frees nobody", async () => {
  const c = fakeConsole(); let boom = false;
  const a = await app(c, { automatic: true, never: (id) => { if (boom) throw new Error("list down"); return id.userId === "staff"; } });
  await a.k.caught({ userId: "staff" }, CANARY); assert.equal(c.caught.length, 0);
  c.contain(a.tag("staff")); c.contain(a.tag("mallory")); await until(async () => (await a.get("mallory")).status === 403, "contained");
  assert.equal((await a.get("staff")).status, 200);
  boom = true;
  await a.k.caught({ userId: "alice" }, CANARY); assert.equal(c.caught.length, 0); assert.equal((await a.get("alice")).status, 200);
  assert.equal((await a.get("mallory")).status, 403);
});

test("only a proven event of the guard, for a known identity, is told; without automatic nobody is contained", async () => {
  const c = fakeConsole(), a = await app(c);
  await a.k.caught(null, CANARY); await a.k.caught({ userId: null, sessionId: null }, CANARY); await a.k.caught({ userId: "x" }, { reason: "constructor" }); await a.k.caught({ userId: "x" }, undefined);
  assert.equal(c.caught.length, 0);
  for (const [reason, trigger] of [["canary_key", "canary"], ["decoy_route", "route"], ["honey_record", "record"]]) { await a.k.caught({ userId: "x" }, { reason, source: "203.0.113.9" }); assert.equal(c.caught.at(-1).trigger, trigger); }
  assert.equal(c.caught.at(-1).automatic, false); assert.equal((await a.get("x")).status, 200); assert.doesNotMatch(c.raw.join(), /203\.0\.113\.9/);
});

test("plan ended: nobody new, whoever is contained stays and can still be released", async () => {
  const c = fakeConsole(), a = await app(c, { automatic: true });
  c.contain(a.tag("mallory")); await until(async () => (await a.get("mallory")).status === 403, "contained");
  c.plan = false; await a.k.caught({ userId: "new" }, CANARY); await until(() => a.said.length, "said");
  assert.match(a.said[0], /not on XDefeat/); assert.equal((await a.get("new")).status, 200); assert.equal((await a.get("mallory")).status, 403);
  c.inside.clear(); await until(async () => (await a.get("mallory")).status === 200, "released");
});

test("an open stream and an open websocket are cut when their identity is contained; another user's stream goes on", async () => {
  const c = fakeConsole(), a = await app(c), ws = await a.upgrade("mallory"); let cut = false; ws.sock.on("close", () => { cut = true; }); ws.sock.on("error", () => {}); ws.sock.resume();
  const m = await a.get("mallory", "/stream"), ms = a.stream, o = await a.get("alice", "/stream"), as = a.stream;
  c.contain(a.tag("mallory"));
  await until(() => cut && ms.destroyed, "cut"); assert.equal(as.destroyed, false);
  await assert.rejects(m.text()); await o.body.cancel();
});

test("a lost answer is sent again and recorded once; past the hour's room every request is still counted", async () => {
  const c = fakeConsole(), a = await app(c); c.contain(a.tag("mallory"));
  await until(async () => (await a.get("mallory")).status === 403, "contained");
  const before = a.reached.length; c.loseRowAnswers = 2;
  const q = { method: "GET", url: "/x", headers: { "x-user": "mallory" } };
  for (let i = 0; i < 650; i++) assert.equal((await a.k.check(q)).contained, true);
  await until(() => c.allRows().length >= 600, "rows");
  c.inside.clear(); await until(() => c.allRows().some((r) => r.kind === "capped"), "the rest in one row");
  assert.equal(c.allRows().reduce((n, r) => n + r.n, 0), 651); assert.equal(a.reached.length, before);
});

test("wrong mount order: said at the third late sign-in, never for people simply signing in", async () => {
  const c = fakeConsole(), run = async (early) => {
    const said = [], k = createContainment({ enabled: true, app: "shop", consoleUrl: "https://console.test", orgId: ORG, tripKey: TRIP.toString("base64url"), mode: "contain", never: () => false, identify: (r) => r.user, fetch: c.fetch, onStatus: (m) => { if (!/^no file is set/.test(m)) said.push(m); } });
    open.push(() => k.close()); await k.ready();
    const mw = k.middleware(), signIn = (q, _r, n) => { if (q.headers["x-user"] && q.url !== "/login") q.user = { userId: q.headers["x-user"] }; n(); };
    const server = createServer((q, r) => { const end = () => { if (q.url === "/login") q.user = { userId: "u" }; r.end("ok"); }; if (early) mw(q, r, () => signIn(q, r, end)); else signIn(q, r, () => mw(q, r, end)); });
    await new Promise((r) => server.listen(0, "127.0.0.1", r)); open.push(() => { server.closeAllConnections(); server.close(); });
    const hit = async (p) => (await fetch(`http://127.0.0.1:${server.address().port}${p}`, { headers: { "x-user": "u" } })).text();
    await hit("/login"); await hit("/a"); await hit("/login"); await hit("/login"); await hit("/a"); await new Promise((r) => setTimeout(r, 30)); return said;
  };
  assert.match((await run(true))[0], /mounted too early/); assert.deepEqual(await run(false), []);
});

test("checkOrder reads an Express app: throws in contain mode, says it in observe mode", async () => {
  const c = fakeConsole(), a = await app(c), o = await app(c, { mode: "observe" }), signIn = () => {}, authRouter = Object.assign(() => {}, { stack: [] });
  const fn = (handle, slash = true) => ({ handle, name: "fn", slash }), route = (path) => ({ route: { path }, handle: () => {} });
  const mw = a.k.middleware(), good = [fn(signIn), route("/health"), { handle: authRouter, name: "router" }, fn(mw), route("/orders")];
  a.k.checkOrder({ _router: { stack: good } }, { signIn, before: ["/health", authRouter] }); a.k.checkOrder({ router: { stack: [fn(signIn), fn(mw)] } }, { signIn });
  for (const [stack, opt, why] of [[good, { signIn }, /2 route\(s\) are mounted before.*\/health, a router/], [[fn(mw), fn(signIn)], { signIn }, /mounted too early/], [[fn(signIn)], { signIn }, /not mounted on this app/], [[fn(mw)], { signIn }, /sign-in middleware is not mounted/], [[fn(mw)], {}, /tell this check/], [null, { signIn }, /reads an Express app/]])
    assert.throws(() => a.k.checkOrder({ _router: { stack } }, opt), why);
  o.k.checkOrder({ _router: { stack: [fn(o.k.middleware()), fn(signIn)] } }, { signIn }); assert.match(o.said[0], /mounted too early/);
});

test("checkOrder: containment and sign-in must be on the whole app; what cannot be told fails; other early functions are named", async () => {
  const c = fakeConsole(), a = await app(c), signIn = () => {}, mw = a.k.middleware(), helmet = () => {}, oops = (_e, _q, _r, _n) => {};
  const v5 = (handle, slash = true) => ({ handle, name: handle.name, slash }), v4 = (handle, fast_slash = true) => ({ handle, name: handle.name, regexp: { fast_slash } });
  const order = (...stack) => () => a.k.checkOrder({ router: { stack } }, { signIn });
  for (const v of [v4, v5]) {
    order(v(signIn), v(mw))();
    assert.throws(order(v(signIn), v(mw, false)), /contain: mounted under a path/); assert.throws(order(v(signIn, false), v(mw)), /sign-in is mounted under a path/);
    order(v(signIn), v(mw, false), v(mw))();   // under a path as well as on the whole app
    assert.throws(order(v(signIn), v(mw, false), { route: { path: "/orders" }, handle: () => {} }, v(mw)), /\/orders/);
  }
  assert.throws(order({ handle: signIn }, { handle: mw }), /cannot tell whether containment.*cannot tell whether your sign-in/);
  assert.deepEqual(a.said, []);
  order(v4(function query() {}), v4(function expressInit() {}), v4(helmet), v4(oops), v4(signIn), v4(mw))();
  assert.equal(a.said.length, 1); assert.match(a.said[0], /^1 other function\(s\) run before containment: helmet\./);
  a.k.checkOrder({ router: { stack: [v5(function other() {}), v5(signIn), v5(mw)] } }, { signIn, before: [] }); assert.match(a.said[1], /: other\./);
  a.k.checkOrder({ router: { stack: [v5(helmet), v5(signIn), v5(mw)] } }, { signIn, before: [helmet] }); assert.equal(a.said.length, 2);
  mw({ baseUrl: "/admin", headers: {}, url: "/" }, { once: () => {} }, () => {}); assert.match(a.said[2], /mounted under a path/);
});

test("a slow and flooded upload delays neither a start nor a release; one upload run at a time, a few calls each", async () => {
  const c = fakeConsole(), now = { rows: 0, most: 0, calls: 0, wait: 900, stopped: 0 }, slow = async (u, i) => {
    if (JSON.parse(i.body).kind !== "rows") return c.fetch(u, i);
    now.calls++; now.most = Math.max(now.most, ++now.rows); try { await new Promise((r) => setTimeout(r, now.wait)); return await c.fetch(u, i); } finally { now.rows--; }
  };
  const a = await app(c, { fetch: slow }), names = ["m1", "m2", "m3", "m4"], get = a.get;
  a.get = async (...x) => { const r = await get(...x); if (r.status === 403) now.stopped++; return r; };
  for (const n of names) c.contain(a.tag(n)); await until(async () => (await a.get("m4")).status === 403, "contained");
  for (const n of names) for (let i = 0; i < 200; i++) assert.equal((await a.k.check({ method: "GET", url: "/x", headers: { "x-user": n } })).contained, true);
  await until(() => now.calls >= 1, "uploading");
  let t = Date.now(); c.contain(a.tag("late")); await until(async () => (await a.get("late")).status === 403, "a new start");
  assert.ok(Date.now() - t < 2_000, `started after ${Date.now() - t} ms`);
  t = Date.now(); c.inside.delete(a.tag("m1")); await until(async () => (await a.get("m1")).status === 200, "a release");
  assert.ok(Date.now() - t < 2_000, `released after ${Date.now() - t} ms`);
  assert.equal(now.most, 1); assert.ok(c.allRows().length < 200, "still uploading all the while");
  now.wait = 0; await a.k.close();
  assert.equal(c.allRows().length, 800 + now.stopped, "close sends the rest");
});

test("a console whose hour is full, or that does not answer, is asked once a turn and gets everything later", async () => {
  const c = fakeConsole(), a = await app(c); c.contain(a.tag("mallory")); await until(async () => (await a.get("mallory")).status === 403, "contained");
  c.full = true; for (let i = 0; i < 100; i++) await a.k.check({ method: "GET", url: "/x", headers: { "x-user": "mallory" } });
  const p = c.pulls, n = c.rowCalls ?? 0; await until(() => c.pulls >= p + 3, "pulls"); assert.ok(c.rowCalls - n <= 4, `${c.rowCalls - n} calls`);
  c.full = false; await until(() => c.allRows().length === 101, "all of them");
});

test("off and bad settings: off passes everything and calls nobody; a missing never or identify throws", async () => {
  const c = fakeConsole(), base = { enabled: true, app: "shop", consoleUrl: "https://console.test", orgId: ORG, tripKey: TRIP.toString("base64url"), identify: () => null, never: () => false, fetch: c.fetch, onStatus: () => {} };
  for (const o of [{ ...base, enabled: undefined }, { ...base, enabled: "true" }, { enabled: true, onStatus: () => {} }]) {
    const k = createContainment(o); let n = 0; k.middleware()({}, {}, () => n++); assert.deepEqual([k.enabled, n], [false, 1]); await k.caught({ userId: "x" }, CANARY); await k.close();
  }
  assert.equal(c.raw.length, 0);
  for (const bad of [{ never: undefined }, { identify: undefined }, { mode: "block" }, { minutes: 1441 }, { minutes: 0 }, { pullSeconds: 60 }, { consoleUrl: "http://console.test" }, { orgId: "x" }, { tripKey: "short" }, { app: "My shop" }, { file: 1 }, { withoutList: "no" }]) assert.throws(() => createContainment({ ...base, ...bad }), Error, JSON.stringify(bad));
});

test("the same user id in two apps is two people: caught in staging, still served in production; no app name = off", async () => {
  const c = fakeConsole(), prod = await app(c, { app: "shop-production", automatic: true }), staging = await app(c, { app: "shop-staging", automatic: true });
  await staging.k.caught({ userId: "5" }, CANARY);
  assert.equal(c.caught[0].app, "shop-staging"); assert.notEqual(prod.k.tag("5"), staging.k.tag("5"));
  const p = c.pulls; await until(() => c.pulls >= p + 3, "both have the list");
  assert.deepEqual([(await staging.get("5")).status, (await prod.get("5")).status], [403, 200]);
  const said = [], k = createContainment({ enabled: true, consoleUrl: "https://console.test", orgId: ORG, tripKey: TRIP.toString("base64url"), identify: () => null, never: () => false, fetch: c.fetch, onStatus: (m) => said.push(m) });
  assert.equal(k.enabled, false); assert.match(said[0], /^off: no app name/);
});

test("the notice: only for a contained user, only while the console says exactly yes, kept with the saved list", async () => {
  const c = fakeConsole(), dir = mkdtempSync(join(tmpdir(), "xw-notice-")), file = join(dir, "contained.json");
  open.push(() => rmSync(dir, { recursive: true, force: true }));
  const s = await app(c, { file }), q = { url: "/a", headers: { "x-user": "u1" } };
  c.contain(s.tag("u1"));
  await until(async () => (await s.k.check(q)).contained, "contained");
  assert.deepEqual(await s.k.check(q), { contained: true, status: 403 }, "off by default");
  c.notice = "yes"; const n = c.pulls; await until(() => c.pulls > n + 1, "two more lists");
  assert.equal((await s.k.check(q)).message, undefined, "only true switches it on");
  c.notice = true; await until(async () => (await s.k.check(q)).message, "notice on");
  assert.equal((await s.k.check(q)).message, api.NOTICE);
  assert.deepEqual(await s.k.check({ url: "/a", headers: { "x-user": "u2" } }), { contained: false });
  await until(() => readFileSync(file, "utf8").includes("notice"), "saved");
  const down = fakeConsole(); down.down = true;
  assert.equal((await (await app(down, { file })).k.check(q)).message, api.NOTICE, "after a restart with the console down");
  c.notice = false; await until(async () => !(await s.k.check(q)).message, "off again");
  assert.doesNotMatch(api.NOTICE, /logged|record|authori[sz]|illegal|attack|intruder|caught|contain|decoy|trap|fake|monitor|https?:|\u2014/i);
});

test("a restart while the console is down: the saved list still holds, only its owner can read it, and it has no user id", async () => {
  const dir = mkdtempSync(join(tmpdir(), "contained-")), file = join(dir, "list.json"), c = fakeConsole(), a = await app(c, { file }); open.push(() => rmSync(dir, { recursive: true, force: true }));
  c.contain(a.tag("mallory")); c.contain(a.tag("short"), 3_000); await until(() => { try { return readFileSync(file, "utf8").includes(a.tag("short")); } catch { return false; } }, "saved");
  assert.equal(statSync(file).mode & 0o777, 0o600); assert.doesNotMatch(readFileSync(file, "utf8"), /mallory/); assert.equal(readdirSync(dir).length, 1);
  c.down = true;
  const b = await app(c, { file }); assert.deepEqual([(await b.get("mallory")).status, (await b.get("alice")).status], [403, 200]);
  await until(async () => (await b.get("short")).status === 200, "its time ends without the console");
  c.down = false; c.inside.clear(); await until(async () => (await b.get("mallory")).status === 200, "released once the console is back");
  await until(() => !readFileSync(file, "utf8").includes(a.tag("mallory")), "the file follows");
});

test("a saved list that was changed, is another organization's, is old or open to others is not used and said; then withoutList decides", async () => {
  const dir = mkdtempSync(join(tmpdir(), "contained-")), file = join(dir, "list.json"), c = fakeConsole(), a = await app(c); open.push(() => rmSync(dir, { recursive: true, force: true }));
  c.down = true;
  const entry = { h: a.tag("mallory"), exp: Date.now() + HOUR, q: "a".repeat(64) }, text = (o = {}) => JSON.stringify({ orgId: ORG, kind: "pull", nonce: "x", state: "on", entries: [entry], ...o });
  const put = (t, at = Date.now(), key = KEY, mode = 0o600) => { rmSync(file, { force: true }); writeFileSync(file, JSON.stringify({ v: 1, text: t, sig: signAnswer(key, at, t) }), { mode }); chmodSync(file, mode); };
  put(text()); const good = await app(c, { file }); assert.equal((await good.get("mallory")).status, 403);
  for (const [why, set] of [[/not signed by your console/, () => put(text(), Date.now(), randomBytes(32))], [/not signed by your console/, () => put(text({ orgId: randomUUID() }))], [/not signed by your console/, () => put(text({ kind: "caught" }))], [/older than 24 hours/, () => put(text(), Date.now() - 25 * HOUR)],
    [/mode 600/, () => put(text(), Date.now(), KEY, 0o644)], [/damaged/, () => { rmSync(file); writeFileSync(file, "{", { mode: 0o600 }); }], [/it is a link/, () => { rmSync(file); symlinkSync("/etc/hosts", file); }]]) {
    set(); const s = await app(c, { file }); assert.match(s.said[0], why); assert.match(s.said[1], /Everybody is served until the console answers/); assert.equal((await s.get("mallory")).status, 200, "the default keeps serving");
  }
  const r = await app(c, { file, withoutList: "refuse" }); assert.deepEqual([(await r.get("alice")).status, (await r.get(null)).status, (await r.get("staff")).status, (await r.upgrade("alice")).status], [503, 200, 200, 503]);
  assert.deepEqual(await r.k.check({ headers: { "x-user": "alice" } }), { contained: false, status: 503 });
  c.down = false; await until(async () => (await r.get("alice")).status === 200, "the console answers");
});

test("never() matches staff kept as numbers when an event names them as text; upgrade needs its own reader", async () => {
  const staff = new Set([7]), c = fakeConsole(), a = await app(c, { automatic: true, never: ({ userId }) => staff.has(userId) });
  await a.k.caught({ userId: "7", sessionId: null }, CANARY); assert.equal(c.caught.length, 0);
  await a.k.caught({ userId: "07" }, CANARY); assert.equal(c.caught.length, 1, "another id");
  assert.throws(() => a.k.upgrade(() => {}), /raw upgrade request/);
});

test("onStatus, onError, never and identify that throw or return a failing promise never end the app; a never() that promises starts nothing", async (t) => {
  const lost = [], on = (e) => lost.push(e); process.on("unhandledRejection", on); t.after(() => process.off("unhandledRejection", on));
  for (const f of [() => { throw new Error("down"); }, async () => { throw new Error("down"); }]) for (const name of ["onStatus", "onError", "never", "identify"]) for (const mode of ["observe", "contain"]) {
    const kinds = [], o = { enabled: true, app: "shop", consoleUrl: "https://console.test", orgId: ORG, tripKey: TRIP.toString("base64url"), mode, automatic: true, never: () => false, identify: () => ({ userId: "1" }), onError: () => {}, onStatus: () => {}, fetch: async (_u, i) => { kinds.push(JSON.parse(i.body).kind); throw new Error("down"); }, [name]: f };
    const k = createContainment(o); await k.ready(); await k.caught({ userId: "1" }, { reason: "canary_key" });
    assert.equal(kinds.includes("caught"), name !== "never", `${name} ${mode}`); assert.deepEqual(await k.check({ headers: {} }), { contained: false }); await k.close();
  }
  await new Promise((r) => setTimeout(r, 20)); assert.deepEqual(lost, []);
});
