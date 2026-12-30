// approvals.js against a small console that checks every signature and keeps the approvals: ask, approve, one use, the ways
// it must refuse (block mode) and the ways it must stand aside (observe mode, no connection, plan ended).
import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { createHmac, randomBytes, randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import * as api from "../approvals.js";
import { defendKey, signAnswer, DEFEND_SIGNATURE_HEADER } from "./console-helpers.js";
const { createApprovals } = api;

const ORG = randomUUID(), TRIP = randomBytes(32), KEY = defendKey(TRIP);
const conn = { enabled: true, app: "shop-production", consoleUrl: "https://console.test", orgId: ORG, tripKey: TRIP.toString("base64url"), identify: (r) => r.user ?? null, onStatus: () => {} };
const EXPORT = "customers.export";
const req = (o = {}) => ({ method: "GET", url: "/api/export?all=1", headers: {}, httpVersionMajor: 1, user: { userId: "alice@example.com" }, ...o });
const tick = () => new Promise((r) => setTimeout(r, 20));

function fakeConsole() {
  const c = { rows: [], calls: [], down: false, plan: true, tamper: null, raw: [] };
  c.fetch = async (url, init) => {
    if (c.down) throw new Error("connect ECONNREFUSED");
    assert.equal(url, "https://console.test/api/defend/stepup"); assert.equal(init.redirect, "error");
    const m = /^t=(\d+),v1=([0-9a-f]{64})$/.exec(init.headers[DEFEND_SIGNATURE_HEADER]);
    assert.equal(m[2], createHmac("sha256", KEY).update(`${m[1]}.${init.body}`).digest("hex"));
    c.raw.push(init.body);
    const b = JSON.parse(init.body); c.calls.push(b);
    const same = (r) => r.identityTag === b.identityTag && r.action === b.action && r.scopeTag === b.scopeTag;
    let out;
    if (!c.plan) out = { state: "off" };
    else if (b.kind === "status") out = { state: "on" };
    else if (b.kind === "ask") {
      let r = c.rows.find((x) => same(x) && x.status !== "used");
      if (!r) c.rows.push(r = { ...b, id: randomUUID(), status: b.observed ? "observed" : "waiting" });
      out = { state: r.status, requestId: r.id };
    } else {
      const r = c.rows.find((x) => x.id === b.requestId && same(x) && x.status === "approved");
      if (r) r.status = "used";
      out = { state: r ? "spent" : "not_spent" };
    }
    const at = Date.now(), text = JSON.stringify({ orgId: ORG, kind: b.kind, nonce: b.nonce, ...out });
    const res = { text, sig: signAnswer(KEY, at, text) };
    c.tamper?.(res, b);
    return new Response(res.text, { status: 200, headers: { [DEFEND_SIGNATURE_HEADER]: res.sig } });
  };
  return c;
}
/** each call is a separate app server (its own memory). */
const app = (c, o = {}) => createApprovals({ ...conn, mode: "block", fetch: c.fetch, ...o });

test("approvals.d.ts declares exactly the runtime exports", () => {
  const dts = readFileSync(new URL("../approvals.d.ts", import.meta.url), "utf8");
  assert.deepEqual([...dts.matchAll(/^export declare (?:function|const) ([A-Za-z_$][\w$]*)/gm)].map((m) => m[1]).sort(), Object.keys(api).sort());
});

test("block: held until approved, then exactly once, then held again (replay)", async () => {
  const c = fakeConsole(), a = app(c);
  const first = await a.check(req(), EXPORT);
  assert.deepEqual([first.held, first.status, first.reason, first.action], [true, 403, "approval_required", "customers.export"]);
  assert.equal(c.rows.length, 1);
  c.rows[0].status = "approved";
  const ok = await app(c).check(req(), EXPORT);
  assert.deepEqual([ok.held, ok.requestId], [false, c.rows[0].id]);
  assert.equal(c.rows[0].status, "used");
  assert.equal((await app(c).check(req(), EXPORT)).reason, "approval_required", "the same request again needs a new approval");
  assert.equal(c.rows.length, 2);
});

test("two servers spend the same approval at once: one goes through", async () => {
  const c = fakeConsole();
  await app(c).check(req(), EXPORT); c.rows[0].status = "approved";
  const out = await Promise.all([app(c).check(req(), EXPORT), app(c).check(req(), EXPORT)]);
  assert.deepEqual(out.map((v) => v.held).sort(), [false, true]);
  assert.equal(out.find((v) => v.held).reason, "approval_used");
});

test("an approval is for one person, one action and one exact request", async () => {
  const c = fakeConsole();
  await app(c).check(req(), EXPORT); c.rows[0].status = "approved";
  for (const other of [{ user: { userId: "bob" } }, { url: "/api/export?all=2" }, { url: "/api/export/x?all=1" }, { method: "POST", body: { a: 1 } }])
    assert.equal((await app(c).check(req(other), EXPORT)).held, true, JSON.stringify(other));
  assert.equal((await app(c).check(req(), "customers.wipe")).held, true, "another action");
  assert.equal(c.rows[0].status, "approved");
  assert.equal((await app(c).check(req(), EXPORT)).held, false);
});

test("a refusal is shown as one; a client header never counts as an approval", async () => {
  const c = fakeConsole();
  await app(c).check(req({ headers: { "x-xtarwall-step-up": `xsu1.${"a".repeat(32)}.zzzzzzz.x` } }), EXPORT); c.rows[0].status = "refused";
  assert.equal((await app(c).check(req(), EXPORT)).reason, "refused");
});

test("the console is down, unsigned, replayed or answering another call: block refuses, observe lets everything through", async () => {
  const errors = [], c = fakeConsole(), onError = (e) => errors.push(e);
  await app(c).check(req(), EXPORT); c.rows[0].status = "approved";
  let old = null;
  const bad = {
    down: () => { c.down = true; },
    unsigned: () => { c.tamper = (r) => { r.sig = ""; }; },
    forged: () => { c.tamper = (r) => { r.sig = signAnswer(randomBytes(32), Date.now(), r.text); }; },
    "changed body": () => { c.tamper = (r) => { r.text = r.text.replace("approved", "approveD"); }; },
    old: () => { c.tamper = (r) => { r.sig = signAnswer(KEY, Date.now() - 600_000, r.text); }; },
    "an earlier answer": () => { c.tamper = (r) => { old ??= { ...r }; r.text = old.text; r.sig = old.sig; }; },
    "a forged off": () => { c.tamper = (r) => { r.text = r.text.replace(/"state":"\w+"/, '"state":"off"'); }; },
  };
  for (const [name, set] of Object.entries(bad)) {
    c.down = false; c.tamper = null; set();
    if (name === "an earlier answer") await app(c, { onError }).check(req({ url: "/api/export?first" }), EXPORT);
    const v = await app(c, { onError }).check(req(), EXPORT);
    assert.deepEqual([v.held, v.reason], [true, "store_error"], name);
    assert.equal((await app(c, { onError, mode: "observe" }).check(req(), EXPORT)).held, false, `observe: ${name}`);
  }
  await tick();
  assert.ok(errors.length >= 7);
  // the answer to the spend itself is lost: refused, never let through on a guess
  c.tamper = (r, b) => { if (b.kind === "spend") r.sig = ""; };
  assert.equal((await app(c, { onError }).check(req(), EXPORT)).reason, "store_error");
});

test("observe: nothing is held or delayed, and the console sees what would have been", async () => {
  const c = fakeConsole(), a = app(c, { mode: "observe" });
  const slow = c.fetch; let release; const gate = new Promise((r) => { release = r; });
  const b = createApprovals({ ...conn, fetch: async (...x) => { await gate; return slow(...x); } });
  assert.deepEqual(await b.check(req(), EXPORT), { held: false, action: "customers.export" }, "does not wait for the console");
  release(); await tick();
  assert.deepEqual(c.rows.map((r) => [r.status, r.observed]), [["observed", true]]);
  await a.check(req(), EXPORT); await a.check(req(), EXPORT); await tick();
  assert.equal(c.calls.filter((x) => x.kind === "ask").length, 2, "one ask per server for repeats");
});

test("plan ended: a signed off stands aside and says so once; it comes back on its own", async () => {
  const c = fakeConsole(), said = []; let t = Date.now();
  c.plan = false;
  const a = app(c, { onStatus: (m) => said.push(m), now: () => t });
  for (let i = 0; i < 3; i++) assert.equal((await a.check(req(), EXPORT)).held, false);
  assert.equal((await a.check(req({ user: null }), EXPORT)).held, false);
  assert.deepEqual(said, ["off: this organization is not on XDefeat, so dangerous actions are not held"]);
  assert.deepEqual(c.calls.map((x) => x.kind), ["status"], "asked once at the start; without the plan no action is asked about");
  c.down = true; t += 61_000;
  for (let i = 0; i < 3; i++) { assert.equal((await a.check(req(), EXPORT)).held, false, "a console that is down does not change the last signed word"); await tick(); }
  c.down = false; c.plan = true;
  assert.equal((await a.check(req(), EXPORT)).held, false, "nobody waits while it looks again"); await tick();
  assert.equal((await a.check(req(), EXPORT)).held, true);
});

test("off without a connection or without enabled (said once); half a connection or a wrong mode throws", async () => {
  for (const o of [{}, { enabled: true }, { ...conn, enabled: false }]) {
    const said = [], a = createApprovals({ ...o, onStatus: (m) => said.push(m) });
    assert.equal(a.enabled, false); assert.deepEqual(await a.check(req(), EXPORT), { held: false, action: null });
    let n = 0; for (const m of [a.middleware(), a.hold("x.y"), a.reads()]) m({}, {}, () => n++);
    assert.equal(n, 3); assert.equal(said.length, 1);
  }
  assert.throws(() => createApprovals({ ...conn, tripKey: undefined }), /tripKey/);
  assert.throws(() => createApprovals({ ...conn, tripKey: "short" }), /tripKey/);
  assert.throws(() => createApprovals({ ...conn, orgId: "x" }), /orgId/);
  assert.throws(() => createApprovals({ ...conn, consoleUrl: "http://console.test" }), /https/);
  assert.throws(() => createApprovals({ ...conn, mode: "Block" }), /mode must be/);
  assert.throws(() => createApprovals({ ...conn, identify: undefined }), /identify/);
  for (const app of [undefined, "Shop Production"]) assert.throws(() => createApprovals({ ...conn, app }), /app is required/);
  assert.throws(() => createApprovals({ ...conn }).hold("Not OK"), /action must match/);
});

test("block: nobody signed in, an unreadable path and an unreadable body are refused and never asked about", async () => {
  const c = fakeConsole(), a = app(c, { onError: () => {} });
  assert.equal((await a.check(req({ user: null }), EXPORT)).reason, "no_identity");
  assert.equal((await app(c, { identify: () => { throw new Error("x"); }, onError: () => {} }).check(req(), EXPORT)).reason, "no_identity");
  assert.equal((await a.check(req({ method: "POST", headers: { "content-length": "9" } }), EXPORT)).reason, "unreadable_request", "a body nobody parsed");
  assert.equal(c.rows.length, 0);
});

test("only tags leave the app: no user id, query, body or header; the note is one clean line", async () => {
  const c = fakeConsole();
  await app(c, { describe: (r, action) => `Export\n‮${action} ${"x".repeat(300)}` })
    .check(req({ method: "POST", url: "/api/export?token=S3CR3T", body: { card: "4242" }, headers: { cookie: "sid=C00KIE", "content-length": "15" } }), EXPORT);
  const wire = c.raw.join("");
  for (const secret of ["alice", "S3CR3T", "4242", "C00KIE", "card"]) assert.ok(!wire.includes(secret), secret);
  const ask = c.calls.at(-1);
  assert.deepEqual([ask.app, ask.path, ask.hasQuery, ask.hasBody, ask.method], ["shop-production", "/api/export", true, true, "POST"]);
  assert.ok(ask.note.length <= 200 && ask.note.startsWith("Export  customers.export"));
  assert.equal(app(c).tag("alice@example.com"), ask.identityTag.slice(0, 12));
});

test("over HTTP: hold(action) on one route, the 403 body, and the read limit that halves on a warning sign", async (t) => {
  const c = fakeConsole(), a = app(c, { readLimit: { perHour: 12 } });
  const hold = a.hold("customers.delete"), reads = a.reads(), user = { userId: 7 };
  const server = createServer((q, r) => { q.user = user; (q.url === "/read" ? reads : hold)(q, r, () => { r.end("done"); }); });
  await new Promise((r) => server.listen(0, "127.0.0.1", r)); t.after(() => server.close());
  const base = `http://127.0.0.1:${server.address().port}`;
  const held = await fetch(`${base}/customers/9`, { method: "DELETE" });
  assert.equal(held.status, 403);
  const j = await held.json();
  assert.deepEqual([j.reason, j.action, j.requestId], ["approval_required", "customers.delete", c.rows[0].id]);
  c.rows[0].status = "approved"; await new Promise((r) => setTimeout(r, 2_050));  // past the short memory of the last answer
  assert.equal(await (await fetch(`${base}/customers/9`, { method: "DELETE" })).text(), "done");
  const read = async () => (await fetch(`${base}/read`)).status;
  for (let i = 0; i < 6; i++) assert.equal(await read(), 200);
  a.drift({ userId: "7", sessionId: null }, "canary");
  assert.equal(await read(), 429, "12 an hour became 6");
});

test("one approval, another file, app, host or a rewritten address: held, and the approval stays unused", async () => {
  const c = fakeConsole(), post = (o = {}) => req({ method: "POST", body: { note: "same" }, headers: { host: "a.example" }, ...o });
  await app(c).check(post(), EXPORT); c.rows[0].status = "approved";
  for (const file of [{ originalname: "a.csv" }, { originalname: "b.csv" }]) assert.equal((await app(c).check(post({ file }), EXPORT)).reason, "unreadable_request");
  assert.equal((await app(c).check(post({ files: [{ originalname: "a.csv" }] }), EXPORT)).reason, "unreadable_request");
  assert.equal((await app(c).check(post({ headers: { host: "a.example", "content-type": "Multipart/Form-Data; boundary=x" } }), EXPORT)).reason, "unreadable_request");
  assert.equal((await app(c).check(post({ url: "http://b.example/api/export?all=1" }), EXPORT)).reason, "unreadable_request");
  assert.equal(c.rows.length, 1, "none of these was asked about");
  assert.equal((await app(c).check(post({ originalUrl: "/public?all=1" }), EXPORT)).reason, "approval_required");
  assert.deepEqual([c.calls.at(-1).path, c.calls.at(-1).note], ["/api/export", "Asked for as /public."]);
  assert.equal((await app(c, { app: "shop-staging" }).check(post(), EXPORT)).reason, "approval_required");
  assert.equal((await app(c).check(post({ headers: { host: "b.example" } }), EXPORT)).reason, "approval_required");
  assert.equal(c.rows[0].status, "approved"); assert.equal((await app(c).check(post(), EXPORT)).held, false);
  assert.equal((await app(c, { mode: "observe" }).check(post({ file: {  originalname: "a" } }), EXPORT)).held, false, "observe holds nothing");
});

test("the read limit counts while the plan is not known yet; only a signed off skips it", async () => {
  const run = async (set, n = 5) => {
    const c = fakeConsole(); set(c);
    const a = app(c, { readLimit: { perHour: 3 }, onError: () => {} }), reads = a.reads(), out = [];
    for (let i = 0; i < n; i++) { const r = { setHeader() {}, end() { out.push(this.statusCode); } }; reads(req(), r, () => out.push(200)); if (i === 0) await tick(); }
    return out;
  };
  assert.deepEqual(await run((c) => { c.down = true; }), [200, 200, 200, 429, 429], "console down since the start");
  assert.deepEqual(await run((c) => { c.tamper = (r) => { r.sig = ""; r.text = r.text.replace(/"state":"\w+"/, '"state":"off"'); }; }), [200, 200, 200, 429, 429], "an unsigned off");
  assert.deepEqual(await run((c) => { c.plan = false; }), [200, 200, 200, 200, 200], "a signed off");
});

/** the parts of an Express router that matter here, step for step: how it reads the address (parseurl), enters a mount path and
 *  leaves it again. layers: [mount path or null for a route, route path, handler]. */
function router(...layers) {
  const parse = (q) => { const url = q.url, was = q._parsedUrl; if (was && was._raw === url) return was; const i = url.indexOf("?"); return (q._parsedUrl = { pathname: url[0] === "/" ? (i < 0 ? url : url.slice(0, i)) : null, _raw: url }); };
  return (q, r, done) => {
    let i = 0, removed = "", slash = false; const parent = q.baseUrl || ""; q.baseUrl = parent;
    const next = () => {
      if (slash) { q.url = q.url.slice(1); slash = false; }
      if (removed) { q.baseUrl = parent; q.url = removed + q.url; removed = ""; }
      const path = parse(q).pathname; if (path === null) return done?.();
      while (i < layers.length) {
        const [mount, route, fn] = layers[i++];
        if (route !== null ? path !== route : mount !== "" && path !== mount && !path.startsWith(`${mount}/`)) continue;
        if (mount) { removed = mount; q.url = q.url.slice(mount.length); if (q.url[0] !== "/") { q.url = `/${q.url}`; slash = true; } q.baseUrl = parent + mount; }
        return fn(q, r, next);
      }
      done?.();
    };
    next();
  };
}
/** an app: ["", null, handler] runs on every path, [null, "/x", handler] is a route, ["/x", null, router] a mounted router. */
async function serve(t, ...layers) {
  const handle = router(...layers, ["", null, (_q, r) => { r.statusCode = 404; r.end("404"); }]);
  const server = createServer((q, r) => { q.user = { userId: 7 }; q.originalUrl = q.url; q.handle = handle; handle(q, r); });
  await new Promise((r) => server.listen(0, "127.0.0.1", r)); t.after(() => { server.closeAllConnections(); server.close(); });
  return async (p, init) => { const r = await fetch(`http://127.0.0.1:${server.address().port}${p}`, init), text = await r.text(); return [r.status, r.status === 403 ? JSON.parse(text).reason : text]; };
}
const to = (from, into) => ["", null, (q, _r, n) => { if (q.url.startsWith(from)) q.url = into + q.url.slice(from.length); n(); }];



test("tenant: an approval for one customer is not one for another; without a tenant the action is refused, ordinary requests are not", async () => {
  const c = fakeConsole(), errors = [], o = { tenant: (r) => r.headers["x-tenant-id"], onError: (e) => errors.push(e) }, at = (t, more = {}) => req({ headers: { host: "shop.example", ...(t ? { "x-tenant-id": t } : {}) }, ...more });
  assert.equal((await app(c, o).check(at("A"), EXPORT)).reason, "approval_required");
  assert.deepEqual([c.calls.at(-1).tenant, c.calls.at(-1).host], ["A", "shop.example"], "the approver sees both");
  c.rows[0].status = "approved";
  assert.equal((await app(c, o).check(at("B"), EXPORT)).reason, "approval_required"); assert.equal(c.rows[0].status, "approved");
  const asked = c.rows.length;
  for (const tenant of [() => undefined, () => "", () => "x".repeat(101), () => "a\nb", () => { throw new Error("db"); }, async () => "A"]) assert.equal((await app(c, { ...o, tenant }).check(at("A"), EXPORT)).reason, "no_tenant");
  assert.equal((await app(c, o).check(at(null), EXPORT)).reason, "no_tenant"); assert.equal(c.rows.length, asked, "never asked about");
  assert.equal((await app(c, { ...o, mode: "observe" }).check(at(null), EXPORT)).held, false);
  assert.equal((await app(c, o).check(at("A"), EXPORT)).held, false); assert.equal(errors.length, 1);
  assert.throws(() => app(c, { tenant: "A" }), /tenant must be a function/);
});

test("one person's many open asks do not take the places of others", async () => {
  const c = fakeConsole(); let release; const gate = new Promise((r) => { release = r; }), slow = c.fetch;
  const a = app(c, { fetch: async (...x) => { await gate; return slow(...x); } }), flood = Array.from({ length: 64 }, (_, i) => a.check(req({ url: `/api/export?n=${i}` }), EXPORT));
  const other = a.check(req({ user: { userId: "bob" } }), EXPORT); release();
  assert.equal((await other).reason, "approval_required"); assert.equal((await Promise.all(flood)).filter((v) => v.reason === "too_many_requests").length, 56);
});

test("hold(action, handler): whatever address led there, the check runs right before the code; approved, it runs once", async (t) => {
  const c = fakeConsole(), a = app(c), ran = [], run = a.hold(EXPORT, (_q, r) => { ran.push(EXPORT); r.end("EXPORT"); }), ordinary = (_q, r) => { ran.push("post"); r.end("post"); };
  const late = ["", null, async (q, _r, n) => { if (q.url.startsWith("/late")) { await tick(); q.url = q.url.slice(5); } n(); }], method = ["", null, (q, _r, n) => { q.method = q.headers["x-http-method-override"] ?? q.method; n(); }];
  const byMethod = (q, r, n) => (q.method === "DELETE" ? run : ordinary)(q, r, n);
  const get = await serve(t, to("/go/", "/api/"), late, method,
    [null, "/direct", (q, r, n) => { q.url = "/api/export"; return run(q, r, n); }], [null, "/loop", (q, r) => { q.url = "/api/export"; q.handle(q, r); }], [null, "/items", byMethod],
    ["", null, (q, _r, n) => { if (q.url.startsWith("/base/")) { q.url = q.url.slice(5); q.baseUrl = "/base"; } n(); }],
    ["/api", null, router([null, "/export", run], [null, "/users", ordinary])], ["/v1", null, router(["/api", null, router([null, "/export", run])])]);
  const ways = [["/api/export"], ["/go/export"], ["/late/api/export"], ["/direct"], ["/loop"], ["/base/api/export"], ["/v1/api/export"], ["/items", { method: "POST", headers: { "x-http-method-override": "DELETE" } }]];
  for (const [p, init] of ways) assert.deepEqual(await get(p, init), [403, "approval_required"], p);
  assert.deepEqual(ran, []); assert.equal(c.rows.length, ways.length, "each asked for on its own");
  for (const r of c.rows) r.status = "approved"; await new Promise((r) => setTimeout(r, 2_050));
  for (const [p, init] of ways) assert.deepEqual(await get(p, init), [200, "EXPORT"], p);
  assert.equal(ran.length, ways.length);
  assert.deepEqual([await get("/items", { method: "POST" }), await get("/api/users"), await get("/none")], [[200, "post"], [200, "post"], [404, "404"]]);
});

test("the redirect that once ended the app: 1,000 signed-out requests, one answer each, and the app keeps serving", async (t) => {
  const c = fakeConsole(); let ran = 0;
  const a = app(c, { identify: () => null, dangerous: [{ action: EXPORT, path: "/api/export" }] });
  const get = await serve(t, ["", null, a.middleware()], [null, "/go", (q, r) => { q.url = "/api/export"; q.handle(q, r); }], [null, "/api/export", a.hold(EXPORT, () => { ran++; })], [null, "/ok", (_q, r) => r.end("ok")]);
  for (let i = 0; i < 20; i++) assert.ok((await Promise.all(Array.from({ length: 50 }, () => get("/go")))).every(([s, why]) => s === 403 && why === "no_identity"));
  assert.equal(ran, 0); assert.deepEqual(await get("/ok"), [200, "ok"]);
});

test("the request object is left alone: no new, changed, wrapped or frozen property", async () => {
  const c = fakeConsole(), shape = (o) => JSON.stringify(Object.entries(Object.getOwnPropertyDescriptors(o)).map(([k, d]) => [k, d.writable, d.configurable, "value" in d])), a = app(c, { dangerous: [{ action: EXPORT, path: "/api/export" }] });
  const q = req(), before = shape(q), url = q.url, res = () => ({ headersSent: false, statusCode: 200, setHeader() {}, once() {}, end() { this.headersSent = true; } });
  a.middleware()(q, res(), () => {}); await a.hold(EXPORT, () => {})(q, res(), () => {});
  assert.equal(shape(q), before); assert.ok(Object.isExtensible(q)); q.url = "/other"; assert.equal(q.url, "/other"); assert.notEqual(q.url, url);
  assert.equal(c.rows.length, 1); await a.hold(EXPORT, () => {})(Object.freeze(req()), res(), () => {}); assert.equal(c.rows.length, 1, "a frozen one works the same");
});

test("two holds on one route: the same action is one approval, two actions need both", async (t) => {
  const c = fakeConsole(), a = app(c), end = (_q, r) => r.end("done"), both = (x, y) => (q, r, n) => x(q, r, () => y(q, r, n));
  const get = await serve(t, [null, "/same", both(a.hold(EXPORT), a.hold(EXPORT, end))], [null, "/two", both(a.hold("a.one"), a.hold("a.two", end))]);
  const approve = async () => { for (const r of c.rows) if (r.status === "waiting") r.status = "approved"; await new Promise((r) => setTimeout(r, 2_050)); };
  assert.equal((await get("/same"))[0], 403); await approve(); assert.deepEqual(await get("/same"), [200, "done"]); assert.equal(c.rows.length, 1);
  assert.equal((await get("/two"))[0], 403); await approve();
  assert.equal((await get("/two"))[0], 403, "the second action was not approved"); await approve();
  assert.equal((await get("/two"))[0], 403, "the first approval was used by the request that was held"); await approve();
  assert.deepEqual(await get("/two"), [200, "done"]);
});

test("address rules only list: nothing is refused, the forgotten hold is said once and shown in the console", async (t) => {
  const c = fakeConsole(), said = [], a = app(c, { onStatus: (m) => said.push(m), dangerous: [{ action: EXPORT, path: "/api/export" }, { action: "items.delete", path: "/items", methods: ["DELETE"] }] }), end = (_q, r) => r.end("ran");
  const get = await serve(t, ["", null, a.middleware()], to("/go/", "/api/"), [null, "/api/export", end], [null, "/api/export/held", a.hold("other.name", end)], [null, "/items", end], [null, "/api/export/moved", (_q, r) => { r.statusCode = 302; r.end(); }]);
  for (const p of ["/api/export", "/go/export", "/api/export?again"]) assert.deepEqual(await get(p), [200, "ran"], p);
  assert.deepEqual(await get("/items"), [200, "ran"]); assert.equal((await get("/api/export/none"))[0], 404); await tick();
  assert.equal(said.length, 2); assert.match(said[0], /^Addresses in dangerous are only watched\. No approvals\.hold\(\) for: customers\.export, items\.delete$/); assert.match(said[1], /"customers\.export" was reached without a hold/);
  assert.deepEqual(c.rows.map((r) => [r.path, r.status, r.observed, r.noHold]), [["/api/export", "observed", true, true], ["/api/export", "observed", true, true], ["/api/export", "observed", true, true]]);
  assert.equal((await get("/api/export/moved", { redirect: "manual" }))[0], 302); await tick(); assert.deepEqual([c.rows.at(-1).path, c.rows.at(-1).noHold], ["/api/export/moved", true], "a form app answers with a redirect");
  assert.equal((await get("/api/export/held"))[0], 403); await tick(); assert.equal(c.rows.at(-1).noHold, false);
  const alone = []; app(fakeConsole(), { onStatus: (m) => alone.push(m), dangerous: [{ action: EXPORT, path: "/x" }] }).middleware()(req(), { once() {} }, () => {});
  assert.match(alone[0], /^mode is block but nothing is blocked\. .*No approvals\.hold\(\) for: customers\.export$/);
  for (const bad of [{ action: "Not OK", path: "/x" }, { action: EXPORT, path: "x" }, { action: EXPORT, path: "/x?y" }]) assert.throws(() => app(c, { dangerous: [bad] }), /action must match|must be a plain one/);
});

test("without the plan, in observe mode and when off, the handler runs as if nothing were there, from the first request on", async () => {
  const boom = new Error("mine"), res = { headersSent: false, setHeader() {}, end() { this.said = this.statusCode; } };
  for (const [name, set, o] of [["no plan", (c) => { c.plan = false; }, {}], ["observe", () => {}, { mode: "observe" }], ["observe, console down", (c) => { c.down = true; }, { mode: "observe" }], ["off", () => {}, { enabled: false }]]) {
    const c = fakeConsole(); set(c); let ran = 0; const errors = [], a = app(c, { ...o, onError: () => {} });
    for (const user of [null, { userId: 1 }]) await a.hold(EXPORT, () => { ran++; })(req({ user, headers: { "content-type": "multipart/form-data" } }), res, () => {});
    assert.deepEqual([ran, res.said], [2, undefined], name);
    const held = (f) => (async () => a.hold(EXPORT, f)(req(), res, (e) => errors.push(e)))().catch((e) => errors.push(e));
    await held(() => { throw boom; }); await held(async () => { throw boom; });
    assert.deepEqual(errors, [boom, boom], `${name}: the handler's own error reaches the app once`);
  }
});

test("a console that never answers: one refusal inside the time limit; a late answer or an answer already sent runs nothing", async () => {
  let ran = 0; const errors = [], sent = [], res = (o = {}) => ({ headersSent: false, writableEnded: false, setHeader() { if (this.headersSent) throw new Error("ERR_HTTP_HEADERS_SENT"); }, end(x) { this.headersSent = this.writableEnded = true; sent.push([this.statusCode, x && JSON.parse(x).reason]); }, ...o });
  const a = app(fakeConsole(), { fetch: () => new Promise(() => {}), timeoutMs: 200, onError: (e) => errors.push(e) }), t0 = Date.now();
  await a.hold(EXPORT, () => { ran++; })(req(), res(), () => {});
  assert.ok(Date.now() - t0 < 2_000); assert.deepEqual([ran, sent, errors.length], [0, [[403, "store_error"]], 1]);
  const c = fakeConsole(); await app(c).hold(EXPORT, () => { ran++; })(req(), res({ headersSent: true, writableEnded: true }), () => {});
  assert.deepEqual([ran, sent.length], [0, 1], "nothing is written into a finished answer");
});

test("identify, tenant or describe that returns a failing promise: refused in block mode, said once, and never an unhandled rejection", async (t) => {
  const lost = []; const on = (e) => lost.push(e); process.on("unhandledRejection", on); t.after(() => process.off("unhandledRejection", on));
  const bad = async () => { throw new Error("db"); };
  for (const [o, reason] of [[{ identify: bad }, "no_identity"], [{ tenant: bad }, "no_tenant"], [{ describe: bad }, "approval_required"]]) for (const mode of ["block", "observe"]) {
    const said = [], a = app(fakeConsole(), { ...o, mode, onStatus: (m) => said.push(m) });
    for (let i = 0; i < 2; i++) assert.equal((await a.check(req(), EXPORT)).reason, mode === "block" ? reason : undefined);
    assert.equal(said.filter((m) => /returned a promise/.test(m)).length, 1);
  }
  await tick(); assert.deepEqual(lost, []);
});

/** collects what would have ended the process. */
function unhandled(t) { const lost = [], on = (e) => lost.push(e); process.on("unhandledRejection", on); t.after(() => process.off("unhandledRejection", on)); return lost; }

test("one approval is one call: check() twice on one object, at once, or after the user changed needs another approval", async () => {
  const c = fakeConsole(), a = app(c), one = req({ user: { userId: "alice" } }), approve = () => { for (const r of c.rows) if (r.status === "waiting") r.status = "approved"; };
  await a.check(one, EXPORT); approve(); await new Promise((r) => setTimeout(r, 2_050));
  assert.equal((await a.check(one, EXPORT)).held, false);
  let after = 0; await a.hold(EXPORT, () => { after++; })(one, { headersSent: false, setHeader() {}, end() {} }, () => {}); assert.equal(after, 0, "a hold does not live on a check()");
  for (let i = 0; i < 5; i++) assert.equal((await a.check(one, EXPORT)).held, true);
  approve(); await new Promise((r) => setTimeout(r, 2_050));
  assert.equal((await Promise.all([a.check(one, EXPORT), a.check(one, EXPORT), a.check(one, EXPORT)])).filter((v) => !v.held).length, 1, "three at once");
  one.user = { userId: "mallory" }; assert.equal((await a.check(one, EXPORT)).reason, "approval_required");
  // a hold that passed says nothing about a later check(), nor about another user on the same object
  const c2 = fakeConsole(), b = app(c2), q = req({ user: { userId: "alice" } }), res = { headersSent: false, setHeader() {}, end() {} }; let ran = 0; const run = b.hold(EXPORT, () => { ran++; });
  await run(q, res, () => {}); c2.rows[0].status = "approved"; await new Promise((r) => setTimeout(r, 2_050));
  await run(q, res, () => {}); await run(q, res, () => {}); assert.equal(ran, 2, "two holds of one request");
  assert.equal((await b.check(q, EXPORT)).held, true); q.user = { userId: "mallory" }; await run(q, res, () => {}); assert.equal(ran, 2);
});

test("websocket: the request that opened it is refused and said once; an object for each message is approved message by message", async () => {
  const c = fakeConsole(), said = [], up = req({ url: "/socket", headers: { upgrade: "WebSocket", connection: "Upgrade" } }), msg = (body) => ({ ...up, body });
  const a = app(c, { onStatus: (m) => said.push(m) });
  for (const body of [undefined, {}]) assert.equal((await a.check(msg(body), EXPORT)).reason, "unreadable_request");
  assert.equal(c.rows.length, 0); assert.equal(said.length, 1); assert.match(said[0], /Pass an object for each message/);
  assert.equal((await a.check(msg("delete 5"), EXPORT)).reason, "approval_required"); c.rows[0].status = "approved";
  assert.equal((await a.check(msg("delete 9"), EXPORT)).reason, "approval_required", "another message"); assert.equal((await app(c).check(msg("delete 5"), EXPORT)).held, false);
  assert.equal((await app(c, { mode: "observe" }).check(up, EXPORT)).held, false);
});

test("onEvidence, onError and onStatus that throw or return a failing promise never end the app, in both modes", async (t) => {
  const lost = unhandled(t), fail = { sync: () => { throw new Error("log service down"); }, async: async () => { throw new Error("log service down"); } };
  for (const f of Object.values(fail)) for (const name of ["onEvidence", "onError", "onStatus"]) for (const mode of ["block", "observe"]) for (const down of [false, true]) {
    const c = fakeConsole(); c.down = down;
    const o = { onError: () => {}, mode, readLimit: { perHour: 1 }, dangerous: [{ action: EXPORT, path: "/api/export" }], [name]: f }, a = app(c, o), res = () => ({ headersSent: true, statusCode: 200, setHeader() {}, once(_n, g) { setTimeout(g, 0); }, end() {} });
    for (const user of [null, { userId: 1 }]) assert.equal((await a.check(req({ user }), EXPORT)).held, mode === "block");
    a.drift("1", "canary"); let n = 0; for (let i = 0; i < 3; i++) a.reads()(req(), res(), () => n++); a.middleware()(req(), res(), () => n++); assert.ok(n >= 2);
    if (name === "onStatus") createApprovals({ onStatus: f });
  }
  const g = api.createStepUpGate({ enabled: true, app: "shop", mode: "block", secret: Buffer.alloc(32, 1), store: { spend: fail.async }, identify: fail.async, tenant: fail.async, onError: fail.async, onEvidence: fail.async });
  assert.equal((await g.check(req(), EXPORT)).reason, "no_identity");
  await tick(); await tick(); assert.deepEqual(lost, []);
});

test("block mode with a console that cannot be reached says so once, and says when it is back", async () => {
  const c = fakeConsole(), said = [], BACK = /^the console answers again/; c.down = true;
  const a = app(c, { onStatus: (m) => said.push(m) }); await tick();
  assert.deepEqual(said, ["block mode: the console cannot be reached, so held actions are refused until it answers, also if you are not on XDefeat"], "at the start, before any action");
  for (let i = 0; i < 3; i++) assert.equal((await a.check(req(), EXPORT)).reason, "store_error"); assert.equal(said.length, 1);
  c.down = false; assert.equal((await a.check(req(), EXPORT)).reason, "approval_required"); assert.equal(said.length, 2); assert.match(said[1], BACK);
  const quiet = [], o = fakeConsole(); o.down = true; app(o, { mode: "observe", onStatus: (m) => quiet.push(m) }).check(req(), EXPORT); await tick(); assert.deepEqual(quiet, [], "observe refuses nothing, so it says nothing");
});

test("a body that cannot be read is said once for each action in both modes, and observe lists it in the console", async () => {
  const up = (o = {}) => req({ method: "POST", url: "/api/import", headers: { "content-type": "multipart/form-data; boundary=x", "content-length": "9" }, ...o }), raw = () => up({ headers: { "content-length": "9" } });
  for (const mode of ["observe", "block"]) {
    const c = fakeConsole(), said = [], a = app(c, { mode, onStatus: (m) => said.push(m) });
    for (const q of [up(), raw(), up({ user: null })]) assert.equal((await a.check(q, "customers.import")).held, mode === "block"); await tick();
    assert.deepEqual(said, ['"customers.import" got a body that cannot be read (an upload, or no parser before the hold): block mode refuses it'], mode);
    assert.deepEqual(c.rows.map((r) => [r.path, r.status, r.hasBody, r.note]), mode === "block" ? [] : [["/api/import", "observed", true, "Its body could not be read (an upload, or no parser before the hold). Block mode refuses it."]]);
  }
  const c = fakeConsole(), said = []; c.plan = false; app(c, { mode: "observe", onStatus: (m) => said.push(m) }).check(up(), EXPORT); await tick(); assert.ok(!said.some((m) => /cannot be read/.test(m)), "nothing without the plan");
  const two = fakeConsole(), told = []; await app(two, { onStatus: (m) => told.push(m) }).check(req({ url: "http://b.example/x", headers: { host: "a.example" } }), EXPORT); assert.deepEqual(told, [], "two hosts are not a body");
});

test("without the plan nobody is refused in the first moment, however many requests come at once", async () => {
  const c = fakeConsole(); c.plan = false; const slow = c.fetch;
  const a = app(c, { fetch: async (...x) => { await new Promise((r) => setTimeout(r, 100)); return slow(...x); } });
  assert.ok((await Promise.all(Array.from({ length: 100 }, (_, i) => a.check(req({ url: `/api/export?n=${i}` }), EXPORT)))).every((v) => !v.held)); assert.equal(c.calls.length, 1);
});

test("the plan is read about once a minute without traffic; a failed or older read never replaces a signed on", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout", "Date"], now: Date.now() }); const settle = async () => { for (let i = 0; i < 20; i++) await new Promise((r) => setImmediate(r)); };
  const c = fakeConsole(); c.plan = false; const a = app(c, { onError: () => {} }); await settle();
  const minute = async () => { t.mock.timers.tick(72_000); await settle(); };
  assert.equal(c.calls.length, 1); t.mock.timers.tick(47_000); await settle(); assert.equal(c.calls.length, 1, "not more often than every 48 seconds");
  c.plan = true; await minute();
  assert.equal((await a.check(req(), EXPORT)).reason, "approval_required", "the first dangerous request after buying is held");
  for (const bad of [() => { c.down = true; }, () => { c.down = false; c.tamper = (r) => { r.sig = ""; r.text = r.text.replace(/"state":"\w+"/, '"state":"off"'); }; }]) { bad(); await minute(); await minute(); assert.equal((await a.check(req({ url: "/api/export?later" }), EXPORT)).reason, "store_error"); }
  // two reads at once: "off" was signed first and arrives last
  const d = fakeConsole(), slow = d.fetch, open = []; d.plan = false;
  const b = app(d, { fetch: async (...x) => { const r = await slow(...x); if (JSON.parse(x[1].body).kind === "status") await new Promise((go) => open.push(go)); return r; } }); await settle();
  open.shift()(); await settle(); assert.equal((await b.check(req(), EXPORT)).held, false);
  d.plan = true; await minute(); open.shift()(); await settle(); d.plan = false; await minute(); d.plan = true; await b.check(req(), EXPORT); open.shift()?.(); await settle();
  assert.equal((await b.check(req(), EXPORT)).held, true);
});

test("the plan timer never keeps the app's process open", () => {
  const code = `import { createApprovals } from ${JSON.stringify(new URL("../approvals.js", import.meta.url).href)}; createApprovals({ enabled: true, app: "shop", mode: "block", consoleUrl: "https://console.test", orgId: "${ORG}", tripKey: "${TRIP.toString("base64url")}", identify: () => null, onStatus: () => {}, fetch: async () => { throw new Error("down"); } });`;
  const r = spawnSync(process.execPath, ["--input-type=module", "-e", code], { timeout: 10_000 }); assert.deepEqual([r.status, r.signal, String(r.stderr)], [0, null, ""]);
});
