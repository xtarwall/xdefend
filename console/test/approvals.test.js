// approvals.js against a small console that checks every signature and keeps the approvals: ask, approve, one use, the ways
// it must refuse (block mode) and the ways it must stand aside (observe mode, no connection, plan ended).
import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { createHmac, randomBytes, randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import * as api from "../approvals.js";
import { defendKey, signAnswer, DEFEND_SIGNATURE_HEADER } from "./console-helpers.js";
const { createApprovals } = api;

const ORG = randomUUID(), TRIP = randomBytes(32), KEY = defendKey(TRIP);
const conn = { enabled: true, app: "shop-production", consoleUrl: "https://console.test", orgId: ORG, tripKey: TRIP.toString("base64url"), identify: (r) => r.user ?? null, onStatus: () => {} };
const dangerous = [{ action: "customers.export", path: "/api/export" }];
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
const app = (c, o = {}) => createApprovals({ ...conn, mode: "block", dangerous, fetch: c.fetch, ...o });

test("approvals.d.ts declares exactly the runtime exports", () => {
  const dts = readFileSync(new URL("../approvals.d.ts", import.meta.url), "utf8");
  assert.deepEqual([...dts.matchAll(/^export declare (?:function|const) ([A-Za-z_$][\w$]*)/gm)].map((m) => m[1]).sort(), Object.keys(api).sort());
});

test("block: held until approved, then exactly once, then held again (replay)", async () => {
  const c = fakeConsole(), a = app(c);
  const first = await a.check(req());
  assert.deepEqual([first.held, first.status, first.reason, first.action], [true, 403, "approval_required", "customers.export"]);
  assert.equal(c.rows.length, 1);
  c.rows[0].status = "approved";
  const ok = await app(c).check(req());
  assert.deepEqual([ok.held, ok.requestId], [false, c.rows[0].id]);
  assert.equal(c.rows[0].status, "used");
  assert.equal((await app(c).check(req())).reason, "approval_required", "the same request again needs a new approval");
  assert.equal(c.rows.length, 2);
  assert.deepEqual(await a.check(req({ url: "/api/customers" })), { held: false, action: null }, "other routes are untouched");
});

test("two servers spend the same approval at once: one goes through", async () => {
  const c = fakeConsole();
  await app(c).check(req()); c.rows[0].status = "approved";
  const out = await Promise.all([app(c).check(req()), app(c).check(req())]);
  assert.deepEqual(out.map((v) => v.held).sort(), [false, true]);
  assert.equal(out.find((v) => v.held).reason, "approval_used");
});

test("an approval is for one person, one action and one exact request", async () => {
  const c = fakeConsole();
  await app(c).check(req()); c.rows[0].status = "approved";
  for (const other of [{ user: { userId: "bob" } }, { url: "/api/export?all=2" }, { url: "/api/export/x?all=1" }, { method: "POST", body: { a: 1 } }])
    assert.equal((await app(c).check(req(other))).held, true, JSON.stringify(other));
  assert.equal((await app(c, { dangerous: [{ action: "customers.wipe", path: "/api/export" }] }).check(req())).held, true, "another action");
  assert.equal(c.rows[0].status, "approved");
  assert.equal((await app(c).check(req())).held, false);
});

test("a refusal is shown as one; a client header never counts as an approval", async () => {
  const c = fakeConsole();
  await app(c).check(req({ headers: { "x-xtarwall-step-up": `xsu1.${"a".repeat(32)}.zzzzzzz.x` } })); c.rows[0].status = "refused";
  assert.equal((await app(c).check(req())).reason, "refused");
});

test("the console is down, unsigned, replayed or answering another call: block refuses, observe lets everything through", async () => {
  const errors = [], c = fakeConsole(), onError = (e) => errors.push(e);
  await app(c).check(req()); c.rows[0].status = "approved";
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
    if (name === "an earlier answer") await app(c, { onError }).check(req({ url: "/api/export?first" }));
    const v = await app(c, { onError }).check(req());
    assert.deepEqual([v.held, v.reason], [true, "store_error"], name);
    assert.equal((await app(c, { onError, mode: "observe" }).check(req())).held, false, `observe: ${name}`);
  }
  await tick();
  assert.ok(errors.length >= 7);
  // the answer to the spend itself is lost: refused, never let through on a guess
  c.tamper = (r, b) => { if (b.kind === "spend") r.sig = ""; };
  assert.equal((await app(c, { onError }).check(req())).reason, "store_error");
});

test("observe: nothing is held or delayed, and the console sees what would have been", async () => {
  const c = fakeConsole(), a = app(c, { mode: "observe" });
  const slow = c.fetch; let release; const gate = new Promise((r) => { release = r; });
  const b = createApprovals({ ...conn, dangerous, fetch: async (...x) => { await gate; return slow(...x); } });
  assert.deepEqual(await b.check(req()), { held: false, action: "customers.export" }, "does not wait for the console");
  release(); await tick();
  assert.deepEqual(c.rows.map((r) => [r.status, r.observed]), [["observed", true]]);
  await a.check(req()); await a.check(req()); await tick();
  assert.equal(c.calls.filter((x) => x.kind === "ask").length, 2, "one ask per server for repeats");
});

test("plan ended: a signed off stands aside and says so once; it comes back on its own", async () => {
  const c = fakeConsole(), said = []; let t = Date.now();
  c.plan = false;
  const a = app(c, { onStatus: (m) => said.push(m), now: () => t });
  for (let i = 0; i < 3; i++) assert.equal((await a.check(req())).held, false);
  assert.equal((await a.check(req({ user: null }))).held, false);
  assert.deepEqual(said, ["off: this organization is not on XDefeat, so dangerous actions are not held"]);
  assert.equal(c.calls.length, 1, "asked once a minute, not on every request");
  c.plan = true; t += 61_000;
  assert.equal((await a.check(req())).held, true);
});

test("off without a connection or without enabled (said once); half a connection or a wrong mode throws", async () => {
  for (const o of [{}, { enabled: true }, { ...conn, enabled: false }]) {
    const said = [], a = createApprovals({ ...o, onStatus: (m) => said.push(m) });
    assert.equal(a.enabled, false); assert.deepEqual(await a.check(req()), { held: false, action: null });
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
  assert.equal((await a.check(req({ user: null }))).reason, "no_identity");
  assert.equal((await app(c, { identify: () => { throw new Error("x"); }, onError: () => {} }).check(req())).reason, "no_identity");
  assert.equal((await a.check(req({ url: "/api//export" }))).reason, "unreadable_request");
  assert.equal((await a.check(req({ method: "POST", headers: { "content-length": "9" } }))).reason, "unreadable_request", "a body nobody parsed");
  assert.equal(c.rows.length, 0);
});

test("only tags leave the app: no user id, query, body or header; the note is one clean line", async () => {
  const c = fakeConsole();
  await app(c, { describe: (r, action) => `Export\n‮${action} ${"x".repeat(300)}` })
    .check(req({ method: "POST", url: "/api/export?token=S3CR3T", body: { card: "4242" }, headers: { cookie: "sid=C00KIE", "content-length": "15" } }));
  const wire = c.raw.join("");
  for (const secret of ["alice", "S3CR3T", "4242", "C00KIE", "card"]) assert.ok(!wire.includes(secret), secret);
  const ask = c.calls.at(-1);
  assert.deepEqual([ask.app, ask.path, ask.hasQuery, ask.hasBody, ask.method], ["shop-production", "/api/export", true, true, "POST"]);
  assert.ok(ask.note.length <= 200 && ask.note.startsWith("Export  customers.export"));
  assert.equal(app(c).tag("alice@example.com"), ask.identityTag.slice(0, 12));
});

test("over HTTP: hold(action) on one route, the 403 body, and the read limit that halves on a warning sign", async (t) => {
  const c = fakeConsole(), a = app(c, { dangerous: undefined, readLimit: { perHour: 12 } });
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
  await app(c).check(post()); c.rows[0].status = "approved";
  for (const file of [{ originalname: "a.csv" }, { originalname: "b.csv" }]) assert.equal((await app(c).check(post({ file }))).reason, "unreadable_request");
  assert.equal((await app(c).check(post({ files: [{ originalname: "a.csv" }] }))).reason, "unreadable_request");
  assert.equal((await app(c).check(post({ headers: { host: "a.example", "content-type": "Multipart/Form-Data; boundary=x" } }))).reason, "unreadable_request");
  assert.equal((await app(c).check(post({ url: "http://b.example/api/export?all=1" }))).reason, "unreadable_request");
  assert.equal((await app(c).check(post({ originalUrl: "/public?all=1" }))).reason, "unreadable_request");
  assert.equal(c.rows.length, 1, "none of these was asked about");
  assert.equal((await app(c, { app: "shop-staging" }).check(post())).reason, "approval_required");
  assert.equal((await app(c).check(post({ headers: { host: "b.example" } }))).reason, "approval_required");
  assert.equal(c.rows[0].status, "approved"); assert.equal((await app(c).check(post())).held, false);
  assert.equal((await app(c, { mode: "observe" }).check(post({ file: {  originalname: "a" } }))).held, false, "observe holds nothing");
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
async function serve(t, a, ...layers) {
  const reached = [], end = (name) => (_q, r) => { reached.push(name); r.setHeader("x-app", "1"); r.end(name); }, mw = a.middleware();
  const handle = router(["", null, mw], ...layers.map(([m, p, f]) => [m, p, typeof f === "string" ? end(f) : f]), ["", null, end("404")]);
  const server = createServer((q, r) => { q.user = { userId: 7 }; handle(q, r); });
  await new Promise((r) => server.listen(0, "127.0.0.1", r)); t.after(() => { server.closeAllConnections(); server.close(); });
  return { reached, get: async (p, init) => { reached.length = 0; const r = await fetch(`http://127.0.0.1:${server.address().port}${p}`, init), text = await r.text(); return [r.status, r.status === 403 ? JSON.parse(text).reason : text]; } };
}
const to = (from, into) => ["", null, (q, _r, n) => { if (q.url.startsWith(from)) q.url = into + q.url.slice(from.length); n(); }];

test("mounted before a rewrite: the final address is checked again, so the dangerous route is never reached unheld", async (t) => {
  const c = fakeConsole(), said = [], a = app(c, { onStatus: (m) => said.push(m), dangerous: [...dangerous, { action: "items.delete", path: "/items", methods: ["DELETE"] }] });
  const late = ["", null, async (q, _r, n) => { if (q.url.startsWith("/late")) { await tick(); q.url = q.url.slice(5); } n(); }], method = ["", null, (q, _r, n) => { q.method = q.headers["x-http-method-override"] ?? q.method; n(); }];
  const ran = [], end = (name) => (_q, r) => { ran.push(name); r.end(name); }, inner = router([null, "/export", end("EXPORT")], [null, "/users", end("users")]), v1 = router([null, "/api/export", end("v1")]);
  const s = await serve(t, a, to("/go/", "/api/"), to("/pre/", "/"), late, method, [null, "/alias", (q, _r, n) => { q.url = "/api/export"; n(); }], ["/v1", null, v1], ["/api", null, inner], [null, "/items", "items"]);
  for (const p of ["/go/export", "/pre/api/export", "/late/api/export", "/alias", "/go/export?all=1"]) { assert.deepEqual(await s.get(p), [403, "rewritten"], p); assert.deepEqual(ran, [], p); }
  assert.deepEqual(await s.get("/items", { method: "POST", headers: { "x-http-method-override": "DELETE" } }), [403, "rewritten"]);
  assert.equal(said.length, 1); assert.match(said[0], /Mount approvals after whatever rewrites/);
  assert.equal((await s.get("/api/export"))[1], "approval_required"); c.rows.at(-1).status = "approved"; await new Promise((r) => setTimeout(r, 2_050));
  assert.deepEqual(await s.get("/api/export"), [200, "EXPORT"], "asked for by its real address it can be approved");
  // nothing else changes: a router's own mount path is no rewrite, nor is a rewrite to an ordinary address
  for (const [p, want] of [["/v1/api/export", "v1"], ["/go/users", "users"], ["/items", "items"], ["/nothing", "404"]]) assert.deepEqual(await s.get(p), [200, want], p);
});

test("a later rewrite in observe mode, or when the console said the plan is off, changes nothing", async (t) => {
  for (const plan of [true, false]) {
    const c = fakeConsole(), said = []; c.plan = plan;
    const a = app(c, { mode: plan ? "observe" : "block", onStatus: (m) => said.push(m) }), s = await serve(t, a, to("/go/", "/api/"), to("/pre/", "/"), [null, "/api/export", "EXPORT"]);
    if (!plan) await s.get("/api/export");   // the first signed word
    for (const p of ["/go/export", "/pre/api/export"]) assert.deepEqual(await s.get(p), [200, "EXPORT"], p);
    assert.match(said[0], plan ? /would be refused in block mode/ : /not on XDefeat/);
  }
});

test("tenant: an approval for one customer is not one for another; without a tenant the action is refused, ordinary requests are not", async () => {
  const c = fakeConsole(), errors = [], o = { tenant: (r) => r.headers["x-tenant-id"], onError: (e) => errors.push(e) }, at = (t, more = {}) => req({ headers: { host: "shop.example", ...(t ? { "x-tenant-id": t } : {}) }, ...more });
  assert.equal((await app(c, o).check(at("A"))).reason, "approval_required");
  assert.deepEqual([c.calls.at(-1).tenant, c.calls.at(-1).host], ["A", "shop.example"], "the approver sees both");
  c.rows[0].status = "approved";
  assert.equal((await app(c, o).check(at("B"))).reason, "approval_required"); assert.equal(c.rows[0].status, "approved");
  const asked = c.calls.length;
  for (const tenant of [() => undefined, () => "", () => "x".repeat(101), () => "a\nb", () => { throw new Error("db"); }, async () => "A"]) assert.equal((await app(c, { ...o, tenant }).check(at("A"))).reason, "no_tenant");
  assert.equal((await app(c, o).check(at(null))).reason, "no_tenant"); assert.equal(c.calls.filter((x) => x.kind === "ask").length, asked, "never asked about");
  assert.equal((await app(c, o).check(at(null, { url: "/api/customers" }))).held, false); assert.equal((await app(c, { ...o, mode: "observe" }).check(at(null))).held, false);
  assert.equal((await app(c, o).check(at("A"))).held, false); assert.equal(errors.length, 1);
  assert.throws(() => app(c, { tenant: "A" }), /tenant must be a function/);
});

test("one person's many open asks do not take the places of others", async () => {
  const c = fakeConsole(); let release; const gate = new Promise((r) => { release = r; }), slow = c.fetch;
  const a = app(c, { fetch: async (...x) => { await gate; return slow(...x); } }), flood = Array.from({ length: 64 }, (_, i) => a.check(req({ url: `/api/export?n=${i}` })));
  const other = a.check(req({ user: { userId: "bob" } })); release();
  assert.equal((await other).reason, "approval_required"); assert.equal((await Promise.all(flood)).filter((v) => v.reason === "too_many_requests").length, 56);
});
