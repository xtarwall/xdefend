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
