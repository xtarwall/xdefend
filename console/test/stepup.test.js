// The approval gate and the shrinking read limit (stepup.js) on their own: one use, one identity, one action, one exact
// request, expiry, unreadable paths and bodies, and the read ceiling.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createStepUpGate, createDriftCap, createMemoryGrantStore, STEPUP_HEADER } from "../stepup.js";
const secret = Buffer.alloc(32, 7);
const EXPORT = "export.customers", PAYOUT = "payout.change";
const identify = (r) => ({ userId: r.headers?.["x-user"] || undefined, sessionId: r.headers?.["x-sess"] || undefined });
const req = (path, h = {}, method = "GET") => ({ method, url: path, headers: { "x-user": "alice", ...h }, httpVersionMajor: 1 });
test("gate: off by default; observe never refuses; block refuses the action without an approval, whatever the address", async () => {
  const off = createStepUpGate({ secret, identify });
  assert.equal(off.enabled, false);
  assert.deepEqual(await off.check(req("/api/export"), EXPORT), { ok: true, action: null });
  const evs = [], obs = createStepUpGate({ app: "shop", enabled: true, secret, identify, onEvidence: (e) => evs.push(e) });
  const o = await obs.check(req("/api/export"), EXPORT);
  assert.deepEqual([o.ok, o.observed, evs[0].action], [true, "approval_required", "defend.stepup.would_refuse"]);
  const g = createStepUpGate({ app: "shop", enabled: true, mode: "block", secret, identify, store: createMemoryGrantStore() });
  for (const p of ["/api/export", "/any/other", "//api/export", "/a/../b", "/files/50%25-off.pdf", "/files/a;v=2", "/files/100%", "/x\\y", "/caf\u00e9"]) {
    const r = await g.check(req(p), EXPORT); assert.deepEqual([r.ok, r.reason, r.status], [false, "approval_required", 403], p);
    const tok = g.issue({ identity: "u:alice", action: EXPORT, scope: r.scope }).token;
    assert.equal((await g.check(req(p, { [STEPUP_HEADER]: tok }), EXPORT)).ok, true, `${p} can be approved`);
    assert.match(g.describeScope(req(p)).path, /^\/[\x21-\x7e]*$/);
  }
  assert.equal((await g.check(req("/api/export", { "x-user": "" }), EXPORT)).reason, "no_identity");
  for (const bad of [undefined, "", "Not OK", "path.unreadable"]) await assert.rejects(g.check(req("/api/export"), bad), /action must match/);
});
test("gate: an approval works once, only for its identity, action and scope, and expires", async () => {
  let t = 1_000_000;
  const g = createStepUpGate({ app: "shop", enabled: true, mode: "block", secret, identify, now: () => t, ttlSeconds: 120, store: createMemoryGrantStore() });
  const a = g.issue({ identity: "u:alice", action: EXPORT, scope: g.scopeOf(req("/api/export")), nowMs: t });
  assert.deepEqual(await g.check(req("/api/export", { [STEPUP_HEADER]: a.token }), EXPORT), { ok: true, action: EXPORT });
  assert.equal(((await g.check(req("/api/export", { [STEPUP_HEADER]: a.token }), EXPORT))).reason, "approval_used", "single use");
  const b = g.issue({ identity: "u:alice", action: EXPORT, scope: g.scopeOf(req("/api/export")), nowMs: t });
  assert.equal(((await g.check(req("/api/export", { [STEPUP_HEADER]: b.token, "x-user": "mallory" }), EXPORT))).reason, "approval_invalid", "another identity");
  assert.equal(((await g.check(req("/api/export", { [STEPUP_HEADER]: b.token }, "POST"), EXPORT))).reason, "approval_invalid", "another scope (method)");
  assert.equal(((await g.check(req("/api/export", { [STEPUP_HEADER]: b.token }), PAYOUT))).reason, "approval_invalid", "another action");
  const forged = b.token.slice(0, -2) + (b.token.endsWith("A") ? "BB" : "AA");
  assert.equal(((await g.check(req("/api/export", { [STEPUP_HEADER]: forged }), EXPORT))).reason, "approval_invalid");
  const longer = b.token.split("."); longer[2] = (t + 10_000_000).toString(36);
  assert.equal(((await g.check(req("/api/export", { [STEPUP_HEADER]: longer.join(".") }), EXPORT))).reason, "approval_invalid", "a stretched expiry breaks the MAC");
  t += 121_000;
  assert.equal(((await g.check(req("/api/export", { [STEPUP_HEADER]: b.token }), EXPORT))).reason, "approval_expired");
  assert.throws(() => g.issue({ identity: "u:alice", action: EXPORT, scope: "x" }), /scope must be/);
  assert.throws(() => createStepUpGate({ app: "shop", enabled: true, secret: Buffer.alloc(8) }), /32 bytes/);
});
test("gate: fails CLOSED in block mode on a store error or timeout; one grant id spends once across two gates sharing a store", async () => {
  const bad = createStepUpGate({ app: "shop", enabled: true, mode: "block", secret, identify, store: { spend: async () => { throw new Error("db down"); } }, onError: () => {} });
  const tok = bad.issue({ identity: "u:alice", action: EXPORT, scope: bad.scopeOf(req("/api/export")) }).token;
  assert.equal(((await bad.check(req("/api/export", { [STEPUP_HEADER]: tok }), EXPORT))).reason, "store_error");
  const slow = createStepUpGate({ app: "shop", enabled: true, mode: "block", secret, identify, storeTimeoutMs: 50, store: { spend: () => new Promise(() => {}) }, onError: () => {} });
  const tok2 = slow.issue({ identity: "u:alice", action: EXPORT, scope: slow.scopeOf(req("/api/export")) }).token;
  // the timeout never keeps an app alive by itself; an app has its server for that, this test has a timer
  const alive = setTimeout(() => {}, 5_000);
  try { assert.equal(((await slow.check(req("/api/export", { [STEPUP_HEADER]: tok2 }), EXPORT))).reason, "store_error"); }
  finally { clearTimeout(alive); }
  const shared = createMemoryGrantStore();
  const g1 = createStepUpGate({ app: "shop", enabled: true, mode: "block", secret, identify, store: shared });
  const g2 = createStepUpGate({ app: "shop", enabled: true, mode: "block", secret, identify, store: shared });
  const t3 = g1.issue({ identity: "u:alice", action: EXPORT, scope: g1.scopeOf(req("/api/export")) }).token;
  const [x, y] = await Promise.all([g1.check(req("/api/export", { [STEPUP_HEADER]: t3 }), EXPORT), g2.check(req("/api/export", { [STEPUP_HEADER]: t3 }), EXPORT)]);
  assert.equal([x, y].filter((v) => v.ok).length, 1, "replayed on a second replica = refused");
  const twice = await g1.check({ method: "GET", url: "/api/export", headers: { "x-user": "alice", [STEPUP_HEADER]: [t3, t3] } }, EXPORT);
  assert.equal(twice.ok, false, "two step-up headers are ambiguous: refused");
});
test("cap: off by default; drift halves the ceiling at once, to a floor; it never grows back inside the drift memory", () => {
  assert.equal(createDriftCap({ base: 10 }).take("u:a").ok, true);
  let t = 0; const evs = [];
  const cap = createDriftCap({ enabled: true, secret, base: 100, floor: 5, windowMs: 60_000, driftMemoryMs: 3_600_000, now: () => t, onEvidence: (e) => evs.push(e) });
  for (let i = 0; i < 40; i++) assert.equal(cap.take("u:a").ok, true);
  assert.equal(cap.drift("u:a", "owner_scope_miss"), 50);
  for (let i = 0; i < 10; i++) assert.equal(cap.take("u:a").ok, true);
  assert.equal(cap.take("u:a").ok, false, "40 + 10 = the shrunk ceiling of 50");
  assert.equal(cap.drift("u:a", "bait_brush"), 25);
  for (let i = 0; i < 6; i++) cap.drift("u:a", "canary");
  assert.equal(cap.ceilingOf("u:a"), 5, "floor");
  t += 61_000;
  for (let i = 0; i < 5; i++) assert.equal(cap.take("u:a").ok, true);
  assert.equal(cap.take("u:a").ok, false);
  assert.equal(cap.ceilingOf("u:b"), 100, "another identity is untouched (keyed on identity, never IP)");
  t += 3_600_000;
  assert.equal(cap.ceilingOf("u:a"), 100);
  assert.ok(evs.some((e) => e.action === "defend.cap.shrunk") && evs.some((e) => e.action === "defend.cap.reached"));
  assert.ok(evs.every((e) => !JSON.stringify(e).includes("u:a")), "keyed tags only, never the raw identity");
});
test("cap: a full table evicts a NON-drifted identity first (a drifted one keeps its shrunk ceiling); floor 0 ends at nothing", () => {
  let t = 0;
  const cap = createDriftCap({ enabled: true, secret, base: 10, floor: 0, maxIdentities: 16, now: () => t });
  cap.drift("u:bad", "bait_brush"); cap.drift("u:bad", "bait_brush"); cap.drift("u:bad", "bait_brush"); cap.drift("u:bad", "bait_brush");
  for (let i = 0; i < 40; i++) { t++; cap.take(`u:n${i}`); }
  assert.equal(cap.ceilingOf("u:bad"), 0);
  assert.equal(cap.take("u:bad").ok, false);
});
const blockGate = (extra = {}) => createStepUpGate({ app: "shop", enabled: true, mode: "block", secret, identify, store: createMemoryGrantStore(), ...extra });
test("under a mounted router the full path is used (originalUrl, else baseUrl + path), never the mount-relative req.path", async () => {
  const g = createStepUpGate({ app: "shop", enabled: true, mode: "block", secret, identify, store: createMemoryGrantStore() });
  const mounted = { method: "GET", originalUrl: "/admin/api/export?all=1", baseUrl: "/admin", path: "/api/export", url: "/api/export?all=1", httpVersionMajor: 1, headers: { "x-user": "alice" } };
  assert.equal(((await g.check(mounted, EXPORT))).reason, "approval_required");
  const noOriginal = { method: "GET", baseUrl: "/admin", path: "/api/export", url: "/api/export", httpVersionMajor: 1, headers: { "x-user": "alice" } };
  assert.equal(((await g.check(noOriginal, EXPORT))).reason, "approval_required");
});
test("the default scope binds the canonical query and a body digest; the approval flow reads the same values (describeScope)", async () => {
  const g = blockGate();
  const want = req("/api/export?limit=10&fmt=csv");
  const tok = g.issue({ identity: "u:alice", action: EXPORT, scope: g.scopeOf(want) }).token;
  assert.equal(((await g.check(req("/api/export?limit=999999&fmt=csv", { [STEPUP_HEADER]: tok }), EXPORT))).reason, "approval_invalid", "another query");
  assert.equal(((await g.check(req("/api/export?fmt=csv&limit=10", { [STEPUP_HEADER]: tok }), EXPORT))).reason, "approval_invalid", "a reordered query is another scope");
  assert.deepEqual(await g.check(req("/api/export?limit=10&fmt=csv", { [STEPUP_HEADER]: tok }), EXPORT), { ok: true, action: EXPORT }, "the same query as sent");
  const post = (body, h = {}) => ({ method: "POST", url: "/api/export", body, headers: { "x-user": "alice", ...h } });
  const t2 = g.issue({ identity: "u:alice", action: EXPORT, scope: g.scopeOf(post({ ids: [1, 2], all: false })) }).token;
  assert.equal(((await g.check(post({ ids: [1, 2], all: true }, { [STEPUP_HEADER]: t2 }), EXPORT))).reason, "approval_invalid", "another body");
  assert.deepEqual(await g.check(post({ all: false, ids: [1, 2] }, { [STEPUP_HEADER]: t2 }), EXPORT), { ok: true, action: EXPORT }, "same body, keys in any order");
  assert.equal(g.scopeOf(post(undefined, { "content-length": "42" })), null, "a body the gate cannot read = no scope");
  assert.equal(((await g.check(post(undefined, { "content-length": "42", [STEPUP_HEADER]: t2 }), EXPORT))).reason, "unreadable_request");
  const d = g.describeScope(want);
  assert.deepEqual([d.method, d.path, d.hasQuery, d.askedPath], ["GET", "/api/export", true, null]);
  assert.match(d.bodyDigest, /^(-|[0-9a-f]{64})$/); assert.equal(d.scope, g.scopeOf(want));
});
test("block mode REQUIRES an explicit grant store (a memory store is a single-process opt-in)", () => {
  assert.throws(() => createStepUpGate({ app: "shop", enabled: true, mode: "block", secret, identify }), /explicit grant store/);
  assert.throws(() => createStepUpGate({ app: "shop", enabled: true, mode: () => "block", secret, identify }), /explicit grant store/);
  assert.equal(createStepUpGate({ app: "shop", enabled: true, secret, identify }).enabled, true, "observe needs none");
  assert.equal(createStepUpGate({ app: "shop", enabled: true, mode: "block", secret, identify, store: createMemoryGrantStore() }).enabled, true);
});
import { Readable } from "node:stream";
import { describeStepUpScope } from "../stepup.js";
const fGate = () => createStepUpGate({ app: "shop", enabled: true, mode: "block", secret, store: createMemoryGrantStore(), identify: () => ({ userId: "u1" }) });
const h1 = (method, url, extra = {}, h = {}) => ({ method, url, httpVersionMajor: 1, headers: { ...h }, ...extra });
const withTok = (r, tok) => ({ ...r, headers: { ...r.headers, [STEPUP_HEADER]: tok } });
test("only plain objects/arrays, strings or raw bytes are digested; an empty {} with a body on the wire = no scope (e2e: no reuse)", async () => {
  class Cmd { x; constructor(x = 1) { this.x = x; } }
  assert.equal(describeStepUpScope(h1("POST", "/api/export", { body: new Cmd(5) })), null, "a class instance");
  assert.equal(describeStepUpScope(h1("POST", "/api/export", { body: Readable.from(["a"]) })), null, "a stream");
  assert.equal(describeStepUpScope(h1("POST", "/api/export", { body: { a: new Cmd() } })), null, "a nested class instance");
  assert.equal(describeStepUpScope(h1("POST", "/api/export", { body: { a: new Date(0) } })), null, "a nested Date");
  assert.match(describeStepUpScope(h1("POST", "/api/export", { body: Buffer.from("raw") })) .bodyDigest, /^[0-9a-f]{64}$/, "raw bytes digest");
  const nul = Object.assign(Object.create(null), { a: 1 });
  assert.match(describeStepUpScope(h1("POST", "/api/export", { body: nul })) .bodyDigest, /^[0-9a-f]{64}$/, "a null-prototype plain object");
  assert.equal(describeStepUpScope(h1("POST", "/api/export", { body: {} }, { "content-length": "900" })), null, "{} + content-length 900 (body-parser skipped a multipart/raw body)");
  assert.equal(describeStepUpScope(h1("POST", "/api/export", { body: {} }, { "transfer-encoding": "chunked" })), null, "{} + chunked");
  assert.equal(describeStepUpScope(h1("POST", "/api/export", { body: {} })) .bodyDigest, "-", "{} with absence proven = no body");
  const g = fGate();
  const tok = g.issue({ identity: "u:u1", action: EXPORT, scope: g.scopeOf(h1("POST", "/api/export", { body: {} })) }).token;
  const r = await g.check(withTok(h1("POST", "/api/export", { body: {} }, { "content-length": "900", "content-type": "multipart/form-data; boundary=x" }), tok), EXPORT);
  assert.equal((r).reason, "unreadable_request", "an 'empty body' approval never covers a 900-byte payload");
});
test("an undefined (or empty) body on a body-capable method is unreadable unless absence is proven (HTTP/2 has no length headers; e2e)", async () => {
  assert.equal(describeStepUpScope({ method: "POST", url: "/api/export", headers: {} }), null, "no version, no length: not proven");
  assert.equal(describeStepUpScope({ method: "POST", url: "/api/export", headers: {}, httpVersionMajor: 2 }), null, "HTTP/2, no content-length");
  assert.equal(describeStepUpScope({ method: "PATCH", url: "/api/export", body: {}, headers: {}, httpVersionMajor: 2 }), null, "HTTP/2 + body-parser's {}");
  assert.equal(describeStepUpScope({ method: "DELETE", url: "/api/files/x", headers: {}, httpVersionMajor: 2 }), null);
  assert.equal(describeStepUpScope({ method: "POST", url: "/api/export", headers: { "content-length": "0" }, httpVersionMajor: 2 }) .bodyDigest, "-", "content-length: 0 proves it");
  assert.equal(describeStepUpScope(h1("DELETE", "/api/files/x")) .bodyDigest, "-", "HTTP/1 with no length header has no body (curl DELETE stays approvable)");
  assert.equal(describeStepUpScope({ method: "GET", url: "/api/export", headers: {}, httpVersionMajor: 1 }) .bodyDigest, "-", "GET on HTTP/1 is not body-capable (HTTP/2: )");
  const g = fGate();
  const tok = g.issue({ identity: "u:u1", action: EXPORT, scope: g.scopeOf(h1("POST", "/api/export")) }).token;
  const r = await g.check(withTok({ method: "POST", url: "/api/export", headers: {}, httpVersionMajor: 2 }, tok), EXPORT);
  assert.equal((r).reason, "unreadable_request", "a 'no body' approval never covers an HTTP/2 body the gate did not see");
});
test("without originalUrl the mounted target is baseUrl + url (query kept); baseUrl without url = unreadable (e2e)", async () => {
  const g = fGate();
  const bare = { method: "GET", baseUrl: "/api", path: "/export", url: "/export", headers: {}, httpVersionMajor: 1 };
  const all = { method: "GET", baseUrl: "/api", path: "/export", url: "/export?all=1", headers: {}, httpVersionMajor: 1 };
  assert.notEqual(g.scopeOf(bare), g.scopeOf(all));
  const tok = g.issue({ identity: "u:u1", action: EXPORT, scope: g.scopeOf(bare) }).token;
  assert.equal(((await g.check(withTok(all, tok), EXPORT))).reason, "approval_invalid", "an approval for the bare URL never covers ?all=1");
  assert.equal(g.scopeOf({ method: "GET", baseUrl: "/api", path: "/export", headers: {} }), null);
  assert.equal(((await g.check({ method: "GET", baseUrl: "/api", path: "/export", headers: {} }, EXPORT))).reason, "unreadable_request");
});
test("the query is bound as sent (duplicate-key value order kept; e2e)", async () => {
  const g = fGate();
  assert.notEqual(g.scopeOf(h1("GET", "/api/export?id=2&id=1")), g.scopeOf(h1("GET", "/api/export?id=1&id=2")));
  const tok = g.issue({ identity: "u:u1", action: EXPORT, scope: g.scopeOf(h1("GET", "/api/export?id=1&id=2")) }).token;
  assert.equal(((await g.check(withTok(h1("GET", "/api/export?id=2&id=1"), tok), EXPORT))).reason, "approval_invalid");
});
test("the scope is an unambiguous JSON array over the RAW path (e2e: report%3Fx=1 != report?x=1?)", async () => {
  const g = fGate();
  const a = h1("DELETE", "/api/files/report%3Fx=1"), b = h1("DELETE", "/api/files/report?x=1?");
  assert.notEqual(g.scopeOf(a), g.scopeOf(b));
  assert.deepEqual(JSON.parse(g.scopeOf(a)), ["shop", "", "DELETE", "/api/files/report%3Fx=1", "/api/files/report%3Fx=1", "-", ""]);
  const tok = g.issue({ identity: "u:u1", action: EXPORT, scope: g.scopeOf(a) }).token;
  assert.equal(((await g.check(withTok(b, tok), EXPORT))).reason, "approval_invalid", "the file 'report' is never deleted on the approval for 'report?x=1'");
  assert.deepEqual(await g.check(withTok(a, tok), EXPORT), { ok: true, action: EXPORT });
});
test("HTTP/2 GET/HEAD/OPTIONS without length headers are no-body only when the stream ended with its headers", () => {
  for (const method of ["GET", "HEAD", "OPTIONS"]) {
    assert.equal(describeStepUpScope({ method, url: "/api/export", headers: {}, httpVersionMajor: 2 }), null, `${method} h2 unknown stream`);
    assert.equal(describeStepUpScope({ method, url: "/api/export", headers: {}, httpVersionMajor: 2, stream: { endAfterHeaders: false } }), null, `${method} h2 open stream`);
    assert.equal(describeStepUpScope({ method, url: "/api/export", headers: {}, httpVersionMajor: 2, stream: { endAfterHeaders: true } }) .bodyDigest, "-", `${method} h2 ended stream`);
    assert.equal(describeStepUpScope({ method, url: "/api/export", headers: {}, httpVersionMajor: 1 }) .bodyDigest, "-", `${method} h1`);
  }
});
test("an uploaded file is never covered by an approval: multipart, req.file and req.files have no scope and are refused", async () => {
  const g = fGate(), form = { "content-type": "multipart/form-data; boundary=x", "content-length": "900" };
  const up = (name, h = form) => h1("POST", "/api/export", { body: { note: "same" }, file: { fieldname: "f", originalname: name, buffer: Buffer.from(name) } }, h);
  for (const r of [up("a.csv"), up("b.csv"), up("a.csv", {}), h1("POST", "/api/export", { body: { note: "same" } }, form), h1("POST", "/api/export", { body: { note: "same" }, files: [{ size: 1 }] }), h1("POST", "/api/export", { body: { note: "same" }, files: { f: {} } })]) {
    assert.equal(g.scopeOf(r), null); assert.equal((await g.check(r, EXPORT)).ok, false);
  }
  const tok = g.issue({ identity: "u:u1", action: EXPORT, scope: g.scopeOf(h1("POST", "/api/export", { body: { note: "same" } })) }).token;
  assert.equal((await g.check(withTok(up("b.csv"), tok), EXPORT)).reason, "unreadable_request", "the fields alone were approved, not a file");
  for (const none of [undefined, null, [], {}]) assert.notEqual(g.scopeOf(h1("POST", "/api/export", { body: { note: "same" }, files: none })), null, "no file");
});
test("an approval is bound to the app and the host; a full address must name the host it was sent to", async () => {
  const store = createMemoryGrantStore(), make = (app) => createStepUpGate({ app, enabled: true, mode: "block", secret, store, identify: () => ({ userId: "u1" }) });
  const live = make("shop-production"), staging = make("shop-staging"), at = (host, url = "/api/export") => h1("GET", url, {}, { host });
  const tok = staging.issue({ identity: "u:u1", action: EXPORT, scope: staging.scopeOf(at("a.example")) }).token;
  assert.equal((await live.check(withTok(at("a.example"), tok), EXPORT)).reason, "approval_invalid", "another app");
  assert.equal((await staging.check(withTok(at("b.example"), tok), EXPORT)).reason, "approval_invalid", "another host");
  assert.throws(() => live.issue({ identity: "u:u1", action: EXPORT, scope: staging.scopeOf(at("a.example")) }), /scope must be/);
  assert.equal((await staging.check(at("a.example", "http://b.example/api/export"), EXPORT)).reason, "unreadable_request", "address and Host disagree");
  assert.equal((await staging.check(at("a.example, b.example"), EXPORT)).reason, "unreadable_request");
  assert.equal(staging.scopeOf(at("A.example:80", "http://a.example/api/export")), staging.scopeOf(at("a.example", "/api/export")));
  assert.equal(staging.scopeOf({ ...h1("GET", "/api/export"), headers: { ":authority": "a.example" } }), staging.scopeOf(at("a.example")));
  assert.equal((await staging.check(withTok(at("a.example"), tok), EXPORT)).ok, true);
  for (const app of [undefined, "", "Shop", "a b", "x".repeat(65)]) assert.throws(() => make(app), /app is required/);
});
test("a real {} and an empty body can be approved; a body the parser skipped still cannot", async () => {
  const g = fGate(), json = (len, type = "application/json") => h1("POST", "/api/export", { body: {} }, { "content-type": type, "content-length": len });
  const empty = g.scopeOf(json("2")); assert.ok(empty); assert.equal(empty, g.scopeOf(json("2", "application/problem+json; charset=utf-8")));
  assert.notEqual(empty, g.scopeOf(json("0")), "no body at all is another request"); assert.ok(g.scopeOf(json("0")));
  for (const r of [json("900"), json("3"), json("2", "text/plain"), json("2", "application/jsonp"), h1("POST", "/api/export", { body: {} }, { "content-length": "2" })]) assert.equal(g.scopeOf(r), null);
  assert.ok(g.scopeOf({ method: "DELETE", url: "/api/files/x", headers: {}, httpVersionMajor: 2, stream: { endAfterHeaders: true } }), "HTTP/2, ended with its headers");
  const tok = g.issue({ identity: "u:u1", action: EXPORT, scope: empty }).token; assert.equal((await g.check(withTok(json("2"), tok), EXPORT)).ok, true);
});
test("HTTP/2: host and :authority must agree; the scope names the one they agree on", async () => {
  const g = fGate(), at = (headers) => h1("GET", "/api/export", { httpVersionMajor: 2, stream: { endAfterHeaders: true } }, headers);
  assert.equal(g.scopeOf(at({ host: "a.example", ":authority": "b.example" })), null); assert.equal((await g.check(at({ host: "a.example", ":authority": "b.example" }), EXPORT)).reason, "unreadable_request");
  assert.equal(g.describeScope(at({ host: "A.example:443", ":authority": "a.example" })).host, "a.example"); assert.equal(g.describeScope(at({ ":authority": "b.example" })).host, "b.example");
});
test("a rewritten request: both addresses are bound, the approver sees both, and a mount path is no rewrite", async () => {
  const g = fGate(), re = (originalUrl, url, more = {}) => h1("GET", url, { originalUrl, ...more }), r = re("/go?a=1", "/api/export?a=1");
  assert.deepEqual([g.describeScope(r).path, g.describeScope(r).askedPath], ["/api/export", "/go"]);
  const tok = g.issue({ identity: "u:u1", action: EXPORT, scope: g.scopeOf(r) }).token;
  for (const other of [re("/api/export?a=1", "/api/export?a=1"), re("/go?a=2", "/api/export?a=1"), re("/go?a=1", "/api/export?a=2"), re("/go?a=1", "/export?a=1", { baseUrl: "/v2" })])
    assert.equal((await g.check(withTok(other, tok), EXPORT)).reason, "approval_invalid", JSON.stringify(other));
  assert.equal((await g.check(withTok(re("/go?a=1", "/export?a=1", { baseUrl: "/api" }), tok), EXPORT)).ok, true);
  for (const m of [re("/api/export?a=1", "/export?a=1", { baseUrl: "/api" }), re("/api/export", "/", { baseUrl: "/api/export" })]) assert.equal(g.describeScope(m).askedPath, null);
});
test("a check reads the request and never changes it: a frozen one works the same", async () => {
  const g = fGate(), r = Object.freeze({ ...h1("POST", "/api/export", { body: Object.freeze({ a: 1 }) }), headers: Object.freeze({}) });
  assert.equal((await g.check(r, EXPORT)).reason, "approval_required");
});
