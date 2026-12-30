// The approval gate and the shrinking read limit (stepup.js) on their own: one use, one identity, one action, one exact
// request, expiry, unreadable paths and bodies, and the read ceiling.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createStepUpGate, createDriftCap, createMemoryGrantStore, STEPUP_HEADER } from "../stepup.js";
const secret = Buffer.alloc(32, 7);
const rules = [{ action: "export.customers", path: "/api/export", methods: ["GET", "POST"] }, { action: "payout.change", path: "/api/payout" }];
const identify = (r) => ({ userId: r.headers?.["x-user"] || undefined, sessionId: r.headers?.["x-sess"] || undefined });
const req = (path, h = {}, method = "GET") => ({ method, url: path, headers: { "x-user": "alice", ...h }, httpVersionMajor: 1 });
test("gate: off by default; observe never refuses; block refuses a dangerous route without an approval", async () => {
  const off = createStepUpGate({ rules, secret, identify });
  assert.equal(off.enabled, false);
  assert.deepEqual(await off.check(req("/api/export")), { ok: true, action: null });
  const evs = [];
  const obs = createStepUpGate({ app: "shop", enabled: true, rules, secret, identify, onEvidence: (e) => evs.push(e) });
  const o = await obs.check(req("/api/export"));
  assert.equal(o.ok, true); assert.equal((o).observed, "approval_required");
  assert.equal(evs[0].action, "defend.stepup.would_refuse");
  const g = createStepUpGate({ app: "shop", enabled: true, mode: "block", rules, secret, identify, store: createMemoryGrantStore() });
  assert.deepEqual(await g.check(req("/api/users")), { ok: true, action: null }, "a non-dangerous route is untouched");
  const r = await g.check(req("/api/export/all"));
  assert.equal(r.ok, false); assert.equal((r).reason, "approval_required"); assert.equal((r).status, 403);
  assert.equal(((await g.check(req("/api/export", { "x-user": "" })))).reason, "no_identity");
  assert.equal(((await g.check(req("/api/%2e%2e/api/export")))).ok, false, "an unreadable path is refused, never let through");
  assert.deepEqual(await g.check(req("/api/exporter")), { ok: true, action: null }, "prefix match is segment-bounded");
});
test("gate: an approval works once, only for its identity, action and scope, and expires", async () => {
  let t = 1_000_000;
  const g = createStepUpGate({ app: "shop", enabled: true, mode: "block", rules, secret, identify, now: () => t, ttlSeconds: 120, store: createMemoryGrantStore() });
  const a = g.issue({ identity: "u:alice", action: "export.customers", scope: g.scopeOf(req("/api/export")), nowMs: t });
  assert.deepEqual(await g.check(req("/api/export", { [STEPUP_HEADER]: a.token })), { ok: true, action: "export.customers" });
  assert.equal(((await g.check(req("/api/export", { [STEPUP_HEADER]: a.token })))).reason, "approval_used", "single use");
  const b = g.issue({ identity: "u:alice", action: "export.customers", scope: g.scopeOf(req("/api/export")), nowMs: t });
  assert.equal(((await g.check(req("/api/export", { [STEPUP_HEADER]: b.token, "x-user": "mallory" })))).reason, "approval_invalid", "another identity");
  assert.equal(((await g.check(req("/api/export", { [STEPUP_HEADER]: b.token }, "POST")))).reason, "approval_invalid", "another scope (method)");
  assert.equal(((await g.check(req("/api/payout", { [STEPUP_HEADER]: b.token })))).reason, "approval_invalid", "another action");
  const forged = b.token.slice(0, -2) + (b.token.endsWith("A") ? "BB" : "AA");
  assert.equal(((await g.check(req("/api/export", { [STEPUP_HEADER]: forged })))).reason, "approval_invalid");
  const longer = b.token.split("."); longer[2] = (t + 10_000_000).toString(36);
  assert.equal(((await g.check(req("/api/export", { [STEPUP_HEADER]: longer.join(".") })))).reason, "approval_invalid", "a stretched expiry breaks the MAC");
  t += 121_000;
  assert.equal(((await g.check(req("/api/export", { [STEPUP_HEADER]: b.token })))).reason, "approval_expired");
  assert.throws(() => g.issue({ identity: "u:alice", action: "root.everything", scope: "x" }), /unknown action/);
  assert.throws(() => createStepUpGate({ app: "shop", enabled: true, secret: Buffer.alloc(8), rules }), /32 bytes/);
});
test("gate: fails CLOSED in block mode on a store error or timeout; one grant id spends once across two gates sharing a store", async () => {
  const bad = createStepUpGate({ app: "shop", enabled: true, mode: "block", rules, secret, identify, store: { spend: async () => { throw new Error("db down"); } }, onError: () => {} });
  const tok = bad.issue({ identity: "u:alice", action: "export.customers", scope: bad.scopeOf(req("/api/export")) }).token;
  assert.equal(((await bad.check(req("/api/export", { [STEPUP_HEADER]: tok })))).reason, "store_error");
  const slow = createStepUpGate({ app: "shop", enabled: true, mode: "block", rules, secret, identify, storeTimeoutMs: 50, store: { spend: () => new Promise(() => {}) }, onError: () => {} });
  const tok2 = slow.issue({ identity: "u:alice", action: "export.customers", scope: slow.scopeOf(req("/api/export")) }).token;
  assert.equal(((await slow.check(req("/api/export", { [STEPUP_HEADER]: tok2 })))).reason, "store_error");
  const shared = createMemoryGrantStore();
  const g1 = createStepUpGate({ app: "shop", enabled: true, mode: "block", rules, secret, identify, store: shared });
  const g2 = createStepUpGate({ app: "shop", enabled: true, mode: "block", rules, secret, identify, store: shared });
  const t3 = g1.issue({ identity: "u:alice", action: "export.customers", scope: g1.scopeOf(req("/api/export")) }).token;
  const [x, y] = await Promise.all([g1.check(req("/api/export", { [STEPUP_HEADER]: t3 })), g2.check(req("/api/export", { [STEPUP_HEADER]: t3 }))]);
  assert.equal([x, y].filter((v) => v.ok).length, 1, "replayed on a second replica = refused");
  const twice = await g1.check({ method: "GET", url: "/api/export", headers: { "x-user": "alice", [STEPUP_HEADER]: [t3, t3] } });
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
const blockGate = (extra = {}) => createStepUpGate({ app: "shop", enabled: true, mode: "block", rules, secret, identify, store: createMemoryGrantStore(), ...extra });
test("rule paths match case-insensitively by default (a case-insensitive router routes /API/Export to /api/export); caseSensitive is an opt-in", async () => {
  const g = blockGate();
  assert.equal(((await g.check(req("/API/Export")))).reason, "approval_required");
  assert.equal(((await g.check(req("/Api/PAYOUT/x")))).reason, "approval_required");
  const cs = blockGate({ caseSensitive: true });
  assert.deepEqual(await cs.check(req("/API/Export")), { ok: true, action: null }, "opt-in: a case-sensitive app");
  assert.notEqual(g.scopeOf(req("/API/Export")), g.scopeOf(req("/api/export")), "the default scope keeps the path's case");
});
test("the RAW target is validated (no URL normalising): //, backslash, control chars, raw + decoded dot segments refused; absolute-form handled", async () => {
  const g = blockGate();
  for (const p of ["//api/export", "/api\\export", "/api/export%00", "/api/./export", "/api/x/../export", "/x/%2E%2E/api/export", "/api/export\x01", "/api/%5cexport", "api/export", "/api/export\t", "/api/%2565xport/%", "/api;x=1/export", "//cdn.example/api/export", "/x/..;/api/export", "/api/payout/%zz"]) {
    const r = await g.check(req(p));
    assert.equal(r.ok, false, `refused: ${JSON.stringify(p)}`);
  }
  assert.equal(((await g.check(req("http://other.example/api/export")))).reason, "approval_required", "absolute-form: its path is checked");
  { const r = await g.check(req("/api/export?x=1#frag")); assert.equal(r.ok, false); assert.equal(r.action, "path.unreadable", "a fragment makes the target unreadable"); }
  assert.deepEqual(await g.check(req("/api/users?next=/api/export")), { ok: true, action: null }, "a query is never the path");
});
test("under a mounted router the full path is used (originalUrl, else baseUrl + path), never the mount-relative req.path", async () => {
  const g = createStepUpGate({ app: "shop", enabled: true, mode: "block", secret, identify, store: createMemoryGrantStore(), rules: [{ action: "export.all", path: "/admin/api/export" }] });
  const mounted = { method: "GET", originalUrl: "/admin/api/export?all=1", baseUrl: "/admin", path: "/api/export", url: "/api/export?all=1", headers: { "x-user": "alice" } };
  assert.equal(((await g.check(mounted))).reason, "approval_required");
  const noOriginal = { method: "GET", baseUrl: "/admin", path: "/api/export", url: "/api/export", headers: { "x-user": "alice" } };
  assert.equal(((await g.check(noOriginal))).reason, "approval_required");
});
test("HEAD is covered by a GET rule", async () => {
  const g = blockGate();
  assert.equal(((await g.check(req("/api/export", {}, "HEAD")))).reason, "approval_required");
});
test("the default scope binds the canonical query and a body digest; the approval flow reads the same values (describeScope)", async () => {
  const g = blockGate();
  const want = req("/api/export?limit=10&fmt=csv");
  const tok = g.issue({ identity: "u:alice", action: "export.customers", scope: g.scopeOf(want) }).token;
  assert.equal(((await g.check(req("/api/export?limit=999999&fmt=csv", { [STEPUP_HEADER]: tok })))).reason, "approval_invalid", "another query");
  assert.equal(((await g.check(req("/api/export?fmt=csv&limit=10", { [STEPUP_HEADER]: tok })))).reason, "approval_invalid", "a reordered query is another scope");
  assert.deepEqual(await g.check(req("/api/export?limit=10&fmt=csv", { [STEPUP_HEADER]: tok })), { ok: true, action: "export.customers" }, "the same query as sent");
  const post = (body, h = {}) => ({ method: "POST", url: "/api/export", body, headers: { "x-user": "alice", ...h } });
  const t2 = g.issue({ identity: "u:alice", action: "export.customers", scope: g.scopeOf(post({ ids: [1, 2], all: false })) }).token;
  assert.equal(((await g.check(post({ ids: [1, 2], all: true }, { [STEPUP_HEADER]: t2 })))).reason, "approval_invalid", "another body");
  assert.deepEqual(await g.check(post({ all: false, ids: [1, 2] }, { [STEPUP_HEADER]: t2 })), { ok: true, action: "export.customers" }, "same body, keys in any order");
  assert.equal(g.scopeOf(post(undefined, { "content-length": "42" })), null, "a body the gate cannot read = no scope");
  assert.equal(((await g.check(post(undefined, { "content-length": "42", [STEPUP_HEADER]: t2 })))).reason, "approval_invalid");
  const d = g.describeScope(want);
  assert.deepEqual([d.method, d.path, d.query], ["GET", "/api/export", "limit=10&fmt=csv"]);
  assert.match(d.bodyDigest, /^(-|[0-9a-f]{64})$/); assert.equal(d.scope, g.scopeOf(want));
});
test("block mode REQUIRES an explicit grant store (a memory store is a single-process opt-in)", () => {
  assert.throws(() => createStepUpGate({ app: "shop", enabled: true, mode: "block", rules, secret, identify }), /explicit grant store/);
  assert.throws(() => createStepUpGate({ app: "shop", enabled: true, mode: () => "block", rules, secret, identify }), /explicit grant store/);
  assert.equal(createStepUpGate({ app: "shop", enabled: true, rules, secret, identify }).enabled, true, "observe needs none");
  assert.equal(createStepUpGate({ app: "shop", enabled: true, mode: "block", rules, secret, identify, store: createMemoryGrantStore() }).enabled, true);
});
test("an unreadable path is refused as approval_invalid WITHOUT consulting any token (no action confusion with rules[0])", async () => {
  let spends = 0;
  const g = blockGate({ store: { spend: async () => { spends++; return true; } } });
  const tok = g.issue({ identity: "u:alice", action: "export.customers", scope: g.scopeOf(req("/api/export")) }).token;
  const r = await g.check(req("/api/%2e%2e/api/export", { [STEPUP_HEADER]: tok }));
  assert.equal(r.ok, false); assert.equal((r).reason, "approval_invalid"); assert.equal((r).action, "path.unreadable");
  assert.equal(spends, 0, "the store was never asked");
  const obs = [];
  const o = createStepUpGate({ app: "shop", enabled: true, rules, secret, identify, onEvidence: (e) => obs.push(e) });
  assert.equal(((await o.check(req("//api/export")))).observed, "approval_invalid");
  assert.equal(obs[0].payload.action, "path.unreadable");
  assert.deepEqual(await createStepUpGate({ app: "shop", enabled: true, mode: "block", rules: [], secret, identify, store: createMemoryGrantStore() }).check(req("//api/export")), { ok: true, action: null }, "no rules: nothing gated");
});
import { Readable } from "node:stream";
import { describeStepUpScope, parseTarget } from "../stepup.js";
const fRules = [{ action: "export", path: "/api/export" }, { action: "files.delete", path: "/api/files" }];
const fGate = () => createStepUpGate({ app: "shop", enabled: true, mode: "block", secret, store: createMemoryGrantStore(), rules: fRules, identify: () => ({ userId: "u1" }) });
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
  const tok = g.issue({ identity: "u:u1", action: "export", scope: g.scopeOf(h1("POST", "/api/export", { body: {} })) }).token;
  const r = await g.check(withTok(h1("POST", "/api/export", { body: {} }, { "content-length": "900", "content-type": "multipart/form-data; boundary=x" }), tok));
  assert.equal((r).reason, "approval_invalid", "an 'empty body' approval never covers a 900-byte payload");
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
  const tok = g.issue({ identity: "u:u1", action: "export", scope: g.scopeOf(h1("POST", "/api/export")) }).token;
  const r = await g.check(withTok({ method: "POST", url: "/api/export", headers: {}, httpVersionMajor: 2 }, tok));
  assert.equal((r).reason, "approval_invalid", "a 'no body' approval never covers an HTTP/2 body the gate did not see");
});
test("absolute-form: a backslash anywhere is refused, only http/https, authority strictly host[:port]", async () => {
  assert.equal(parseTarget("http://a\\api/export"), null, "backslash in the authority (url.parse reads /api/export)");
  assert.equal(parseTarget("/api/export?x=\\"), null, "a backslash in the query too");
  assert.equal(parseTarget("ftp://x/api/export"), null);
  assert.equal(parseTarget("http://user@x/api/export"), null, "userinfo");
  assert.equal(parseTarget("http://x%41/api/export"), null, "% in the authority");
  assert.equal(parseTarget("http://x:99999999/api/export"), null);
  assert.equal(parseTarget("HTTPS://api.example:8443/api/export?q=1")?.path, "/api/export");
  assert.equal(parseTarget("http://x.example")?.path, "/");
  const r = await fGate().check(h1("POST", "http://a\\api/export", { body: { a: 1 } }));
  assert.equal(r.ok, false, "refused, never read as the ungated /export");
});
test("without originalUrl the mounted target is baseUrl + url (query kept); baseUrl without url = unreadable (e2e)", async () => {
  const g = fGate();
  const bare = { method: "GET", baseUrl: "/api", path: "/export", url: "/export", headers: {}, httpVersionMajor: 1 };
  const all = { method: "GET", baseUrl: "/api", path: "/export", url: "/export?all=1", headers: {}, httpVersionMajor: 1 };
  assert.notEqual(g.scopeOf(bare), g.scopeOf(all));
  const tok = g.issue({ identity: "u:u1", action: "export", scope: g.scopeOf(bare) }).token;
  assert.equal(((await g.check(withTok(all, tok)))).reason, "approval_invalid", "an approval for the bare URL never covers ?all=1");
  assert.equal(g.scopeOf({ method: "GET", baseUrl: "/api", path: "/export", headers: {} }), null);
  assert.equal(((await g.check({ method: "GET", baseUrl: "/api", path: "/export", headers: {} }))).reason, "approval_invalid");
});
test("the query is bound as sent (duplicate-key value order kept; e2e)", async () => {
  const g = fGate();
  assert.notEqual(g.scopeOf(h1("GET", "/api/export?id=2&id=1")), g.scopeOf(h1("GET", "/api/export?id=1&id=2")));
  const tok = g.issue({ identity: "u:u1", action: "export", scope: g.scopeOf(h1("GET", "/api/export?id=1&id=2")) }).token;
  assert.equal(((await g.check(withTok(h1("GET", "/api/export?id=2&id=1"), tok)))).reason, "approval_invalid");
});
test("case is folded only to MATCH a rule; the bound and shown path keeps its case (e2e: ReportABC != reportabc)", async () => {
  const g = fGate();
  assert.equal(((await g.check(h1("DELETE", "/API/FILES/x")))).reason, "approval_required", "matching stays case-insensitive");
  const tok = g.issue({ identity: "u:u1", action: "files.delete", scope: g.scopeOf(h1("DELETE", "/api/files/ReportABC")) }).token;
  assert.equal(((await g.check(withTok(h1("DELETE", "/api/files/reportabc"), tok)))).reason, "approval_invalid", "another resource id");
  assert.deepEqual(await g.check(withTok(h1("DELETE", "/api/files/ReportABC"), tok)), { ok: true, action: "files.delete" });
  assert.equal(g.describeScope(h1("DELETE", "/api/files/ReportABC")) .path, "/api/files/ReportABC", "shown as sent");
});
test("the scope is an unambiguous JSON array over the RAW path (e2e: report%3Fx=1 != report?x=1?)", async () => {
  const g = fGate();
  const a = h1("DELETE", "/api/files/report%3Fx=1"), b = h1("DELETE", "/api/files/report?x=1?");
  assert.notEqual(g.scopeOf(a), g.scopeOf(b));
  assert.deepEqual(JSON.parse(g.scopeOf(a)), ["shop", "", "DELETE", "/api/files/report%3Fx=1", "", "-", ""]);
  const tok = g.issue({ identity: "u:u1", action: "files.delete", scope: g.scopeOf(a) }).token;
  assert.equal(((await g.check(withTok(b, tok)))).reason, "approval_invalid", "the file 'report' is never deleted on the approval for 'report?x=1'");
  assert.deepEqual(await g.check(withTok(a, tok)), { ok: true, action: "files.delete" });
});
test("a fragment never shares a scope with the bare target", () => {
  assert.equal(describeStepUpScope({ method: "GET", url: "/api/export#a", headers: {}, httpVersionMajor: 1 }), null);
  assert.equal(describeStepUpScope({ method: "GET", url: "http://h.example/api/export#a", headers: {}, httpVersionMajor: 1 }), null);
  assert.notEqual(describeStepUpScope({ method: "GET", url: "/api/export", headers: {}, httpVersionMajor: 1 }), null);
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
    assert.equal(g.scopeOf(r), null); assert.equal((await g.check(r)).ok, false);
  }
  const tok = g.issue({ identity: "u:u1", action: "export", scope: g.scopeOf(h1("POST", "/api/export", { body: { note: "same" } })) }).token;
  assert.equal((await g.check(withTok(up("b.csv"), tok))).reason, "approval_invalid", "the fields alone were approved, not a file");
  for (const none of [undefined, null, [], {}]) assert.notEqual(g.scopeOf(h1("POST", "/api/export", { body: { note: "same" }, files: none })), null, "no file");
});
test("an approval is bound to the app and the host; a full address must name the host it was sent to", async () => {
  const store = createMemoryGrantStore(), make = (app) => createStepUpGate({ app, enabled: true, mode: "block", secret, store, rules: fRules, identify: () => ({ userId: "u1" }) });
  const live = make("shop-production"), staging = make("shop-staging"), at = (host, url = "/api/export") => h1("GET", url, {}, { host });
  const tok = staging.issue({ identity: "u:u1", action: "export", scope: staging.scopeOf(at("a.example")) }).token;
  assert.equal((await live.check(withTok(at("a.example"), tok))).reason, "approval_invalid", "another app");
  assert.equal((await staging.check(withTok(at("b.example"), tok))).reason, "approval_invalid", "another host");
  assert.throws(() => live.issue({ identity: "u:u1", action: "export", scope: staging.scopeOf(at("a.example")) }), /scope must be/);
  assert.equal((await staging.check(at("a.example", "http://b.example/api/export"))).action, "path.unreadable", "address and Host disagree");
  assert.equal((await staging.check(at("a.example, b.example"))).action, "path.unreadable");
  assert.equal(staging.scopeOf(at("A.example:80", "http://a.example/api/export")), staging.scopeOf(at("a.example", "/api/export")));
  assert.equal(staging.scopeOf({ ...h1("GET", "/api/export"), headers: { ":authority": "a.example" } }), staging.scopeOf(at("a.example")));
  assert.equal((await staging.check(withTok(at("a.example"), tok))).ok, true);
  for (const app of [undefined, "", "Shop", "a b", "x".repeat(65)]) assert.throws(() => make(app), /app is required/);
});
test("a rewritten address is checked both ways: dangerous under either one = refused, and no approval covers it", async () => {
  const g = fGate(), re = (originalUrl, url, more = {}) => h1("GET", url, { originalUrl, ...more });
  for (const r of [re("/public/x", "/api/export"), re("/api/export", "/public/x"), re("/api/export?all=0", "/api/export?all=1"), re("/v1/export", "/export", { baseUrl: "/api" }), re("//api/export", "/ok"), re("/ok", "//api/export")]) {
    assert.equal(g.scopeOf(r), null); const v = await g.check(r); assert.deepEqual([v.ok, v.action], [false, "path.unreadable"], JSON.stringify(r));
  }
  assert.deepEqual(await g.check(re("/v1/users", "/users")), { ok: true, action: null }, "a rewrite that touches nothing dangerous goes on");
  for (const r of [re("/api/export?a=1", "/export?a=1", { baseUrl: "/api" }), re("/api/export?a=1", "/?a=1", { baseUrl: "/api/export" }), re("http://h.example/api/export?a=1", "http://h.example/export?a=1", { baseUrl: "/api" })])
    assert.equal((await g.check(r)).reason, "approval_required", "a router mounted under a path is no rewrite");
});
test("an address or body no rule marks as dangerous is never refused, however oddly it is written", async () => {
  const g = blockGate();
  for (const p of ["/files/50%25-off.pdf", "/files/a;v=2", "//cdn.example/logo.png", "/a//b", "/a/../b", "/files/100%", "/café", "/x\\y", "*"]) assert.deepEqual(await g.check(req(p)), { ok: true, action: null }, p);
  assert.deepEqual(await g.check({ ...req("/api/users", { host: "a.example, b.example" }, "POST"), body: new (class X {})() }), { ok: true, action: null });
  assert.equal((await g.check(req("/api/export/../users/%"))).ok, false, "a router that keeps the dots takes it to the dangerous route");
});
test("a real {} and an empty body can be approved; a body the parser skipped still cannot", async () => {
  const g = fGate(), json = (len, type = "application/json") => h1("POST", "/api/export", { body: {} }, { "content-type": type, "content-length": len });
  const empty = g.scopeOf(json("2")); assert.ok(empty); assert.equal(empty, g.scopeOf(json("2", "application/problem+json; charset=utf-8")));
  assert.notEqual(empty, g.scopeOf(json("0")), "no body at all is another request"); assert.ok(g.scopeOf(json("0")));
  for (const r of [json("900"), json("3"), json("2", "text/plain"), json("2", "application/jsonp"), h1("POST", "/api/export", { body: {} }, { "content-length": "2" })]) assert.equal(g.scopeOf(r), null);
  assert.ok(g.scopeOf({ method: "DELETE", url: "/api/files/x", headers: {}, httpVersionMajor: 2, stream: { endAfterHeaders: true } }), "HTTP/2, ended with its headers");
  const tok = g.issue({ identity: "u:u1", action: "export", scope: empty }).token; assert.equal((await g.check(withTok(json("2"), tok))).ok, true);
});
test("HTTP/2: host and :authority must agree; the scope names the one they agree on", async () => {
  const g = fGate(), at = (headers) => h1("GET", "/api/export", { httpVersionMajor: 2, stream: { endAfterHeaders: true } }, headers);
  assert.equal(g.scopeOf(at({ host: "a.example", ":authority": "b.example" })), null); assert.equal((await g.check(at({ host: "a.example", ":authority": "b.example" }))).action, "path.unreadable");
  assert.equal(g.describeScope(at({ host: "A.example:443", ":authority": "a.example" })).host, "a.example"); assert.equal(g.describeScope(at({ ":authority": "b.example" })).host, "b.example");
});
