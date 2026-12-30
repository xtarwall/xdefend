// xss.stored-script (the corrected observe/refuse design): a <script tag or inline event handler in a request
// BODY is REPORTED for a content field (body, html, ...) and REFUSED for a never-markup field (name, title, email, ...).
// A content hit is reported in BOTH observe and block mode, never a 403 — the honest "self-check miss". Proved here with
// direct decide() calls and the event sink; the conformance file proves parity across every port.
import { test } from "node:test";
import assert from "node:assert/strict";
// @ts-ignore: plain JS
import { createLiveGuard } from "../guard.js";

/** run one request through a fresh guard, returning { d, events }. */
async function run(opts, info) {
  const events = [];
  const g = createLiveGuard({ hints: false, onEvent: (e) => events.push(e), ...opts });
  const d = await g.decide(info);
  return { d, events };
}
const POST = (body, extra = {}) => ({ method: "POST", url: "/api/notes", headers: {}, body, ip: "203.0.113.9", ...extra });

test("DET-48: a stored <script in a content field is REPORTED in block mode, never refused (the honest miss)", async () => {
  const { d, events } = await run({ mode: "block" }, POST({ body: "<script>alert(1)</script>" }));
  assert.equal(d.respond, null, "block mode: no 403 for a content field");
  assert.equal(d.rule, "xss.stored-script");
  const ev = events.find((e) => e.ruleId === "xss.stored-script");
  assert.ok(ev, "it still emits a rule_match event (reported)");
  assert.equal(ev.action, "observed", "the event action is observed, not blocked");
  // and in observe mode, identical
  const obs = await run({ mode: "observe" }, POST({ body: "<script>alert(1)</script>" }));
  assert.equal(obs.d.respond, null);
  assert.equal(obs.d.rule, "xss.stored-script");
});

test("finding 2: a never-markup field (name/title/author/address/page_title) with a <script is REPORT-ONLY by default, refused only on an opted-in route", async () => {
  for (const body of [{ name: "<script>x</script>" }, { title: "Why does <script async> block rendering?" }, { email: "<img src=x onerror=1>" }, { phone: "<script>x</script>" }, { author: "<script>x</script>" }, { page_title: "<script>" }, { contacts: [{ full_name: "<script>x</script>" }] }]) {
    // default: reported, never a 403 (a title / name may legitimately mention <script>)
    const { d, events } = await run({ mode: "block" }, POST(body));
    assert.equal(d.respond, null, `report-only by default ${JSON.stringify(body)}`);
    assert.equal(d.rule, "xss.stored-script");
    assert.equal(events.find((e) => e.ruleId === "xss.stored-script")?.action, "observed", `reported, not blocked ${JSON.stringify(body)}`);
    // an opted-in route (never takes HTML) refuses the same hit
    const on = await run({ mode: "block", xssStoredRefuseRoutes: ["/api/notes"] }, POST(body));
    assert.deepEqual(on.d.respond, { status: 403, text: "Forbidden" }, `opted-in route refuses ${JSON.stringify(body)}`);
    assert.equal(on.d.rule, "xss.stored-script");
    // observe mode never blocks
    const o = await run({ mode: "observe" }, POST(body));
    assert.equal(o.d.respond, null);
    assert.equal(o.d.rule, "xss.stored-script");
  }
});

test("content wins when both key classes match (title_html observes, not refuses)", async () => {
  const { d } = await run({ mode: "block" }, POST({ title_html: "<script>x</script>" }));
  assert.equal(d.respond, null);
  assert.equal(d.rule, "xss.stored-script");
});

test("shadowing: a content-field hit yields to any later rule (scanner UA / negative amount still 403)", async () => {
  const ua = await run({ mode: "block" }, POST({ body: "<script>x</script>" }, { headers: { "user-agent": "sqlmap/1.7" } }));
  assert.deepEqual(ua.d.respond, { status: 403, text: "Forbidden" });
  assert.equal(ua.d.rule, "probe.scanner-ua", "the later rule wins and is the reported rule");
  const money = await run({ mode: "block" }, POST({ body: "<script>x</script>", amount: -5 }));
  assert.deepEqual(money.d.respond, { status: 403, text: "Forbidden" });
  assert.equal(money.d.rule, "money.negative-amount");
});

test("a body with both a content field and a never-markup field is report-only by default, refused on an opted-in route", async () => {
  const body = { bio_html: "<script>ok</script>", name: "<script>x</script>" };
  const def = await run({ mode: "block" }, POST(body));
  assert.equal(def.d.respond, null, "report-only by default (no key forces a 403 any more)");
  assert.equal(def.d.rule, "xss.stored-script");
  const on = await run({ mode: "block", xssStoredRefuseRoutes: ["/api/notes"] }, POST(body));
  assert.deepEqual(on.d.respond, { status: 403, text: "Forbidden" });
  assert.equal(on.d.rule, "xss.stored-script");
});

test("per-route opt-in: a route that never takes HTML may refuse a content-field hit too", async () => {
  const opts = { mode: "block", xssStoredRefuseRoutes: ["/api/notes"] };
  const on = await run(opts, POST({ body: "<script>x</script>" }));
  assert.deepEqual(on.d.respond, { status: 403, text: "Forbidden" }, "opted-in route: content hit refused");
  assert.equal(on.d.rule, "xss.stored-script");
  // a different route is unaffected (reports only)
  const off = await run(opts, { method: "POST", url: "/api/other", headers: {}, body: { body: "<script>x</script>" }, ip: "203.0.113.9" });
  assert.equal(off.d.respond, null, "a non-opted route still only reports");
  // a bad option is refused up front
  assert.throws(() => createLiveGuard({ mode: "block", xssStoredRefuseRoutes: ["api/notes"] }), /start.*\//i);
  assert.throws(() => createLiveGuard({ mode: "block", xssStoredRefuseRoutes: "/api/notes" }), /array/i);
});

test("per-route opt-in is canonical: a trailing slash, duplicate slashes or case never slip the gate", async () => {
  // the configured route and ctx.path are both canonicalised (canonPath, default case-insensitive) before the compare,
  // so every spelling of an opted-in route refuses a content-field hit
  const opts = { mode: "block", xssStoredRefuseRoutes: ["/api/notes"] };
  for (const url of ["/api/notes", "/api/notes/", "/API/notes", "//api/notes", "/api/./notes", "/api/notes;v=1"]) {
    const { d } = await run(opts, { method: "POST", url, headers: {}, body: { body: "<script>x</script>" }, ip: "203.0.113.9" });
    assert.deepEqual(d.respond, { status: 403, text: "Forbidden" }, `opted-in route spelling ${url} refuses`);
    assert.equal(d.rule, "xss.stored-script");
  }
  // a route configured case-sensitive only matches its own case
  const cs = { mode: "block", trap: { caseSensitivePaths: true }, xssStoredRefuseRoutes: ["/api/notes"] };
  const hit = await run(cs, { method: "POST", url: "/api/notes/", headers: {}, body: { body: "<script>x</script>" }, ip: "203.0.113.9" });
  assert.deepEqual(hit.d.respond, { status: 403, text: "Forbidden" });
  const miss = await run(cs, { method: "POST", url: "/API/notes", headers: {}, body: { body: "<script>x</script>" }, ip: "203.0.113.9" });
  assert.equal(miss.d.respond, null, "case-sensitive: a different case only reports");
});

test("observe verdict beats a forced block (a slam / rising rule never refuses a content field)", async () => {
  // a rising 'block' rule listing xss.stored-script would force a block in observe mode for a normal rule; the content
  // verdict must still report-only. Simulated via a console pull that arms a rising block rule on the stored rule.
  const pulls = [{ mode: "observe", rising: [{ id: "g2.v1.stored", attack: "xss", week: "w1", match: ["xss.stored-script"], action: "block" }] }];
  let i = 0;
  const reporter = { attach(api) { this.api = api; }, async tick() { if (i < pulls.length) this.api.apply(pulls[i++]); }, event() {}, async pull() {}, async drain() {} };
  const g = createLiveGuard({ reporter, allowBlock: true });
  await reporter.tick?.();
  // tick runs inside decide; call decide twice so the pull is applied before the decisive one
  await g.decide(POST({ body: "<script>x</script>" }));
  const d = await g.decide(POST({ body: "<script>x</script>" }));
  assert.equal(d.respond, null, "a forced rising block never refuses a content-field stored <script");
  assert.equal(d.rule, "xss.stored-script");
});

test("finding 4: a rising-armed stored-script yields to a real attack (scanner UA) in the same request", async () => {
  // a rising 'block' rule armed on xss.stored-script must NOT turn a content-field report into the decision: the soft
  // match is provisional across the rising and full passes, so a scanner UA in the same request still wins and refuses.
  const pulls = [{ mode: "observe", rising: [{ id: "g2.v1.stored", attack: "xss", week: "w1", match: ["xss.stored-script"], action: "block" }] }];
  let i = 0;
  const reporter = { attach(api) { this.api = api; }, async tick() { if (i < pulls.length) this.api.apply(pulls[i++]); }, event() {}, async pull() {}, async drain() {} };
  const g = createLiveGuard({ reporter, allowBlock: true }); // observe mode: the rising pass runs, so the soft match is tested across passes
  await g.decide(POST({ body: "<script>x</script>" }, { headers: { "user-agent": "sqlmap/1.7" } })); // arm the rising rule
  assert.equal(g.rising().length, 1, "the rising block rule is in force (else the test proves nothing)");
  const d = await g.decide(POST({ body: "<script>x</script>" }, { headers: { "user-agent": "sqlmap/1.7" } }));
  // the rising-armed xss.stored-script is report-only, so it yields to the scanner-ua rule from the full pass: that rule
  // is the decision and is reported (the old code reported xss.stored-script, hiding the scanner).
  assert.equal(d.rule, "probe.scanner-ua", "the scanner-ua rule wins across passes, not the rising-armed report-only xss");
});

test("a non-object / cut body never fires (no false alarm on a raw form string or a truncated draft)", async () => {
  const form = await run({ mode: "block" }, POST("body=<script>x</script>"));
  assert.equal(form.d.rule, null, "a raw non-JSON form string body does not fire");
  const cut = await run({ mode: "block", maxBody: 64 }, POST(`{"body":"<script>x</script>","pad":"${"x".repeat(200)}"}`));
  assert.equal(cut.d.rule, null, "a body cut at maxBody does not fire");
});
