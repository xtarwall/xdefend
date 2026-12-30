// the live-defense rule set (rules.js). Zero-false-positive discipline: every rule has at
// least one must-fire AND one must-not-fire fixture, and a corpus of ordinary requests matches no rule at all.
import { test } from "node:test";
import assert from "node:assert/strict";
// @ts-ignore: plain JS
import { RULES, RULE_IDS, CONSOLE_TOGGLES, requestContext, matchRules } from "../rules.js";
import { FIXTURES, ORDINARY } from "./defend-fixtures.js";

const ctxOf = (r                                                                                    ) =>
  requestContext({ method: r.method ?? "GET", url: r.url, headers: r.headers ?? {}, body: r.body }, { inspectBody: true });

test("no dead money pattern: both moneyNegativeBody (original names) and moneyNegativeBodyStrict (new names) are consumed by the rule", () => {
  // if a port (or the core) shipped moneyNegativeBodyStrict in rules.json but did not OR it into the money rule, a NEW
  // name would silently stop being checked. Prove both halves fire from the rule itself. Ports are held to the same by
  // the conformance must-fire fixtures ({amount:-5}, {tip:-5}, {quantity:-1e2}, {seats:["0","-5"]}).
  const money = RULES.find((r) => r.id === "money.negative-amount");
  assert.ok(money.test(ctxOf({ method: "POST", url: "/x", body: { amount: -5 } })), "original-name body fires (moneyNegativeBody)");
  assert.ok(money.test(ctxOf({ method: "POST", url: "/x", body: { tip: -5 } })), "new-name body fires (moneyNegativeBodyStrict)");
});

/** CPU time of fn on this thread, the least of 3 runs, in ms. Wall-clock time (the old measure) also counted time the
 *  test was not even scheduled, so it failed on a loaded machine; a catastrophic backtrack burns CPU on every run, so
 *  the least of three still catches it, while a one-off GC pause or descheduling cannot fail the test. */
function cpuMs(fn               )         {
  const usage = typeof (process       ).threadCpuUsage === "function" ? () => (process       ).threadCpuUsage() : () => process.cpuUsage();
  let best = Infinity;
  for (let i = 0; i < 3; i++) {
    const a = usage(); fn(); const b = usage();
    best = Math.min(best, (b.user - a.user + b.system - a.system) / 1000);
  }
  return best;
}

test("every shipped rule has must-fire and must-not-fire fixtures (and no fixture names an unknown rule)", () => {
  for (const id of RULE_IDS) {
    const f = FIXTURES[id];
    assert.ok(f && f.fire.length >= 1 && f.safe.length >= 1, `${id} needs fire and safe fixtures`);
  }
  for (const id of Object.keys(FIXTURES)) assert.ok(RULE_IDS.includes(id), `fixture for unknown rule ${id}`);
  assert.equal(new Set(RULE_IDS).size, RULE_IDS.length, "rule ids are unique");
  for (const id of RULE_IDS) assert.match(id, /^[a-z0-9][a-z0-9.-]{0,63}$/, "fits the console's rule_id format");
});

test("each must-fire fixture fires ITS rule; each must-not-fire fixture fires no rule", () => {
  for (const [id, f] of Object.entries(FIXTURES)) {
    const rule = RULES.find((r                ) => r.id === id);
    for (const r of f.fire) assert.equal(rule.test(ctxOf(r)), true, `${id} must fire on ${JSON.stringify(r)}`);
    for (const r of f.safe) assert.equal(matchRules(ctxOf(r))?.id ?? null, null, `${JSON.stringify(r)} must not fire any rule`);
  }
});

test("ordinary traffic passes: no rule matches any request in the ordinary corpus", () => {
  assert.ok(ORDINARY.length >= 25);
  for (const r of ORDINARY) assert.equal(matchRules(ctxOf(r))?.id ?? null, null, `ordinary request matched: ${JSON.stringify(r)}`);
});

test("the request context never throws and decodes once", () => {
  assert.equal(requestContext({ url: "/%E0%A4%A" }).path, "/\uFFFD%A", "lenient: the valid run decodes (bad UTF-8 as U+FFFD), the stray % stays");
  assert.equal(requestContext({ url: "/?a=%&b=%27x%27" }).query, "a=%&b='x'", "each key/value decoded on its own");
  assert.equal(requestContext({ url: "/?a=%2526" }).query, "a=%26", "the context decodes once (only the traversal view decodes again)");
  assert.equal(requestContext({ url: "/a%20b?q=x+y" }).query, "q=x y");
  assert.equal(requestContext({ url: "https://h.test/p?x=1#frag" }).path, "/p");
  assert.equal(requestContext({ url: "/", body: { a: 1 } }, { inspectBody: false }).body, "");
  assert.equal(requestContext({ url: undefined, headers: undefined }       ).path, "/");
});

test("no rule backtracks badly: 50 KB pathological inputs stay fast (direct and through the request context)", () => {
  const shapes = ["<a".repeat(25_000), "<a " + "x".repeat(50_000), "' or ".repeat(10_000), "union select ".repeat(4_000), "../".repeat(17_000),
    "%c0%ae".repeat(8_000), "http://".repeat(7_000), "http://1 ".repeat(5_500), "http://a.com/1 ".repeat(3_300), "//".repeat(25_000), "a".repeat(50_000), " ".repeat(50_000), `"amount": ` + " ".repeat(50_000),
    // the URL-start scan, the slash-less form, the tag tokenizer and the bearer read
    "http:".repeat(10_000), "http:a".repeat(8_000), "http://a@".repeat(5_500), "<a \"".repeat(12_500), "<a =".repeat(12_500), "<a/on".repeat(10_000), "<a onabc".repeat(6_000), "bearer ".repeat(7_000),
    // the spec tokenizer's '=' and self-closing reconsumes, the backstop's regions, the body escape decoder
    "<a ==".repeat(10_000), "<a/=\"".repeat(10_000), "<a b=\"c\"/".repeat(5_000), "\\".repeat(50_000), "http://\\x".repeat(5_000), "\\u00".repeat(10_000)];
  // the hand-built context gained `parts` (the whole-part view the XSS rule now reads), so it is timed too
  const ctxFor = (s        ) => ({ method: "GET", path: s, query: s, params: [["q", s]]                             , parts: ["q=" + s], malformed: false, header: (n        ) => (n === "authorization" ? "Bearer " + s.replace(/[^A-Za-z0-9_-]/g, "A") : s), body: s });
  for (const s of shapes) for (const r of RULES) r.test(ctxFor(s.slice(0, 1000)));  // warm up
  for (const s of shapes) {
    for (const r of RULES) {
      const ms = cpuMs(() => r.test(ctxFor(s)));
      assert.ok(ms < 50, `${r.id} took ${ms.toFixed(1)} ms of CPU on a 50 KB ${JSON.stringify(s.slice(0, 12))}… input`);
    }
    const ms = cpuMs(() => matchRules(requestContext({ method: "POST", url: "/x?q=" + encodeURIComponent(s), headers: { "user-agent": s }, body: s }, { inspectBody: true, maxBody: 65_536 })));
    assert.ok(ms < 100, `the whole rule set through the context on ${JSON.stringify(s.slice(0, 12))}… took ${ms.toFixed(1)} ms of CPU`);
  }
});

test("timing: a 1 MB body and a 10,000-key body decide in linear time (stored-XSS walk + money body regex)", () => {
  // a 1 MB body AND 10,000 parameters must stay fast. The stored-XSS key-aware walk visits every key
  // iteratively (no recursion, no regex over the key), the money body regex is RE2-safe, and the query money read is
  // parameter iteration — all linear, so a large body or a parameter flood cannot DoS the guard.
  const bigObj = {};
  for (let i = 0; i < 10_000; i++) bigObj["field" + i] = "v" + i; // 10,000 keys: the stored-XSS walk visits each once
  bigObj.body = "y".repeat(1_000_000);                            // a 1 MB content field (no script): one linear scan
  const ms = cpuMs(() => matchRules(requestContext({ method: "POST", url: "/pay", headers: {}, body: bigObj }, { inspectBody: true, maxBody: 4_000_000 })));
  assert.ok(ms < 400, `a 1 MB + 10,000-key body took ${ms.toFixed(1)} ms of CPU`);
  // correctness under load: a never-markup key carrying a <script among 10,000 keys still refuses
  bigObj.name = "<script>x</script>";
  assert.equal(matchRules(requestContext({ method: "POST", url: "/pay", headers: {}, body: bigObj }, { inspectBody: true, maxBody: 4_000_000 }))?.id, "xss.stored-script");
  // and a pathological bracket key repeated to the query cap decides in linear time (R1 ReDoS guard)
  const patho = "/pay?" + "[tip".repeat(2_000) + "=-5";
  const ms2 = cpuMs(() => matchRules(requestContext({ method: "GET", url: patho, headers: {} })));
  assert.ok(ms2 < 50, `a '[tip'*2000 key took ${ms2.toFixed(1)} ms of CPU`);
});

test("the console may switch off only the toggle list (money.negative-amount)", () => {
  assert.deepEqual([...CONSOLE_TOGGLES], ["money.negative-amount"]);
  for (const id of CONSOLE_TOGGLES) assert.ok(RULE_IDS.includes(id));
});

test("a parsed body object is walked whole and safely (cycles, a throwing getter, deep nesting)", () => {
  const ssrf = RULES.find((r                ) => r.id === "ssrf.metadata-host");
  const cyc      = { a: "https://example.com/" }; cyc.self = cyc; cyc.list = [cyc, { url: "http://2852039166/" }];
  assert.equal(ssrf.test(requestContext({ method: "POST", url: "/x", body: cyc }, { inspectBody: true })), true, "a cycle is skipped, the rest is read");
  const clean      = { a: "https://example.com/" }; clean.self = clean;
  assert.equal(matchRules(requestContext({ method: "POST", url: "/x", body: clean }, { inspectBody: true })), null);
  const bad = { get x() { throw new Error("boom"); } };
  assert.doesNotThrow(() => ssrf.test(requestContext({ method: "POST", url: "/x", body: bad }, { inspectBody: true })));
  const badThenUrl = { get x() { throw new Error("boom"); }, url: "http://2852039166/" };
  assert.equal(ssrf.test(requestContext({ method: "POST", url: "/x", body: badThenUrl }, { inspectBody: true })), true, "a throwing getter skips only its own value");
  let deep      = { url: "http://2852039166/" }; for (let i = 0; i < 100_000; i++) deep = { d: deep };
  const t0 = performance.now();
  assert.equal(ssrf.test({ ...requestContext({ method: "POST", url: "/x" }), bodyObj: deep }), true, "deep nesting: no stack overflow");
  assert.ok(performance.now() - t0 < 500);
  assert.equal(ssrf.test(requestContext({ method: "POST", url: "/x", body: { pad: "x".repeat(70_000), u: "169.254.169.254" } }, { inspectBody: true })), true, "the literal past maxBody");
});
