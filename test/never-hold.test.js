// neverHold: addresses and ranges that are never given the 429 hold. The same cases run in every port
// (conformance/never-hold-cases.json).
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createLiveGuard } from "../index.js";

const C = JSON.parse(readFileSync(new URL("../conformance/never-hold-cases.json", import.meta.url), "utf8"));

for (const s of C.sequences) test(`neverHold: ${s.id}`, async () => {
  let t = 0;
  const opts = { mode: "block", hints: false, rateLimit: C.rateLimit, neverHold: s.neverHold, now: () => t };
  if (s.maxSources) opts.maxSources = s.maxSources;
  const g = createLiveGuard(opts);
  for (const [i, st] of s.steps.entries()) {
    t = st.at;
    const d = await g.decide({ ...st.request });
    assert.deepEqual(d.respond, st.expect.respond, `${s.id} step ${i} respond`);
    assert.equal(d.rule, st.expect.rule, `${s.id} step ${i} rule`);
    if (st.expect.sources) {
      const src = g.sources();
      assert.equal(src.counting, st.expect.sources.counting, `${s.id} step ${i} counting`);
      assert.equal(src.held, st.expect.sources.held, `${s.id} step ${i} held`);
    }
    if ("isHeld" in st.expect) assert.equal(g.isHeld(st.request.ip), st.expect.isHeld, `${s.id} step ${i} isHeld`);
  }
});

for (const r of C.reports) test(`neverHold report: ${r.id}`, async () => {
  const events = [];
  const g = createLiveGuard({ mode: "block", hints: false, rateLimit: C.rateLimit, neverHold: r.neverHold, onEvent: (e) => events.push(e) });
  const d = await g.decide({ ...r.request });
  assert.equal(d.respond?.status, 403);
  await Promise.all(d.tasks);
  const ev = events.find((e) => e.type === "rule_match");
  assert.ok(ev, "the match is still reported");
  assert.equal(ev.ruleId, r.expect.ruleId);
  assert.equal(!!ev.neverHold, r.expect.neverHold);
});

test("neverHold: a wrong entry stops at start", () => {
  for (const c of C.refused) assert.throws(() => createLiveGuard({ neverHold: c.neverHold }), /neverHold/, JSON.stringify(c.neverHold));
  createLiveGuard({ neverHold: [] });
  createLiveGuard({});
});

test("neverHold: at most 256 entries", () => {
  const many = Array.from({ length: 256 }, (_, i) => `192.0.2.${i % 256}`);
  createLiveGuard({ neverHold: many });
  assert.throws(() => createLiveGuard({ neverHold: [...many, "192.0.3.1"] }), /at most 256/);
});

test("neverHold: the address is the one the hold already uses, with proxy hops", async () => {
  const run = (g, req) => new Promise((resolve) => {
    const res = { statusCode: 200, setHeader() {}, end() { resolve(this.statusCode); } };
    g.express()(req, res, () => resolve(200));
  });
  const g = createLiveGuard({ mode: "block", hints: false, proxyHops: 1, rateLimit: C.rateLimit, neverHold: ["203.0.113.10"] });
  const listed = { method: "GET", url: "/.env", headers: { "x-forwarded-for": "198.51.100.1, 203.0.113.10" }, socket: { remoteAddress: "10.0.0.1" } };
  for (let i = 0; i < 3; i++) assert.equal(await run(g, listed), 403);
  assert.equal(await run(g, { ...listed, url: "/" }), 200);
  // a caller-written left-most entry is never the address: the right-most hop is 198.51.100.9, which is not listed
  const other = createLiveGuard({ mode: "block", hints: false, proxyHops: 1, rateLimit: C.rateLimit, neverHold: ["203.0.113.10"] });
  const spoof = { method: "GET", url: "/.env", headers: { "x-forwarded-for": "203.0.113.10, 198.51.100.9" }, socket: { remoteAddress: "10.0.0.1" } };
  assert.equal(await run(other, spoof), 403);
  assert.equal(await run(other, spoof), 403);
  assert.equal(await run(other, { ...spoof, url: "/" }), 429);
});
