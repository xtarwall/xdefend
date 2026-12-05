// Slam in the core guard alone (no network code): a reporter that hands the guard an already-verified answer stands in
// for @xtarwall/xdefend-console (whose signature checks are tested in console/test/defend-slam.test.js). Proves: slam is
// off unless trap.slam is true; with it, only well-formed entries apply; a slam is reported through the reporter's
// optional trap() and the guard works without one; local-only guards never hold a slam.
import { test } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { createLiveGuard, RULE_IDS } from "../index.js";

const req = (ip, url = "/", method = "GET") => ({ method, url, headers: { "user-agent": "t" }, ip });
function fakeReporter(withTrap = true) {
  const traps = [];
  let sink = null;
  const r = { attach: (s) => { sink = s; }, event: () => undefined, tick: () => undefined, pull: () => null, drain: async () => {} };
  if (withTrap) r.trap = (kind, info) => { traps.push({ kind, ...info }); return undefined; };
  return { r, traps, answer: (j) => sink.apply(j) };
}

test("slam is off by default and in local-only mode", async () => {
  assert.deepEqual(createLiveGuard().trap(), { slam: false, slams: [] });
  const f = fakeReporter();
  const g = createLiveGuard({ reporter: f.r });
  f.answer({ slam: [{ id: randomUUID(), path: "/api/export", seconds: 600 }] });
  assert.deepEqual(g.trap(), { slam: false, slams: [] });
  assert.equal((await g.decide(req("203.0.113.5", "/api/export"))).respond, null);
  assert.equal(f.traps.length, 0);
});

test("trap.slam: a handed-over slam denies its path in observe mode and is reported once applied, once per block", async () => {
  const f = fakeReporter();
  const g = createLiveGuard({ reporter: f.r, trap: { slam: true } });
  const id = randomUUID();
  f.answer({ slam: [{ id, path: "/api/export", method: "POST", seconds: 600 }, { id: randomUUID(), path: "/*", seconds: 600 }, { id: randomUUID(), ruleId: "no.such-rule", seconds: 600 }] });
  assert.equal(g.trap().slams.length, 1, "the wildcard and the unknown rule are dropped");
  assert.equal((await g.decide(req("203.0.113.6", "/api/export", "POST"))).respond?.status, 403);
  assert.equal((await g.decide(req("203.0.113.6", "/api/export", "GET"))).respond, null, "only the proven method");
  assert.deepEqual(f.traps.map((t) => [t.kind, t.ref]), [["rule_slammed", id], ["slam_blocked", id]]);
  f.answer({ slam: [{ id, path: "/api/export", method: "POST", seconds: 600 }] });
  assert.equal(f.traps.filter((t) => t.kind === "rule_slammed").length, 1, "the same slam is reported as applied once");
});

test("trap.slam with a slammed shipped rule: blocks in observe mode; a reporter without trap() still works", async () => {
  const f = fakeReporter(false);  // a reporter without trap(): the guard still applies the slam
  const g = createLiveGuard({ reporter: f.r, trap: { slam: true } });
  const rule = RULE_IDS.find((r) => r.includes("secret")) ?? RULE_IDS[0];
  assert.equal((await g.decide(req("203.0.113.7", "/.env"))).respond, null, "observe mode: through before the slam");
  f.answer({ slam: [{ id: randomUUID(), ruleId: rule, seconds: 600 }] });
  const d = await g.decide(req("203.0.113.7", "/.env"));
  assert.equal(d.respond?.status, 403);
  assert.equal(d.rule, rule);
  assert.equal((await g.decide(req("203.0.113.7", "/"))).respond, null);
});
