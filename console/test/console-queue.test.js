// The console reporter's queue (XD032): FIFO slot hand-off (no timer re-arm busy loop on a slow console), the pull's
// own slot, the two-tier network share, newest answer only, event retries with the same event id, retries reset after
// an answer, drops told once a second, decoy caps. Fake consoles only: nothing leaves the machine.
import { test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
// @ts-ignore: plain JS
import { sourceKeys as coreSourceKeys } from "../../guard.js";  // the core this checkout ships (not exported from index.js)
// @ts-ignore: plain JS
import { createConsoleReporter, createDecoyReporter, sourceKeys } from "../console.js";
import { defendKey, signAnswer, DEFEND_SIGNATURE_HEADER } from "./console-helpers.js";

const ORG = randomUUID();
const TRIP = randomBytes(32);
const DKEY = defendKey(TRIP);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const rep = (extra) => createConsoleReporter({ consoleUrl: "https://console.test", orgId: ORG, tripKey: TRIP.toString("base64url"), pullSeconds: 0, coalesceMs: 0, ...extra });
const ev = (r, ip, extra = {}) => r.event("probe.secret-file", "observed", { ip, path: "/.env", ...extra });

/** a console that holds every POST until open(); records paths in arrival order and the peak in flight. */
function gate() {
  let cur = 0, peak = 0, open; const order = [];
  const opened = new Promise((r) => { open = r; });
  const f = async (url) => { cur++; peak = Math.max(peak, cur); order.push(url.split("/api/defend/")[1]); await opened; cur--; return new Response("{}", { status: 200 }); };
  return { f, order, open, peak: () => peak };
}

test("the copied sourceKeys equals the guard's", () => {
  for (const ip of ["203.0.113.5", "::ffff:203.0.113.5", "::ffff:cb00:7105", "2001:db8:1:2::1", "2001:0DB8:0001:0002:0000:0000:0000:0009", "::1", "::", "fe80::1:2.3.4.5", "1:2:3:4:5:6:7:8", "1::2::3", "x", "", "999.1.1.1", "1.2.3"]) {
    assert.deepEqual(sourceKeys(ip), coreSourceKeys(ip), ip);
  }
});

test("slow console, coalesceMs 0, a full in-flight cap: entries wait in the FIFO, no busy loop", async () => {
  const g = gate(); let reads = 0;
  const r = rep({ fetch: g.f, maxInFlight: 1, timeoutMs: 30000, now: () => { reads++; return Date.now(); } });
  for (let i = 0; i < 200; i++) ev(r, `10.${i}.0.1`);
  await sleep(300); reads = 0; await sleep(1000);
  assert.ok(reads < 2000, `clock read ${reads} times in 1 s while waiting`);
  assert.equal(g.peak(), 1);
  g.open(); await r.drain();
  assert.equal(g.order.filter((p) => p === "event").length, 200);
});

test("the pull never waits behind queued events or trap events (its own slot)", async () => {
  const g = gate();
  const r = rep({ fetch: g.f, maxInFlight: 4, pullSeconds: 30, timeoutMs: 30000 });
  for (let i = 0; i < 200; i++) ev(r, `10.${i}.0.1`);
  for (let i = 0; i < 20; i++) r.trap("slam_blocked", { ip: `203.0.113.${i}` });
  await sleep(200);
  assert.equal(g.peak(), 3, "events + trap events hold maxInFlight - 1");
  r.pull();
  await sleep(100);
  assert.ok(g.order.includes("pull"), "pull sent while 200+ posts wait");
  assert.ok(g.peak() <= 4);
  g.open(); await r.drain();
});

test("maxInFlight 1: the pull takes the head of the FIFO", async () => {
  const order = [];
  const r = rep({ fetch: async (u) => { order.push(u.split("/api/defend/")[1]); await sleep(30); return new Response("{}", { status: 200 }); }, maxInFlight: 1, pullSeconds: 30 });
  for (let i = 0; i < 10; i++) ev(r, `10.${i}.0.1`);
  await sleep(5);
  r.pull();
  await r.drain();
  assert.equal(order.length, 11); assert.equal(order[1], "pull", order.join(","));
});

test("two tiers: 18 /48s of one /32 stop at 500; IPv6 coalesces by /64 and IPv4-mapped as IPv4; drops told once a second", async () => {
  const g = gate(); const errs = [];
  const r = rep({ fetch: g.f, coalesceMs: 60000, onError: (e) => errs.push(String(e.message)) });
  for (let j = 0; j < 18; j++) for (let i = 0; i < 30; i++) ev(r, `2001:db8:${j.toString(16)}:${i.toString(16)}::1`);
  for (let i = 0; i < 400; i++) ev(r, `2001:db9:7:${i.toString(16)}::1`);  // one /48: 312
  ev(r, "2001:db8:0:0::2"); ev(r, "2001:db8:0:0:aaaa::1");  // same /64 as an entry: coalesced, never dropped
  assert.equal(errs.length, 0, "never told on the request path");
  for (let i = 0; i < 300 && errs.length < 2; i++) await sleep(10);
  assert.deepEqual(errs.sort(), ["console reporter: too many sources waiting from one network; 88 events dropped",
    "console reporter: too many sources waiting from one wide network; 40 events dropped"]);
  g.open();
});

test("an event retry keeps its event id and count; an answer resets the retries for the next batch", async () => {
  const st = [503, 200, 503, 503, 503, 200]; const sent = []; const errs = [];
  let skew = 0;  // every clock read jumps 20 s ahead: the 2/4/8 s backoffs pass at once (answers are unsigned)
  const r = rep({ fetch: async (u, i) => { sent.push(JSON.parse(i.body)); return new Response("{}", { status: st.shift() ?? 200 }); }, now: () => Date.now() + (skew += 20000), onError: (e) => errs.push(e) });
  ev(r, "203.0.113.9"); await r.drain();
  ev(r, "203.0.113.9"); await r.drain();
  const ids = sent.map((b) => b.eventId);
  assert.equal(ids.length, 6, "the second batch gets its own 3 retries"); assert.equal(errs.length, 0);
  assert.equal(ids[0], ids[1]); assert.notEqual(ids[1], ids[2]); assert.ok(ids.slice(2).every((x) => x === ids[2]));
});

test("newest answer only: an older verified answer that finishes later is ignored; the same second re-applies", async () => {
  const applied = []; const t = Date.now();
  const answer = (mode, at) => { const b = JSON.stringify({ orgId: ORG, mode }); return new Response(b, { status: 200, headers: { [DEFEND_SIGNATURE_HEADER]: signAnswer(DKEY, at, b) } }); };
  const q = [];
  const r = rep({ fetch: () => new Promise((res) => q.push(res)), maxInFlight: 4, pullSeconds: 30 });
  r.attach({ apply: (j) => applied.push(j.mode) });
  ev(r, "203.0.113.1"); ev(r, "203.0.113.2");
  while (q.length < 2) await sleep(5);
  q[1](answer("block", t)); await sleep(20);   // the newer one lands first
  q[0](answer("observe", t - 10_000)); await sleep(20);  // valid, inside the window, but older: ignored
  assert.deepEqual(applied, ["block"]);
  r.pull(); while (q.length < 3) await sleep(5);
  q[2](answer("observe", t)); await r.drain();
  assert.deepEqual(applied, ["block", "observe"], "the same signed second re-applies");
});

test("event and decoy source strings are cut; decoy touches capped at 256 outstanding", async () => {
  const big = "A".repeat(10000); const sent = [];
  const r = rep({ fetch: async (u, i) => { sent.push(JSON.parse(i.body)); return new Response("{}"); } });
  r.event("probe.secret-file", "observed", { ip: "2".repeat(200), country: "X".repeat(50), userAgent: big, method: "M".repeat(50), path: "/" + big });
  await r.drain();
  assert.deepEqual(["ip", "country", "userAgent", "method", "path"].map((k) => sent[0].source[k].length), [64, 8, 512, 16, 512]);
  let open; const opened = new Promise((x) => { open = x; }); const trips = []; const errs = [];
  const d = createDecoyReporter({ reportUrl: "https://console.test/api/trip", orgId: ORG, tripKey: TRIP.toString("base64url"), onError: (e) => errs.push(e),
    fetch: async (u, i) => { trips.push(JSON.parse(i.body)); await opened; return new Response("{}"); } });
  const ps = [];
  for (let i = 0; i < 261; i++) ps.push(d.trip(randomUUID(), { ip: "9".repeat(100), country: "NLNLNLNLNL", method: "GETGETGETGETGETGETGET", path: "/" + big, headers: { "user-agent": big } }));
  assert.equal(errs.filter((e) => /outstanding/.test(e.message)).length, 5);
  open(); await Promise.all(ps);
  assert.equal(trips.length, 256);
  assert.deepEqual(["ip", "country", "userAgent", "method", "path"].map((k) => trips[0].source[k].length), [64, 8, 512, 16, 512]);
});

// ---- XD032B: one batch in flight per entry, per-field freshness, Workers (promises, leases, dead timers) ---------------

test("one batch of an entry in flight: two failed batches never overwrite each other (coalesceMs 0, slow console)", async () => {
  const ok = new Map(); let posts = 0, cur = 0, peak = 0; const errs = [];
  let skew = 0;  // every clock read jumps 20 s ahead: the 2/4/8 s backoffs pass at once (answers are unsigned)
  const r = rep({ maxInFlight: 4, onError: (e) => errs.push(e), now: () => Date.now() + (skew += 20000),
    fetch: async (u, i) => {
      const n = ++posts; cur++; peak = Math.max(peak, cur);
      await sleep(100); cur--;
      const b = JSON.parse(i.body);
      if (n === 2 || n === 3) return new Response("{}", { status: 503 });  // on 5be0003 these two overlap
      ok.set(b.eventId, b.count); return new Response("{}", { status: 200 });
    } });
  let calls = 0;
  for (const end = Date.now() + 300; Date.now() < end;) { ev(r, "203.0.113.77"); calls++; await sleep(5); }
  await r.drain();
  assert.equal(errs.length, 0, String(errs[0]));
  assert.equal([...ok.values()].reduce((a, b) => a + b, 0), calls, "every match counted once by an answered event");
  assert.equal(peak, 1, "one POST of the entry at a time");
});

test("freshness per field: a later-arriving older pull still applies the fields no newer answer carried", async () => {
  const applied = []; const t = Date.now(); const q = [];
  const answer = (j, at) => { const b = JSON.stringify({ orgId: ORG, ...j }); return new Response(b, { status: 200, headers: { [DEFEND_SIGNATURE_HEADER]: signAnswer(DKEY, at, b) } }); };
  const r = rep({ fetch: () => new Promise((res) => q.push(res)), maxInFlight: 4, pullSeconds: 30 });
  r.attach({ apply: (j) => applied.push(j) });
  ev(r, "203.0.113.1"); r.pull();
  while (q.length < 2) await sleep(5);
  q[0](answer({ block: ["198.51.100.1"], blockSeconds: 60 }, t)); await sleep(20);  // the event answer, signed later, lands first
  q[1](answer({ mode: "block", slam: [], block: ["198.51.100.2"] }, t - 10_000)); await sleep(20);
  assert.deepEqual(applied, [{ block: ["198.51.100.1"], blockSeconds: 60 }, { mode: "block", slam: [] }]);
  await r.drain();
});

test("a stale pull answer asks for one early re-pull (1 s), never a chain", async () => {
  let t = 1_700_000_000_000; const T = t; const paths = [];
  const answer = (j, at) => { const b = JSON.stringify({ orgId: ORG, ...j }); return new Response(b, { status: 200, headers: { [DEFEND_SIGNATURE_HEADER]: signAnswer(DKEY, at, b) } }); };
  const r = rep({ now: () => t, pullSeconds: 30, fetch: async (u) => {
    const p = u.split("/api/defend/")[1]; paths.push(p);
    return p === "event" ? answer({ mode: "block" }, T) : answer({ mode: "observe" }, T - 5000);  // every pull answer is older
  } });
  r.attach({ apply() {} });
  await ev(r, "203.0.113.1");
  await r.pull();
  t += 1000; await r.tick();  // the early re-pull
  for (let i = 0; i < 10; i++) { t += 1000; await r.tick(); }  // its stale answer asks for none
  assert.deepEqual(paths, ["event", "pull", "pull"]);
  t += 30_000; await r.tick();
  assert.deepEqual(paths, ["event", "pull", "pull", "pull"], "the regular cycle goes on");
  await r.drain();
});

test("Workers: awaiting only the returned promises sends every queued report (no drain)", async () => {
  const sent = [];
  const r = rep({ maxInFlight: 2, fetch: async (u, i) => { await sleep(20); sent.push(JSON.parse(i.body)); return new Response("{}"); } });
  const waits = [];
  for (let i = 0; i < 6; i++) waits.push(ev(r, `198.51.100.${i}`));
  waits.push(r.trap("slam_blocked", { ip: "203.0.113.200" }));
  await Promise.all(waits);
  assert.equal(sent.length, 7, "each queued report's promise settles once it is sent");
  await r.drain();
});

test("Workers: a POST whose promise never settles loses its slot after timeoutMs + 1 s and is retried with its id", async () => {
  const bodies = []; let hang;
  let skew = 0;
  const r = rep({ maxInFlight: 2, timeoutMs: 100, now: () => Date.now() + (skew += 20000), fetch: async (u, i) => {
    const b = JSON.parse(i.body); bodies.push(b);
    if (bodies.length === 1) return new Promise((res) => { hang = res; });  // ignores its signal, never answers
    return new Response("{}");
  } });
  ev(r, "198.51.100.1"); ev(r, "198.51.100.2");
  await sleep(300);
  assert.equal(bodies.length, 1, "the second waits for the one slot");
  await sleep(1000);
  await r.tick();  // reclaims the dead lease: the waiting report goes, the dead one is retried
  for (let i = 0; i < 100 && bodies.length < 3; i++) await sleep(10);
  assert.equal(bodies[1].source.ip, "198.51.100.2");
  assert.equal(bodies[2].eventId, bodies[0].eventId, "the lost send is retried with the same event id");
  hang(new Response("{}")); await r.drain();
  assert.equal(bodies.length, 3, "the late answer of a reclaimed POST changes nothing");
});

test("Workers: an overdue closing timer is dead: the next event flushes within its own call; a full share evicts", async () => {
  let t = 1_700_000_000_000; const sent = []; const errs = [];
  const r = rep({ now: () => t, coalesceMs: 60000, onError: (e) => errs.push(e), fetch: async (u, i) => { sent.push(JSON.parse(i.body)); return new Response("{}"); } });
  await ev(r, "203.0.113.5"); ev(r, "203.0.113.5");  // the repeat waits for the 60 s timer
  t += 61_000 + 3000 + 1000 + 1;  // the timer never fired (a frozen isolate)
  await ev(r, "203.0.113.5");
  assert.deepEqual(sent.map((b) => b.count), [1, 2], "flushed within the call that found the timer dead");
  for (let i = 0; i < 312; i++) await ev(r, `2001:db8:5:${i.toString(16)}::1`);  // one /48 full
  t += 70_000;
  await ev(r, "2001:db8:5:ffff::1");  // the dead entries close at the cap check: no drop
  await sleep(1100);
  assert.equal(errs.length, 0, String(errs[0]));
  assert.equal(sent.at(-1).source.ip, "2001:db8:5:ffff::1");
});
