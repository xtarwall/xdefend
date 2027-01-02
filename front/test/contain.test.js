// Contain hooks and tarpit through front/proxy and front/auth (opt-in, off by default). Mirrors test/defend-contain.test.js:
// off by default; all three switches required; decoy route, canary key and honey record hooks fire in order (rotate,
// isolate, evict) with frozen null-prototype ctx and never the canary value; browser/same-origin guards apply; hook
// errors never alter the answer; no hook on a later blocked-source request; dedupe and per-minute caps; tarpit delays
// decoy-route 404 (nginx auth: 403) and blocked-source 403 only, bounds concurrency (fails open), and frees its slot
// at once when a client hangs up (without cancelling hooks).
import { test, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import net from "node:net";
import { createDecoyGuard, canarySha256 } from "../../index.js";
import { createProxy } from "../proxy/proxy.js";
import { createAuth, DEFAULT_ENVOY_PREFIX } from "../auth/auth.js";

const CANARY = "sk_live_canary_0123456789";
const sameSite = { "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors", "sec-fetch-dest": "empty" };
const who = { "x-user": "u1", "x-session": "s1", ...sameSite };
const keepAlive = (t) => { const h = setInterval(() => {}, 1000); t.after(() => clearInterval(h)); };
const waitFor = async (fn, ms = 1000) => {
  const end = Date.now() + ms;
  while (!fn() && Date.now() < end) await new Promise((r) => setTimeout(r, 10));
};

const closers = [];
after(async () => { for (const c of closers) await c(); });

async function decoys() {
  return createDecoyGuard({
    routes: [{ decoyId: "d-route", path: "/admin/backup.zip" }],
    canaries: [{ decoyId: "d-canary", sha256: await canarySha256(CANARY) }],
    records: [{ decoyId: "d-record", ref: "cust_9999" }],
  });
}

function recorder() {
  const calls = [];
  return {
    calls,
    trap: {
      identify: (r) => ({ userId: r.headers?.["x-user"] ?? null, sessionId: r.headers?.["x-session"] ?? null }),
      onEvict: (id, ctx) => { calls.push(["evict", id, ctx]); },
      onRotate: (keyRef, ctx) => { calls.push(["rotate", keyRef, ctx]); },
      onIsolate: (component, ctx) => { calls.push(["isolate", component, ctx]); },
      keys: { "d-canary": "stripe-live" },
      components: { "d-route": "backups", "d-record": "customers-api", "d-canary": "payments" },
      isolateOnRoute: ["d-route"],
    },
  };
}
const plain = (calls) => calls.map((c) => [c[0], c[1] && typeof c[1] === "object" ? { ...c[1] } : c[1]]);

async function startUpstream() {
  const srv = http.createServer((req, res) => {
    const h = { "content-type": "text/plain" };
    if (req.url.startsWith("/api/customers/9999")) h["x-xdefend-honey"] = "cust_9999";
    res.writeHead(200, h);
    res.end("ok");
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  closers.push(() => new Promise((r) => { srv.closeAllConnections(); srv.close(() => r()); }));
  return `http://127.0.0.1:${srv.address().port}`;
}

async function startProxy(opts) {
  const up = opts.upstream || await startUpstream();
  const p = createProxy({ upstream: up, log: false, trustProxy: { header: "x-client-ip" }, ...opts });
  await new Promise((r) => p.server.listen(0, "127.0.0.1", r));
  closers.push(() => p.close(100));
  const port = p.server.address().port;
  const send = (path, { method = "GET", ip = "203.0.113.10", headers = {} } = {}) => new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port, method, path, headers: { connection: "close", "x-client-ip": ip, ...headers }, agent: false }, (res) => {
      let text = ""; res.setEncoding("utf8"); res.on("data", (c) => { text += c; }); res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, text }));
    });
    req.on("error", reject);
    req.end();
  });
  return { p, port, send };
}

async function startAuth(opts) {
  const a = createAuth({ proxy: "caddy", trustedProxies: "loopback", log: false, ...opts });
  await new Promise((r) => a.server.listen(0, "127.0.0.1", r));
  closers.push(() => a.close(100));
  const port = a.server.address().port;
  const ask = (headers = {}, { method = "GET", path = "/__xdefend/check" } = {}) => new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port, method, path, headers: { connection: "close", ...headers }, agent: false }, (res) => {
      let text = ""; res.setEncoding("utf8"); res.on("data", (c) => { text += c; }); res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, text }));
    });
    req.on("error", reject);
    req.end();
  });
  return { a, port, ask };
}

function shape(proxy, { method = "GET", uri, ip, headers = {} }) {
  switch (proxy) {
    case "nginx": return { method: "GET", path: "/__xdefend/check", headers: { ...headers, "x-original-method": method, "x-original-uri": uri, "x-real-ip": ip, "x-forwarded-for": ip } };
    case "traefik": return { method: "GET", path: "/__xdefend/check", headers: { ...headers, "x-forwarded-method": method, "x-forwarded-uri": uri, "x-forwarded-for": ip } };
    case "caddy": return { method: "GET", path: "/__xdefend/check", headers: { ...headers, "x-forwarded-method": method, "x-forwarded-uri": uri, "x-forwarded-for": ip } };
    case "envoy": return { method, path: DEFAULT_ENVOY_PREFIX + uri, headers: { ...headers, "x-forwarded-for": ip } };
  }
}

// ---- front/proxy ----

test("proxy contain: off by default and requires contain: true, block mode, and allowBlock !== false", async () => {
  for (const cfg of [
    { mode: "block", guardOptions: {} },
    { mode: "observe", guardOptions: { contain: true } },
    { mode: "block", guardOptions: { contain: "yes" } },
    { mode: "block", guardOptions: { contain: true, allowBlock: false } },
  ]) {
    const rec = recorder();
    const { p, send } = await startProxy({ mode: cfg.mode, onError: () => {}, guardOptions: { ...cfg.guardOptions, decoys: await decoys(), trap: { ...rec.trap, tarpit: { delayMs: 200 } } } });
    const t0 = Date.now();
    const r = await send("/admin/backup.zip", { ip: "203.0.113.10", headers: who });
    assert.equal(r.status, 404);
    assert.ok(Date.now() - t0 < 150, "no tarpit when off");
    await new Promise((res) => setTimeout(res, 20));
    assert.equal(rec.calls.length, 0);
    assert.equal(p.guard.contain().on, false);
  }
  // a console flip from observe to block never arms hooks
  let sink = null;
  const rep = { attach: (s) => { sink = s; }, event: () => undefined, tick: () => undefined, pull: () => null, drain: async () => {} };
  const rec = recorder();
  const { send } = await startProxy({ mode: "observe", onError: () => {}, guardOptions: { contain: true, reporter: rep, decoys: await decoys(), trap: rec.trap } });
  sink.apply({ mode: "block" });
  assert.equal((await send("/admin/backup.zip", { ip: "203.0.113.11", headers: who })).status, 404);
  await new Promise((res) => setTimeout(res, 20));
  assert.equal(rec.calls.length, 0);
});

test("proxy contain: decoy route fires isolate then evict with frozen ctx; cross-site never evicts or isolates", async () => {
  const rec = recorder();
  const { send } = await startProxy({ mode: "block", guardOptions: { contain: true, decoys: await decoys(), trap: rec.trap } });
  // cross-site image/link never evicts or isolates
  const cross = await send("/admin/backup.zip", { ip: "203.0.113.19", headers: { "x-user": "u0", "x-session": "s0", "sec-fetch-site": "cross-site", "sec-fetch-mode": "navigate", "sec-fetch-dest": "document" } });
  assert.equal(cross.status, 404);
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(rec.calls.length, 0);
  // same-origin script request with verified identity fires isolate then evict
  const r = await send("/admin/backup.zip?secret=1", { ip: "203.0.113.20", headers: who });
  assert.equal(r.status, 404);
  await waitFor(() => rec.calls.length === 2);
  assert.deepEqual(plain(rec.calls), [["isolate", "backups"], ["evict", { userId: "u1", sessionId: "s1" }]]);
  const [, id, ctx] = rec.calls[1];
  assert.ok(Object.isFrozen(id) && Object.isFrozen(ctx));
  assert.equal(Object.getPrototypeOf(ctx), null);
  assert.deepEqual({ ...ctx, at: 0 }, { reason: "decoy_route", decoyId: "d-route", source: "203.0.113.20", method: "GET", path: "/admin/backup.zip", at: 0 });
  // later request from the now-blocked source gets 403 and fires no hook
  const later = await send("/home", { ip: "203.0.113.20", headers: { "x-user": "u2", "x-session": "s2", ...sameSite } });
  assert.equal(later.status, 403);
  await new Promise((res) => setTimeout(res, 20));
  assert.equal(rec.calls.length, 2);
});

test("proxy contain: canary key rotates mapped keyRef (never canary value), isolates, evicts, and is never tarpitted", async (t) => {
  keepAlive(t);
  const rec = recorder();
  const { send } = await startProxy({ mode: "block", guardOptions: { contain: true, decoys: await decoys(), trap: { ...rec.trap, tarpit: { delayMs: 250 } } } });
  const t0 = Date.now();
  const r = await send("/api/charge", { ip: "203.0.113.21", headers: { authorization: `Bearer ${CANARY}`, ...who } });
  assert.equal(r.status, 401);
  assert.ok(Date.now() - t0 < 150, "a canary 401 is never tarpitted");
  await waitFor(() => rec.calls.length === 3);
  assert.deepEqual(plain(rec.calls), [["rotate", "stripe-live"], ["isolate", "payments"], ["evict", { userId: "u1", sessionId: "s1" }]]);
  assert.equal(rec.calls[0][2].reason, "canary_key");
  assert.ok(!JSON.stringify(rec.calls).includes(CANARY), "the canary value is never handed to a hook");
});

test("proxy contain: honey record header strips header, blocks source, and fires isolate + evict on same-origin script only", async () => {
  const rec = recorder();
  const { p, send } = await startProxy({ mode: "block", honey: { header: "x-xdefend-honey" }, guardOptions: { contain: true, decoys: await decoys(), trap: rec.trap } });
  // cross-site honey read: header stripped, source blocked, no hooks
  const cross = await send("/api/customers/9999?view=full", { ip: "203.0.113.22", headers: { "x-user": "victim", "x-session": "vs", "sec-fetch-site": "cross-site", "sec-fetch-mode": "navigate", "sec-fetch-dest": "document" } });
  assert.equal(cross.status, 200);
  assert.equal(cross.headers["x-xdefend-honey"], undefined);
  assert.equal(p.guard.isBlocked("203.0.113.22"), true);
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(rec.calls.length, 0);
  // same-origin script honey read: isolate + evict with real method and path (no query)
  const r = await send("/api/customers/9999?view=full", { ip: "203.0.113.23", headers: who });
  assert.equal(r.status, 200);
  assert.equal(r.headers["x-xdefend-honey"], undefined);
  await waitFor(() => rec.calls.length === 2);
  assert.deepEqual(plain(rec.calls), [["isolate", "customers-api"], ["evict", { userId: "u1", sessionId: "s1" }]]);
  assert.equal(rec.calls[1][2].reason, "honey_record");
  assert.equal(rec.calls[1][2].path, "/api/customers/9999");
  assert.equal(rec.calls[1][2].method, "GET");
});

test("proxy contain: hook errors go to onError and never alter the response; dedupe and maxPerMinute apply", async () => {
  const errors = [], evicts = [];
  const { p, send } = await startProxy({
    mode: "block",
    onError: (e) => errors.push(e.message),
    guardOptions: {
      contain: true, decoys: await decoys(), rateLimit: false, blockSeconds: 0,
      trap: {
        identify: (r) => ({ sessionId: r.headers?.["x-session"] ?? null }),
        onIsolate: () => { throw new Error("isolate boom"); },
        onEvict: async (id) => { evicts.push(id.sessionId); if (id.sessionId === "bad") throw new Error("evict boom"); },
        components: { "d-route": "backups" }, isolateOnRoute: ["d-route"], maxPerMinute: 2, dedupeSeconds: 60,
      },
    },
  });
  // hook throws/rejects: response is still 404 and later hooks still run
  assert.equal((await send("/admin/backup.zip", { ip: "203.0.113.30", headers: { "x-session": "bad", ...sameSite } })).status, 404);
  await waitFor(() => errors.length >= 2);
  assert.ok(errors.some((m) => /isolate boom/.test(m)));
  assert.ok(errors.some((m) => /evict boom/.test(m)));
  // dedupe same session, then hit maxPerMinute cap (2)
  assert.equal((await send("/admin/backup.zip", { ip: "203.0.113.31", headers: { "x-session": "bad", ...sameSite } })).status, 404);
  assert.equal((await send("/admin/backup.zip", { ip: "203.0.113.32", headers: { "x-session": "s2", ...sameSite } })).status, 404);
  assert.equal((await send("/admin/backup.zip", { ip: "203.0.113.33", headers: { "x-session": "s3", ...sameSite } })).status, 404);
  await waitFor(() => evicts.length >= 2);
  await new Promise((r) => setTimeout(r, 20));
  assert.deepEqual(evicts, ["bad", "s2"]);
  assert.ok(p.guard.contain().hooks.dropped >= 1);
  // ordinary traffic still passes
  assert.equal((await send("/ok", { ip: "198.51.100.1" })).status, 200);
});

test("proxy tarpit: delays decoy-route 404 and blocked-source 403, fails open at cap, frees slot on hang-up (hooks still run)", async (t) => {
  keepAlive(t);
  const evicts = [];
  const { p, port, send } = await startProxy({
    mode: "block",
    guardOptions: {
      contain: true, decoys: await decoys(),
      trap: {
        identify: (r) => ({ sessionId: r.headers?.["x-session"] ?? null }),
        onEvict: (id) => { evicts.push(id.sessionId); },
        tarpit: { delayMs: 200, maxConcurrent: 2 },
      },
    },
  });
  // ordinary request and ordinary rule match are never tarpitted
  const tOrd = Date.now();
  assert.equal((await send("/ok", { ip: "198.51.100.2" })).status, 200);
  assert.equal((await send("/?q=' OR 1=1 --".replace(/ /g, "+"), { ip: "198.51.100.3" })).status, 403);
  assert.ok(Date.now() - tOrd < 120, "ordinary traffic and rule matches are not delayed");

  // decoy route 404 is delayed
  const t1 = Date.now();
  assert.equal((await send("/admin/backup.zip", { ip: "203.0.113.40" })).status, 404);
  assert.ok(Date.now() - t1 >= 180, "decoy route 404 delayed");

  // already-blocked source 403 is delayed
  const t2 = Date.now();
  assert.equal((await send("/", { ip: "203.0.113.40" })).status, 403);
  assert.ok(Date.now() - t2 >= 180, "blocked source 403 delayed");

  // concurrency cap (2): 3rd concurrent tarpit fails open immediately
  const t3 = Date.now();
  const a = send("/admin/backup.zip", { ip: "203.0.113.41" });
  const b = send("/admin/backup.zip", { ip: "203.0.113.42" });
  await waitFor(() => p.guard.contain().tarpit.active === 2);
  const tFail = Date.now();
  const c = await send("/admin/backup.zip", { ip: "203.0.113.43" });
  assert.equal(c.status, 404);
  assert.ok(Date.now() - tFail < 100, "no free slot = fail open (no delay)");
  await Promise.all([a, b]);
  assert.ok(Date.now() - t3 >= 180);
  assert.equal(p.guard.contain().tarpit.active, 0);

  // client hang-up frees slot at once and does not cancel evict hook
  const sock = net.connect(port, "127.0.0.1", () => {
    sock.write("GET /admin/backup.zip HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Client-IP: 203.0.113.44\r\nX-Session: hangup-s\r\nSec-Fetch-Site: same-origin\r\nSec-Fetch-Mode: cors\r\nSec-Fetch-Dest: empty\r\n\r\n");
  });
  await waitFor(() => p.guard.contain().tarpit.active === 1);
  sock.destroy();
  await waitFor(() => p.guard.contain().tarpit.active === 0, 150);
  assert.equal(p.guard.contain().tarpit.active, 0, "hang-up frees slot immediately");
  await waitFor(() => evicts.includes("hangup-s"));
  assert.deepEqual(evicts, ["hangup-s"], "evict hook still ran after hang-up");

  // WebSocket upgrade to decoy route is tarpitted and frees slot on hang-up
  const ws = net.connect(port, "127.0.0.1", () => {
    ws.write("GET /admin/backup.zip HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nX-Client-IP: 203.0.113.45\r\n\r\n");
  });
  await waitFor(() => p.guard.contain().tarpit.active === 1);
  ws.destroy();
  await waitFor(() => p.guard.contain().tarpit.active === 0, 150);
  assert.equal(p.guard.contain().tarpit.active, 0, "upgrade hang-up frees slot immediately");
});

// ---- front/auth (forward-auth) ----

test("auth contain: off by default and requires contain: true, block mode, and allowBlock !== false", async () => {
  for (const cfg of [
    { mode: "block", guardOptions: {} },
    { mode: "observe", guardOptions: { contain: true } },
    { mode: "block", guardOptions: { contain: true, allowBlock: false } },
  ]) {
    const rec = recorder();
    const { a, ask } = await startAuth({ mode: cfg.mode, onError: () => {}, guardOptions: { ...cfg.guardOptions, decoys: await decoys(), trap: { ...rec.trap, tarpit: { delayMs: 200 } } } });
    const s = shape("caddy", { uri: "/admin/backup.zip", ip: "203.0.113.50", headers: who });
    const t0 = Date.now();
    const r = await ask(s.headers, s);
    assert.equal(r.status, 404);
    assert.ok(Date.now() - t0 < 150);
    await new Promise((res) => setTimeout(res, 20));
    assert.equal(rec.calls.length, 0);
    assert.equal(a.guard.contain().on, false);
  }
});

test("auth contain: decoy route & canary hooks fire in order with frozen ctx; cross-site blocked from evicting; hook errors safe", async () => {
  for (const proxy of ["nginx", "traefik", "caddy", "envoy"]) {
    const rec = recorder();
    const errors = [];
    const { ask } = await startAuth({
      proxy, mode: "block", onError: (e) => errors.push(e.message),
      guardOptions: {
        contain: true, decoys: await decoys(),
        trap: {
          ...rec.trap,
          onIsolate: (comp, ctx) => { rec.calls.push(["isolate", comp, ctx]); if (comp === "payments") throw new Error("iso err"); },
        },
      },
    });
    // cross-site route hit: denied, no hook
    const cross = shape(proxy, { uri: "/admin/backup.zip", ip: "203.0.113.59", headers: { "x-user": "u0", "x-session": "s0", "sec-fetch-site": "cross-site", "sec-fetch-mode": "navigate", "sec-fetch-dest": "document" } });
    assert.equal((await ask(cross.headers, cross)).status, proxy === "nginx" ? 403 : 404);
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(rec.calls.length, 0, proxy);

    // same-origin decoy route: isolate then evict
    const s1 = shape(proxy, { uri: "/admin/backup.zip?k=v", ip: "203.0.113.60", headers: who });
    assert.equal((await ask(s1.headers, s1)).status, proxy === "nginx" ? 403 : 404);
    await waitFor(() => rec.calls.length === 2);
    assert.deepEqual(plain(rec.calls), [["isolate", "backups"], ["evict", { userId: "u1", sessionId: "s1" }]]);
    const [, id, ctx] = rec.calls[1];
    assert.ok(Object.isFrozen(id) && Object.isFrozen(ctx));
    assert.equal(Object.getPrototypeOf(ctx), null);
    assert.deepEqual({ ...ctx, at: 0 }, { reason: "decoy_route", decoyId: "d-route", source: "203.0.113.60", method: "GET", path: "/admin/backup.zip", at: 0 });

    // later request from blocked source: 403, no new hooks
    const sBlocked = shape(proxy, { uri: "/home", ip: "203.0.113.60", headers: { "x-user": "u2", "x-session": "s2", ...sameSite } });
    assert.equal((await ask(sBlocked.headers, sBlocked)).status, 403);
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(rec.calls.length, 2);

    // canary key: rotate, isolate (throws -> onError), evict (fresh identity so not deduped); never passes canary value
    const s2 = shape(proxy, { uri: "/api/pay", ip: "203.0.113.61", headers: { authorization: `Bearer ${CANARY}`, "x-user": "u3", "x-session": "s3", ...sameSite } });
    assert.equal((await ask(s2.headers, s2)).status, proxy === "nginx" ? 403 : 401);
    await waitFor(() => rec.calls.length === 5);
    assert.deepEqual(plain(rec.calls.slice(2)), [["rotate", "stripe-live"], ["isolate", "payments"], ["evict", { userId: "u3", sessionId: "s3" }]]);
    assert.ok(!JSON.stringify(rec.calls).includes(CANARY));
    assert.ok(errors.some((m) => /iso err/.test(m)));
  }
});

test("auth tarpit: delays decoy-route and blocked-source denies (nginx too), fails open at cap, frees slot on hang-up", async (t) => {
  keepAlive(t);
  for (const proxy of ["caddy", "nginx"]) {
    const { a, port, ask } = await startAuth({
      proxy, mode: "block",
      guardOptions: { contain: true, decoys: await decoys(), trap: { tarpit: { delayMs: 200, maxConcurrent: 2 } } },
    });
    // ordinary request, ordinary rule match, and canary key are never tarpitted
    const t0 = Date.now();
    const sOk = shape(proxy, { uri: "/ok", ip: "198.51.100.10" });
    const sRule = shape(proxy, { uri: "/.env", ip: "198.51.100.11" });
    const sCan = shape(proxy, { uri: "/api", ip: "198.51.100.12", headers: { authorization: `Bearer ${CANARY}` } });
    assert.equal((await ask(sOk.headers, sOk)).status, 200);
    assert.equal((await ask(sRule.headers, sRule)).status, 403);
    assert.equal((await ask(sCan.headers, sCan)).status, proxy === "nginx" ? 403 : 401);
    assert.ok(Date.now() - t0 < 120, `${proxy}: non-tarpit answers are immediate`);

    // decoy route is delayed (404 on caddy, 403 on nginx)
    const sRoute = shape(proxy, { uri: "/admin/backup.zip", ip: "203.0.113.70" });
    const t1 = Date.now();
    assert.equal((await ask(sRoute.headers, sRoute)).status, proxy === "nginx" ? 403 : 404);
    assert.ok(Date.now() - t1 >= 180, `${proxy}: decoy route delayed`);

    // already-blocked source 403 is delayed
    const sBlocked = shape(proxy, { uri: "/home", ip: "203.0.113.70" });
    const t2 = Date.now();
    assert.equal((await ask(sBlocked.headers, sBlocked)).status, 403);
    assert.ok(Date.now() - t2 >= 180, `${proxy}: blocked source delayed`);

    // concurrency cap (2): 3rd concurrent request fails open
    const sA = shape(proxy, { uri: "/admin/backup.zip", ip: "203.0.113.71" });
    const sB = shape(proxy, { uri: "/admin/backup.zip", ip: "203.0.113.72" });
    const sC = shape(proxy, { uri: "/admin/backup.zip", ip: "203.0.113.73" });
    const pA = ask(sA.headers, sA);
    const pB = ask(sB.headers, sB);
    await waitFor(() => a.guard.contain().tarpit.active === 2);
    const tFail = Date.now();
    assert.equal((await ask(sC.headers, sC)).status, proxy === "nginx" ? 403 : 404);
    assert.ok(Date.now() - tFail < 100, `${proxy}: fails open when no slot free`);
    await Promise.all([pA, pB]);
    assert.equal(a.guard.contain().tarpit.active, 0);

    // client hang-up frees slot at once
    const sHang = shape(proxy, { uri: "/admin/backup.zip", ip: "203.0.113.74" });
    const hdrLines = Object.entries(sHang.headers).map(([k, v]) => `${k}: ${v}`).join("\r\n");
    const sock = net.connect(port, "127.0.0.1", () => {
      sock.write(`${sHang.method} ${sHang.path} HTTP/1.1\r\nHost: 127.0.0.1\r\n${hdrLines}\r\n\r\n`);
    });
    await waitFor(() => a.guard.contain().tarpit.active === 1);
    sock.destroy();
    await waitFor(() => a.guard.contain().tarpit.active === 0, 150);
    assert.equal(a.guard.contain().tarpit.active, 0, `${proxy}: hang-up frees slot at once`);
  }
});
