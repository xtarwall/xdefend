// XDEFEND_ON_INTERNAL_ERROR / onInternalError on the front door: a request the guard or the wrapper itself fails on.
import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { createLiveGuard } from "@xtarwall/xdefend";
import { createAuth } from "../auth/auth.js";
import { withXDefend as lambda } from "../aws-lambda/index.js";
import { withXDefend as gcp } from "../gcp/index.js";
import { withXDefend as azure } from "../azure/index.js";
import { createOriginWorker } from "../cloudflare/worker.js";
import { internalErrorOption } from "../shared.js";

const boom = () => { throw new Error("secret detail"); };
const rules = [{ id: "test.throws", family: "x", title: "x", test: boom }];
// two failures: inside the guard (decide catches it) and in the wrapper around it (decide itself throws)
const guards = (o) => { const inner = createLiveGuard({ mode: "block", hints: false, rules, ...o }); return [inner, { ...createLiveGuard({ mode: "block", hints: false, ...o }), decide: boom }]; };
const OPTIONS = [[{}, 200], [{ onInternalError: "allow" }, 200], [{ onInternalError: "refuse" }, 403], [{ onInternalError: "refuse", mode: "observe" }, 200]];

test("internal error: each function wrapper and the Worker", async () => {
  for (const [o, want] of OPTIONS) for (const guard of guards(o)) {
    const label = JSON.stringify(o), log = false, env = {};
    const ev = { version: "2.0", rawPath: "/hello", rawQueryString: "", headers: {}, requestContext: { http: { method: "GET", sourceIp: "203.0.113.7" } } };
    assert.equal((await lambda(async () => ({ statusCode: 200 }), { guard, log, env })(ev, {})).statusCode, want, `lambda ${label}`);
    const res = { statusCode: 200, setHeader() {}, end() {} };
    await gcp((_q, r) => { r.statusCode = 200; }, { guard, log, env })({ method: "GET", url: "/hello", headers: {} }, res);
    assert.equal(res.statusCode, want, `gcp ${label}`);
    const a = await azure(async () => ({ status: 200 }), { guard, log, env })({ method: "GET", url: "https://app.example/hello", headers: new Headers() }, {});
    assert.equal(a.status, want, `azure ${label}`);
    const w = createOriginWorker({ guard, log, fetch: async () => new Response("app") });
    assert.equal((await w.fetch(new Request("https://app.example/hello"), {}, {})).status, want, `worker ${label}`);
  }
});

test("internal error: forward-auth", async () => {
  for (const [o, want] of OPTIONS) for (const guard of guards(o)) {
    const auth = createAuth({ proxy: "traefik", trustedProxies: "127.0.0.1/32", guard, log: false });
    await new Promise((r) => auth.server.listen(0, "127.0.0.1", r));
    const status = await new Promise((done, fail) => http.get({ port: auth.server.address().port, host: "127.0.0.1", headers: { "x-forwarded-method": "GET", "x-forwarded-uri": "/hello", "x-forwarded-host": "app.example", "x-forwarded-for": "203.0.113.7" } }, (r) => { r.resume(); done(r.statusCode); }).on("error", fail));
    await auth.close();
    assert.equal(status, want, JSON.stringify(o));
  }
});

test("internal error: the environment variable, and an unknown value stops at start", () => {
  assert.deepEqual([{}, { XDEFEND_ON_INTERNAL_ERROR: "" }, { XDEFEND_ON_INTERNAL_ERROR: " Refuse " }].map(internalErrorOption), [{}, {}, { onInternalError: "refuse" }]);
  assert.throws(() => lambda(async () => ({}), { log: false, env: { XDEFEND_ON_INTERNAL_ERROR: "open" } }), /onInternalError must be "allow" or "refuse"/);
});
