// onInternalError: what happens to a request the guard ITSELF fails on. The same cases run in every port
// (conformance/internal-error-cases.json).
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createLiveGuard } from "../index.js";

const C = JSON.parse(readFileSync(new URL("../conformance/internal-error-cases.json", import.meta.url), "utf8"));
const boom = () => { throw new Error("secret detail"); };
const failing = (fault, o) => createLiveGuard({ hints: false, ...(fault === "rule" ? { rules: [{ id: "test.throws", family: "x", title: "x", test: boom }] } : { decoys: { inspect: boom, report() {} } }), ...o });
const want = (c, fault, port = "javascript") => (c.option === null && c.expect.allow ? c.expect[C.defaults[port][fault]] : c.expect);

for (const fault of ["rule", "decoys"]) for (const c of C.cases) test(`internal error: ${fault} ${c.id}`, async () => {
  const errors = [];
  const g = failing(fault, { mode: c.mode, onError: (e) => errors.push(e), ...(c.option === null ? {} : { onInternalError: c.option }) });
  const d = await g.decide({ ...C.request }), w = want(c, fault);
  assert.deepEqual(d.respond, w.respond);
  if ("rule" in w) assert.equal(d.rule, w.rule);
  assert.equal(errors.length, 1, "onError is told once");
});

test("internal error: an unknown value stops at start", () => {
  for (const v of [...C.unknown, true, {}]) assert.throws(() => createLiveGuard({ onInternalError: v }), /onInternalError must be "allow" or "refuse"/, String(v));
  for (const v of [undefined, null, "allow", "refuse"]) createLiveGuard({ onInternalError: v });
});

test("internal error: refusals never count toward the rate limit, and allowBlock: false never refuses", async () => {
  const g = failing("rule", { mode: "block", onInternalError: "refuse", rateLimit: { matches: 2, perSeconds: 60, holdSeconds: 60 } });
  for (let i = 0; i < 5; i++) assert.equal((await g.decide({ ...C.request })).respond.status, 403);
  assert.equal((await failing("rule", { mode: "block", allowBlock: false, onInternalError: "refuse" }).decide({ ...C.request })).respond, null);
});

test("internal error: express() and worker() answer a plain 403 on refuse and call the app on allow", async () => {
  for (const [option, status] of [[undefined, 200], ["allow", 200], ["refuse", 403]]) {
    const g = failing("rule", { mode: "block", onInternalError: option });
    const out = await new Promise((done) => {
      const res = { headers: {}, setHeader(k, v) { this.headers[k] = v; }, end(text) { done([this.statusCode, text]); } };
      g.express()({ method: "GET", url: "/hello", headers: {}, socket: { remoteAddress: "203.0.113.7" } }, res, () => done([200, "app"]));
    });
    assert.deepEqual(out, status === 403 ? [403, "Forbidden"] : [200, "app"]);
    const r = await g.worker(async () => new Response("app"))(new Request("https://app.example/hello"), {}, {});
    assert.deepEqual([r.status, await r.text()], out);
  }
});

test("internal error: bodies the rules must read, with allow", async () => {
  for (const b of C.bodies) {
    const errors = [];
    const g = createLiveGuard({ mode: "block", hints: false, onInternalError: "allow", onError: (e) => errors.push(e) });
    const text = Buffer.from(b.body64, "base64").toString();
    for (const body of [text, JSON.parse(text)]) {
      const d = await g.decide({ method: "POST", url: "/order", headers: { "content-type": "application/json" }, body });
      assert.equal(d.respond?.status, 403, b.name);
    }
    assert.deepEqual(errors, [], b.name);
  }
});
