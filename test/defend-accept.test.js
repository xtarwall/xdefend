// The wider reading of money.negative-amount and xss.stored-script is report only. conformance/released.json holds the
// answers of the last release; conformance.test.js proves this guard, and every port, keeps them. Here: the set itself is
// whole and reproducible, and the parts a conformance case does not show (events, counting, timing).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createLiveGuard } from "../guard.js";
import { generated } from "../conformance/test/gen-released-answers.mjs";

const { cases } = JSON.parse(readFileSync(new URL("../conformance/released.json", import.meta.url), "utf8"));
const IP = "203.0.113.9";
async function run(opts, info) {
  const events = [];
  const g = createLiveGuard({ mode: "block", hints: false, onEvent: (e) => events.push(e), ...opts });
  const d = await g.decide({ method: "GET", headers: {}, ip: IP, ...info });
  return { d, events: events.map((e) => [e.ruleId, e.action]) };
}

test("the released set is whole: 117 texts, 17 list addresses and 500 generated requests with a fixed seed", () => {
  const n = (s) => cases.filter((c) => c.source === s).length;
  assert.deepEqual([n("text"), n("list"), n("generated")], [117, 17, 500]);
  assert.deepEqual(cases.filter((c) => c.source === "generated").map((c) => c.request), generated().map(({ source, ...r }) => r));
});

test("a money name nested in a query key is an ordinary list address: no match and no report, for every method and mode", async () => {
  for (const q of ["sort[price]=-1", "sortBy.price=-1", "where[a][b][total]=-5", "sort[0][price]=-1", "items[0][price]=-5", "filters[tip]=-5", "tip[]=-2", "order[amount]=-3", "seats=-1"]) {
    for (const method of ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"]) for (const mode of ["observe", "block"]) {
      const { d, events } = await run({ mode }, { method, url: `/products?${q}` });
      assert.deepEqual([d.respond, d.rule, events], [null, null, []], `${mode} ${method} ${q}`);
    }
  }
});

test("a negative tip or gratuity is reported and never refused; amount, price, quantity and total still refuse", async () => {
  for (const info of [{ url: "/x?tip=-5" }, ...[{ tip: -5 }, { tip: "-5" }, { tip: "\t-5\n" }, { tip: ["0", "-5"] }, { order: { gratuity: -1e2 } }].map((body) => ({ method: "POST", url: "/x", body }))]) {
    const { d, events } = await run({}, info);
    assert.equal(d.respond, null, JSON.stringify(info));
    assert.deepEqual(events, [["money.negative-amount", "observed"]], JSON.stringify(info));
  }
  for (const info of [{ url: "/pay?amount=-5" }, { url: "/pay?x=1&total=-5abc" }, { method: "POST", url: "/x", body: { items: [{ quantity: -3 }] } }, { method: "POST", url: "/x?sort[price]=-1", body: { tip: -5, unit_price: "-5" } }]) {
    const { d, events } = await run({}, info);
    assert.equal(d.respond?.status, 403, JSON.stringify(info));
    assert.deepEqual(events, [["money.negative-amount", "blocked"]]);
  }
});

test("report-only matches never hide a hard rule that comes after them", async () => {
  const info = { method: "POST", url: "/x?tip=-1", headers: { "user-agent": "sqlmap/1.7" }, body: { body: "<script>x</script>", tip: -5 } };
  const { d, events } = await run({}, info);
  assert.equal(d.respond?.status, 403);
  assert.deepEqual(events, [["probe.scanner-ua", "blocked"]]);
});

test("an own rule whose soft is not a function is a hard rule", async () => {
  for (const soft of [true, 1, "yes", {}, null, undefined]) {
    const { d } = await run({ rules: [{ id: "own", family: "x", title: "x", test: () => true, soft }] }, { url: "/" });
    assert.equal(d.respond?.status, 403, String(soft));
  }
});

test("strict uploads: an unread body is reported as in the last release, also when a report-only rule matches", async () => {
  for (const [mode, action, status] of [["block", "blocked", 403], ["observe", "observed", undefined]]) {
    const { d, events } = await run({ mode, strictUploads: true }, { method: "POST", url: "/upload?tip=-5", unscanned: true, body: { body: "<script>x</script>", tip: -5 } });
    assert.equal(d.respond?.status, status);
    assert.equal(d.rule, "body.unscanned");
    assert.deepEqual(events, [["body.unscanned", action]]);
  }
});

test("the report-only body pattern is linear on long padding", async () => {
  const pad = " ".repeat(50_000), esc = "\\n".repeat(25_000);
  for (const body of [`{"tip":"- 1${pad}x"}`, `{"tip":"-1${pad}x"}`, `{"tip":-1${pad}x}`, `{"gratuity":["-1${pad}x","ok"]}`, `{"tip":[-1${pad}x]}`, `{"tip":"${esc}-1${esc}x"}`]) {
    const t = performance.now();
    const { d } = await run({}, { method: "POST", url: "/x", body });
    assert.ok(performance.now() - t < 300, body.slice(0, 20));
    assert.equal(d.rule, null, body.slice(0, 20));
  }
});
