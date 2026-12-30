// FALSE-POSITIVE ACCEPTANCE GATE (REVIEW-GUARD-1231). The reviewer's NO-GO was: the money-query and stored-script rules
// REFUSED ordinary visitors in block mode, and those refusals counted toward the repeat-source limit (429 for the whole
// site). This proves, for the JS reference, that none of the reviewer's example inputs is refused AND that repeating them
// never holds or 429s the source. The conformance file (conformance/cases.json fp set + the "fp-never-counts" sequence)
// proves the same across every port; this file adds the BODY cases a GET-only conformance sequence cannot carry.
// The corpus is reconstructed from the review's named examples (the literal ~117 texts were not kept).
import { test } from "node:test";
import assert from "node:assert/strict";
// @ts-ignore: plain JS
import { createLiveGuard } from "../guard.js";

// (A) ordinary texts that MENTION <script> / <img onerror> in a never-markup or content field — reported, never 403.
const SAFE_BODIES = [
  { title: "Why does <script async> block rendering?" },
  { title: "When to use <script defer> vs <script async>" },
  { title: "How do I escape <script> tags in Markdown?" },
  { name: "Mug: I <3 <script> humour" },
  { name: "The <img onerror> Gotchas (a book)" },
  { username: "scripts_and_<script>_fan" },
  { full_name: "Ana <script> O'Brien" },
  { author: "A. <script> Writer" },
  { address: "12 <script> Lane, Testville" },
  { page_title: "Security 101: never trust <script> in input" },
  { page_title: "<img src=x onerror=...> explained" },
  { email_subject: "Re: your <script> question" },
  { phone_label: "work <script>" },
  // TipTap / ProseMirror node attrs; GraphQL variables.title
  { doc: { type: "doc", content: [{ type: "codeBlock", attrs: { title: "example: <script>alert(1)</script>" } }] } },
  { operationName: "CreatePost", variables: { title: "Debugging <script> load order" }, query: "mutation($title:String!){createPost(title:$title){id}}" },
  // content fields legitimately carry markup
  { body_html: "<p>See <code>&lt;script&gt;</code></p><script>init()</script>" },
  { content: "Paste this: <img src=x onerror=alert(1)> to test your filter" },
  // (C) a NEW money name carrying prose with a SPACE after the minus (an app casts it to 0, not a negative)
  { tip: "- 1 cup flour, then stir" },
  { tip: "- 10 degrees is fine for storage" },
  { gratuity: "- 2 stars, would not tip" },
  { seats: "- 3 left after the rush" },
  // (C2) REVIEW-GUARD finding 4: a NEW money name whose value is a negative number FOLLOWED BY PROSE (no space after the
  // minus) is free text, not a quantity — the WHOLE value is not a number, so it must NOT fire
  { tip: "-10 degrees is fine for storage" },
  { gratuity: "-5 star service was promised" },
  // (C3) DOCUMENTED KNOWN LIMIT: "-5x" / "-10 off" / "-10 degrees" (a loose cast reads them as -5 / -10) are NOT caught
  // for NEW names — a value rule cannot tell them from the finding-4 prose above, so zero false positives wins
  { tip: "-5x" },
  { gratuity: "-10 off" },
  { tip: "-10 degrees" },
];
// (B) Mongo-style list/shop queries: a money name under sort/order/filter/min/max/range, a negative bound.
const SAFE_QUERIES = [
  "/api/products?sort[price]=-1", "/api/products?order[price]=-1", "/api/products?orderBy[total]=-1",
  "/api/products?filter[total]=-5", "/api/products?min.price=-1", "/api/products?max.price=-1",
  "/api/products?range[price]=-5", "/api/products?sort.price=-1", "/api/search?price[gte]=-10",
  "/api/search?price[lte]=-1&price[gte]=-100", "/api/products?order[amount]=-1", "/api/list?sort[seats]=-1",
  "/api/order?tip=-%205%20off%20today", "/api/order?gratuity=-free",
  // finding 4 / documented limit on the QUERY: a NEW money name with a negative number then prose, and the "-5abc" limit
  "/api/order?tip=-10%20degrees", "/api/order?tip=-5abc",
];
// MUST still 403: the FP fix must NOT gut the rule. A real negative-quantity attack under an array index or an ordinary
// object key still fires, and an order total other than -1 (not a sort direction) still fires.
const MUST_FIRE_QUERIES = [
  "/api/cart?items[0][quantity]=-5", "/api/cart?items[0].quantity=-2", "/api/cart?cart[items][price]=-5",
  "/api/order?order[total]=-5", "/api/order?order[tip]=-5", "/api/pay?amount=-5", "/api/order?tip=-5", "/api/seats?seats[0]=-2",
  // 'order' never shields a quantity: an index before the leaf, or a non-sortable leaf, is a real attack
  "/api/order?order[0][quantity]=-1", "/api/order?order[quantity]=-1", "/api/order?order[seats]=-1",
  // an ORIGINAL name keeps its prefix behaviour: a '-' then a digit with trailing text still fires (NEW names do not — see SAFE_QUERIES)
  "/api/pay?amount=-5abc",
];
const MUST_FIRE_BODIES = [
  { amount: -5 }, { tip: -5 }, { tip: "-5" }, { seats: -3 }, { gratuity: -10 }, { quantity: -1e2 }, { tip: -1e2 },
  { seats: ["0", "-5"] }, { tip: [1, -5] }, { order: { charges: { tip: -3 } } },
  // a NEW name whose WHOLE value is a negative number fires, bare or quoted (incl. exponent); an ORIGINAL name with trailing text fires too
  { seat_count: -1 }, { gratuity: "-5" }, { tip: "-1e2" }, { amount: "-5abc" },
];

test("FP=0: no reviewer safe input is REFUSED in block mode (bodies + queries)", async () => {
  for (const body of SAFE_BODIES) {
    const g = createLiveGuard({ mode: "block", hints: false });
    const d = await g.decide({ method: "POST", url: "/api/x", headers: {}, ip: "203.0.113.9", body });
    assert.equal(d.respond, null, `body not refused: ${JSON.stringify(body)}`);
  }
  for (const url of SAFE_QUERIES) {
    const g = createLiveGuard({ mode: "block", hints: false });
    const d = await g.decide({ method: "GET", url, headers: { host: "h.test" }, ip: "203.0.113.9" });
    assert.equal(d.respond, null, `query not refused: ${url}`);
    assert.equal(d.rule, null, `query matches no rule: ${url}`);
  }
});

test("the sort/filter bound exemption is a READ-only direction: a mutation with the same param FIRES", async () => {
  const params = ["/api/products?sort[price]=-1", "/api/products?order[price]=-1", "/api/products?filter[total]=-5", "/api/products?min.price=-1"];
  for (const url of params) {
    // GET / HEAD: a list sort direction, not refused
    for (const method of ["GET", "HEAD"]) {
      const g = createLiveGuard({ mode: "block", hints: false });
      assert.equal((await g.decide({ method, url, headers: { host: "h.test" }, ip: "203.0.113.9" })).respond, null, `${method} ${url} is a read sort, not refused`);
    }
    // POST / PUT / PATCH / DELETE: setting a negative amount, refused
    for (const method of ["POST", "PUT", "PATCH", "DELETE"]) {
      const g = createLiveGuard({ mode: "block", hints: false });
      const d = await g.decide({ method, url, headers: { host: "h.test" }, ip: "203.0.113.9" });
      assert.deepEqual(d.respond, { status: 403, text: "Forbidden" }, `${method} ${url} is a negative amount, refused`);
      assert.equal(d.rule, "money.negative-amount");
    }
  }
});

test("the FP fix does NOT gut the rule: real negative-money attacks still 403 (bodies + nested/indexed queries)", async () => {
  for (const url of MUST_FIRE_QUERIES) {
    const g = createLiveGuard({ mode: "block", hints: false });
    const d = await g.decide({ method: "GET", url, headers: { host: "h.test" }, ip: "203.0.113.9" });
    assert.deepEqual(d.respond, { status: 403, text: "Forbidden" }, `must still 403: ${url}`);
    assert.equal(d.rule, "money.negative-amount");
  }
  for (const body of MUST_FIRE_BODIES) {
    const g = createLiveGuard({ mode: "block", hints: false });
    const d = await g.decide({ method: "POST", url: "/api/x", headers: {}, ip: "203.0.113.9", body });
    assert.deepEqual(d.respond, { status: 403, text: "Forbidden" }, `must still 403: ${JSON.stringify(body)}`);
    assert.equal(d.rule, "money.negative-amount");
  }
});

test("no ReDoS: the strict new-name body check is linear on a pathological value (50k spaces, scalar and array)", async () => {
  const run = async (body) => { const g = createLiveGuard({ mode: "block", hints: false }); const t = Date.now(); const d = await g.decide({ method: "POST", url: "/api/x", headers: {}, ip: "203.0.113.9", body }); return { ms: Date.now() - t, d }; };
  const pad = " ".repeat(50000);
  // (1) a space after the minus (prose): not a negative. (2) a digit after the minus then padding then non-numeric text:
  // the WHOLE value is not a number, so the trailing `\s*` before the closing quote / JSON delimiter backtracks over the
  // padding — linear (the `\s*` and the number charset are disjoint), and the value must NOT fire.
  const bodies = [
    `{"tip":"- 1${pad}x"}`,        // space after minus, quoted
    `{"seats":["- 1${pad}x","ok"]}`, // space after minus, array element
    `{"tip":"-1${pad}x"}`,         // digit after minus, padding, trailing text, quoted
    `{"tip":-1${pad}x}`,           // digit after minus, padding, trailing text, bare scalar
    `{"seats":["-1${pad}x","ok"]}`, // same, quoted array element
    `{"tip":[-1${pad}x]}`,         // same, bare array element
  ];
  for (const body of bodies) {
    const { ms, d } = await run(body);
    assert.ok(ms < 300, `pathological value decides fast (no catastrophic backtracking): ${body.slice(0, 20)}…`);
    assert.equal(d.respond, null, `pathological value does not fire (whole value is not a number): ${body.slice(0, 20)}…`);
  }
});

test("a stored-script hit in a never-markup field is still REPORTED (telemetry kept, just not a 403)", async () => {
  const events = [];
  const g = createLiveGuard({ mode: "block", hints: false, onEvent: (e) => events.push(e) });
  await g.decide({ method: "POST", url: "/api/users", headers: {}, ip: "203.0.113.9", body: { title: "Why does <script async> block rendering?" } });
  const ev = events.find((e) => e.ruleId === "xss.stored-script");
  assert.ok(ev && ev.action === "observed", "the hit is reported as observed, never blocked");
});

test("0 counted toward the rate limit: repeating the whole safe set never HOLDS or 429s the source", async () => {
  // one guard, one IP, block mode, a low match limit. Every safe input is sent many times over (far past matches:3).
  // None matches a hard rule, so none is counted; an ordinary request interleaved is always 200. A pre-fix guard would
  // have 403'd many of these and, after 3, held the source -> 429 on every request including the ordinary one.
  const g = createLiveGuard({ mode: "block", hints: false, rateLimit: { matches: 3, perSeconds: 60, holdSeconds: 60 } });
  const ip = "203.0.113.77";
  let ordinary = 0;
  for (let round = 0; round < 3; round++) {
    for (const body of SAFE_BODIES) {
      const d = await g.decide({ method: "POST", url: "/api/x", headers: {}, ip, body });
      assert.equal(d.respond, null, `safe body never refused/held (round ${round}): ${JSON.stringify(body)}`);
    }
    for (const url of SAFE_QUERIES) {
      const d = await g.decide({ method: "GET", url, headers: { host: "h.test" }, ip });
      assert.equal(d.respond, null, `safe query never refused/held (round ${round}): ${url}`);
    }
    // an ordinary request from the SAME source is never 429 (the safe set never counted toward the hold)
    const plain = await g.decide({ method: "GET", url: "/", headers: { host: "h.test" }, ip });
    assert.equal(plain.respond, null, `ordinary request never 429 (round ${round})`);
    ordinary++;
  }
  assert.equal(ordinary, 3);
});
