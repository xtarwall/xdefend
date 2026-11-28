// The public surface: index.js exports exactly the names index.d.ts declares, and nothing reaches past the three files.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import * as api from "../index.js";

const dts = readFileSync(new URL("../index.d.ts", import.meta.url), "utf8");

test("index.d.ts declares exactly the runtime exports of index.js", () => {
  const declared = [...dts.matchAll(/^export declare (?:function|const) ([A-Za-z_$][\w$]*)/gm)].map((m) => m[1]).sort();
  assert.deepEqual(declared, Object.keys(api).sort());
});

test("the package has no dependencies and imports only its own files and node: built-ins", () => {
  const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  assert.equal(pkg.dependencies, undefined);
  for (const f of ["index.js", "guard.js", "rules.js", "client.js"]) {
    const src = readFileSync(new URL(`../${f}`, import.meta.url), "utf8");
    for (const m of src.matchAll(/^\s*(?:import|export)\b[^"'\n]*?from\s*["']([^"']+)["']/gm)) {
      assert.match(m[1], /^\.\/(?:guard|rules|client)\.js$/, `${f} imports ${m[1]}`);
    }
  }
});

test("a local guard (no console reachable) still answers: block -> 403, ordinary -> through", async () => {
  const calls = [];
  const g = api.createLiveGuard({
    consoleUrl: "https://console.invalid", orgId: "00000000-0000-4000-8000-000000000000", tripKey: "A".repeat(43),
    mode: "block", pullSeconds: 0, coalesceMs: 0, fetch: async (url) => { calls.push(url); return new Response("", { status: 200 }); },
  });
  const bad = await g.decide({ method: "GET", url: "/.env", headers: {}, ip: "203.0.113.7" });
  assert.equal(bad.respond?.status, 403);
  assert.equal(bad.rule, "probe.secret-file");
  const ok = await g.decide({ method: "GET", url: "/", headers: {}, ip: "203.0.113.8" });
  assert.equal(ok.respond, null);
  await g.drain();
  assert.ok(calls.every((u) => u.startsWith("https://console.invalid/")), "only the configured console is ever called");
});

test("local-only mode (no console settings): block -> 403, ordinary -> through, and no network call of any kind", async () => {
  const real = globalThis.fetch;
  let calls = 0;
  globalThis.fetch = async () => { calls++; return new Response("", { status: 200 }); };
  try {
    assert.throws(() => api.createLiveGuard({ consoleUrl: "https://console.invalid" }), /go together/);
    const g = api.createLiveGuard({ mode: "block" });
    assert.equal(g.local, true);
    assert.equal((await g.decide({ method: "GET", url: "/.env", headers: {}, ip: "203.0.113.7" })).respond?.status, 403);
    assert.equal((await g.decide({ method: "GET", url: "/", headers: {}, ip: "203.0.113.8" })).respond, null);
    assert.equal(api.createLiveGuard().mode(), "observe");
    await g.pull(); await g.drain();
    assert.equal(calls, 0);
  } finally { globalThis.fetch = real; }
});
