// The public surface: index.js exports exactly the names index.d.ts declares; the plug-in imports nothing (no
// dependency, not even on @xtarwall/xdefend: it only receives the guard's attach call).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import * as api from "../index.js";

test("index.d.ts declares exactly the runtime exports of index.js", () => {
  const dts = readFileSync(new URL("../index.d.ts", import.meta.url), "utf8");
  const declared = [...dts.matchAll(/^export declare (?:function|const) ([A-Za-z_$][\w$]*)/gm)].map((m) => m[1]).sort();
  assert.deepEqual(declared, Object.keys(api).sort());
});

test("no dependencies; console.js imports nothing; index.js only console.js", () => {
  const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  assert.equal(pkg.dependencies, undefined);
  const imports = (f) => [...readFileSync(new URL(`../${f}`, import.meta.url), "utf8").matchAll(/^\s*(?:import|export)\b[^"'\n]*?from\s*["']([^"']+)["']/gm)].map((m) => m[1]);
  assert.deepEqual(imports("console.js"), []);
  assert.deepEqual(imports("index.js"), ["./console.js"]);
});

test("only the configured console URL is ever called, and every call is signed", async () => {
  const calls = [];
  const r = api.createConsoleReporter({ consoleUrl: "https://console.invalid", orgId: "00000000-0000-4000-8000-000000000000", tripKey: "A".repeat(43), coalesceMs: 0, pullSeconds: 30,
    fetch: async (url, init) => { calls.push({ url, sig: init.headers[api.DEFEND_SIGNATURE_HEADER] }); return new Response("", { status: 200 }); } });
  r.attach({ apply() {}, onError() {} });
  await r.event("probe.secret-file", "blocked", { ip: "203.0.113.7", path: "/.env" });
  await r.pull(); await r.drain();
  assert.deepEqual(calls.map((c) => c.url), ["https://console.invalid/api/defend/event", "https://console.invalid/api/defend/pull"]);
  assert.ok(calls.every((c) => /^t=\d+,v1=[0-9a-f]{64}$/.test(c.sig)));
  assert.throws(() => r.attach({ apply() {} }), /already attached/);
});
