// One signed call to your Xtarwall console, for the opt-in parts of the plug-in (approvals.js, contain.js). The answer counts
// only when it is signed with the same key, fresh and made for this very call (it repeats the nonce); anything else throws.
import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { DEFEND_SIGNATURE_HEADER } from "./console.js";

const hmac = (key, s) => createHmac("sha256", key).update(s);

/** is this text the console's, signed with our key? The time it was signed (ms), else null. */
export function signedAt(wireKey, text, sig) {
  const m = /^t=(\d{1,12}),v1=([0-9a-f]{64})$/.exec(sig ?? "");
  return m && timingSafeEqual(hmac(wireKey, `${m[1]}.${text}`).digest(), Buffer.from(m[2], "hex")) ? Number(m[1]) * 1000 : null;
}
/** onSigned(answer, { text, sig }) sees an accepted answer as it was signed (contain.js keeps the list that way). */
export function createSignedCall({ url, orgId, wireKey, timeoutMs, doFetch, now, name, onSigned }) {
  return async function call(kind, fields) {
    const nonce = randomBytes(16).toString("hex"), body = JSON.stringify({ v: 1, orgId, kind, nonce, ...fields }), t = Math.floor(now() / 1000);
    const res = await doFetch(url, { method: "POST", body, redirect: "error", signal: AbortSignal.timeout(timeoutMs),
      headers: { "content-type": "application/json", [DEFEND_SIGNATURE_HEADER]: `t=${t},v1=${hmac(wireKey, `${t}.${body}`).digest("hex")}` } });
    const text = await res.text(), sig = res.headers.get(DEFEND_SIGNATURE_HEADER) ?? "", at = signedAt(wireKey, text, sig);
    if (at === null || Math.abs(now() - at) > 301_000) throw new Error(`${name}: no signed answer from the console (HTTP ${res.status})`);
    const a = JSON.parse(text);
    if (a?.orgId !== orgId || a.kind !== kind || a.nonce !== nonce || typeof a.state !== "string") throw new Error(`${name}: the console's answer is not for this call`);
    onSigned?.(a, { text, sig });
    return a;
  };
}
/** the connection settings both parts share, checked; throws with a plain reason. */
export function readConnection(o, name) {
  if (typeof o.orgId !== "string" || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(o.orgId)) throw new Error(`${name}: orgId must be your organization id (a lowercase UUID)`);
  const tripKey = typeof o.tripKey === "string" && /^[A-Za-z0-9_-]+={0,2}$/.test(o.tripKey) ? Buffer.from(o.tripKey, "base64url") : Buffer.alloc(0);
  if (tripKey.length < 32) throw new Error(`${name}: tripKey must be base64url and at least 32 bytes`);
  return { tripKey, base: String(o.consoleUrl).replace(/\/+$/, ""), timeoutMs: Math.min(9_000, Math.max(200, Number(o.timeoutMs ?? 3_000) || 3_000)), doFetch: o.fetch ?? fetch, now: o.now ?? Date.now };
}
