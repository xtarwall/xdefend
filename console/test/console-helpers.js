// Test-only stand-in for the console's side of the protocol (the console itself is not part of this package). It
// states the protocol values the console uses, derives the live-defense key and signs an answer exactly as the
// console does, so the guard tests can play the console:
//   key       = HMAC-SHA256(trip key, "dh-defend-v1")
//   signature = "t=<unix seconds>,v1=" + hex(HMAC-SHA256(key, "<t>.<body>"))
import { createHmac } from "node:crypto";

export const DEFEND_KEY_CONTEXT = "dh-defend-v1";
export const DEFEND_SIGNATURE_HEADER = "x-xtarwall-defend-signature";
export const SIGNATURE_HEADER = "x-xtarwall-signature";
export function defendKey(tripKey) { return createHmac("sha256", tripKey).update(DEFEND_KEY_CONTEXT).digest(); }
export function signAnswer(key, nowMs, body) {
  const t = Math.floor(nowMs / 1000);
  return `t=${t},v1=${createHmac("sha256", key).update(`${t}.`).update(body).digest("hex")}`;
}
