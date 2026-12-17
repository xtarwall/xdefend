// Shared helpers for XDefend's front-door adapters (front/). Plain JavaScript, no dependencies.
// These files sit IN FRONT of an app and some of them forward traffic: they are kept out of the library files
// (guard.js, rules.js, client.js, index.js), which stay free of network code.

/** hop-by-hop headers: they describe one connection, so a proxy never passes them on (RFC 9110 7.6.1) */
export const HOP_BY_HOP = new Set(["connection", "keep-alive", "proxy-connection", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade"]);

/** forwarding headers a client can write: dropped unless you told the adapter to trust the proxy in front of it */
export const CLIENT_FORWARDING = ["forwarded", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-forwarded-port", "x-real-ip", "x-client-ip", "true-client-ip", "cf-connecting-ip", "fastly-client-ip"];

/** a copy of a plain header object without hop-by-hop headers and without the headers `Connection` names */
export function stripHopByHop(headers) {
  const out = Object.create(null);
  const named = new Set(String(headers?.connection ?? "").toLowerCase().split(",").map((s) => s.trim()).filter(Boolean));
  for (const [k, v] of Object.entries(headers || {})) {
    const n = k.toLowerCase();
    if (v === undefined || HOP_BY_HOP.has(n) || named.has(n)) continue;
    out[n] = v;
  }
  return out;
}

const TEXT_TYPE = /^(?:application\/(?:json|[\w.+-]+\+json|x-www-form-urlencoded|graphql|xml|[\w.+-]+\+xml)|text\/[\w.+-]+)\s*(?:;|$)/i;
/** whether a body of this type can be read as text by the rules (JSON, forms, GraphQL, XML, text); never multipart,
 *  never a compressed body */
export function inspectableBody(contentType, contentEncoding) {
  const enc = String(contentEncoding ?? "").trim().toLowerCase();
  if (enc && enc !== "identity") return false;
  return TEXT_TYPE.test(String(contentType ?? "").trim());
}

const IPV4 = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const IPV6 = /^[0-9a-fA-F:.]{2,45}$/;
/** an address from a header, or undefined: IPv4 `ip:port` (Azure's front end writes that) and `[v6]:port` lose the
 *  port; anything that is not an address is refused */
export function cleanIp(v) {
  let s = String(v ?? "").trim();
  if (!s) return undefined;
  const br = /^\[([0-9a-fA-F:.]+)\](?::\d+)?$/.exec(s);
  if (br) s = br[1];
  else { const p = /^((?:\d{1,3}\.){3}\d{1,3}):\d+$/.exec(s); if (p) s = p[1]; }
  if (IPV4.test(s)) return s.split(".").every((o) => Number(o) <= 255) ? s : undefined;
  return s.includes(":") && IPV6.test(s) ? s : undefined;
}

/** the entry `hops` places from the RIGHT of an X-Forwarded-For value (the one your outermost proxy appended), or undefined */
export function fromForwardedFor(value, hops) {
  if (!(hops > 0)) return undefined;
  const parts = (Array.isArray(value) ? value.join(",") : String(value ?? "")).split(",").map((x) => x.trim()).filter(Boolean);
  return cleanIp(parts[parts.length - hops]);
}

/** "block" or "observe"; anything else is observe, and `warn` is told */
export function parseMode(v, warn) {
  const s = String(v ?? "").trim().toLowerCase();
  if (s === "block" || s === "observe") return s;
  if (s && typeof warn === "function") warn(`xdefend: unknown mode "${v}", using observe`);
  return "observe";
}

/** XDEFEND_TRUST_PROXY: unset/0/false = trust nothing; a number N = N proxies you run in front (X-Forwarded-For is
 *  read N entries from the right); a header name (e.g. cf-connecting-ip, x-real-ip) = read the client IP from that one
 *  header, which your own edge sets */
export function parseTrust(v) {
  const s = String(v ?? "").trim().toLowerCase();
  if (!s || s === "0" || s === "false" || s === "off" || s === "no") return null;
  if (/^\d+$/.test(s)) return { hops: Math.min(Number(s), 10) };
  if (s === "true" || s === "yes" || s === "on") return { hops: 1 };
  if (/^[a-z0-9-]{1,64}$/.test(s)) return { header: s };
  throw new Error(`xdefend: XDEFEND_TRUST_PROXY must be a hop count (1, 2, ...) or a header name, not "${v}"`);
}

/** a comma-separated list (XDEFEND_DISABLE) */
export function parseList(v) {
  return String(v ?? "").split(",").map((s) => s.trim()).filter(Boolean);
}

/** the path without its query, printable ASCII only, at most 512 characters: what a match log line carries */
export function logPath(url) {
  const s = String(url ?? "/");
  let p = s;
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) { try { p = new URL(s).pathname; } catch { p = "/"; } }
  return (p.split("?")[0].replace(/[^!-~]/g, "").slice(0, 512)) || "/";
}

/** one log line per rule match: time, rule id, action, method, path without query, client IP. Never headers or bodies. */
export function matchRecord(d, info) {
  return { t: new Date().toISOString(), xdefend: d.respond ? "blocked" : "observed", rule: d.rule, status: d.respond?.status ?? null, method: String(info.method || "GET").slice(0, 16), path: logPath(info.url), ip: info.ip ?? null };
}

/** the default logger: one JSON line through console.log (stdout in a container, CloudWatch on Lambda, Workers logs) */
export const jsonLog = (rec) => { try { console.log(JSON.stringify(rec)); } catch { /* never break a request */ } };

/** call the logger for a decision that matched a rule or answered the request; a throwing logger is ignored */
export function logDecision(log, d, info) {
  if (!log || !d || (!d.rule && !d.respond)) return;
  try { log(matchRecord(d, info)); } catch { /* fail open */ }
}
