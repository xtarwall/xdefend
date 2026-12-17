// XDefend on AWS Lambda. Three ways in, all using the same guard (guard.js + rules.js, no network code):
//
//   withXDefend(handler)        wrap a Node.js Lambda handler behind API Gateway (REST API, payload 1.0), an HTTP API
//                               (payload 2.0, also Lambda function URLs) or an Application Load Balancer. A match in
//                               block mode is answered 403 in the event's own response shape; your handler never runs.
//   createOriginForwarder(...)  a Lambda that guards, then FORWARDS what passes to any origin over HTTP(S) (fetch): for
//                               backends in any language (EC2, ECS, on-premises, another cloud). THIS ONE FORWARDS
//                               TRAFFIC, to the one origin you configure.
//   createEdgeHandler(...)      a CloudFront viewer-request handler (Lambda@Edge): returns the request (CloudFront
//                               sends it on to your origin, any origin) or a 403 response. No fetch at all.
//
// Blocks and rate-limit holds live in memory per Lambda execution environment (each warm instance has its own).
import { createLiveGuard } from "@xtarwall/xdefend";
import { inspectableBody, fromForwardedFor, cleanIp, stripHopByHop, parseMode, parseList, logDecision, jsonLog } from "../shared.js";

const STATUS_TEXT = { 400: "Bad Request", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found", 429: "Too Many Requests", 502: "Bad Gateway", 504: "Gateway Timeout" };

/** which event shape this is: "v1" (REST API), "v2" (HTTP API / function URL), "alb", or null */
export function eventKind(event) {
  if (!event || typeof event !== "object") return null;
  if (event.requestContext?.elb) return "alb";
  if (event.version === "2.0" && event.requestContext?.http) return "v2";
  if (typeof event.httpMethod === "string") return "v1";
  return null;
}

/** headers as one lower-case object; multi-value headers joined with ", " */
function headersOf(event) {
  const h = {};
  for (const [k, v] of Object.entries(event.headers || {})) if (v != null) h[k.toLowerCase()] = String(v);
  for (const [k, v] of Object.entries(event.multiValueHeaders || {})) if (Array.isArray(v) && v.length) h[k.toLowerCase()] = v.join(", ");
  if (Array.isArray(event.cookies) && event.cookies.length && !h.cookie) h.cookie = event.cookies.join("; ");
  return h;
}

/** the query string as sent: v2 has it raw; ALB passes it as received (still encoded); REST API decodes it, so it is
 *  encoded again */
function queryOf(event, kind) {
  if (kind === "v2") return event.rawQueryString || "";
  const raw = kind === "alb";
  const enc = raw ? (s) => s : encodeURIComponent;
  const parts = [];
  if (event.multiValueQueryStringParameters) {
    for (const [k, vs] of Object.entries(event.multiValueQueryStringParameters)) for (const v of vs || []) parts.push(`${enc(k)}=${enc(String(v))}`);
  } else if (event.queryStringParameters) {
    for (const [k, v] of Object.entries(event.queryStringParameters)) parts.push(`${enc(k)}=${enc(String(v ?? ""))}`);
  }
  return parts.join("&");
}

/** the request body as text (base64 decoded), or undefined */
function bodyText(event) {
  if (typeof event.body !== "string" || event.body === "") return undefined;
  return event.isBase64Encoded ? Buffer.from(event.body, "base64").toString("utf8") : event.body;
}

/** what the guard reads from an API Gateway / HTTP API / ALB event */
export function eventInfo(event, { inspectBody = true, maxBody = 16_384 } = {}) {
  const kind = eventKind(event);
  if (!kind) return null;
  const headers = headersOf(event);
  const method = kind === "v2" ? event.requestContext.http.method : event.httpMethod;
  const path = (kind === "v2" ? event.rawPath : event.path) || "/";
  const q = queryOf(event, kind);
  // REST API and HTTP API: API Gateway's own view of the caller. ALB: the right-most X-Forwarded-For entry, which the
  // load balancer appends (anything to its left was written by the client).
  const ip = kind === "v1" ? cleanIp(event.requestContext?.identity?.sourceIp)
    : kind === "v2" ? cleanIp(event.requestContext.http.sourceIp)
    : fromForwardedFor(headers["x-forwarded-for"], 1);
  let body;
  if (inspectBody && inspectableBody(headers["content-type"], headers["content-encoding"])) body = bodyText(event)?.slice(0, maxBody);
  return { kind, info: { method, url: q ? `${path}?${q}` : path, headers, ip, body } };
}

/** the guard's answer in the event's own response shape */
export function toLambdaResponse(kind, event, r) {
  const headers = { "content-type": "text/plain", ...(r.headers || {}) };
  if (kind === "alb") {
    const res = { statusCode: r.status, statusDescription: `${r.status} ${STATUS_TEXT[r.status] || ""}`.trim(), isBase64Encoded: false, body: r.text };
    if (event.multiValueHeaders) res.multiValueHeaders = Object.fromEntries(Object.entries(headers).map(([k, v]) => [k, [String(v)]]));
    else res.headers = headers;
    return res;
  }
  return { statusCode: r.status, headers, body: r.text, isBase64Encoded: false };
}

function guardFrom(opts) {
  return opts.guard || createLiveGuard({
    mode: parseMode(opts.mode ?? process.env.XDEFEND_MODE, (m) => console.warn(m)),
    disable: opts.disable ?? parseList(process.env.XDEFEND_DISABLE),
    ...(opts.guardOptions || {}),
  });
}
const logOf = (opts) => (opts.log === false ? null : typeof opts.log === "function" ? opts.log : jsonLog);

async function check(guard, log, event, maxBody, inspectBody) {
  const e = eventInfo(event, { maxBody, inspectBody });
  if (!e) return null;
  const d = await guard.decide(e.info, { inspectBody: e.info.body !== undefined, maxBody });
  logDecision(log, d, e.info);
  return { ...e, d };
}

/**
 * Wrap a Node.js Lambda handler (async (event, context) => result).
 * @param {(event: any, context: any) => any} handler
 * @param {{ guard?: any, mode?: "observe"|"block", disable?: string[], guardOptions?: object, inspectBody?: boolean, maxBody?: number, log?: false | ((rec: object) => void) }} [opts]
 */
export function withXDefend(handler, opts = {}) {
  if (typeof handler !== "function") throw new Error("withXDefend: handler must be a function");
  const guard = guardFrom(opts);
  const log = logOf(opts);
  const maxBody = Math.max(1, Math.min(Number(opts.maxBody) || 16_384, 65_536));
  const inspectBody = opts.inspectBody !== false;
  return async (event, context) => {
    let c = null;
    try { c = await check(guard, log, event, maxBody, inspectBody); } catch { c = null; }   // fail open
    if (c && c.d.respond) return toLambdaResponse(c.kind, event, c.d.respond);
    return handler(event, context);
  };
}

/**
 * A Lambda that guards, then forwards what passes to one origin (any language, any host) and returns its answer.
 * @param {{ upstream?: string, fetch?: typeof fetch, guard?: any, mode?: "observe"|"block", guardOptions?: object, inspectBody?: boolean,
 *   maxBody?: number, timeoutMs?: number, preserveHost?: boolean, log?: false | ((rec: object) => void) }} [opts]
 */
export function createOriginForwarder(opts = {}) {
  const upstream = parseUpstream(opts.upstream ?? process.env.XDEFEND_UPSTREAM);
  const f = opts.fetch || ((...a) => fetch(...a));
  const guard = guardFrom(opts);
  const log = logOf(opts);
  const maxBody = Math.max(1, Math.min(Number(opts.maxBody) || 16_384, 65_536));
  const inspectBody = opts.inspectBody !== false;
  const timeoutMs = Number(opts.timeoutMs) > 0 ? Number(opts.timeoutMs) : 25_000;
  return async (event) => {
    let c = null;
    try { c = await check(guard, log, event, maxBody, inspectBody); } catch { c = null; }
    const kind = c?.kind ?? eventKind(event);
    if (!kind) return { statusCode: 400, headers: { "content-type": "text/plain" }, body: "Bad Request" };
    if (c && c.d.respond) return toLambdaResponse(kind, event, c.d.respond);
    const info = c?.info ?? eventInfo(event, { inspectBody: false }).info;
    if (!String(info.url).startsWith("/")) return toLambdaResponse(kind, event, { status: 400, text: "Bad Request" });
    const target = upstream.href + info.url;   // string concatenation: always the configured origin's host
    const h = stripHopByHop(info.headers);
    for (const n of ["host", "content-length", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "forwarded", "x-real-ip"]) delete h[n];
    const host = info.headers.host;
    if (opts.preserveHost === true && host) h.host = host;
    if (info.ip) { h["x-forwarded-for"] = info.ip; h["x-real-ip"] = info.ip; }
    if (host) h["x-forwarded-host"] = host;
    h["x-forwarded-proto"] = (info.headers["x-forwarded-proto"] || "https").split(",")[0].trim();
    const hasBody = info.method !== "GET" && info.method !== "HEAD" && typeof event.body === "string" && event.body !== "";
    const body = hasBody ? (event.isBase64Encoded ? Buffer.from(event.body, "base64") : event.body) : undefined;
    let res;
    try {
      res = await f(target, { method: info.method, headers: h, body, redirect: "manual", signal: AbortSignal.timeout(timeoutMs) });
    } catch (e) {
      const timeout = e && (e.name === "TimeoutError" || e.name === "AbortError");
      return toLambdaResponse(kind, event, timeout ? { status: 504, text: "Gateway Timeout" } : { status: 502, text: "Bad Gateway" });
    }
    return await fromFetchResponse(kind, event, res);
  };
}

const TEXTISH = /^(?:text\/|application\/(?:json|[\w.+-]+\+json|javascript|xml|[\w.+-]+\+xml|x-www-form-urlencoded))/i;
/** an origin's answer in the event's response shape (binary bodies base64; fetch already decoded any gzip, so the
 *  content-encoding and content-length it came with are dropped) */
async function fromFetchResponse(kind, event, res) {
  const buf = Buffer.from(await res.arrayBuffer());
  const ct = res.headers.get("content-type") || "";
  const text = TEXTISH.test(ct);
  const cookies = typeof res.headers.getSetCookie === "function" ? res.headers.getSetCookie() : [];
  const single = {};
  res.headers.forEach((v, k) => { if (k !== "set-cookie") single[k] = v; });
  const headers = stripHopByHop(single);
  delete headers["content-encoding"]; delete headers["content-length"];
  const out = { statusCode: res.status, isBase64Encoded: !text, body: text ? buf.toString("utf8") : buf.toString("base64") };
  if (kind === "v2") { out.headers = headers; if (cookies.length) out.cookies = cookies; return out; }
  if (kind === "alb") out.statusDescription = `${res.status} ${res.statusText || STATUS_TEXT[res.status] || ""}`.trim();
  if (kind === "alb" && !event.multiValueHeaders) {   // single-value ALB: one Set-Cookie only
    out.headers = headers; if (cookies.length) out.headers["set-cookie"] = cookies[cookies.length - 1];
    return out;
  }
  out.multiValueHeaders = Object.fromEntries(Object.entries(headers).map(([k, v]) => [k, [v]]));
  if (cookies.length) out.multiValueHeaders["set-cookie"] = cookies;
  return out;
}

/** the origin as "scheme://host[:port][/base]": http(s), no credentials, query or fragment */
export function parseUpstream(v) {
  let u;
  try { u = new URL(String(v ?? "")); } catch { throw new Error(`xdefend: XDEFEND_UPSTREAM must be an absolute http(s) URL (got "${v ?? ""}")`); }
  if (u.protocol !== "http:" && u.protocol !== "https:") throw new Error("xdefend: XDEFEND_UPSTREAM must start with http:// or https://");
  if (u.username || u.password || u.search || u.hash) throw new Error("xdefend: XDEFEND_UPSTREAM takes no credentials, query or fragment");
  return { href: `${u.protocol}//${u.host}${u.pathname.replace(/\/+$/, "")}` };
}

/**
 * CloudFront viewer-request handler (Lambda@Edge). Lambda@Edge has no environment variables: pass the options in code.
 * To let the rules read bodies, tick "Include body" on the CloudFront association (CloudFront may truncate it).
 * @param {{ guard?: any, mode?: "observe"|"block", guardOptions?: object, inspectBody?: boolean, maxBody?: number, log?: false | ((rec: object) => void) }} [opts]
 */
export function createEdgeHandler(opts = {}) {
  const guard = opts.guard || createLiveGuard({ mode: opts.mode === "block" ? "block" : "observe", ...(opts.guardOptions || {}) });
  const log = logOf(opts);
  const maxBody = Math.max(1, Math.min(Number(opts.maxBody) || 16_384, 65_536));
  const inspectBody = opts.inspectBody !== false;
  return async (event) => {
    const request = event?.Records?.[0]?.cf?.request;
    if (!request) return request;
    try {
      const headers = {};
      for (const [k, list] of Object.entries(request.headers || {})) headers[k.toLowerCase()] = (list || []).map((x) => x.value).join(", ");
      let body;
      const b = request.body;
      if (inspectBody && b && typeof b.data === "string" && b.data && inspectableBody(headers["content-type"], headers["content-encoding"])) {
        body = (b.encoding === "base64" ? Buffer.from(b.data, "base64").toString("utf8") : b.data).slice(0, maxBody);
      }
      const info = { method: request.method, url: request.uri + (request.querystring ? `?${request.querystring}` : ""), headers, ip: cleanIp(request.clientIp), body };
      const d = await guard.decide(info, { inspectBody: body !== undefined, maxBody });
      logDecision(log, d, info);
      if (!d.respond) return request;
      const rh = { "content-type": [{ key: "Content-Type", value: "text/plain" }] };
      for (const [k, v] of Object.entries(d.respond.headers || {})) rh[k.toLowerCase()] = [{ key: k, value: String(v) }];
      return { status: String(d.respond.status), statusDescription: STATUS_TEXT[d.respond.status] || "", headers: rh, body: d.respond.text };
    } catch { return request; }   // fail open
  };
}
