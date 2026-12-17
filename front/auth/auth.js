// XDefend forward-auth: the guard as a check endpoint your own proxy asks before it forwards a request (nginx
// auth_request, Traefik forwardAuth, Caddy forward_auth, Envoy ext_authz HTTP service). Node 20+, no dependencies.
//
// This server forwards NOTHING and opens no connection: it reads the request line and headers your proxy describes,
// asks the guard, and answers 200 (let it through) or a deny status. Your proxy does the forwarding.
//
// What it sees: the method, the path and query, the headers and the client IP. Proxies do not send request bodies to
// an auth endpoint, so body rules never run here (use the reverse proxy in front/proxy, or an in-app port, for those).
//
// Per request:
//   - the health path (default /__xdefend/health) is answered 200 from any address;
//   - a check from an address NOT in trustedProxies is refused (403 in block mode, 200 + one log line in observe):
//     the headers that describe the original request are only believed from your own proxy;
//   - the original method and target are read ONLY from the headers of the proxy you named (never "whichever is
//     present": a client could add the other proxy's header). Missing or doubled = misconfiguration: 403 in block mode;
//   - a target with a '.' or '..' segment (however encoded) is denied in block mode: the proxy or the app may resolve it
//     to another path than the one checked (the reverse proxy answers the same requests 400);
//   - the client IP is the right-most address in [X-Forwarded-For..., peer] that is not one of your trusted proxies
//     (nginx: the X-Real-IP your config sets, when it is not itself a trusted proxy);
//   - observe mode (default): matches are logged and every check is answered 200; block mode: a match is answered with
//     the guard's status (403, 404 decoy, 429 rate limit), except behind nginx, which accepts only 2xx/401/403 from
//     auth_request: there every deny is 403;
//   - an internal error answers 200 (fail open) and goes to onError.
import http from "node:http";
import net from "node:net";
import { createLiveGuard } from "@xtarwall/xdefend";
import { CLIENT_FORWARDING, HOP_BY_HOP, cleanIp, logDecision, jsonLog, safePath, MAX_BODY } from "../shared.js";

export const PROXIES = ["nginx", "traefik", "caddy", "envoy"];
const DEFAULT_HEALTH = "/__xdefend/health";
export const DEFAULT_ENVOY_PREFIX = "/__xdefend/check";

/** where each proxy puts the original request. `method`/`uri` null = taken from the check request itself (Envoy). */
const SHAPES = {
  nginx: { method: "x-original-method", uri: "x-original-uri", realIp: "x-real-ip" },
  traefik: { method: "x-forwarded-method", uri: "x-forwarded-uri" },
  caddy: { method: "x-forwarded-method", uri: "x-forwarded-uri" },
  envoy: { method: null, uri: null },
};
/** headers that describe the check, not the client's request: never handed to the rules */
const META = new Set([...CLIENT_FORWARDING, "x-original-method", "x-original-uri", "content-length", "x-envoy-internal", "x-envoy-expected-rq-timeout-ms"]);
const METHOD = /^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,32}$/;

/** "::ffff:10.0.0.1" -> "10.0.0.1"; a zone id dropped; undefined when not an address */
export function normIp(v) {
  let s = String(v ?? "").trim();
  if (/^::ffff:\d{1,3}(?:\.\d{1,3}){3}$/i.test(s)) s = s.slice(7);
  s = s.replace(/%.*$/, "");
  return net.isIP(s) ? s : cleanIp(s);
}

const RANGES = {
  loopback: [["127.0.0.0", 8, "ipv4"], ["::1", 128, "ipv6"]],
  private: [["127.0.0.0", 8, "ipv4"], ["::1", 128, "ipv6"], ["10.0.0.0", 8, "ipv4"], ["172.16.0.0", 12, "ipv4"], ["192.168.0.0", 16, "ipv4"], ["fc00::", 7, "ipv6"]],
};

/** XDEFEND_TRUSTED_PROXIES: comma-separated addresses, CIDR ranges and the words `loopback` (127.0.0.0/8, ::1) and
 *  `private` (loopback + 10/8, 172.16/12, 192.168/16, fc00::/7). Required: an empty list throws. */
export function parseTrusted(v) {
  const list = Array.isArray(v) ? v : String(v ?? "").split(",");
  const bl = new net.BlockList();
  let n = 0;
  for (const raw of list) {
    const s = String(raw).trim().toLowerCase();
    if (!s) continue;
    if (RANGES[s]) { for (const [a, p, t] of RANGES[s]) bl.addSubnet(a, p, t); n++; continue; }
    const m = /^([^/]+)(?:\/(\d{1,3}))?$/.exec(s);
    const ip = m && normIp(m[1]);
    const type = ip && net.isIP(ip) === 6 ? "ipv6" : "ipv4";
    if (!ip || !net.isIP(ip)) throw new Error(`xdefend: XDEFEND_TRUSTED_PROXIES: "${raw}" is not an address, a CIDR range, "loopback" or "private"`);
    const max = type === "ipv6" ? 128 : 32;
    const pre = m[2] === undefined ? max : Number(m[2]);
    if (pre > max) throw new Error(`xdefend: XDEFEND_TRUSTED_PROXIES: bad prefix in "${raw}"`);
    bl.addSubnet(ip, pre, type);
    n++;
  }
  if (!n) throw new Error("xdefend: forward-auth needs XDEFEND_TRUSTED_PROXIES (your proxy's addresses or ranges, or \"loopback\" / \"private\"): the headers that describe a request are only believed from them");
  return (addr) => { const ip = normIp(addr); if (!ip) return false; try { return bl.check(ip, net.isIP(ip) === 6 ? "ipv6" : "ipv4"); } catch { return false; } };
}

/** a header the proxy must send exactly once: its value, or null when missing or doubled */
function single(req, name) {
  let n = 0, val;
  const raw = req.rawHeaders || [];
  for (let i = 0; i + 1 < raw.length; i += 2) if (raw[i].toLowerCase() === name) { n++; val = raw[i + 1]; }
  if (!raw.length) { const v = req.headers?.[name]; if (typeof v === "string") { n = 1; val = v; } }
  return n === 1 ? String(val) : null;
}

/** the path part of a target (origin-form or absolute-form) for the dot-segment check */
function pathOf(uri) {
  if (uri.startsWith("/")) return uri;
  const rest = uri.replace(/^https?:\/\/+/i, "");
  const i = rest.search(/[/?#\\]/);
  return i < 0 || rest[i] !== "/" && rest[i] !== "\\" ? "/" : "/" + rest.slice(i + 1).replace(/^\\/, "");
}

/**
 * @param {{ proxy: "nginx"|"traefik"|"caddy"|"envoy", trustedProxies: string|string[], mode?: "observe"|"block", guard?: any,
 *   guardOptions?: object, envoyPrefix?: string, healthPath?: string, log?: false | ((rec: object) => void), onError?: (e: unknown) => void }} opts
 */
export function createAuth(opts = {}) {
  const proxy = String(opts.proxy ?? "").trim().toLowerCase();
  if (!PROXIES.includes(proxy)) throw new Error(`xdefend: XDEFEND_AUTH_PROXY must be one of ${PROXIES.join(", ")} (got "${opts.proxy ?? ""}")`);
  const shape = SHAPES[proxy];
  const trusted = parseTrusted(opts.trustedProxies);
  const onError = typeof opts.onError === "function" ? opts.onError : () => {};
  const guard = opts.guard || createLiveGuard({ mode: opts.mode === "block" ? "block" : "observe", maxBody: MAX_BODY, onError, hints: false, ...(opts.guardOptions || {}) });
  const healthPath = opts.healthPath || DEFAULT_HEALTH;
  const prefix = String(opts.envoyPrefix ?? DEFAULT_ENVOY_PREFIX).replace(/\/+$/, "");
  if (proxy === "envoy" && !prefix.startsWith("/")) throw new Error("xdefend: XDEFEND_AUTH_ENVOY_PREFIX must be a non-empty path such as /__xdefend/check (Envoy's path_prefix)");
  // a client path must never land on the health path (answered before any check): keep it outside Envoy's prefix
  if (proxy === "envoy" && (healthPath === prefix || healthPath.startsWith(prefix + "/") || healthPath.startsWith(prefix + "?"))) throw new Error("xdefend: XDEFEND_HEALTH_PATH must not be inside XDEFEND_AUTH_ENVOY_PREFIX (a client path would reach it)");
  const log = opts.log === false ? null : typeof opts.log === "function" ? opts.log : jsonLog;
  const blocking = () => { try { return guard.mode() === "block"; } catch { return false; } };

  /** the original request the proxy describes: { method, uri } or null (misconfigured / doubled) */
  function original(req) {
    if (proxy === "envoy") {
      const u = String(req.url || "");
      if (u !== prefix && !u.startsWith(prefix + "/") && !u.startsWith(prefix + "?")) return null;
      const rest = u.slice(prefix.length);
      return { method: req.method, uri: rest.startsWith("/") ? rest : "/" + rest };
    }
    const method = single(req, shape.method), uri = single(req, shape.uri);
    if (!method || !uri || !METHOD.test(method)) return null;
    return { method, uri };
  }

  /** right-most address in [X-Forwarded-For..., peer] that is not a trusted proxy (nginx: its X-Real-IP first) */
  function clientIp(req, peer) {
    if (shape.realIp) { const r = normIp(single(req, shape.realIp)); if (r && !trusted(r)) return r; }
    const xff = req.headers?.["x-forwarded-for"];
    const chain = (Array.isArray(xff) ? xff.join(",") : String(xff ?? "")).split(",").map((x) => normIp(x)).filter(Boolean);
    chain.push(peer);
    for (let i = chain.length - 1; i >= 0; i--) if (!trusted(chain[i])) return chain[i];
    return chain[0];   // every hop is one of yours (an internal caller): the left-most
  }

  /** the headers the rules see: the client's request headers, without the check's own and the forwarding ones */
  function ruleHeaders(req) {
    const h = Object.create(null);
    for (const [k, v] of Object.entries(req.headers || {})) {
      const n = k.toLowerCase();
      if (v === undefined || META.has(n) || HOP_BY_HOP.has(n) || n.startsWith("x-envoy-")) continue;
      h[n] = v;
    }
    return h;
  }

  /** a deny in the status this proxy passes on */
  const deny = (r) => (proxy === "nginx" ? { status: 403, text: "Forbidden", headers: r?.headers } : { status: r?.status || 403, text: r?.text || "Forbidden", headers: r?.headers });

  /** the answer to one check request: { status, text?, headers? }. Never reads the request body. */
  async function check(req) {
    const peer = normIp(req.socket?.remoteAddress) || String(req.socket?.remoteAddress ?? "");
    const block = blocking();
    if (!trusted(peer)) {
      logDecision(log, { rule: "front.auth-untrusted-peer", respond: block ? { status: 403 } : null }, { method: req.method, url: req.url, ip: peer });
      return block ? deny({ status: 403 }) : { status: 200 };
    }
    const o = original(req);
    if (!o) {
      logDecision(log, { rule: "front.auth-misconfigured", respond: block ? { status: 403 } : null }, { method: req.method, url: "/", ip: peer });
      return block ? deny({ status: 403 }) : { status: 200 };
    }
    const ip = clientIp(req, peer);
    const info = { method: o.method, url: o.uri, headers: ruleHeaders(req), ip, body: undefined };
    if (!(o.uri.startsWith("/") || /^https?:\/\//i.test(o.uri)) || !safePath(pathOf(o.uri))) {
      logDecision(log, { rule: "front.auth-dot-segment", respond: block ? { status: 403 } : null }, info);
      return block ? deny({ status: 403 }) : { status: 200 };
    }
    const d = await guard.decide(info, { inspectBody: false, maxBody: MAX_BODY });
    logDecision(log, d, info);
    if (Array.isArray(d?.tasks) && d.tasks.length) Promise.allSettled(d.tasks).catch(() => {});
    return d?.respond ? deny(d.respond) : { status: 200 };
  }

  async function onRequest(req, res) {
    let r;
    try {
      if ((req.method === "GET" || req.method === "HEAD") && (req.url || "") === healthPath) {
        res.writeHead(200, { "content-type": "application/json", "cache-control": "no-store", connection: hasBody(req) ? "close" : "keep-alive" });
        res.end(req.method === "HEAD" ? undefined : JSON.stringify({ ok: true, mode: guard.mode(), front: "auth", proxy }));
        return;
      }
      r = await check(req);
    } catch (e) { onError(e); r = { status: 200 }; }   // fail open: the guard never takes your site down
    const body = r.status === 200 ? "" : String(r.text || "Forbidden");
    const h = { "content-type": "text/plain", "content-length": Buffer.byteLength(body), "cache-control": "no-store", ...(r.headers || {}) };
    if (hasBody(req)) h.connection = "close";   // a body we never read: do not reuse the connection
    if (!res.headersSent) { res.writeHead(r.status, h); res.end(body); }
  }

  const server = http.createServer(onRequest);
  server.on("clientError", (_e, socket) => { if (socket.writable) socket.end("HTTP/1.1 400 Bad Request\r\nconnection: close\r\ncontent-length: 0\r\n\r\n"); else socket.destroy(); });

  async function close(graceMs = 10_000) {
    const closed = new Promise((r) => server.close(() => r()));
    server.closeIdleConnections?.();
    const timer = new Promise((r) => { const t = setTimeout(r, graceMs); t.unref?.(); });
    await Promise.race([closed, timer]);
    server.closeAllConnections?.();
    try { await guard.drain(); } catch (e) { onError(e); }
  }

  return { server, guard, check, close, proxy };
}

const hasBody = (req) => Number(req.headers?.["content-length"] || 0) > 0 || !!req.headers?.["transfer-encoding"];
