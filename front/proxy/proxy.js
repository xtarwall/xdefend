// XDefend front door: a small reverse proxy that runs every request through the XDefend guard and forwards the ones it
// lets through to your app (any language, any framework). Node 20+, no dependencies, node:http / node:https only.
//
// THIS FILE FORWARDS TRAFFIC: it is a proxy, so it opens connections to the one upstream you configure, and to
// nothing else. The guard it uses (guard.js + rules.js) still has no network code; the forwarding lives here, in
// front/, apart from the library files.
//
// What it does per request:
//   - the health path (default /__xdefend/health) is answered here and never forwarded;
//   - a request target that is not a path (absolute-form "http://other/", CONNECT, "*") is answered 400: the upstream
//     is fixed at start and no request can pick another one;
//   - a text body (JSON, form, GraphQL, XML, text; not multipart, not compressed) has its first maxBody bytes (16 KB)
//     read for the rules, however it is framed (Content-Length or chunked); the rest streams on untouched;
//   - observe mode (default): a match is logged (one JSON line) and the request goes through; block mode: a match is
//     answered 403 here and never reaches your app; a source that keeps matching gets 429 (the guard's rate limit);
//   - forwarded requests and responses stream both ways; hop-by-hop headers are dropped in both directions;
//     Upgrade requests (such as WebSocket) are checked, then tunnelled;
//   - the client IP is the socket peer unless you set trustProxy; client-written X-Forwarded-* / Forwarded headers
//     are then replaced, never passed on.
import http from "node:http";
import https from "node:https";
import { createLiveGuard } from "@xtarwall/xdefend";
import { stripHopByHop, inspectableBody, fromForwardedFor, cleanIp, CLIENT_FORWARDING, logDecision, jsonLog } from "../shared.js";

const DEFAULT_HEALTH = "/__xdefend/health";

/**
 * @param {{ upstream: string, mode?: "observe"|"block", guard?: any, guardOptions?: object, trustProxy?: null | { hops?: number, header?: string },
 *   preserveHost?: boolean, inspectBody?: boolean, maxBody?: number, healthPath?: string, timeoutMs?: number, bodyPeekMs?: number,
 *   log?: false | ((rec: object) => void), onError?: (e: unknown) => void }} opts
 */
export function createProxy(opts = {}) {
  const up = parseUpstream(opts.upstream);
  const onError = typeof opts.onError === "function" ? opts.onError : () => {};
  const maxBody = Math.max(1, Math.min(Number(opts.maxBody) || 16_384, 65_536));
  const guard = opts.guard || createLiveGuard({ mode: opts.mode === "block" ? "block" : "observe", maxBody, onError, ...(opts.guardOptions || {}) });
  const trust = opts.trustProxy || null;
  const preserveHost = opts.preserveHost === true;
  const inspect = opts.inspectBody !== false;
  const healthPath = opts.healthPath || DEFAULT_HEALTH;
  const timeoutMs = Number(opts.timeoutMs) > 0 ? Number(opts.timeoutMs) : 60_000;
  const bodyPeekMs = Number(opts.bodyPeekMs) > 0 ? Number(opts.bodyPeekMs) : 10_000;
  const log = opts.log === false ? null : typeof opts.log === "function" ? opts.log : jsonLog;
  const mod = up.protocol === "https:" ? https : http;
  const agent = new mod.Agent({ keepAlive: true });

  /** the client address the guard keys on */
  function clientIp(req) {
    const peer = cleanIp(req.socket?.remoteAddress) || req.socket?.remoteAddress;
    if (!trust) return peer;
    if (trust.header) { const v = req.headers[trust.header]; return cleanIp(Array.isArray(v) ? v[0] : v) || peer; }
    return fromForwardedFor(req.headers["x-forwarded-for"], trust.hops) || peer;
  }

  /** the headers sent upstream: hop-by-hop dropped, forwarding headers rebuilt */
  function upstreamHeaders(req, ip) {
    const h = stripHopByHop(req.headers);
    const peer = req.socket?.remoteAddress || "";
    const was = { xff: req.headers["x-forwarded-for"], host: req.headers["x-forwarded-host"], proto: req.headers["x-forwarded-proto"] };
    if (!trust) for (const n of CLIENT_FORWARDING) delete h[n];
    const ownProto = req.socket?.encrypted ? "https" : "http";
    h["x-forwarded-for"] = trust && was.xff ? `${Array.isArray(was.xff) ? was.xff.join(", ") : was.xff}, ${peer}` : peer;
    h["x-forwarded-host"] = (trust && was.host) || req.headers.host || up.host;
    h["x-forwarded-proto"] = (trust && was.proto) || ownProto;
    if (ip) h["x-real-ip"] = ip;
    h.host = preserveHost && req.headers.host ? req.headers.host : up.host;
    return h;
  }

  function answer(res, r, extra = {}) {
    if (res.headersSent) { res.destroy(); return; }
    res.writeHead(r.status, { "content-type": "text/plain", ...(r.headers || {}), ...extra });
    res.end(r.text);
  }

  async function onRequest(req, res) {
    try {
      const target = req.url || "";
      if ((req.method === "GET" || req.method === "HEAD") && target === healthPath) {
        res.writeHead(200, { "content-type": "application/json", "cache-control": "no-store" });
        res.end(req.method === "HEAD" ? undefined : JSON.stringify({ ok: true, mode: guard.mode() }));
        return;
      }
      if (req.method === "CONNECT" || !target.startsWith("/")) { answer(res, { status: 400, text: "Bad Request" }, { connection: "close" }); return; }
      const ip = clientIp(req);
      let peek = null;
      if (inspect && req.method !== "GET" && req.method !== "HEAD" && inspectableBody(req.headers["content-type"], req.headers["content-encoding"])) {
        peek = await peekBody(req, maxBody, bodyPeekMs);
        if (peek.error) { answer(res, peek.timeout ? { status: 408, text: "Request Timeout" } : { status: 400, text: "Bad Request" }, { connection: "close" }); return; }
      }
      const info = { method: req.method, url: target, headers: req.headers, ip, body: peek ? Buffer.concat(peek.chunks).toString("utf8").slice(0, maxBody) : undefined };
      const d = await guard.decide(info, { inspectBody: !!peek, maxBody });
      logDecision(log, d, info);
      // an unread body is never forwarded: close the connection after the answer rather than read it
      const bodyLeft = peek ? !peek.ended : Number(req.headers["content-length"] || 0) > 0 || !!req.headers["transfer-encoding"];
      if (d.respond) { answer(res, d.respond, bodyLeft ? { connection: "close" } : {}); return; }
      forward(req, res, ip, peek);
    } catch (e) { onError(e); if (!res.headersSent) answer(res, { status: 502, text: "Bad Gateway" }); else res.destroy(); }
  }

  function forward(req, res, ip, peek) {
    const upReq = mod.request({ protocol: up.protocol, hostname: up.hostname, port: up.port, method: req.method, path: up.base + req.url,
      headers: upstreamHeaders(req, ip), agent, servername: up.servername });
    let done = false;
    const fail = (status, text) => { if (done) return; done = true; if (!res.headersSent) answer(res, { status, text }); else res.destroy(); };
    upReq.setTimeout(timeoutMs, () => { upReq.destroy(); fail(504, "Gateway Timeout"); });
    upReq.on("error", (e) => { onError(e); fail(502, "Bad Gateway"); });
    upReq.on("response", (ur) => {
      res.writeHead(ur.statusCode || 502, ur.statusMessage, stripHopByHop(ur.headers));
      ur.pipe(res);
      ur.on("error", (e) => { onError(e); res.destroy(); });
      ur.on("end", () => { done = true; });
    });
    res.on("close", () => { if (!res.writableFinished) upReq.destroy(); });
    req.on("error", () => upReq.destroy());
    if (peek) {
      for (const c of peek.chunks) upReq.write(c);
      if (peek.ended) upReq.end(); else req.pipe(upReq);
    } else req.pipe(upReq);
  }

  async function onUpgrade(req, socket, head) {
    socket.on("error", () => {});
    try {
      const target = req.url || "";
      if (!target.startsWith("/")) { rawAnswer(socket, { status: 400, text: "Bad Request" }); return; }
      const ip = clientIp(req);
      const info = { method: req.method, url: target, headers: req.headers, ip };
      const d = await guard.decide(info, { inspectBody: false, maxBody });
      logDecision(log, d, info);
      if (d.respond) { rawAnswer(socket, d.respond); return; }
      const headers = upstreamHeaders(req, ip);
      headers.connection = "Upgrade";
      headers.upgrade = req.headers.upgrade;
      const upReq = mod.request({ protocol: up.protocol, hostname: up.hostname, port: up.port, method: req.method, path: up.base + target, headers, servername: up.servername });
      upReq.setTimeout(timeoutMs, () => upReq.destroy());
      upReq.on("error", (e) => { onError(e); rawAnswer(socket, { status: 502, text: "Bad Gateway" }); });
      upReq.on("response", (ur) => {   // the upstream refused the upgrade: pass its answer on and close
        socket.write(statusLine(ur.statusCode, ur.statusMessage) + headerLines(ur.rawHeaders, true) + "\r\n");
        ur.pipe(socket);
      });
      upReq.on("upgrade", (ur, upSock, upHead) => {
        upReq.setTimeout(0);
        socket.write(statusLine(ur.statusCode, ur.statusMessage) + headerLines(ur.rawHeaders, false) + "\r\n");
        if (upHead?.length) socket.write(upHead);
        if (head?.length) upSock.write(head);
        tunnels.add(socket); tunnels.add(upSock);
        const end = () => { socket.destroy(); upSock.destroy(); tunnels.delete(socket); tunnels.delete(upSock); };
        upSock.on("error", end); socket.on("error", end);
        upSock.on("close", end); socket.on("close", end);
        upSock.pipe(socket).pipe(upSock);
      });
      upReq.end();
    } catch (e) { onError(e); rawAnswer(socket, { status: 502, text: "Bad Gateway" }); }
  }

  const server = http.createServer(onRequest);
  const tunnels = new Set();   // upgraded connections: the server no longer tracks them, so close() ends them itself
  server.on("upgrade", onUpgrade);
  server.on("connect", (_req, socket) => { socket.on("error", () => {}); rawAnswer(socket, { status: 400, text: "Bad Request" }); });
  server.on("clientError", (_e, socket) => { if (socket.writable) socket.end("HTTP/1.1 400 Bad Request\r\nconnection: close\r\ncontent-length: 0\r\n\r\n"); else socket.destroy(); });

  /** stop taking connections, let requests in flight finish for up to graceMs, then close what is left */
  async function close(graceMs = 10_000) {
    const closed = new Promise((r) => server.close(() => r()));
    server.closeIdleConnections?.();
    const timer = new Promise((r) => { const t = setTimeout(r, graceMs); t.unref?.(); });
    await Promise.race([closed, timer]);
    server.closeAllConnections?.();
    for (const t of tunnels) t.destroy();
    tunnels.clear();
    agent.destroy();
    try { await guard.drain(); } catch (e) { onError(e); }
  }

  return { server, guard, close, clientIp, upstream: `${up.protocol}//${up.host}${up.base}` };
}

/** the upstream URL: http or https, no credentials, query or fragment; a trailing '/' is dropped from its path */
export function parseUpstream(v) {
  let u;
  try { u = new URL(String(v ?? "")); } catch { throw new Error(`xdefend: XDEFEND_UPSTREAM must be an absolute http(s) URL, such as http://app:8000 (got "${v ?? ""}")`); }
  if (u.protocol !== "http:" && u.protocol !== "https:") throw new Error("xdefend: XDEFEND_UPSTREAM must start with http:// or https://");
  if (u.username || u.password || u.search || u.hash) throw new Error("xdefend: XDEFEND_UPSTREAM takes no credentials, query or fragment");
  return { protocol: u.protocol, hostname: u.hostname.replace(/^\[|\]$/g, ""), port: u.port || (u.protocol === "https:" ? 443 : 80), host: u.host,
    base: u.pathname.replace(/\/+$/, ""), servername: /^[\d.]+$|:/.test(u.hostname) ? undefined : u.hostname };
}

/** read a body until it ends or passes max bytes; the stream is then paused (the rest is piped on later) */
function peekBody(req, max, ms) {
  return new Promise((resolve) => {
    const chunks = [];
    let n = 0, settled = false;
    const finish = (r) => { if (settled) return; settled = true; clearTimeout(t); req.off("data", onData); req.off("end", onEnd); req.off("error", onErr); resolve(r); };
    const onData = (c) => { chunks.push(c); n += c.length; if (n > max) { req.pause(); finish({ chunks, ended: false }); } };
    const onEnd = () => finish({ chunks, ended: true });
    const onErr = () => finish({ chunks, ended: false, error: true });
    const t = setTimeout(() => finish({ chunks, ended: false, error: true, timeout: true }), ms);
    req.on("data", onData); req.on("end", onEnd); req.on("error", onErr);
  });
}

const statusLine = (code, msg) => `HTTP/1.1 ${code} ${String(msg || "").replace(/[\r\n]/g, "")}\r\n`;
function headerLines(raw, dropHop) {
  let s = "";
  for (let i = 0; i + 1 < raw.length; i += 2) {
    if (dropHop && /^(?:connection|keep-alive|transfer-encoding|upgrade)$/i.test(raw[i])) continue;
    s += `${raw[i]}: ${String(raw[i + 1]).replace(/[\r\n]/g, "")}\r\n`;
  }
  return dropHop ? s + "connection: close\r\n" : s;
}
function rawAnswer(socket, r) {
  if (!socket.writable) { socket.destroy(); return; }
  const body = String(r.text || "");
  let h = `content-type: text/plain\r\ncontent-length: ${Buffer.byteLength(body)}\r\nconnection: close\r\n`;
  for (const [k, v] of Object.entries(r.headers || {})) h += `${k}: ${v}\r\n`;
  socket.end(statusLine(r.status, http.STATUS_CODES[r.status]) + h + "\r\n" + body);
}
