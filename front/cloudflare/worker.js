// XDefend front door on Cloudflare Workers: guard every request, then forward the ones the guard lets through to
// any origin (any language, any host). THIS FILE FORWARDS TRAFFIC (fetch to your origin); the guard it uses has no
// network code.
//
//   wrangler.toml:  main = "worker.js"   [vars] XDEFEND_ORIGIN = "https://origin.example.com"   XDEFEND_MODE = "observe"
//
// With no XDEFEND_ORIGIN, the request is passed on unchanged with fetch(request): on a Worker route in front of your
// own zone, that goes to the zone's origin. The target is always XDEFEND_ORIGIN + the request's path and query, built
// as a string: no request can pick another host.
import { createLiveGuard } from "@xtarwall/xdefend";
import { parseMode, parseList, stripHopByHop, inspectableBody, logDecision, jsonLog } from "../shared.js";

/** the first max bytes of a body as text (the rest is never read: the clone is cancelled) */
async function readPrefix(request, max) {
  const reader = request.body.getReader();
  const parts = [];
  let n = 0;
  while (n <= max) {
    const { done, value } = await reader.read();
    if (done) break;
    parts.push(value); n += value.length;
  }
  reader.cancel().catch(() => {});
  const all = new Uint8Array(Math.min(n, max));
  let o = 0;
  for (const p of parts) { const take = Math.min(p.length, all.length - o); if (take <= 0) break; all.set(p.subarray(0, take), o); o += take; }
  return new TextDecoder().decode(all);
}

/**
 * @param {{ origin?: string, fetch?: typeof fetch, guard?: any, guardOptions?: object, log?: false | ((rec: object) => void) }} [opts]
 */
export function createOriginWorker(opts = {}) {
  let wrapped = null;
  const f = opts.fetch || ((...a) => fetch(...a));
  const log = opts.log === false ? null : typeof opts.log === "function" ? opts.log : jsonLog;
  function build(env) {
    const originRaw = opts.origin ?? env?.XDEFEND_ORIGIN;
    const origin = originRaw ? parseOrigin(originRaw) : null;
    const guard = opts.guard || createLiveGuard({
      mode: parseMode(env?.XDEFEND_MODE, (m) => console.warn(m)),
      disable: parseList(env?.XDEFEND_DISABLE),
      ...(opts.guardOptions || {}),
    });
    const inspect = env?.XDEFEND_INSPECT_BODY === "1" || env?.XDEFEND_INSPECT_BODY === "true";
    const maxBody = Math.max(1, Math.min(Number(opts.guardOptions?.maxBody) || 16_384, 65_536));
    const forward = (request) => {
      if (!origin) return f(request);
      const u = new URL(request.url);
      const target = origin.href + u.pathname + u.search;   // string concatenation: the origin's host, always
      const headers = new Headers();
      const plain = {};
      request.headers.forEach((v, k) => { plain[k] = v; });
      for (const [k, v] of Object.entries(stripHopByHop(plain))) if (k !== "host") headers.set(k, v);
      headers.set("x-forwarded-host", u.host);
      headers.set("x-forwarded-proto", u.protocol.replace(":", ""));
      const ip = request.headers.get("cf-connecting-ip");
      if (ip) headers.set("x-forwarded-for", ip);
      const hasBody = request.method !== "GET" && request.method !== "HEAD";
      return f(new Request(target, { method: request.method, headers, body: hasBody ? request.body : undefined, redirect: "manual", ...(hasBody ? { duplex: "half" } : {}) }));
    };
    // the same steps as guard.worker(), with one log line per match
    return async (request, _env, ctx) => {
      let d = null;
      try {
        const info = { method: request.method, url: request.url, headers: request.headers, ip: request.headers.get("cf-connecting-ip") || undefined, asn: request.cf?.asn, country: request.cf?.country };
        if (inspect && inspectableBody(request.headers.get("content-type"), request.headers.get("content-encoding")) && request.body) {
          try { info.body = await readPrefix(request.clone(), maxBody); } catch { /* fail open */ }
        }
        d = await guard.decide(info, { inspectBody: info.body !== undefined, maxBody });
        logDecision(log, d, info);
        if (d.tasks.length && ctx && typeof ctx.waitUntil === "function") ctx.waitUntil(Promise.all(d.tasks));
      } catch { d = null; }
      if (!d || !d.respond) return forward(request);
      return new Response(d.respond.text, { status: d.respond.status, headers: { "content-type": "text/plain", ...(d.respond.headers || {}) } });
    };
  }
  return {
    fetch(request, env, ctx) {
      wrapped ??= build(env);
      return wrapped(request, env, ctx);
    },
  };
}

/** the origin as "scheme://host[:port][/base]" with no trailing '/', query, fragment or credentials */
export function parseOrigin(v) {
  let u;
  try { u = new URL(String(v)); } catch { throw new Error(`xdefend: XDEFEND_ORIGIN must be an absolute http(s) URL (got "${v}")`); }
  if (u.protocol !== "http:" && u.protocol !== "https:") throw new Error("xdefend: XDEFEND_ORIGIN must start with http:// or https://");
  if (u.username || u.password || u.search || u.hash) throw new Error("xdefend: XDEFEND_ORIGIN takes no credentials, query or fragment");
  return { href: `${u.protocol}//${u.host}${u.pathname.replace(/\/+$/, "")}` };
}

export default createOriginWorker();
