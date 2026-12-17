// XDefend on Google Cloud.
//   Cloud Run / GKE / any container: run the front-door proxy container (front/proxy) in front of your app, for any
//   language: see front/README.md and front/gcp/cloudrun-sidecar.example.yaml (the proxy as the ingress container, your app as
//   a sidecar on localhost).
//   Cloud Functions / Cloud Run functions in Node.js: wrap the function with withXDefend(fn). The functions framework
//   hands an Express-style (req, res); req.body is already parsed, and the rules read it.
import { createLiveGuard } from "@xtarwall/xdefend";
import { parseMode, parseList, fromForwardedFor, logDecision, jsonLog } from "../shared.js";

/**
 * @param {(req: any, res: any) => any} fn  your HTTP function
 * @param {{ guard?: any, mode?: "observe"|"block", guardOptions?: object, trustProxy?: number, ipOf?: (req: any) => string | undefined,
 *   log?: false | ((rec: object) => void) }} [opts]  trustProxy = how many proxies append to X-Forwarded-For in front of the
 *   function (read from the right); default: req.ip, else the socket address
 */
export function withXDefend(fn, opts = {}) {
  if (typeof fn !== "function") throw new Error("withXDefend: fn must be a function");
  const guard = opts.guard || createLiveGuard({
    mode: parseMode(opts.mode ?? process.env.XDEFEND_MODE, (m) => console.warn(m)),
    disable: parseList(process.env.XDEFEND_DISABLE),
    ...(opts.guardOptions || {}),
  });
  const log = opts.log === false ? null : typeof opts.log === "function" ? opts.log : jsonLog;
  const hops = Number(opts.trustProxy ?? process.env.XDEFEND_TRUST_PROXY) || 0;
  const ipOf = typeof opts.ipOf === "function" ? opts.ipOf
    : hops > 0 ? (req) => fromForwardedFor(req.headers?.["x-forwarded-for"], hops) || req.socket?.remoteAddress
    : (req) => req.ip || req.socket?.remoteAddress;
  return async (req, res) => {
    let d = null;
    try {
      let ip; try { ip = ipOf(req) || undefined; } catch { ip = undefined; }
      const info = { method: req.method, url: req.originalUrl || req.url, headers: req.headers, ip, body: req.body };
      d = await guard.decide(info);
      logDecision(log, d, info);
    } catch { d = null; }   // fail open
    if (!d || !d.respond) return fn(req, res);
    res.statusCode = d.respond.status;
    res.setHeader("content-type", "text/plain");
    for (const [k, v] of Object.entries(d.respond.headers || {})) res.setHeader(k, v);
    res.end(d.respond.text);
  };
}
