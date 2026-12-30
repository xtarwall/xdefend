// What approvals.js keeps an eye on after it has let a request through: the app can still change its address or its method (a
// rewrite, an alias, method-override) before the route is reached. Every such change is checked again. No network, no state
// outside the request.
//
//   watchRequest(req, dangerous, stop)   dangerous({ url, baseUrl, method }) says whether the new address needs an approval.
//                                        stop() then answers the request; when it returns true the change does not happen, so
//                                        the router never sees the dangerous address.
//
// A router that enters a mount path also changes req.url: it takes the mount path off and puts it into req.baseUrl in the same
// step. That is the same address, not a rewrite. Until req.baseUrl says so, a prefix taken off is undecided; the first time
// the router reads the address for its next match (parseurl, which Express uses, looks at req._parsedUrl) it was a rewrite.
import { Url } from "node:url";

const ORIGIN = /^https?:\/\/[^/?#]*/i;
const watched = new WeakMap();

/** the path taken off the front of `was` to get `is`, or null when `is` is not the rest of it. */
function takenOff(was, is) {
  const o = ORIGIN.exec(was)?.[0] ?? "";
  if (o !== (ORIGIN.exec(is)?.[0] ?? "")) return null;
  const a = was.slice(o.length), b = is.slice(o.length);
  const tail = a.endsWith(b) ? b : b.startsWith("/") && a.endsWith(b.slice(1)) ? b.slice(1) : null;
  return tail !== null && a.length > tail.length && a.startsWith("/") ? a.slice(0, a.length - tail.length) : null;
}
/** the old address in the shape a router keeps it, filed under the new one, so it matches what the old one matched. */
function parsedAs(old, asked) {
  const rest = old.replace(ORIGIN, "") || "/", q = rest.indexOf("?"), pathname = q < 0 ? rest : rest.slice(0, q), search = q < 0 ? null : rest.slice(q);
  return Object.assign(typeof Url === "function" ? new Url() : {}, { path: rest, href: rest, pathname, search, query: search === null ? null : search.slice(1), _raw: asked, raw: asked });
}

export function watchRequest(req, dangerous, stop) {
  const had = watched.get(req);
  if (had) { had.push([dangerous, stop]); return; }
  const watchers = [[dangerous, stop]], now = { url: req.url, method: req.method, baseUrl: req.baseUrl, _parsedUrl: req._parsedUrl };
  let open = null;   // a prefix was taken off and it is not known yet whether a router did it
  const hitBy = (url, method) => watchers.filter(([d]) => d({ url, baseUrl: now.baseUrl, method }));
  const refused = (hits) => hits.map(([, s]) => s()).includes(true);   // each one is told
  /** it was a rewrite. true = refused, and the old address is back. */
  const decide = () => { const o = open; open = null; if (!o.hits.length || !refused(o.hits)) return false; now.url = o.was; return true; };
  const own = (name, get, set) => Object.defineProperty(req, name, { configurable: true, enumerable: true, get, set });
  own("method", () => now.method, (v) => { if (v !== now.method) { const hits = hitBy(now.url, v); if (hits.length && refused(hits)) return; } now.method = v; });
  // a router entering a mount path reads the address once before it sets baseUrl; a second read means it was not that
  own("url", () => { if (open && ++open.reads > 1) decide(); return now.url; }, (v) => {
    const was = open ? open.was : now.url;
    open = null;
    if (typeof v !== "string" || typeof was !== "string") { now.url = v; return; }
    const off = typeof now.baseUrl === "string" ? takenOff(was, v) : null, partial = v === "" || v[0] === "?";   // "" and "?a=1" get their "/" next
    const hits = partial ? [] : hitBy(v, now.method);
    if (off !== null && (hits.length || partial)) open = { was, hits, to: now.baseUrl + off.replace(/\/$/, ""), reads: partial ? -Infinity : 0 };
    else if (hits.length && refused(hits)) return;
    now.url = v;
  });
  own("baseUrl", () => now.baseUrl, (v) => { if (open && v === open.to) open = null; now.baseUrl = v; });
  own("_parsedUrl", () => { const asked = now.url; return open?.hits.length && decide() ? parsedAs(now.url, asked) : now._parsedUrl; }, (v) => { now._parsedUrl = v; });
  watched.set(req, watchers);
}

/** after a refusal the rest of the app still runs for the old address: whatever it writes goes nowhere. */
export function sealResponse(res) {
  const quiet = () => res;
  for (const m of ["setHeader", "appendHeader", "setHeaders", "removeHeader", "flushHeaders", "end"]) if (typeof res[m] === "function") res[m] = quiet;
  res.write = () => true;
  if (res.headersSent && typeof res.writeHead === "function") res.writeHead = quiet;
}
