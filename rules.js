// Xtarwall live-defense rules (DEF-1): the request-side signatures the guard (guard.js) checks IN THE CUSTOMER'S OWN
// APP. Plain JavaScript, no dependencies; copy it next to guard.js. Guide: README.md.
//
// Zero-false-positive discipline: every rule keys on something an ordinary user of a web app never sends, and every
// rule ships a must-fire AND a must-not-fire fixture (test/defend-rules.test.js), plus a corpus of ordinary
// requests that no rule may match. A rule you do not want: leave it out with `disable: ["<id>"]`.
//
// Each rule reads a request context built once per request (requestContext below):
//   path    the path, percent-decoded once, leniently (DEF-1b: every valid %XX run is decoded, a malformed one stays
//           literal, so one bad sequence never hides the rest of the URL from the rules)
//   query   the query string, each &-separated key and value decoded on its own ('+' as space, leniently), rejoined
//   malformed  true when the raw URL carries an encoding no browser or encoder produces (overlong UTF-8, %u00XX)
//   header  (name) => the header's value or ""
//   body    the parsed body as JSON text, at most maxBody characters, or "" (only when body inspection is on)
//   bodyObj the parsed body object itself, when the app parsed one (DEF-1d: walked whole by the SSRF rule, never cut)

/** @typedef {{ method: string, path: string, query: string, params: [string, string | null][], malformed: boolean, header: (n: string) => string, body: string, bodyObj?: unknown }} RequestContext */
/** @typedef {{ id: string, family: string, title: string, test: (c: RequestContext) => boolean }} Rule */

/** @type {Rule[]} */
export const RULES = [
  {
    // data-exposure: secret and repository files (an app never serves these; scanners ask for them first)
    id: "probe.secret-file", family: "data-exposure",
    title: "a request for a secret or repository file (.env, .git, .aws, .ssh, .htpasswd, .npmrc, .pgpass)",
    test: (c) => /(^|\/)\.(env|git|aws|ssh|htpasswd|npmrc|pgpass)(\/|\.|$)/i.test(c.path),
  },
  // ---- injection (money and data): checked in the path and query only, never in bodies (a code-sharing or support
  //      app legitimately carries code in bodies; a URL never needs these shapes)
  {
    id: "sqli.tautology", family: "injection",
    title: "a quoted always-true comparison (' OR 1=1) in the URL",
    test: (c) => /'\s*(?:or|and)\s+(['"]?)(\w{1,12})\1\s*=\s*(['"]?)\2(?!\w)/i.test(pq(c)),
  },
  {
    id: "sqli.union-select", family: "injection",
    title: "UNION SELECT followed by a column list in the URL",
    test: (c) => /\bunion\s+(?:all\s+)?select\s+(?:null\b|\d+\s*(?:,|--|#|$)|@@|\*|[\w.]+\s*,)/i.test(pq(c)),
  },
  {
    id: "sqli.stacked-query", family: "injection",
    title: "a stacked statement that drops or alters a table in the URL",
    test: (c) => /;\s*(?:drop|truncate|alter)\s+table\b/i.test(pq(c)),
  },
  {
    id: "sqli.time-delay", family: "injection",
    title: "a database delay function in the URL (sleep, pg_sleep, waitfor delay)",
    test: (c) => /\b(?:pg_)?sleep\s*\(\s*\d+(?:\.\d+)?\s*\)|\bwaitfor\s+delay\s+'/i.test(pq(c)),
  },
  {
    id: "traversal.parent-dir", family: "injection",
    title: "path traversal: two or more ../ in a row, or a system file name, in the URL",
    // DEF-1b: on a normalized view (decoded once more for double encoding, backslash as slash, repeated slashes and ./
    // segments dropped) of the path and of each query value on its own
    test: (c) => [c.path, ...c.params.map((p) => p[1] ?? p[0])].some((v) => TRAVERSAL.test(travelView(v))),
  },
  {
    id: "ssrf.metadata-host", family: "injection",
    title: "a cloud metadata address in the URL or body (the usual first step of server-side request forgery)",
    // DEF-1b: the literal forms, plus every URL-like substring parsed by the WHATWG URL parser (it normalizes decimal,
    // hex and octal IPv4, IPv6 forms, user-info tricks and a trailing dot) and its host compared to the metadata hosts.
    // DEF-1c: read per unit (the path, each decoded query key and value, each string of the parsed body), every URL
    // start on its own, the authority to its real end, and %-encoded or non-ASCII hosts parsed too (see ssrfHit)
    test: (c) => METADATA_LITERAL.test(pq(c) + " " + c.body) || ssrfHit(c),
  },
  {
    id: "xss.script-tag", family: "injection",
    title: "a script tag, an inline event handler or a javascript: URL in the query",
    // DEF-1c: the event handler is found by a one-pass tag tokenizer (no backtracking, no length cap), which allows '<'
    // inside a tag and knows quoted values, so <img src="<" onerror=...> and <svg/onload=...> are seen.
    // DEF-1d: the tokenizer follows the HTML spec's attribute-name states ('=' where a name starts is part of the name),
    // a quote-agnostic backstop is OR-ed in, and both read each decoded query key and value on its own.
    // DEF-1e: and each raw '&' part decoded whole (k=v together), so a payload split at its first '=' is seen; a part
    // never runs into the next one, so a '<' in one parameter never pairs with a handler in another
    test: (c) => /<\s*script\b|(?:^|[=&])\s*javascript:/i.test(c.query) || (c.parts ?? []).some(xssUnit) || c.params.some(([k, v]) => xssUnit(k) || (v !== null && xssUnit(v))),
  },
  // ---- authz (money and data)
  {
    id: "authz.jwt-alg-none", family: "authz",
    title: "a bearer token whose header declares alg \"none\" (an unsigned token)",
    test: (c) => {
      // DEF-1b: the whole header segment is read (a padding field cannot push "alg" past a prefix); one longer than
      // JWT_HEADER_MAX (no real token header is; Node caps all headers at 16 KB) is itself a match, never a pass.
      // DEF-1c: the header is never cut before it is read: the length is measured right after "bearer", before any
      // '.' is looked for, and base64 padding or the standard alphabet (which JWT libraries decode too) is read as well
      const a = c.header("authorization");
      const p = /^bearer\s+/i.exec(a);
      if (!p) return false;
      JWT_SEGMENT.lastIndex = p[0].length;
      const seg = JWT_SEGMENT.exec(a)?.[0] ?? "";
      // (Codex DEF-1c: measured from right after the word, so padding whitespace counts toward the cap as well)
      if (p[0].length - 6 + seg.length > JWT_HEADER_MAX) return true;
      const m = [seg, seg.replace(/=+/g, "")];
      if (m[1].length < 2 || a.charCodeAt(p[0].length + seg.length) !== 46 /* . */) return false;
      let text;
      try { text = atob(m[1].replace(/-/g, "+").replace(/_/g, "/") + "===".slice((m[1].length + 3) % 4)); } catch { return false; }
      if (/"alg"\s*:\s*"none"/i.test(text)) return true;
      try { const h = JSON.parse(text); return !!h && typeof h.alg === "string" && h.alg.toLowerCase() === "none"; } catch { return false; }
    },
  },
  {
    // DEF-1b: overlong UTF-8 (%C0%AE is '.') and %u00XX (IIS-style ASCII) are produced by no browser or encoder; they are
    // used to slip ../ or quotes past filters. A plain stray % ("?q=100%", "50%off") is ordinary and never fires.
    id: "encoding.overlong", family: "injection",
    title: "an overlong UTF-8 or %u00XX percent-encoding in the URL (no browser produces one)",
    test: (c) => c.malformed,
  },
  // ---- business logic (money): parsed bodies and the query
  {
    id: "money.negative-amount", family: "business-logic",
    title: "a negative amount, price, quantity or total (disable it if your API takes signed adjustments)",
    test: (c) => /"(?:amount|price|unit_?price|unitPrice|quantity|qty|total|subtotal)"\s*:\s*"?-\s*\d/i.test(c.body)
      || /(?:^|&)(?:amount|price|quantity|qty|total)=-\s*\d/i.test(c.query),
  },
  // ---- common probes
  {
    id: "probe.scanner-ua", family: "data-exposure",
    title: "the user agent of a well-known automated vulnerability scanner",
    test: (c) => /\b(?:sqlmap|nikto|nuclei|masscan|zgrab|wpscan|gobuster|dirbuster|ffuf)\b|nmap scripting engine/i.test(c.header("user-agent")),
  },
];
const pq = (c) => `${c.path} ${c.query}`;
export const RULE_IDS = RULES.map((r) => r.id);
/** the rules an org may switch off from its console (the signed pull carries the list; the guard honours only these). */
export const CONSOLE_TOGGLES = Object.freeze(["money.negative-amount"]);

const JWT_HEADER_MAX = 12_288;
const URL_PARSE_MAX = 256;
const TRAVERSAL = /\.\.\/\.\.(?:\/|$)|\/etc\/(?:passwd|shadow)\b|\/windows\/win\.ini\b/i;
const OVERLONG = /%c[01]%[89ab][0-9a-f]|%e0%[89][0-9a-f]%[89ab][0-9a-f]|%f0%8[0-9a-f]%[89ab][0-9a-f]|%u00[0-7][0-9a-f]/i;
const METADATA_LITERAL = /169\.254\.169\.254|\bmetadata\.google\.internal\b|\[?fd00:ec2::254\]?|\b0xa9fea9fe\b|\b0251\.0376\.0251\.0376\b/i;
const METADATA_HOSTS = new Set(["169.254.169.254", "metadata.google.internal", "metadata", "[fd00:ec2::254]", "[::ffff:a9fe:a9fe]", "[::a9fe:a9fe]"]);
const JWT_SEGMENT = new RegExp(`[A-Za-z0-9_\\-+/=]{0,${JWT_HEADER_MAX + 1}}`, "y");
// a URL start: scheme:// (any scheme, backslashes too), a protocol-relative // after a delimiter, or a special scheme
// with no slashes at all ("http:2852039166" is http://2852039166/ to the WHATWG parser)
const URL_START = /[a-z][a-z0-9+.-]{0,15}:[\/\\]{2}|(?:^|[\s=&"'(,])[\/\\]{2}|\b(?:https?|wss?|ftp):[\/\\]?(?![\/\\])/gi;
const AUTHORITY_END = /[\/\\?#]/g;
const SLASHLESS_MAX = 256;
const SLASHLESS_END = /[\/\\?#\s"'<>&,]/g;

/** DEF-1c: the units the SSRF rule reads, each on its own (a URL never runs from one parameter into the next): the
 *  path, each decoded query key and value, and every string (keys too) of the body.
 *  DEF-1d: a body the app parsed into an object is walked whole (bodyObj; no maxBody cut, cycles skipped); a JSON text
 *  is parsed and walked; a text that does not parse (a form string, JSON cut at maxBody) has EVERY JSON escape undone in
 *  one pass (\" \\ \/ \b \f \n \r \t \uXXXX; an escaped quote never splits a string), is split at unescaped '"', and each
 *  piece is read as is, %-decoded, and split at '&'. An escape that cannot be undone becomes MARK (see ssrfHit). */
const MARK = "\uFFFF", QUOTE = "\uFFFE";
const JSON_ESC = /\\(?:u([0-9a-fA-F]{4})|(["\\/bfnrt])|([\s\S]?))/g;
const ESC_CHAR = { '"': QUOTE, "\\": "\\", "/": "/", b: "\b", f: "\f", n: "\n", r: "\r", t: "\t" };
function walkStrings(root, units) {
  const seen = new WeakSet(), stack = [root];  // iterative: a deeply nested body cannot overflow the stack
  while (stack.length) {
    const v = stack.pop();
    if (typeof v === "string") units.push(v);
    else if (v && typeof v === "object" && !seen.has(v)) {
      seen.add(v);
      if (Array.isArray(v)) { for (let i = v.length - 1; i >= 0; i--) stack.push(v[i]); }
      else {
        let ks; try { ks = Object.keys(v); } catch { continue; }
        // (Codex DEF-1d: one throwing getter skips only its own value, never the rest of the body)
        for (const k of ks) { units.push(k); let x; try { x = v[k]; } catch { continue; } stack.push(x); }
      }
    }
  }
}
function ssrfUnits(c) {
  const units = [c.path];
  for (const [k, v] of c.params) { units.push(k); if (v !== null) units.push(v); }
  if (c.bodyObj !== undefined && c.bodyObj !== null && typeof c.bodyObj === "object") {
    const n = units.length;
    try { walkStrings(c.bodyObj, units); return units; } catch { units.length = n; }  // a throwing getter: read the text
  }
  if (!c.body) return units;
  let doc, parsed = false;
  try { doc = JSON.parse(c.body); parsed = true; } catch { /* not JSON, or cut at maxBody */ }
  if (parsed) { walkStrings(doc, units); return units; }
  const t = c.body.replace(JSON_ESC, (_, hex, ch) => {
    if (hex) { const x = String.fromCharCode(parseInt(hex, 16)); return x === '"' ? QUOTE : x; }
    return ch ? ESC_CHAR[ch] : MARK;
  });
  for (const raw of t.split('"')) {
    const piece = raw.indexOf(QUOTE) >= 0 ? raw.replace(/\uFFFE/g, '"') : raw;
    units.push(piece);
    if (piece.indexOf("%") >= 0) units.push(lenientDecode(piece));
    if (piece.indexOf("&") >= 0) for (const part of piece.split("&")) { units.push(part); if (part.indexOf("%") >= 0) units.push(lenientDecode(part)); }
  }
  return units;
}
/** DEF-1d: fail closed: an escape that could not be undone (MARK) after a URL start in the same space-free run. */
const URL_LIKE = new RegExp(URL_START.source, "i");
function markInUrl(u) {
  for (const run of u.split(/\s+/)) { const m = run.lastIndexOf(MARK); if (m > 0 && URL_LIKE.test(run.slice(0, m))) return true; }
  return false;
}
/** DEF-1c: true when any URL in any unit has a metadata host as the WHATWG URL parser normalizes it. Every URL start is
 *  read on its own (a following scheme is never swallowed), its authority up to the parser's own end ('/', '\', '?',
 *  '#'; no length cap that could cut a long user-info short), and its host is the part after the LAST '@', as the parser
 *  takes it. A host is parsed when it could hide a metadata address: a digit, '[', '%' (percent-decoded by the parser),
 *  any non-ASCII character (fullwidth and other forms NFKC-mapped to ASCII) or "metadata". Past URL_PARSE_MAX such
 *  parses in one request the request counts as a match (fail closed). Linear: authorities never overlap, except the
 *  slash-less form, which is read at most SLASHLESS_MAX characters (one longer counts as a match). */
function ssrfHit(c) {
  let parses = 0;
  for (const raw of ssrfUnits(c)) {
    if (METADATA_LITERAL.test(raw)) return true;  // DEF-1d: the literal forms in every unit (a body past maxBody too)
    if (raw.length < 3 || (raw.indexOf(":") < 0 && raw.indexOf("/") < 0 && raw.indexOf("\\") < 0)) continue;
    const u = /[\t\n\r]/.test(raw) ? raw.replace(/[\t\n\r]/g, "") : raw;  // the parser drops these anywhere in a URL
    if (u.indexOf(MARK) >= 0 && markInUrl(u)) return true;
    URL_START.lastIndex = 0;
    let m;
    while ((m = URL_START.exec(u))) {
      const from = m.index + m[0].length;
      let to;
      if (/[\/\\]$/.test(m[0])) {
        AUTHORITY_END.lastIndex = from;
        to = AUTHORITY_END.exec(u)?.index ?? u.length;
      } else {
        SLASHLESS_END.lastIndex = from;
        to = SLASHLESS_END.exec(u)?.index ?? u.length;
        if (to - from > SLASHLESS_MAX) return true;
      }
      const authority = u.slice(from, to);
      const host = authority.slice(authority.lastIndexOf("@") + 1);
      if (!/[0-9[%]|metadata/i.test(host) && !/[^\x00-\x7f]/.test(host)) continue;
      if (++parses > URL_PARSE_MAX) return true;
      let h;
      try { h = new URL("http://" + authority + "/").hostname.toLowerCase(); } catch { continue; }
      if (METADATA_HOSTS.has(h.endsWith(".") ? h.slice(0, -1) : h)) return true;
    }
  }
  return false;
}

// DEF-1c / DEF-1d: the XSS rule's tag tokenizer, one pass, following the HTML spec's tag states: TEXT until '<' + a
// letter opens a tag; in the tag NAME, '=' and quotes are ordinary characters; BEFORE an attribute name, whitespace is
// skipped and anything else (a '=' too, as the spec says) starts a NAME, where the on<event>= check runs; in a NAME, '='
// opens a value and whitespace, '/' or '>' ends it; AFTER a name, '=' opens a value and anything else starts the next
// name; a value is quoted ('>' inside quotes does not close the tag) or unquoted (a quote inside it is just a
// character); after a quoted value or a '/', anything but '>' starts the next name directly. '<' inside a tag is an
// ordinary character. Each character is consumed once (a reconsume moves to a state that consumes it): linear.
const HANDLER = /on[a-z]{3,20}\s*=/iy;
const handlerAt = (s, i) => { HANDLER.lastIndex = i; return HANDLER.test(s); };
const isAlpha = (ch) => (ch >= 65 && ch <= 90) || (ch >= 97 && ch <= 122);
const isSpace = (ch) => ch === 32 || ch === 9 || ch === 10 || ch === 12 || ch === 13;
export function hasEventHandler(s) {
  const TEXT = 0, TAG_NAME = 1, BEFORE_NAME = 2, NAME = 3, AFTER_NAME = 4, BEFORE_VALUE = 5, DQ = 6, SQ = 7, UNQUOTED = 8, AFTER_QUOTED = 9, SELF_CLOSING = 10;
  let st = TEXT;
  for (let i = 0, n = s.length; i < n;) {
    const ch = s.charCodeAt(i);
    switch (st) {
      case TEXT: if (ch === 60 && isAlpha(s.charCodeAt(i + 1))) { st = TAG_NAME; i += 2; continue; } break;
      case TAG_NAME: if (isSpace(ch)) st = BEFORE_NAME; else if (ch === 47) st = SELF_CLOSING; else if (ch === 62) st = TEXT; break;
      case BEFORE_NAME:
        if (isSpace(ch)) break;
        if (ch === 47 || ch === 62) { st = AFTER_NAME; continue; }  // reconsumed
        if (handlerAt(s, i)) return true;
        st = NAME; break;  // a '=' here is the first character of the name
      case NAME:
        if (isSpace(ch) || ch === 47 || ch === 62) { st = AFTER_NAME; continue; }  // reconsumed
        if (ch === 61) st = BEFORE_VALUE;
        break;
      case AFTER_NAME:
        if (isSpace(ch)) break;
        if (ch === 47) st = SELF_CLOSING; else if (ch === 61) st = BEFORE_VALUE; else if (ch === 62) st = TEXT;
        else { if (handlerAt(s, i)) return true; st = NAME; }
        break;
      case BEFORE_VALUE:
        if (isSpace(ch)) break;
        st = ch === 34 ? DQ : ch === 39 ? SQ : ch === 62 ? TEXT : UNQUOTED; break;
      case DQ: if (ch === 34) st = AFTER_QUOTED; break;
      case SQ: if (ch === 39) st = AFTER_QUOTED; break;
      case UNQUOTED: if (isSpace(ch)) st = BEFORE_NAME; else if (ch === 62) st = TEXT; break;
      case AFTER_QUOTED:
        if (isSpace(ch)) st = BEFORE_NAME; else if (ch === 47) st = SELF_CLOSING; else if (ch === 62) st = TEXT;
        else { st = BEFORE_NAME; continue; }  // reconsumed
        break;
      default:  // SELF_CLOSING
        if (ch === 62) st = TEXT; else { st = BEFORE_NAME; continue; }  // reconsumed
    }
    i++;
  }
  return false;
}
/** DEF-1d: the quote-agnostic backstop: from each '<' + letter to the next '>', any on<event>= after whitespace, '/' or
 *  a quote counts, whatever the quoting (so handler text inside a quoted value fails closed). The scan resumes after
 *  that '>', so regions never overlap: linear. */
const BACKSTOP = /[\s\/"']on[a-z]{3,20}\s*=/i;
function handlerBackstop(s) {
  for (let i = s.indexOf("<"); i >= 0;) {
    if (!isAlpha(s.charCodeAt(i + 1))) { i = s.indexOf("<", i + 1); continue; }
    const end = s.indexOf(">", i);
    if (BACKSTOP.test(end < 0 ? s.slice(i) : s.slice(i, end))) return true;
    if (end < 0) return false;
    i = s.indexOf("<", end + 1);
  }
  return false;
}
const xssUnit = (s) => s.indexOf("<") >= 0 && (hasEventHandler(s) || handlerBackstop(s));
/** the traversal rule's view: decoded once more (double encoding), backslash as slash, '', '.' segments dropped. */
function travelView(v) {
  const segs = lenientDecode(v).replace(/\\/g, "/").split("/");
  return segs.filter((x, i) => (x !== "" && x !== ".") || i === 0).join("/");
}

const UTF8 = new TextDecoder("utf-8");
/** lenient percent-decoding: every run of valid %XX is decoded (invalid UTF-8 becomes U+FFFD), anything else stays
 *  literal. Never throws, so one malformed sequence never leaves the rest of the text undecoded. */
export function lenientDecode(s) {
  if (s.indexOf("%") < 0) return s;
  return s.replace(/(?:%[0-9A-Fa-f]{2})+/g, (run) => {
    const b = new Uint8Array(run.length / 3);
    for (let i = 0; i < b.length; i++) b[i] = parseInt(run.slice(i * 3 + 1, i * 3 + 3), 16);
    return UTF8.decode(b);
  });
}
function headerOf(headers, name) {
  if (!headers) return "";
  if (typeof headers.get === "function") return headers.get(name) ?? "";
  const v = headers[name] ?? headers[name.toLowerCase()];
  return String((Array.isArray(v) ? v[0] : v) ?? "");
}

/** Build the context the rules read. `info` = { method, url, headers, body? }. Never throws on odd input. */
export function requestContext(info, opts = {}) {
  const maxBody = Math.max(0, Math.min(Number(opts.maxBody) || 16_384, 65_536));
  let raw = String(info.url || "/");
  if (raw.startsWith("http://") || raw.startsWith("https://")) { try { const u = new URL(raw); raw = u.pathname + u.search; } catch { raw = "/"; } }
  const hashAt = raw.indexOf("#");
  if (hashAt >= 0) raw = raw.slice(0, hashAt);
  const q = raw.indexOf("?");
  const rawPath = (q >= 0 ? raw.slice(0, q) : raw).slice(0, 4096);
  const rawQuery = (q >= 0 ? raw.slice(q + 1) : "").slice(0, 8192);
  let body = "", bodyObj;
  if (opts.inspectBody && info.body !== undefined && info.body !== null) {
    if (typeof info.body === "string") body = info.body.slice(0, maxBody);
    else if (typeof info.body === "object" && !(info.body instanceof Uint8Array)) { bodyObj = info.body; try { body = JSON.stringify(info.body).slice(0, maxBody); } catch { body = ""; } }
  }
  const dec = (x) => lenientDecode(x.replace(/\+/g, " "));
  /** @type {[string, string | null][]} */
  const rawParts = rawQuery === "" ? [] : rawQuery.split("&");
  const params = rawParts.map((p) => { const i = p.indexOf("="); return i < 0 ? [dec(p), null] : [dec(p.slice(0, i)), dec(p.slice(i + 1))]; });
  return {
    method: String(info.method || "GET").toUpperCase(),
    path: lenientDecode(rawPath) || "/",
    query: params.map(([k, v]) => (v === null ? k : `${k}=${v}`)).join("&"),
    params,
    /** DEF-1e: each raw '&' part decoded whole (key, '=' and value together); only parts that hold a '=' (the rest are their key) */
    parts: rawParts.filter((p) => p.indexOf("=") >= 0).map(dec),
    malformed: OVERLONG.test(rawPath) || OVERLONG.test(rawQuery),
    header: (n) => headerOf(info.headers, n),
    body,
    bodyObj,
  };
}

/** the first enabled rule the request matches, or null. */
export function matchRules(ctx, rules = RULES) {
  for (const r of rules) if (r.test(ctx)) return r;
  return null;
}
