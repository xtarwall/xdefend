// DEF-1: the fixtures for the live-defense rules (rules.js). Each must-fire fixture is the shortest
// textbook indicator its rule keys on; each must-not-fire fixture is the closest ordinary request.
const b64u = (s        ) => Buffer.from(s).toString("base64url");
const E = encodeURIComponent;
/** a JSON text cut at the guard's maxBody (16 KB): it no longer parses, so the text fallback reads it */
const cut = (head        ) => `${head},"pad":"${"x".repeat(20_000)}"}`;
                                                                                                       

export const FIXTURES                                               = {
  "probe.secret-file": {
    fire: [{ url: "/.env" }, { url: "/.git/config" }, { url: "/app/.env.local" }, { url: "/.aws/credentials" }, { url: "/%2Eenv" }],
    safe: [{ url: "/blog/using-.env-files" }, { url: "/.well-known/security.txt" }, { url: "/docs/github-setup" }, { url: "/environment" }],
  },
  "sqli.tautology": {
    fire: [{ url: "/item?id=1%27%20OR%20%271%27%3D%271" }, { url: "/login?user=a%27+or+1%3D1" },
      // DEF-1b #3: one malformed %-sequence elsewhere in the query no longer leaves the rest undecoded
      { url: "/item?x=%E0%A4%A&id=1%27%20OR%20%271%27%3D%271" }, { url: "/item?a=100%&id=1%27+or+1%3D1" }],
    safe: [{ url: "/search?q=O%27Brien+or+Smith" }, { url: "/notes?title=1%3D1+is+true" }],
  },
  "sqli.union-select": {
    fire: [{ url: "/item?id=1+UNION+SELECT+null%2Cnull" }, { url: "/item?id=1%20union%20all%20select%201%2C2" }],
    safe: [{ url: "/search?q=credit+union+selection+guide" }, { url: "/search?q=union+select+committee" }],
  },
  "sqli.stacked-query": {
    fire: [{ url: "/item?id=1%3B+DROP+TABLE+users" }],
    safe: [{ url: "/search?q=drop+table+tennis+bats" }, { url: "/a?x=1;y=2" }],
  },
  "sqli.time-delay": {
    fire: [{ url: "/item?id=1+AND+SLEEP(5)" }, { url: "/item?id=1%3BSELECT+pg_sleep(5)" }],
    safe: [{ url: "/search?q=sleep+tracker" }, { url: "/api/snippets", method: "POST", body: { code: "time.sleep(1)" } }],
  },
  "traversal.parent-dir": {
    fire: [{ url: "/download?file=..%2F..%2Fapp.conf" }, { url: "/view?page=%2Fetc%2Fpasswd" },
      // DEF-1b #6: normalized first (repeated slashes, ./ segments, backslashes, double encoding, a bad % elsewhere)
      { url: "/download?file=..%2F%2F..%2F%2Fapp.conf" }, { url: "/download?file=..%5C..%5Capp.conf" },
      { url: "/download?file=.%2F..%2F.%2F..%2Fapp.conf" }, { url: "/download?file=%252e%252e%252f%252e%252e%252fapp.conf" },
      { url: "/view?page=%2F%2Fetc%2F%2Fpasswd" }, { url: "/download?x=%&file=..%2F..%2Fapp.conf" }, { url: "/static/..//..//app.conf" }],
    safe: [{ url: "/docs/../docs/intro" }, { url: "/download?file=report..2026.pdf" }, { url: "/docs/./intro" },
      { url: "/redirect?to=https%3A%2F%2Fexample.com%2F.%2Fhelp%2F" }, { url: "/files?path=a%2F..%2Fb" }],
  },
  "ssrf.metadata-host": {
    fire: [{ url: "/fetch?url=http%3A%2F%2F169.254.169.254%2Flatest%2F" }, { url: "/api/webhooks", method: "POST", body: { url: "http://metadata.google.internal/" } },
      // DEF-1b #7: every URL-like substring through the WHATWG parser (decimal / hex / octal IPv4, IPv6 forms, user-info, trailing dot)
      { url: "/fetch?url=http%3A%2F%2F2852039166%2Flatest" }, { url: "/fetch?url=http%3A%2F%2F0xa9.0xfe.0xa9.0xfe%2F" },
      { url: "/fetch?url=http%3A%2F%2F0251.0376.0251.0376%2F" }, { url: "/fetch?url=http%3A%2F%2F%5Bfd00%3Aec2%3A0%3A0%3A0%3A0%3A0%3A254%5D%2F" },
      { url: "/fetch?url=http%3A%2F%2F%5B%3A%3Affff%3A169.254.169.254%5D%2F" }, { url: "/fetch?url=http%3A%2F%2Fexample.com%40169.254.169.254%2F" },
      { url: "/fetch?url=gopher%3A%2F%2F2852039166%2F" }, { url: "/fetch?url=%2F%2F2852039166%2F" }, { url: "/fetch?u=0xa9fea9fe" },
      { url: "/api/import", method: "POST", body: { links: [...Array.from({ length: 40 }, (_, i) => `https://cdn${i}.example.com/a`), "http://2852039166/latest"] } },
      { url: "/api/webhooks", method: "POST", body: { url: "http://metadata.google.internal./computeMetadata/v1/" } },
      // DEF-1c #1: hosts the parser normalizes from fullwidth (NFKC) or %-encoded forms are parsed, not pre-filtered out
      { url: "/api/webhooks", method: "POST", body: { url: "http://\uFF11\uFF16\uFF19\uFF0E\uFF12\uFF15\uFF14\uFF0E\uFF11\uFF16\uFF19\uFF0E\uFF12\uFF15\uFF14/latest" } },
      { url: `/fetch?url=${E("http://\uFF4D\uFF45\uFF54\uFF41\uFF44\uFF41\uFF54\uFF41.google.internal/")}` }, { url: `/fetch?url=${E("http://metad%61ta.google.internal/")}` },
      // DEF-1c #2: each parameter and body string on its own, every URL start on its own, the authority to its real end
      { url: `/fetch?a=${E("http://example.com/x")}&u=${E("//2852039166/")}` }, { url: "/fetch?a=http://example.com/x&u=//2852039166/" },
      { url: "/api/notes", method: "POST", body: { note: "http://example.com/xhttp://2852039166/" } }, { url: `/fetch?url=${E(`http://${"a".repeat(600)}@2852039166/`)}` },
      { url: `/fetch?url=${E("http:2852039166/latest")}` }, { url: `/fetch?url=${E("http://2852\t039166/")}` },
      { url: "/api/hooks", method: "POST", body: "a=1&u=http%3A%2F%2F2852039166%2F" },
      // DEF-1d #3: a parsed body object is walked whole (no maxBody cut); a cut JSON text has every escape undone
      { url: "/api/import", method: "POST", body: { pad: "x".repeat(20_000), url: "http://2852039166/" } },
      { url: "/api/import", method: "POST", body: cut(String.raw`{"u":"http:/\t/2852039166/"`) },
      { url: "/api/import", method: "POST", body: cut(String.raw`{"u":"http:\\\\2852039166/"`) },
      { url: "/api/import", method: "POST", body: cut(String.raw`{"u":"http://\"@2852039166/"`) },
      // DEF-1d #3: an escape that cannot be undone, inside a URL, fails closed
      { url: "/api/import", method: "POST", body: cut(String.raw`{"u":"http://2852\x039166/"`) }],
    safe: [{ url: "/fetch?url=https%3A%2F%2Fexample.com%2Ffeed" }, { url: "/api/webhooks", method: "POST", body: { url: "https://hooks.example.com/x" } },
      { url: "/api/orders?order=2852039166" }, { url: "/api/import", method: "POST", body: { links: Array.from({ length: 300 }, (_, i) => `https://cdn.example.com/img/${i}.png`) } },
      { url: "/api/webhooks", method: "POST", body: { url: "https://169.254.example.com/x", ref: 2852039166 } },
      { url: "/api/links", method: "POST", body: { a: "https://\uFF45\uFF58\uFF41\uFF4D\uFF50\uFF4C\uFF45.com/", b: "https://m\u00FCnchen.de/x", c: "http://192.0.2.10/" } },
      { url: `/r?a=${E("https://example.com/x")}&b=${E("https://example.org/y?z=1")}` },
      // DEF-1d #3: a cut JSON text with ordinary escapes (newlines, a Windows path) and an ordinary URL; a plain-text body
      // with a Windows path (not a JSON escape) next to an ordinary URL
      { url: "/api/notes", method: "POST", body: cut(String.raw`{"note":"line one\nline two, see https://example.com/help and C:\\Users\\ana\\file.txt"`) },
      { url: "/api/notes", method: "POST", body: "see https://example.com/a then open C:\\Users\\x\\file.txt" }],
  },
  "xss.script-tag": {
    fire: [{ url: "/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E" }, { url: "/go?next=javascript:alert(1)" }, { url: "/search?q=%3Cimg+src%3Dx+onerror%3Dalert(1)%3E" },
      { url: `/search?q=%3Cimg+src%3D%22${"x".repeat(300)}%22+onerror%3Dalert(1)%3E` },
      // DEF-1c #3: '<' inside a tag, '/' as a separator, '>' inside a quoted value, a quote inside an unquoted value
      { url: `/search?q=${E('<img src="<" onerror=alert(1)>')}` }, { url: `/search?q=${E("<svg/onload=alert(1)>")}` },
      { url: `/search?q=${E('<img alt=">" onerror=alert(1)>')}` }, { url: `/search?q=${E('<img src=a="b onerror=alert(1)">')}` },
      { url: `/search?q=${E(`<img src="${"<".repeat(2000)}" onerror=alert(1)>`)}` },
      // DEF-1d #1: a '=' where an attribute NAME starts begins a name (HTML spec), and '=' or a quote inside a tag name is
      // part of the name: neither opens a quoted value that would hide the handler after it
      { url: `/search?q=${E('<img src=x =" onerror=alert(1)>')}` }, { url: `/search?q=${E("<a =' onmouseover=alert(1)>")}` },
      { url: `/search?q=${E('<a=" onfocus=alert(1) autofocus tabindex=1>')}` }, { url: `/search?q=${E('<img/=" onerror=alert(1)>')}` },
      // DEF-1d #1: the quote-agnostic backstop fails closed on handler text inside a quoted value (no user sends this)
      { url: `/search?q=${E('<img src="x onerror=y">')}` },
      // DEF-1d #2: each query key and value is read on its own: an open quote in one parameter never hides the next
      { url: `/search?a=${E('<x y="')}&b=${E("<img src=x onerror=alert(1)>")}` },
      // DEF-1e: each raw '&' part is read whole too (k=v together), so a payload split at its first '=' is still seen
      { url: `/search?${E("<img/onerror")}=${E("alert(1)>")}` }, { url: `/search?q=1&${E("<svg onload")}=${E("alert(1)>")}` }],
    safe: [{ url: "/search?q=javascript+tutorial" }, { url: "/search?q=%3Cb%3Ebold%3C%2Fb%3E" },
      { url: `/search?q=${E("a<b and c>d onboard=1")}` }, { url: `/search?q=${E("I <3 one=1")}` },
      // DEF-1d #2: a tag opened in one parameter never runs into the next one
      { url: `/search?q=${E("<b")}&note=${E("x onclick=1")}` }, { url: `/search?q=${E("<b>bold</b> online=1")}` },
      // DEF-1e: reading each raw part whole never joins two parts: a '<' in one key never reaches the next part's text
      { url: `/search?${E("<b")}&note=${E("x onclick=1")}` }, { url: `/search?${E("a<b")}=1&${E("c onboard")}=2` }],
  },
  "authz.jwt-alg-none": {
    fire: [{ url: "/api/me", headers: { authorization: "Bearer eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0." } },
      // DEF-1b #5: a padding field before "alg" (header segment past the old 2048 cap), and an over-long header segment
      { url: "/api/me", headers: { authorization: `Bearer ${b64u(`{"x":"${"A".repeat(3000)}","alg":"none"}`)}.eyJzdWIiOiIxIn0.` } },
      { url: "/api/me", headers: { authorization: `Bearer ${"A".repeat(13_000)}.eyJzdWIiOiIxIn0.` } },
      { url: "/api/me", headers: { authorization: `Bearer ${"A".repeat(25_000)}.eyJzdWIiOiIxIn0.` } },
      // DEF-1c #4: the header is never cut before it is read (long whitespace, a long segment with no '.'); padding and
      // the standard base64 alphabet, which JWT libraries decode too
      { url: "/api/me", headers: { authorization: `Bearer${" ".repeat(20_000)}eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.` } },
      { url: "/api/me", headers: { authorization: `Bearer ${"A".repeat(13_000)}` } },
      { url: "/api/me", headers: { authorization: "Bearer eyJhbGciOiJub25lIn0=.eyJzdWIiOiIxIn0." } },
      { url: "/api/me", headers: { authorization: `Bearer${" ".repeat(13_000)}eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln` } },
      { url: "/api/me", headers: { authorization: `Bearer ${Buffer.from('{"alg":"none","x":">>>?"}').toString("base64")}.eyJzdWIiOiIxIn0.` } }],
    safe: [{ url: "/api/me", headers: { authorization: "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln" } }, { url: "/api/me", headers: { authorization: "Bearer not-a-jwt" } },
      { url: "/api/me", headers: { authorization: `Bearer ${b64u(`{"alg":"RS256","x5c":["${"M".repeat(6000)}"]}`)}.eyJzdWIiOiIxIn0.c2ln` } },
      { url: "/api/me", headers: { authorization: "Bearer abc=" } }, { url: "/api/me", headers: { authorization: "Bearer eyJhbGciOiJIUzI1NiJ9=.eyJzdWIiOiIxIn0.c2ln" } }],
  },
  "encoding.overlong": {
    fire: [{ url: "/download?file=%C0%AE%C0%AE%C0%AFetc" }, { url: "/item?id=1%u0027" }, { url: "/a/%e0%80%ae%e0%80%ae/x" }],
    safe: [{ url: "/search?q=100%" }, { url: "/promo?d=50%off" }, { url: "/search?q=caf%E9" }, { url: "/search?q=%u20AC+price" }, { url: "/search?q=caf%C3%A9" }],
  },
  "money.negative-amount": {
    fire: [{ url: "/api/cart", method: "POST", body: { items: [{ sku: "A-1", quantity: -3 }] } }, { url: "/api/pay?amount=-100" }],
    safe: [{ url: "/api/cart", method: "POST", body: { items: [{ sku: "A-1", quantity: 3 }], note: "-1 day" } }, { url: "/api/pay?amount=100&offset=-1" }],
  },
  "probe.scanner-ua": {
    fire: [{ url: "/", headers: { "user-agent": "sqlmap/1.7.2#stable (https://sqlmap.org)" } }, { url: "/", headers: { "user-agent": "Mozilla/5.00 (Nikto/2.5.0)" } }],
    safe: [{ url: "/", headers: { "user-agent": "Mozilla/5.0 (X11; Linux x86_64) Firefox/120.0" } }, { url: "/", headers: { "user-agent": "nucleus-app/3.1" } }],
  },
};

/** ordinary requests a real user or a well-behaved client sends: no rule may match any of them. */
export const ORDINARY        = [
  { url: "/" }, { url: "/pricing" }, { url: "/login" }, { url: "/signup?plan=guard" },
  { url: "/search?q=O%27Brien+%26+Sons" }, { url: "/search?q=select+a+plan" }, { url: "/search?q=union+station+tickets" },
  { url: "/search?q=drop+off+points" }, { url: "/products/42?ref=email&utm_source=newsletter" },
  { url: "/api/orders/7c9e6679-7425-40de-944b-e07fc1f90ae7" }, { url: "/api/orders?page=2&sort=-created_at" },
  { url: "/files/report-2026-11.pdf" }, { url: "/static/app.3f9a.js" }, { url: "/images/logo.svg" },
  { url: "/docs/../docs/intro" }, { url: "/callback?next=%2Fdashboard" }, { url: "/oauth/callback?code=abc123&state=xyz" },
  { url: "/redirect?to=https%3A%2F%2Fexample.com%2Fhelp" },
  // DEF-1b: ordinary shapes next to the hardened rules (a stray %, legacy encodings, a big number, ./ segments)
  { url: "/search?q=100%" }, { url: "/promo?d=50%off&utm_campaign=bf" }, { url: "/api/orders?order=2852039166" }, { url: "/search?q=caf%E9" },
  { url: "/search?q=%u20AC+price" }, { url: "/docs/./intro" }, { url: "/redirect?to=https%3A%2F%2Fexample.com%2F.%2Fhelp%2F" }, { url: "/api/webhooks/stripe", method: "POST", body: { type: "invoice.paid", amount: 1999 } },
  { url: "/api/cart", method: "POST", body: { items: [{ sku: "A-1", quantity: 2, price: 1500 }], coupon: "WELCOME10" } },
  { url: "/api/profile", method: "PATCH", body: { name: "Ana <ana@example.com>", bio: "I like <b>bold</b> ideas & SQL" } },
  { url: "/api/refunds", method: "POST", body: { orderId: "o_1", reason: "damaged" } },
  { url: "/api/me", headers: { authorization: "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.c2ln" } },
  { url: "/", headers: { "user-agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/605.1.15 Safari/605.1.15" } },
  { url: "/", headers: { "user-agent": "curl/8.4.0" } }, { url: "/health", headers: { "user-agent": "kube-probe/1.29" } },
  { url: "/feed.xml", headers: { "user-agent": "Feedly/1.0" } }, { url: "/sitemap.xml", headers: { "user-agent": "Googlebot/2.1" } },
  // DEF-1c: ordinary shapes next to the reworked SSRF / XSS / JWT reads
  { url: "/api/links", method: "POST", body: { urls: ["https://example.com/a?x=1&y=2", "https://m\u00FCnchen.de/", "https://cdn.example.com/v2/img.png"], note: "see http://example.com for details, 5 May" } },
  { url: "/search?q=a+%3C+b+%26%26+c+%3E+d" }, { url: "/api/me", headers: { authorization: "Bearer 0123456789abcdef0123456789abcdef" } },
  { url: "/notes?title=1%3D1+is+true" }, { url: "/math?expr=2*(3%2B4)" }, { url: "/path/with%20space/and-%C3%A9" },
];
