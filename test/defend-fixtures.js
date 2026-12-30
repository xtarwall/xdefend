// the fixtures for the live-defense rules (rules.js). Each must-fire fixture is the shortest
// textbook indicator its rule keys on; each must-not-fire fixture is the closest ordinary request.
const b64u = (s        ) => Buffer.from(s).toString("base64url");
const E = encodeURIComponent;
/** a JSON text cut at the guard's maxBody (16 KB): it no longer parses, so the text fallback reads it */
const cut = (head        ) => `${head},"pad":"${"x".repeat(20_000)}"}`;
                                                                                                       

export const FIXTURES                                               = {
  "probe.secret-file": {
    fire: [{ url: "/.env" }, { url: "/.git/config" }, { url: "/app/.env.local" }, { url: "/.aws/credentials" }, { url: "/%2Eenv" },
      // structural: any dot-file or dot-directory segment (names a fixed list missed), double encoding, '\\' as a separator
      { url: "/.env.production" }, { url: "/.docker/config.json" }, { url: "/.kube/config" }, { url: "/.DS_Store" }, { url: "/.vscode/sftp.json" },
      { url: "/app/.svn/entries" }, { url: "/.bash_history" }, { url: "/.config/gcloud/credentials.db" }, { url: "/.well-known/../.env" },
      { url: "/%252Eenv" }, { url: "/static%5C.git%5Cconfig" }, { url: "/.htpasswd" }, { url: "/.npmrc" }, { url: "/.pgpass" }, { url: "/.ssh/id_ed25519" },
      // private-key and keystore names (no leading dot)
      { url: "/id_rsa" }, { url: "/backup/terraform.tfstate" }, { url: "/certs/server.p12" }, { url: "/keys/release.jks" },
      { url: "/privkey.pem" }, { url: "/ssl/private.key" }, { url: "/server.key" }],
    safe: [{ url: "/blog/using-.env-files" }, { url: "/.well-known/security.txt" }, { url: "/docs/github-setup" }, { url: "/environment" },
      { url: "/.well-known/openid-configuration" }, { url: "/.well-known/acme-challenge/x7Yq" }, { url: "/.netlify/functions/hello" },
      { url: "/docs/../docs/intro" }, { url: "/docs/./intro" }, { url: "/u/john.doe" }, { url: "/api/v1.2/items" }, { url: "/search?q=.env" },
      { url: "/downloads/deck.key" }, { url: "/ca/root.pem" }, { url: "/files/report.v2.pdf" }, { url: "/blog/rsa-vs-ed25519" }],
  },
  "sqli.tautology": {
    fire: [{ url: "/item?id=1%27%20OR%20%271%27%3D%271" }, { url: "/login?user=a%27+or+1%3D1" },
      // one malformed %-sequence elsewhere in the query no longer leaves the rest undecoded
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
      // normalized first (repeated slashes, ./ segments, backslashes, double encoding, a bad % elsewhere)
      { url: "/download?file=..%2F%2F..%2F%2Fapp.conf" }, { url: "/download?file=..%5C..%5Capp.conf" },
      { url: "/download?file=.%2F..%2F.%2F..%2Fapp.conf" }, { url: "/download?file=%252e%252e%252f%252e%252e%252fapp.conf" },
      { url: "/view?page=%2F%2Fetc%2F%2Fpasswd" }, { url: "/download?x=%&file=..%2F..%2Fapp.conf" }, { url: "/static/..//..//app.conf" }],
    safe: [{ url: "/docs/../docs/intro" }, { url: "/download?file=report..2026.pdf" }, { url: "/docs/./intro" },
      { url: "/redirect?to=https%3A%2F%2Fexample.com%2F.%2Fhelp%2F" }, { url: "/files?path=a%2F..%2Fb" }],
  },
  "ssrf.metadata-host": {
    fire: [{ url: "/fetch?url=http%3A%2F%2F169.254.169.254%2Flatest%2F" }, { url: "/api/webhooks", method: "POST", body: { url: "http://metadata.google.internal/" } },
      // every URL-like substring through the WHATWG parser (decimal / hex / octal IPv4, IPv6 forms, user-info, trailing dot)
      { url: "/fetch?url=http%3A%2F%2F2852039166%2Flatest" }, { url: "/fetch?url=http%3A%2F%2F0xa9.0xfe.0xa9.0xfe%2F" },
      { url: "/fetch?url=http%3A%2F%2F0251.0376.0251.0376%2F" }, { url: "/fetch?url=http%3A%2F%2F%5Bfd00%3Aec2%3A0%3A0%3A0%3A0%3A0%3A254%5D%2F" },
      { url: "/fetch?url=http%3A%2F%2F%5B%3A%3Affff%3A169.254.169.254%5D%2F" }, { url: "/fetch?url=http%3A%2F%2Fexample.com%40169.254.169.254%2F" },
      { url: "/fetch?url=gopher%3A%2F%2F2852039166%2F" }, { url: "/fetch?url=%2F%2F2852039166%2F" }, { url: "/fetch?u=0xa9fea9fe" },
      { url: "/api/import", method: "POST", body: { links: [...Array.from({ length: 40 }, (_, i) => `https://cdn${i}.example.com/a`), "http://2852039166/latest"] } },
      { url: "/api/webhooks", method: "POST", body: { url: "http://metadata.google.internal./computeMetadata/v1/" } },
      // hosts the parser normalizes from fullwidth (NFKC) or %-encoded forms are parsed, not pre-filtered out
      { url: "/api/webhooks", method: "POST", body: { url: "http://\uFF11\uFF16\uFF19\uFF0E\uFF12\uFF15\uFF14\uFF0E\uFF11\uFF16\uFF19\uFF0E\uFF12\uFF15\uFF14/latest" } },
      { url: `/fetch?url=${E("http://\uFF4D\uFF45\uFF54\uFF41\uFF44\uFF41\uFF54\uFF41.google.internal/")}` }, { url: `/fetch?url=${E("http://metad%61ta.google.internal/")}` },
      // each parameter and body string on its own, every URL start on its own, the authority to its real end
      { url: `/fetch?a=${E("http://example.com/x")}&u=${E("//2852039166/")}` }, { url: "/fetch?a=http://example.com/x&u=//2852039166/" },
      { url: "/api/notes", method: "POST", body: { note: "http://example.com/xhttp://2852039166/" } }, { url: `/fetch?url=${E(`http://${"a".repeat(600)}@2852039166/`)}` },
      { url: `/fetch?url=${E("http:2852039166/latest")}` }, { url: `/fetch?url=${E("http://2852\t039166/")}` },
      { url: "/api/hooks", method: "POST", body: "a=1&u=http%3A%2F%2F2852039166%2F" },
      // a parsed body object is walked whole (no maxBody cut); a cut JSON text has every escape undone
      { url: "/api/import", method: "POST", body: { pad: "x".repeat(20_000), url: "http://2852039166/" } },
      { url: "/api/import", method: "POST", body: cut(String.raw`{"u":"http:/\t/2852039166/"`) },
      { url: "/api/import", method: "POST", body: cut(String.raw`{"u":"http:\\\\2852039166/"`) },
      { url: "/api/import", method: "POST", body: cut(String.raw`{"u":"http://\"@2852039166/"`) },
      // an escape that cannot be undone, inside a URL, fails closed
      { url: "/api/import", method: "POST", body: cut(String.raw`{"u":"http://2852\x039166/"`) },
      // IP parsing: the whole link-local range and other metadata endpoints in a URL (ECS credentials, Alibaba Cloud,
      // fd00:ec2::/32, NAT64 and IPv4-compatible IPv6, the instance-data name); bare IP-shaped tokens in any spelling
      { url: `/fetch?url=${E("http://169.254.170.2/v2/credentials")}` }, { url: `/fetch?url=${E("http://100.100.100.200/latest/meta-data")}` },
      { url: `/fetch?url=${E("http://[fd00:ec2::23]/")}` }, { url: `/fetch?url=${E("http://[64:ff9b::169.254.169.254]/")}` },
      { url: `/fetch?url=${E("http://[::a9fe:a9fe]/")}` }, { url: `/fetch?url=${E("http://instance-data/latest/")}` },
      { url: `/fetch?url=${E("http://169.254.1.1:8080/")}` }, { url: "/fetch?host=169.254.43518" }, { url: "/fetch?host=0xa9.0xfe.0xa9.0xfe" },
      { url: "/fetch?host=0251.0376.0251.0376" }, { url: `/fetch?host=${E("::ffff:a9fe:a9fe")}` }, { url: `/fetch?host=${E("64:ff9b::a9fe:a9fe")}` },
      { url: "/fetch?host=169.254.170.2" }, { url: "/api/hooks", method: "POST", body: { host: "169.254.169.254:80" } },
      { url: "/fetch?host=169.254.169.254.nip.io" }, { url: `/fetch?host=${E("[fd00:ec2::254]")}` },
      // the metadata address EMBEDDED in a DNS name (wildcard DNS: nip.io, sslip.io): the restored literal check, and
      // in a URL's host every run of 4 numeric labels split at '.' and '-'
      { url: `/fetch?url=${E("http://x.169.254.169.254.sslip.io/latest/")}` }, { url: "/fetch?host=x.169.254.169.254.sslip.io" },
      { url: "/api/hooks", method: "POST", body: { url: "http://169.254.169.254.nip.io/latest/meta-data/" } },
      { url: `/fetch?url=${E("http://169-254-169-254.example/")}` }, { url: "/fetch?url=http://169-254-169-254.example/latest" },
      { url: `/fetch?url=${E("http://a.169-254-170-2.nip.io/v2/credentials")}` }, { url: "/fetch?host=abc.100.100.100.200.nip.io" },
      { url: `/fetch?url=${E("http://abc.100.100.100.200.nip.io/latest/meta-data")}` }, { url: `/fetch?url=${E("http://169-254-1-2.nip.io/")}` },
      { url: `/fetch?url=${E("http://a.169.254.1.2/")}` }, { url: `/fetch?url=${E("http://ec2.fd00-ec2--254.sslip.io/")}` },
      { url: "/fetch?host=0xa9feaa02" }, { url: "/fetch?host=meta.169.254.170.23.example" },
      { url: `/fetch?url=${E("http://169.254.1.2:bad/")}` }, { url: `/fetch?url=${E("http://a.169-254-1-2.example:bad/")}` }],
    safe: [{ url: "/api/notes", method: "POST", body: { note: "my laptop got 169.254.12.7 from DHCP, please help" } },
      // ordinary hosts with numbers and dashes, and order ids, stay clean (the 4-label split is for URL hosts only)
      { url: `/fetch?url=${E("http://cdn-1-2-3-4.example/")}` }, { url: `/fetch?url=${E("http://10-0-0-1.nip.io/")}` },
      { url: `/fetch?url=${E("http://build-2026-11-29-1.example/")}` }, { url: `/fetch?url=${E("https://shop.example/orders/169-254-169-254")}` },
      { url: "/orders/169254169254" }, { url: "/api/orders?id=ORD-169-254-169" }, { url: `/fetch?url=${E("http://192-0-2-10.sslip.io/")}` },
      { url: "/api/notes", method: "POST", body: { note: "ticket 169.254.170.20 and v100.100.100.2001" } }, { url: `/fetch?url=${E("http://dead-beef-cafe.example/")}` },
      { url: "/docs?v=1.2.3.4" }, { url: `/api/time?t=${E("12:30:45")}` }, { url: `/api/devices?mac=${E("aa:bb:cc:dd:ee:ff")}` },
      { url: `/api/ip?addr=${E("2001:db8::1")}` }, { url: `/fetch?url=${E("http://[2001:db8::1]/")}` }, { url: "/api/v?ver=169.254" },
      { url: `/fetch?url=${E("http://192.0.2.10:8080/")}` }, { url: "/api/hex?id=0xdeadbeef" }, { url: "/fetch?url=https%3A%2F%2Fexample.com%2Ffeed" }, { url: "/api/webhooks", method: "POST", body: { url: "https://hooks.example.com/x" } },
      { url: "/api/orders?order=2852039166" }, { url: "/api/import", method: "POST", body: { links: Array.from({ length: 300 }, (_, i) => `https://cdn.example.com/img/${i}.png`) } },
      { url: "/api/webhooks", method: "POST", body: { url: "https://169.254.example.com/x", ref: 2852039166 } },
      { url: "/api/links", method: "POST", body: { a: "https://\uFF45\uFF58\uFF41\uFF4D\uFF50\uFF4C\uFF45.com/", b: "https://m\u00FCnchen.de/x", c: "http://192.0.2.10/" } },
      { url: `/r?a=${E("https://example.com/x")}&b=${E("https://example.org/y?z=1")}` },
      // a cut JSON text with ordinary escapes (newlines, a Windows path) and an ordinary URL; a plain-text body
      // with a Windows path (not a JSON escape) next to an ordinary URL
      { url: "/api/notes", method: "POST", body: cut(String.raw`{"note":"line one\nline two, see https://example.com/help and C:\\Users\\ana\\file.txt"`) },
      { url: "/api/notes", method: "POST", body: "see https://example.com/a then open C:\\Users\\x\\file.txt" }],
  },
  "xss.script-tag": {
    fire: [{ url: "/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E" }, { url: "/go?next=javascript:alert(1)" }, { url: "/search?q=%3Cimg+src%3Dx+onerror%3Dalert(1)%3E" },
      { url: `/search?q=%3Cimg+src%3D%22${"x".repeat(300)}%22+onerror%3Dalert(1)%3E` },
      // '<' inside a tag, '/' as a separator, '>' inside a quoted value, a quote inside an unquoted value
      { url: `/search?q=${E('<img src="<" onerror=alert(1)>')}` }, { url: `/search?q=${E("<svg/onload=alert(1)>")}` },
      { url: `/search?q=${E('<img alt=">" onerror=alert(1)>')}` }, { url: `/search?q=${E('<img src=a="b onerror=alert(1)">')}` },
      { url: `/search?q=${E(`<img src="${"<".repeat(2000)}" onerror=alert(1)>`)}` },
      // a '=' where an attribute NAME starts begins a name (HTML spec), and '=' or a quote inside a tag name is
      // part of the name: neither opens a quoted value that would hide the handler after it
      { url: `/search?q=${E('<img src=x =" onerror=alert(1)>')}` }, { url: `/search?q=${E("<a =' onmouseover=alert(1)>")}` },
      { url: `/search?q=${E('<a=" onfocus=alert(1) autofocus tabindex=1>')}` }, { url: `/search?q=${E('<img/=" onerror=alert(1)>')}` },
      // the quote-agnostic backstop fails closed on handler text inside a quoted value (no user sends this)
      { url: `/search?q=${E('<img src="x onerror=y">')}` },
      // each query key and value is read on its own: an open quote in one parameter never hides the next
      { url: `/search?a=${E('<x y="')}&b=${E("<img src=x onerror=alert(1)>")}` },
      // each raw '&' part is read whole too (k=v together), so a payload split at its first '=' is still seen
      { url: `/search?${E("<img/onerror")}=${E("alert(1)>")}` }, { url: `/search?q=1&${E("<svg onload")}=${E("alert(1)>")}` }],
    safe: [{ url: "/search?q=javascript+tutorial" }, { url: "/search?q=%3Cb%3Ebold%3C%2Fb%3E" },
      { url: `/search?q=${E("a<b and c>d onboard=1")}` }, { url: `/search?q=${E("I <3 one=1")}` },
      // a tag opened in one parameter never runs into the next one
      { url: `/search?q=${E("<b")}&note=${E("x onclick=1")}` }, { url: `/search?q=${E("<b>bold</b> online=1")}` },
      // reading each raw part whole never joins two parts: a '<' in one key never reaches the next part's text
      { url: `/search?${E("<b")}&note=${E("x onclick=1")}` }, { url: `/search?${E("a<b")}=1&${E("c onboard")}=2` }],
  },
  "xss.stored-script": {
    // every fire case FIRES the rule (test true). Whether it then REFUSES or only REPORTS is by the key name and is
    // proved in the guard tests / conformance file, not here. REPORT-only (content key): the self-check "miss" that is
    // the honest result — a stored <script in a body:/html:/etc. field is reported, never a 403.
    fire: [{ url: "/api/notes", method: "POST", body: { body: "<script>alert(1)</script>" } },
      { url: "/api/posts", method: "POST", body: { body_html: "<p>hi</p><script>steal()</script>" } },
      { url: "/api/articles", method: "POST", body: { content: "<img src=x onerror=alert(1)>" } },
      { url: "/api/docs", method: "POST", body: { title_html: "<script>x</script>" } },
      // a <script or an onerror image in any field FIRES (reports). It is report-only by default now (even for a name /
      // title / email); refusing is a per-route opt-in, proved in the guard tests / conformance file, not here.
      { url: "/api/users", method: "POST", body: { name: "<script>alert(1)</script>" } },
      { url: "/api/users", method: "POST", body: { title: "<script>x</script>" } },
      { url: "/api/contacts", method: "POST", body: { email: "<img src=x onerror=alert(1)>" } },
      { url: "/api/contacts", method: "POST", body: { phone: "<script>x</script>" } },
      { url: "/api/profiles", method: "POST", body: { display_name: "<script>x</script>" } },
      // a hit nested in an array / object still fires
      { url: "/api/users", method: "POST", body: { contacts: [{ full_name: "<script>x</script>" }] } },
      // a whole JSON text body (no pre-parsed object) that the guard read whole is parsed and walked
      { url: "/api/notes", method: "POST", body: '{"name":"<script>x</script>"}' }],
    // must-not-fire: no rule matches. A stored <script under a CONTENT key DOES fire (it is in `fire`, reported); these
    // are only the bodies with no <script and no handler at all.
    safe: [{ url: "/api/notes", method: "POST", body: { body: "I like <b>bold</b> ideas" } },
      { url: "/api/notes", method: "POST", body: { title: "JavaScript: The Good Parts" } },
      { url: "/api/snippets", method: "POST", body: { code: "function add(a, b) { return a + b; }" } },
      { url: "/api/notes", method: "POST", body: { name: "Ana O'Brien" } },
      // a cut CMS body (past maxBody, no longer parses) never fires — no false alarm on a truncated draft
      { url: "/api/notes", method: "POST", body: cut(String.raw`{"body":"<script>alert(1)</script>`) }],
  },
  "authz.jwt-alg-none": {
    fire: [{ url: "/api/me", headers: { authorization: "Bearer eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0." } },
      // a padding field before "alg" (header segment past the old 2048 cap), and an over-long header segment
      { url: "/api/me", headers: { authorization: `Bearer ${b64u(`{"x":"${"A".repeat(3000)}","alg":"none"}`)}.eyJzdWIiOiIxIn0.` } },
      { url: "/api/me", headers: { authorization: `Bearer ${"A".repeat(13_000)}.eyJzdWIiOiIxIn0.` } },
      { url: "/api/me", headers: { authorization: `Bearer ${"A".repeat(25_000)}.eyJzdWIiOiIxIn0.` } },
      // the header is never cut before it is read (long whitespace, a long segment with no '.'); padding and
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
    fire: [{ url: "/api/cart", method: "POST", body: { items: [{ sku: "A-1", quantity: -3 }] } }, { url: "/api/pay?amount=-100" },
      // the field name set a web app only ever sends non-negative: a tip, a seat count, gratuity, a subtotal
      { url: "/api/order/tip", method: "POST", body: { base: 100, tip: -60 } }, { url: "/api/seats", method: "POST", body: { seats: -2, unit: 50 } },
      { url: "/api/order", method: "POST", body: { gratuity: -5 } }, { url: "/api/cart", method: "POST", body: { seat_count: -1 } },
      // nested to any depth and inside arrays of objects (the stringified body is read whole); a NEW name's whole value
      // may be a scalar, a quoted number, an exponent or an array element that is itself a number
      { url: "/api/order", method: "POST", body: { order: { charges: { tip: -3 } } } }, { url: "/api/bulk", method: "POST", body: { lines: [{ ok: 1 }, { quantity: -2 }] } },
      { url: "/api/pay", method: "POST", body: { quantity: -1e2 } }, { url: "/api/venue", method: "POST", body: { seats: ["0", "-5"] } }, { url: "/api/order", method: "POST", body: { tip: -1e2 } },
      // a NEW name whose WHOLE value is a negative number still fires, bare or quoted ("-5", exponent "-1e2"); an ORIGINAL
      // name keeps its prefix behaviour, so amount=-5xyz (trailing text) still fires
      { url: "/api/order", method: "POST", body: { tip: "-5" } }, { url: "/api/order", method: "POST", body: { tip: "-1e2" } }, { url: "/api/pay?amount=-5xyz" },
      // the query form: a bare money quantity key, an array append (seats[]) or an array element (seats[0]); a money
      // leaf under an ARRAY INDEX or an ordinary object key is still a quantity and FIRES (items[0][quantity], cart[items][price])
      { url: "/api/order/tip?tip=-5" }, { url: "/api/seats?seats[]=-2" }, { url: "/api/seats?seats[0]=-2" },
      { url: "/api/price?unit_price=-5" }, { url: "/api/price?unitPrice=-5" }, { url: "/api/pay?amount[0]=-5" },
      { url: "/api/cart?items[0][quantity]=-5" }, { url: "/api/cart?items[0].quantity=-2" }, { url: "/api/cart?cart[items][price]=-5" },
      { url: "/api/order?order[total]=-5" }, { url: "/api/order?order[tip]=-5" }, { url: "/api/cart?items[0][unit_price]=-5" },
      // 'order' never shields a quantity: a numeric index before the leaf, or a non-sortable leaf, is a real attack
      { url: "/api/order?order[0][quantity]=-1" }, { url: "/api/order?order[quantity]=-1" }, { url: "/api/order?order[seats]=-1" },
      // a sort/filter bound is a read-only direction: on a MUTATION (POST/PUT/PATCH/DELETE) it is setting a negative amount, so it FIRES
      { url: "/api/products?sort[price]=-1", method: "POST" }, { url: "/api/products?order[price]=-1", method: "PUT" },
      { url: "/api/products?filter[total]=-5", method: "PATCH" }, { url: "/api/products?min.price=-1", method: "DELETE" }],
    safe: [{ url: "/api/cart", method: "POST", body: { items: [{ sku: "A-1", quantity: 3 }], note: "-1 day" } }, { url: "/api/pay?amount=100&offset=-1" },
      // a signed-adjustment API uses its own names (delta / adjustment / change / balance), which never fire; a near
      // name is not the name (the key must be whole), in the body or the query
      { url: "/api/order", method: "POST", body: { tip_adjustment: -1, seat_delta: -2 } }, { url: "/api/wallet", method: "POST", body: { balance_change: -500, adjustment: -20 } },
      { url: "/api/order?tip_amount=-5&seat_delta=-2" }, { url: "/api/cart", method: "POST", body: { items: [{ sku: "A-1", seats: 4, tip: 3 }] } },
      { url: "/api/order?tip_adjustment=-5" }, { url: "/api/wallet?seat_delta=-2&balance_change=-500" },
      // a money leaf directly UNDER a sort / filter / range operator parent is a Mongo-style list bound (-1 = descending),
      // NOT a quantity: it never fires. 'order' is ambiguous, so order[...] is a bound ONLY when the value is exactly -1.
      { url: "/api/products?sort[price]=-1" }, { url: "/api/products?order[price]=-1" }, { url: "/api/products?orderBy[total]=-1" },
      { url: "/api/products?filter[total]=-5" }, { url: "/api/products?min.price=-1" }, { url: "/api/products?max.price=-1" },
      { url: "/api/products?range[price]=-5" }, { url: "/api/products?sort.price=-1" }, { url: "/api/search?price[gte]=-10" },
      { url: "/api/search?price[lte]=-1" }, { url: "/api/order?order[amount]=-1" },
      // a NEW money name in prose with a SPACE after the minus is not a negative (an app casts "- 1 cup" to 0): no fire
      { url: "/api/notes", method: "POST", body: { tip: "- 1 cup flour, then stir" } }, { url: "/api/notes", method: "POST", body: { gratuity: "- 2 stars, avoid" } },
      { url: "/api/notes", method: "POST", body: { seats: "- 3 left after the rush" } }, { url: "/api/order?tip=-%205%20off" }, { url: "/api/order?gratuity=-free" },
      // REVIEW-GUARD finding 4: a NEW money name whose value is a negative number FOLLOWED BY PROSE is free text, not a
      // quantity, so it must not fire (the human reviewer's zero-false-positive fixture wins)
      { url: "/api/notes", method: "POST", body: { tip: "-10 degrees is fine for storage" } }, { url: "/api/reviews", method: "POST", body: { gratuity: "-5 star service was promised" } },
      { url: "/api/order?tip=-10%20degrees" },
      // DOCUMENTED KNOWN LIMIT: "-5x" / "-5abc" / "-10 off" (which a loose cast reads as -5) are NOT caught for NEW names:
      // a value rule cannot tell them from the reviewer's prose above. ORIGINAL names keep their prefix behaviour (amount=-5xyz fires)
      { url: "/api/order", method: "POST", body: { tip: "-5x" } }, { url: "/api/order", method: "POST", body: { gratuity: "-10 off" } },
      { url: "/api/order", method: "POST", body: { tip: "-10 degrees" } }, { url: "/api/order?tip=-5abc" },
      // a pathological key ('[tip' repeated to near the query cap) decides in linear time and does not fire (its top
      // segment is not a bare money name): the parameter-iteration query read has no backtracking
      { url: "/api/cart?" + "[tip".repeat(2000) + "x=-5" }],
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
  // ordinary shapes next to the hardened rules (a stray %, legacy encodings, a big number, ./ segments)
  { url: "/search?q=100%" }, { url: "/promo?d=50%off&utm_campaign=bf" }, { url: "/api/orders?order=2852039166" }, { url: "/search?q=caf%E9" },
  { url: "/search?q=%u20AC+price" }, { url: "/docs/./intro" }, { url: "/redirect?to=https%3A%2F%2Fexample.com%2F.%2Fhelp%2F" }, { url: "/api/webhooks/stripe", method: "POST", body: { type: "invoice.paid", amount: 1999 } },
  { url: "/api/cart", method: "POST", body: { items: [{ sku: "A-1", quantity: 2, price: 1500 }], coupon: "WELCOME10" } },
  { url: "/api/profile", method: "PATCH", body: { name: "Ana <ana@example.com>", bio: "I like <b>bold</b> ideas & SQL" } },
  { url: "/api/refunds", method: "POST", body: { orderId: "o_1", reason: "damaged" } },
  { url: "/api/me", headers: { authorization: "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.c2ln" } },
  { url: "/", headers: { "user-agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/605.1.15 Safari/605.1.15" } },
  { url: "/", headers: { "user-agent": "curl/8.4.0" } }, { url: "/health", headers: { "user-agent": "kube-probe/1.29" } },
  { url: "/feed.xml", headers: { "user-agent": "Feedly/1.0" } }, { url: "/sitemap.xml", headers: { "user-agent": "Googlebot/2.1" } },
  // ordinary shapes next to the reworked SSRF / XSS / JWT reads
  { url: "/api/links", method: "POST", body: { urls: ["https://example.com/a?x=1&y=2", "https://m\u00FCnchen.de/", "https://cdn.example.com/v2/img.png"], note: "see http://example.com for details, 5 May" } },
  { url: "/search?q=a+%3C+b+%26%26+c+%3E+d" }, { url: "/api/me", headers: { authorization: "Bearer 0123456789abcdef0123456789abcdef" } },
  { url: "/notes?title=1%3D1+is+true" }, { url: "/math?expr=2*(3%2B4)" }, { url: "/path/with%20space/and-%C3%A9" },
];
