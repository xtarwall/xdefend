# Changelog

## Unreleased

- **Response tripwire (opt-in, default off): refuse an outgoing response that carries a planted honey-marker.** A new
  `createLiveGuard` option `responseTripwire: { markers, maxScan? }` inspects the OUTGOING response for operator-planted
  markers — a canary API key, a secret-file sentinel — and, in **block** mode, refuses the response in flight (`403
  Forbidden`, the original body discarded) so a data dump carrying a marker never leaves the app; in **observe** mode the
  body is sent unchanged and a new `response_tripwire` event is recorded. The feature is **off** unless `markers` yields
  at least one usable marker; `markers` is a snapshot iterable of opaque strings (**not** a bare string), each **8-512
  chars** (a short marker is a footgun — in block mode a 1-char marker would 403 almost every response, so a non-empty
  list with no usable marker **throws** at create time). The scan is **bounded** by `maxScan` bytes (default 65536,
  clamped `[256, 262144]`); the response is **never buffered past `maxScan`**, so a long or streaming response is scanned
  only up to that many bytes — a marker beyond it, in a response header, or in a JSON-escaped body is not seen. In
  **Express / Connect / node:http** (`express()`) block mode buffers the body up to `maxScan` behind the original
  `writeHead` / `write` / `end` (replayed verbatim on a miss, so content-length framing is preserved) and switches to a
  live pass-through once `maxScan` is reached or on `flushHeaders()` / a `text/event-stream` body (so SSE never stalls);
  observe mode never buffers and adds no latency. In a **Cloudflare Worker** (`worker()`) the handler's `Response` is
  scanned through a **clone** (the original is never read, so fail-open returns it intact), block-mode hit cancels the
  body and answers 403, observe mode returns the response at once and scans in `waitUntil`. **Fail-OPEN everywhere:** any
  wrapper / scan error delivers the original response untouched (onError told), a response whose headers were already
  flushed is delivered, and the tripwire never drops or corrupts a legitimate response, never buffers unbounded, and adds
  nothing when off. The event (`response_tripwire`, action observed/blocked) carries only the minimal PII-light fields —
  method, path (no query), IP / ASN / country, user agent, a timestamp, and the **count** of distinct markers found as
  `ref` — never the response body and never a marker value, and goes to both the local `onEvent` sink and the console
  `reporter` (the pure `feeds.js` formatters recognise it). **No new dependency and no network code:** the whole feature
  lives in `guard.js`, which still imports only `rules.js`; the package stays zero-dependency and zero-network. Default
  off, so an app that sets nothing sees no change. Note: markers derived from `client.js` canaries are not auto-included —
  `client.js` holds only the sha256 hashes, never the raw canary values a response body would contain, so operator-
  supplied markers are the core. Block-mode hardening of the new wrapper: a refused (403) response now swallows any later
  `write()` / `end()` the handler makes (no write-after-end crash, their callbacks still fire); a raw-node SSE stream
  declared only through `writeHead(200, { "Content-Type": "text/event-stream" })` is recognised and streamed live (no
  stall); a **content-encoded** body (`gzip` / `br` / `deflate`, detected from the live or deferred headers in Node, from
  the gzip magic bytes in a Worker) is passed through **unscanned** with a one-time `not_scannable` warning (on `onError`
  and the local `onEvent` sink, never the console reporter) instead of being scanned as ciphertext — mount the guard after
  your compression middleware; and the Worker block-mode scan is **time-bounded** so a stream that never closes (a
  long-poll / endless NDJSON) is delivered unscanned rather than hanging the response.
- **Identity deny-list (opt-in, default off): block an inbound request by identity token, in-process.** Two new
  `createLiveGuard` options block a request from a known-bad identity — a leaked session, a banned user id, a revoked
  API key — before your handler runs: `identityOf(info)` returns the request's opaque identity token(s), and `denyList`
  is the iterable of opaque tokens to block (stored as a `Set`, O(1) membership). The feature is **off** unless both are
  given and the list is non-empty. The guard does **no crypto and never sees a raw identity**: the operator supplies
  already-opaque tokens on both sides. A match answers `403 Forbidden` in block mode and is only recorded (a new
  `identity_denied` event through the local `onEvent` sink; never the raw token) in observe mode; a hit is never
  rate-limit-counted and never locks the source IP out. An identity deny stays **local** — unlike a rule match or a
  decoy touch it is **never** sent to the console / `reporter` (nothing about an identity leaves the process, pending the
  privacy review). `identityOf` runs in the request path and may be async and may return a string, an array, or an object
  of string values; a throw or rejection fails **open** (reported to `onError`, the request falls through to the ordinary
  rules). A promise it returns is **bounded** by `identityTimeoutMs` (default 50 ms, clamped `[1, 5000]`) so a hung
  callback cannot stall the request — a timeout is treated as no identity (fail open). Deny-set membership is tested
  **during** iteration (short-circuit) over a **bounded** scan, so a deny-listed token is caught regardless of its
  position up to the bound rather than skipped by a reordered, bulk-hashing `identityOf`. A **non-empty** `denyList` that
  yields no valid string token **throws** at create time (fail loud, not a silently-off control). `denyList` is read once
  at create time. A new, separate `identity.js`
  (exported as `hashIdentity`, **not** imported by the guard) turns an identity value into the opaque token with
  `HMAC-SHA-256(secret, value)` over the Web Crypto global (Node 20+ and Workers), so a low-entropy id or email cannot
  be recovered by hashing candidates. **Local only — no new dependency and no network code:** the deny-list is operator
  config, the guard neither fetches it nor reports identities anywhere, and `guard.js` / `rules.js` / `client.js` stay
  zero-dependency and zero-network. Default off, so an app that sets nothing sees no change.
- **Feeds: `onEvent` sink + pure OCSF / ECS / SIEM formatters, for a SIEM / SOAR / identity provider.** A new `onEvent`
  option on `createLiveGuard` is a local callback the guard calls once for each security-relevant event it already
  produces — a rule match (observe or block), a decoy / canary hit, a slam block — in local-only mode and with a
  console reporter alike. It gets the SAME minimal, PII-light fields the console reporter is given (rule id, action,
  method, path **without** its query, IP / ASN / country, user agent, a timestamp) — never a request body and never a
  query string. It is fire-and-forget (never in the request path; a Worker's `waitUntil` keeps it alive), a throw or a
  rejection in it reaches `onError` and never the request, and it adds **no network code** to the guard: the package is
  still zero-dependency and zero-network. Default off — an app that sets no `onEvent` sees no change and queues nothing.
  A new `feeds.js` (exported from the package) adds the **pure** formatters `toOcsf` (OCSF 1.10.0 Detection Finding,
  matched to the envelope `@xtarwall/xwatch` ships), `toEcs` (Elastic Common Schema) and `toSiemEvent` (a flat
  Sentinel-style row reusing XWatch's column names), plus `feedSeverity` / `describeFeedEvent` / `SIEM_COLUMNS`. They do
  no I/O. **Shipping events to a SIEM / Splunk HEC / Microsoft Sentinel / a SOAR / an identity provider is the host
  app's own job, with the host app's own network client** — see `examples/feeds/` for a bounded, batched recipe.
- **`strictUploads` (opt-in, default off): fail closed on an un-inspectable multipart part.** A multipart body can carry
  a part the guard cannot fully inspect — opaque binary bytes it does not decode, or bytes past the read budget
  (`maxRead` / `maxBody`). By default the upload keeps working: the part passes un-scanned (the documented 0.1.4
  behaviour, unchanged). With `strictUploads: true` (JS core and Cloudflare Worker), `strict_uploads=True` (Python) or
  `Options.StrictUploads` (Go), block mode refuses such a request with `403 Forbidden` in every adapter — the JavaScript
  core and the Python and Go middleware, the same answer the guard gives for an un-inspectable body — while observe mode
  only records it (rule `body.unscanned`, never blocked, never rate-limit-counted). Default off, so an app that sets
  nothing sees no change.
  It covers multipart parts only (a non-multipart declared-binary body is not refused) and does nothing when body
  inspection is off. No new dependency and no network code. Implemented in the JS core, Python and Go; the JVM, PHP,
  Ruby, .NET, Rust and front-door ports follow in a later wave.
- **Conformance capability gating.** `conformance/http-cases.json` cases may now carry `options` (passed to the guard
  the runner builds) and `requires` (capabilities the port must advertise); a case requiring a capability a runner does
  not advertise is skipped, not failed, so a port can turn a behaviour on later without changing the shared cases. New
  `strictUploads` cases (an opaque binary part, an over-budget part, and a strict-off control) exercise it.

## 0.1.4 — 2026-12-17

### @xtarwall/xdefend 0.1.4 (the npm / JSR package)

- **One design for request bodies: every reading of a body is checked whole and on its own.** The guard inspects a
  raw-text view of the entire body (bounded by `maxBody`) as its own view, alongside the parsed views (JSON, including
  a leading `json.Decoder`-style first value, form and multipart fields), and never concatenates-then-cuts. Delimiter,
  `filename`/`filename*` and epilogue tricks can no longer hide bytes from the raw view; a `filename*` that is not
  RFC 2231 and a backslash in a multipart boundary are treated as a disagreement and refused.
- **Wide-charset JSON is read the way the app reads it**, and a negative amount hidden inside a repeated or array-valued
  key (`amount`, `price`, `quantity`, …) is caught by the money rule.
- **Absolute-form request targets** (`GET http://host/path …`) are reduced to the path the app routes by (WHATWG
  `pathname`, else the text after the authority), in both the guard and the decoy client, so a rule cannot be dodged by
  sending an absolute URL.
- **Decoy client:** a full block table now drops the block that ends soonest instead of wiping every block.
- **Rules as data.** The JavaScript rules are the one source of truth and are exported to `rules/rules.json` (and the
  copies bundled with each language port) by `scripts/export-rules.mjs`; a shared conformance suite
  (`conformance/cases.json`) holds the JavaScript guard's answer for every fixture, so every port is held to the same
  decisions. No behaviour of the shipped JS changed beyond the body-handling fixes above; still no network code and no
  dependencies.

### Protect any server, in any language (in this repository — not in the npm or JSR package)

- **Front door.** A reverse proxy (`front/`) puts the guard in front of any upstream in any language, with a block-mode
  proxy image, plus **forward-auth** mode for nginx (`auth_request`), Traefik (`forwardAuth`), Caddy (`forward_auth`)
  and Envoy (`ext_authz`): exact-match of the proxy's own headers, with underscore twins denied.
- **Language ports (each a separate package, not yet on its own registry).** The same guard and the same answers as the
  JavaScript package, checked against the shared conformance suite: **Python** (`python/`, PyPI), **Go**
  (`go/`, net/http middleware, module tag), **Java + Kotlin** (`jvm/`, Servlet filter + WebFlux, Maven Central),
  **PHP** (`php/`, PSR-15 / Laravel / Symfony / WordPress, Packagist), **Ruby** (`ruby/`, Rack / Rails / Sinatra,
  RubyGems), **Rust** (`rust/`, tower Layer for axum/hyper + actix-web middleware, crates.io) and **.NET**
  (`dotnet/`, ASP.NET Core middleware, NuGet). Each port carries its own version (`0.1.3`) and publishes to its own
  registry under the maintainer's accounts.
- **Rust multipart fix:** a multipart boundary that is present but unparsable is now treated as uninspectable (`403`)
  instead of being read as plain text.

`@xtarwall/xdefend-console` stays at `0.1.2` (unchanged).

## 0.1.3

### @xtarwall/xdefend 0.1.3

- **New default output: one local hint line (on unless `hints: false`).** In local-only mode (no reporter), the first rule match a
  process records (observe) or the first request it blocks (block mode) logs one line through `console.info`: what
  happened, and what XShield from xtarwall.com adds. Once per process (a Worker: once per isolate), never per request,
  never with a reporter; the line holds the rule id and the mode only, never request data, and a console that throws is
  ignored. A guard with `hints: false` does not use up the line. Typings: `hints?: boolean`.
- No other behaviour changes; still no network code and no dependencies.

### XDefend check GitHub Action (new; in this repository, not in the npm or JSR package)

- `uses: xtarwall/xdefend@v1`: a static, offline CI check of the checked-out repo. It reports whether
  `@xtarwall/xdefend` is installed, whether a guard is wired in (Express / Connect `app.use`, a `node:http` handler, a
  Worker's `fetch`), the mode it starts in and whether decoys are set, in a job summary table with annotations.
  `require: none | installed | wired | block` decides when it fails the job (default: report only); a mode it cannot
  read statically is "could not read", never a guess. `tips: false` hides the closing XShield / XDefeat block.
- Built for untrusted pull-request content: linear-time reading (no backtracking regex over a file), limits on files,
  bytes, folder entries, guards and mounts, and a 60-second budget; a scan a limit stops is "partial" and never meets
  `require`. Tests, fixtures and examples are not read; a mount counts only in the guard's own file or a file that
  imports it from there; `guard.decide()` is not counted as a mount. Repo text cannot forge workflow commands
  (`::` or `##[`), and the summary and annotations are capped. `ignore` input, `partial` output.
- A self-test workflow runs the action on five fixtures (`test/fixtures`); `npm test` runs the scanner tests,
  including 1 MB adversarial files with a time limit.

`@xtarwall/xdefend-console` stays at 0.1.2 (unchanged).

## 0.1.2 (both packages)

### @xtarwall/xdefend 0.1.2

- **Slam (new, off by default).** `createLiveGuard({ trap: { slam: true } })` lets a verified console answer deny a
  path, or switch on a shipped rule, that Xtarwall proved for your organisation: `403` even in observe mode. Slam is
  off unless you set `trap.slam`; it only blocks a path Xtarwall proved for your org. Never with `allowBlock: false`;
  at most 100 at once; each for at most a day per answer; `"/"`, wildcards, query strings, unknown rules and malformed
  entries are refused; paths compare in one canonical form (`trap.caseSensitivePaths` for case-sensitive routes).
- A slam blocks its exact path only, never the paths below it, and only the one method it carries (`HEAD` counts as
  `GET`); a slam without a method is refused. The path clean-up is the same `slamPath` the Xtarwall engine uses.
- Every answer carrying a slam list replaces the list; an empty list (`slam: []`) clears every slam.
- Each slam applied and each request a slam blocked is handed to the reporter's optional `trap()` as a minimal event.
- `guard.trap()` returns `{ slam, slams }`. Typings: `trap` option, `Slam`, `LiveReporter.trap?`, `ConsoleAnswer.slam`.
- No other behaviour changes; still no network code and no dependencies.

### @xtarwall/xdefend-console 0.1.2

- Passes a verified answer's `slam` list to the guard untouched (it never creates a slam).
- New `trap(kind, info)`: sends `rule_slammed` and `slam_blocked` events, signed, to `<consoleUrl>/api/defend/trap`
  (at most 256 waiting, at most 3 retries with the same event id); other kinds are ignored. `drain()` waits for them.
- devDependency `@xtarwall/xdefend` ^0.1.2 (the tests need the slam-capable guard).

## 0.1.1

- Console and decoy report URLs must be https (plain http only for localhost, 127.0.0.1 or [::1]; user-info refused).
- SSRF rule catches metadata addresses embedded in URL hosts and restores the literal metadata-address check.

## 0.1.0

- Core with no network code; console reporting moved to the `@xtarwall/xdefend-console` plug-in.
