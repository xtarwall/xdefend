# XDefend (@xtarwall/xdefend)

An in-app request guard for Node 20+ (Express, Connect, `node:http`) and Cloudflare Workers. It checks each request
against a short list of attack signatures **inside that same request**, and either records the match (observe) or
answers it `403` before your handler runs (block). It also carries the client side of decoys: decoy routes, canary
keys and honey records.

Plain JavaScript, no dependencies, Web Crypto and `fetch` only. Three source files (`guard.js`, `rules.js`,
`client.js`) plus a re-exporting `index.js`. This is the exact code that runs in your process: read it before you
install it.

Licence: Apache-2.0. Homepage: <https://xtarwall.com/security/>.

## What it checks

Every request is checked locally against the rules in `rules.js`. No request body ever leaves your app.

| Rule id | Family | What it recognises |
|---|---|---|
| `probe.secret-file` | data-exposure | a request for a secret or repository file (.env, .git, .aws, .ssh, .htpasswd, .npmrc, .pgpass) |
| `sqli.tautology` | injection | a quoted always-true comparison (' OR 1=1) in the URL |
| `sqli.union-select` | injection | UNION SELECT followed by a column list in the URL |
| `sqli.stacked-query` | injection | a stacked statement that drops or alters a table in the URL |
| `sqli.time-delay` | injection | a database delay function in the URL (sleep, pg_sleep, waitfor delay) |
| `traversal.parent-dir` | injection | path traversal: two or more ../ in a row, or a system file name, in the URL |
| `ssrf.metadata-host` | injection | a cloud metadata address in the URL or body (the usual first step of server-side request forgery) |
| `xss.script-tag` | injection | a script tag, an inline event handler or a javascript: URL in the query |
| `authz.jwt-alg-none` | authz | a bearer token whose header declares alg "none" (an unsigned token) |
| `encoding.overlong` | injection | an overlong UTF-8 or %u00XX percent-encoding in the URL (no browser produces one) |
| `money.negative-amount` | business-logic | a negative amount, price, quantity or total (disable it if your API takes signed adjustments) |
| `probe.scanner-ua` | data-exposure | the user agent of a well-known automated vulnerability scanner |

Every rule keys on something an ordinary user of a web app never sends, and every rule has must-fire and
must-not-fire fixtures (`test/defend-fixtures.js`) plus a corpus of ordinary requests that no rule may match. A rule
you do not want: leave it out with `disable: ["<id>"]`.

The rules are a best-effort layer. They recognise known shapes of attack, and an attacker who studies them can find a
new spelling (an encoding, a parser difference, a header the rules do not read, a body the Worker does not inspect).
Do not rely on them alone: your own code still needs an allowlist of outbound hosts for anything that fetches a URL,
output encoding for HTML, and a JWT library that refuses `alg: none`.

## Observe and block

- **Observe** (the default): a matching request goes through untouched and is only recorded.
- **Block**: a matching request is answered `403 Forbidden` in that request; your handler never runs.
- **Repeat sources (block mode only).** A source that keeps matching (by default 10 matches within 60 seconds) gets
  `429 Too Many Requests`, with `retry-after`, on every request for `holdSeconds` (default 60). One ordinary rule match
  never locks a source out. `rateLimit: false` turns this off.
- **Blocked sources (block mode only).** A source that touched one of your decoys, or that a console lists in its
  signed pull, gets `403` for `blockSeconds` (default 600).
- `allowBlock: false` means this guard never blocks, whatever any console says.

## It fails open

The guard never breaks your app:

- the decision is local; reports and pulls never sit in the request path (fire and forget; `waitUntil` in a Worker);
- every console call has a timeout (`timeoutMs`, default 3 s), at most `maxInFlight` (16) run at once, and repeats of
  one rule and source are folded into one event with a count;
- any error inside the guard lets the request through and calls your `onError`;
- a console answer is applied only if its HMAC signature verifies (over the exact body, within 5 minutes, for your
  organization id). An answer that does not verify is ignored, so nobody else can switch your guard to block mode or
  get a user blocked through it.

## How a source is keyed

- The source IP is `req.ip` (Express: the socket address unless you set `"trust proxy"`, ideally as a hop count such
  as `app.set("trust proxy", 1)`), else the socket peer; on a Worker, Cloudflare's own `cf-connecting-ip`. Or pass
  `ipOf(req)`.
- `X-Forwarded-For` is read only when you set `proxyHops` (the number of proxies you run in front of the app), and then
  from the **right**: the entry your outermost proxy appended, never the left-most entry a client can write.
- IPv4 is keyed as is; IPv4-mapped IPv6 (`::ffff:a.b.c.d`) as its IPv4; any other IPv6 by its **/64** (one host owns a
  whole /64, so rotating the interface id does not escape a hold).

## Bounded tables

Everything is in memory, per process, and bounded:

- **Block table** (decoy touchers, pulled sources): at most `maxSources` (50,000) blocks. When full, the block that
  expires soonest makes room, found through an expiry-ordered heap in O(log n); a block that would outlast none of the
  blocks already held is not added (`onError` is told). A full table never drops existing blocks.
- **Rate-limit table**: one fixed-size table of exact sources (`maxSources`), each entry HELD (until a time) or COUNTING
  (a sliding window). Its invariants, each tested in `test/defend-guard.test.js`:
  1. a hold answers only the exact source that itself reached the limit; nothing is ever held by network;
  2. a hold is never evicted and never ends before its time;
  3. a full table makes room by evicting its least-recently-used COUNTING entry; a network at its cap (64 per IPv4
     /24 or IPv6 /48, 1,024 per /16 or /32) evicts its own least-recently-used entry, so a new source is always
     counted and one network cannot crowd the others out;
  4. only when every entry is HELD, sources not in the table share one overflow token bucket: while it is empty they
     get `429` (slowed, never held); it never touches a source in the table.

## Install

```sh
npm install @xtarwall/xdefend
```

With no console settings the guard runs local-only and makes no network call at all (see "Local only" below). To
connect a Shield console, pass all three of a console URL, an organization id (UUID) and a trip key (base64url, at
least 32 bytes) from the console, and keep the trip key on your server only. Giving only some of the three is an
error, and so is an empty value: a missing setting never quietly changes which mode you get.

### Express / Connect

```js
import express from "express";
import { createLiveGuard } from "@xtarwall/xdefend";

const guard = createLiveGuard({
  consoleUrl: process.env.XTARWALL_CONSOLE_URL,
  orgId: process.env.XTARWALL_ORG_ID,
  tripKey: process.env.XTARWALL_TRIP_KEY,   // server-side only
  mode: "observe",                          // until a verified console answer says otherwise
});

const app = express();
app.set("trust proxy", 1);                  // so req.ip is the client, not your proxy
app.use(express.json());                    // optional: mount after your body parser to check parsed bodies
app.use(guard.express());
```

### node:http

```js
import { createServer } from "node:http";
import { createLiveGuard } from "@xtarwall/xdefend";

const guard = createLiveGuard({ consoleUrl, orgId, tripKey, mode: "block" });
const check = guard.express();              // (req, res, next) works on plain node:http too

createServer((req, res) => check(req, res, () => {
  res.end("hello");                         // your handler; runs only when the guard lets the request through
})).listen(3000);
```

### Cloudflare Worker

```js
import { createLiveGuard } from "@xtarwall/xdefend";

let guard;
export default {
  fetch(request, env, ctx) {
    guard ??= createLiveGuard({ consoleUrl: env.XTARWALL_CONSOLE_URL, orgId: env.XTARWALL_ORG_ID, tripKey: env.XTARWALL_TRIP_KEY });
    return guard.worker(yourHandler)(request, env, ctx);
  },
};
```

In a Worker, body inspection is off unless `workerInspectBody: true` (then a JSON body up to `maxBody`, 16 KB, is read).

### Local only, with no console

Leave out `consoleUrl`, `orgId` and `tripKey` (all three):

```js
import { createLiveGuard } from "@xtarwall/xdefend";

const guard = createLiveGuard({ mode: "block" });   // observe is the default
guard.local;                                        // true
```

Rule matching, observe and block, the `403` and `429` answers, the local block and rate-limit tables and decoys you
pass in all work as with a console. The guard makes **no network call of any kind**: no events, no pull, and it never
calls `decoys.report` (a decoy touch is still answered `404`/`401` and the toucher blocked locally in block mode).
The mode is your local `mode` option alone; nothing outside your process can change it. The `fetch`, `pullSeconds`,
`timeoutMs`, `maxInFlight` and `coalesceMs` options have no effect in this mode.

Decoys without a console: `createDecoyGuard` still asks for `reportUrl`, `orgId` and `tripKey`, so give it placeholder
values (for example `https://console.invalid/...`, `randomUUID()`, `randomBytes(32).toString("base64url")`) and pass
it to the live guard as `decoys`. The live guard only calls its `inspect`; do **not** also mount `decoys.express()` or
call `recordRead`, which report on their own.

## Options

| Option | Default | Meaning |
|---|---|---|
| `consoleUrl`, `orgId`, `tripKey` | none | all three = report to that console and take its signed answers; none = local-only |
| `mode` | `"observe"` | local-only: the mode; with a console: the mode before a verified console answer |
| `allowBlock` | `true` | `false` = never block, whatever the console says |
| `disable` | `[]` | rule ids to leave out (for example `["money.negative-amount"]` if your API takes signed adjustments) |
| `rateLimit` | `{ matches: 10, perSeconds: 60, holdSeconds: 60 }` | `false` turns the 429 hold off |
| `blockSeconds` | `600` | how long a decoy toucher or a pulled source is blocked |
| `pullSeconds` | `30` | how often the guard asks the console for its mode and blocklist (`0` = never) |
| `inspectBody` / `workerInspectBody` | `true` / `false` | check the parsed body (Node) / a JSON body up to 16 KB (Worker) |
| `maxBody` | `16384` | body characters read |
| `ipOf` | `req.ip`, else the socket peer | Node: how to read the client IP |
| `proxyHops` | `0` | Node without `ipOf`: proxies in front of the app; `X-Forwarded-For` is read that many entries from the right |
| `maxSources` | `50000` | the size of each in-memory source table |
| `timeoutMs`, `maxInFlight`, `coalesceMs` | `3000`, `16`, `5000` | console calls: timeout, concurrency, repeat folding |
| `decoys` | none | a decoy guard (below) whose touchers are blocked too |
| `onError` | none | told about anything that went wrong; the request is served regardless |

## What leaves your app

In local-only mode, nothing. With a console, only to the `consoleUrl` you configure, signed with a key
derived from your trip key (`HMAC-SHA256(trip key, "dh-defend-v1")`): per match, at most one event per rule and source every few seconds, with
the rule id, `observed` or `blocked`, a count, the method, the path **without the query string**, the source IP (and
ASN and country on a Worker), the user agent and the time. No body, no query string, no cookies, no other headers.
The guard never contacts the source of a request or anyone else.

## Decoys (client side)

`createDecoyGuard` (from `client.js`) recognises three kinds of trap you plant in your own app:

| Kind | What you plant | What counts as a touch | Answer |
|---|---|---|---|
| Canary key | a credential-shaped value, placed where an intruder would look (an old config file, a fake environment variable) | a request presenting it in `Authorization` or `x-api-key` (or a header you name), compared by sha256 | `401` |
| Decoy route | a path no page of yours links to | any request to that exact path | an ordinary `404` |
| Honey record | a fake row your code never returns to a real user | your code reads it and calls `guard.recordRead(ref, req)` | (your code decides) |

```js
import { createDecoyGuard, createLiveGuard } from "@xtarwall/xdefend";

const decoys = createDecoyGuard({
  reportUrl: process.env.XTARWALL_REPORT_URL,     // https://<your console>/api/decoy/trip
  orgId: process.env.XTARWALL_ORG_ID,
  tripKey: process.env.XTARWALL_TRIP_KEY,
  routes:   [{ decoyId: "<decoy id>", path: "/admin-old" }],
  canaries: [{ decoyId: "<decoy id>", sha256: "<sha256 hex of the canary value>" }],
  records:  [{ decoyId: "<decoy id>", ref: "<the fake row's id>" }],
});
app.use(decoys.express());                         // on its own, or:
const guard = createLiveGuard({ consoleUrl, orgId, tripKey, decoys });   // touchers are then blocked in block mode
```

**Decoy values are minted per customer by their own console and never ship in this package.** The package only
holds the code that recognises them: a canary is configured by its sha256 (`canarySha256(value)`), so the value itself
need not sit in your config either. A touch report is retried with backoff on `429`/`5xx` (at most 4 retries within
about 20 seconds, at most 100 waiting), then dropped with `onError`.

## Local vs Shield console

| Works locally, with no account (local-only mode: no network call at all) | Needs a paid Xtarwall Shield console |
|---|---|
| Rule matching on every request (observe or block) | Decoy-touch reporting: recording and alerting on a canary, route or honey-record touch |
| `403` on a matching request in block mode | The signed pull: mode, switched-off rules and a shared blocklist across all your guards |
| `429` holds from the local rate limit | Incidents: events grouped by source |
| Recognising decoys in-process (`404`/`401`, optional local block) | The signed ledger of incidents and changes |
| `onError` hooks, bounded tables, fail-open behaviour | Email alerts to your owners and admins |
| Rule switches through the `disable` option | Rule switches from the console (signed) |

## Tests

```sh
npm test
```

Runs the rule fixtures (every rule fires on its fixtures and on nothing in the ordinary corpus, and no rule
backtracks badly on 50 KB inputs) and the guard tests (in-process, with a fake console that checks every signature:
block and observe, signed and unsigned answers, decoys, the rate-limit invariants under floods, the console being down
or hanging).

## Security

See [SECURITY.md](SECURITY.md). Report vulnerabilities privately through a GitHub security advisory.
