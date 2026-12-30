# XDefend console plug-in (@xtarwall/xdefend-console)

The optional console plug-in for [XDefend (`@xtarwall/xdefend`)](https://www.npmjs.com/package/@xtarwall/xdefend), the
in-app request guard. It is **the only part of XDefend that talks to the network**: it signs and sends the guard's
events and decoy touches to your Xtarwall Shield console, pulls the console's signed answers, and hands the guard only
the answers whose signature verifies.

Plain JavaScript, no dependencies, Web Crypto and `fetch`. `index.js` only re-exports. Licence: Apache-2.0. Homepage: <https://xtarwall.com/defend/>.

## Why a separate package

Least privilege. The guard decides every request locally and needs no network, so `@xtarwall/xdefend` has no network
code at all: on its own it can never send your data anywhere. Reporting is a separate capability you opt into by
installing this package and passing it in (dependency injection). The code that talks to the network is in this
package only, which you can audit on its own, pin or leave out: `console.js` (events, decoy touches, pulls), `approvals.js`,
`contain.js`, `exporters.js` and `login.js` (the `xdefend login` command).

## Use

```sh
npm install @xtarwall/xdefend @xtarwall/xdefend-console
```

```js
import { createLiveGuard, createDecoyGuard } from "@xtarwall/xdefend";
import { createConsoleReporter, createDecoyReporter } from "@xtarwall/xdefend-console";

const guard = createLiveGuard({
  mode: "observe",
  reporter: createConsoleReporter({
    consoleUrl: process.env.XTARWALL_CONSOLE_URL,   // https://<your console>
    orgId: process.env.XTARWALL_ORG_ID,             // UUID
    tripKey: process.env.XTARWALL_TRIP_KEY,         // base64url, at least 32 bytes; server-side only
  }),
});

const decoys = createDecoyGuard({
  routes: [{ decoyId: "<decoy id>", path: "/admin-old" }],
  reporter: createDecoyReporter({ reportUrl: process.env.XTARWALL_REPORT_URL, orgId: process.env.XTARWALL_ORG_ID, tripKey: process.env.XTARWALL_TRIP_KEY }),
});
```

All three of `consoleUrl`, `orgId` and `tripKey` are required; an empty or malformed value throws. One reporter
serves one guard (a second `attach` throws).

`consoleUrl` and `reportUrl` must be `https://`. Plain `http://` is accepted only when the host is `localhost`,
`127.0.0.1` or `[::1]` (local development); any other `http://` URL throws when the reporter is created, because
events, pulls, answers and decoy reports carry signed telemetry that must not cross a network in the clear.

## What it sends, and what it accepts

- **Events** (`createConsoleReporter`): per match, at most one event per rule and source every `coalesceMs` (default
  5 s; repeats ride along as a count), POSTed to `<consoleUrl>/api/defend/event`: the rule id, `observed` or
  `blocked`, a count, the method, the path **without the query string**, the source IP (and ASN and country on a
  Worker), the user agent and the time. No body, no query string, no cookies, no other headers.
- **Pull**: every `pullSeconds` (default 30; `0` = never), a signed request to `<consoleUrl>/api/defend/pull`.
- **TripBuffer releases** (`tripRelease: true`, default off): `reporter.tripRelease(release)` is the `send` of an
  engine TripBuffer. It POSTs `{v:1, orgId, kind:"trip_release", bufferId, trip:{seq, action, sourceKeySha256,
  source:{ip, asn, country}}, rows}` (nothing else) to `<console>/api/defend/trip-release` with the org id (lower case) in
  `x-xtarwall-defend-org` and the signature over the exact body bytes. A 429 is retried up to 3 times after its
  `retryAfterSeconds`; a 401 means the trip key was rotated (re-pull it). It resolves `{ releaseId }` only when the
  console recorded the release and rejects otherwise, so the buffer keeps its rows. Off, it rejects and sends nothing.
- **Answers**: applied only if the `x-xtarwall-defend-signature` header verifies (HMAC-SHA256 over the exact body,
  within 5 minutes, with the key `HMAC-SHA256(trip key, "dh-defend-v1")`), the answer names your organization, and then
  each field it carries (mode, toggles, block list with its seconds, slam list) applies only when its signed time is
  not older than the newest answer that carried that field (a replayed or reordered older answer never rolls a field
  back; the same signed second re-applies; a pull answer with an older field asks for one early re-pull in 1 s, never
  chained). Anything else is ignored, so nobody else can use your console URL to switch your guard to block mode or get a user
  blocked. The guard bounds what it applies even then (a mode of `observe` or `block`, only the console-switchable
  rules, at most 1,000 blocks per answer, each at most a day).
- **Slams**: an answer's `slam` list is passed to the guard untouched; this plug-in never creates one. Slam is off
  unless you set `trap.slam`; it only blocks a path Xtarwall proved for your org (see the Slam section of
  `@xtarwall/xdefend`'s README).
- **Trap events**: each slam applied (`rule_slammed`) and each request a slam blocked (`slam_blocked`) that the guard
  hands over, POSTed to `<consoleUrl>/api/defend/trap`: the kind, the slam id, a count, the source IP (and ASN and
  country on a Worker), the user agent, the method, the path and the time; never a session, user or credential
  reference. At most 256 waiting, each retried at most 3 times with the same event id. Other kinds are ignored.
- **Decoy touches** (`createDecoyReporter`): ids, time and the request's IP / ASN / country / user agent / method /
  path, POSTed to `reportUrl` with an `x-xtarwall-signature` HMAC; retried with backoff on `429`/`5xx` (at most 4
  retries within about 20 seconds, at most 100 waiting to retry and 256 outstanding: queued, in flight or retrying,
  re-signed with the same trip id), then dropped with `onError`. Repeats of one (decoy, source) within `coalesceMs`
  (default 5000, 0 = every touch) are not sent again: the console already has that source's touch of that decoy (an
  IPv6 source by its /64). At most 5,000 (decoy, source) pairs are held in that window, at most 312 from one IPv4 /24 or
  IPv6 /48 and 500 from one /16 or /32 (past that a touch is sent without coalescing, so a flood of sources cannot hide
  a new source's first touch; such touches are rate-bounded: 2 a second per /24 | /48 with a burst of 4, 50 a second in
  all with a burst of 50, plus 10 a second kept for a quiet network's first touch, at most 1 a second of them per
  /16 | /32, and dropped past that; known limit: the quiet reserve is shared, so about 10 or more /16s (or /32s) taking turns, each
  under its own 1 a second, can still use up the whole 10 a second reserve while a flood keeps the global bucket empty;
  only decoy telemetry is affected (the decoy answer and any local block never depend on it).); at most 16
  reports outstanding from one /24 | /48 and 25 from one /16 | /32 (also with `coalesceMs` 0), and the last 16 of the
  256 slots only for a network with none open. A source that is not an IP is never coalesced with another. Touches dropped at a cap
  reach `onError` at most once a second with a count, never from inside `trip()`. A trip also carries `request`:
  the request's `Sec-Fetch-Site` / `Sec-Fetch-Mode` and, for a canary, the lowercase header that presented it and its
  scheme (`presentedHeader` / `presentedScheme` on the `req`, set by the decoy guard), known values only, left out when
  empty. The path is built from the raw
  request target with each segment's `;params` (raw `;` or encoded `%3B` / `%253B`) cut before decoding, so a
  `jsessionid` or a token in a parameter never leaves your server (`/a;token=x%2FS3CR3T/.env` is sent as `/a/.env`).

Every source string is cut before it is sent, in events, trap events and decoy touches: ip 64, country 8, user agent
512, method 16, path 512 characters.

It never sits in the request path: every call has a timeout (`timeoutMs`, default 3 s); at most `maxInFlight` (16)
POSTs run at once, events, trap events and pulls together: events and trap events share `maxInFlight - 1` slots in one
queue (a finishing POST hands its slot to the next; no timer spins while the console is slow) and the pull keeps the
last one, so a flood of events never delays a policy update (with `maxInFlight: 1` the pull goes to the head of the
queue). Repeats of one (rule, action, source) within `coalesceMs` ride along as one event with a count, keyed as the
guard keys a source (an IPv6 address by its /64, IPv4-mapped IPv6 as IPv4); at most 5,000 sources wait, at most 312 of
them from one IPv4 /24 or IPv6 /48 and 500 from one IPv4 /16 or IPv6 /32. An event the console refuses with
`429`/`5xx` is retried at most 3 times with the same event id (a send that timed out but landed is counted once), and
any failure is reported to `onError` (the guard's, unless you pass one); events dropped at a cap reach `onError` once a
second with a count. It never contacts the source of a request or anyone else.

On Cloudflare Workers, `event()`, `trap()` and `tick()` return the work they started, so `ctx.waitUntil` holds it
(a pull or event answer that applies a slam also holds its `rule_slammed` trap events). A timer armed in a request that
ended may never fire; the reporter keeps no promise of its own timers and keeps their due times as data, so the next
event, trap event, `tick()` or full-table check sends what a dead timer would have sent (an entry's batch or close, a
trap event's retry, the drop report). `drain(timeoutMs = 5000)` (tests, a graceful shutdown) resolves `true` when
nothing is left, `false` at its deadline.

## Approvals: hold a dangerous action until someone says yes

You mark the actions that would hurt (export every customer, change a payout account, delete in bulk). Before a signed-in
person can do one, an owner or admin of your organization approves it once in the console. A stolen session has no approval.
Needs an organization on XDefeat and a console with Approvals switched on. Node 20+.

```js
import { createApprovals } from "@xtarwall/xdefend-console/approvals";

const approvals = createApprovals({
  enabled: true,
  app: "shop-production",                           // this app and environment; give each its own name
  mode: "observe",                                  // start here; "block" holds the action
  consoleUrl: process.env.XTARWALL_CONSOLE_URL,
  orgId: process.env.XTARWALL_ORG_ID,
  tripKey: process.env.XTARWALL_TRIP_KEY,
  identify: (req) => ({ userId: req.user?.id }),    // a user your app has VERIFIED, never a raw header
  tenant: (req) => req.user?.companyId,             // only if one app serves several customers; the approver sees it
  describe: (req, action) => "Export the customer list",   // optional note for the approver; no personal data
  readLimit: { perHour: 300 },                      // optional
  dangerous: [{ action: "customers.export", path: "/api/export" }],   // optional: addresses to watch for a forgotten hold
});

app.use(express.json());
app.use(yourSignIn);
app.use(approvals.middleware());                    // optional: watches the addresses in "dangerous", never refuses

// the hold goes around the code that does it, after sign-in and the body parser
app.get("/api/export", approvals.hold("customers.export", exportCustomers));
app.post("/customers/:id/delete", approvals.hold("customers.delete", deleteCustomer));
app.get("/customers/:id", approvals.reads(), showCustomer);                              // counts against readLimit
```

**Five minutes to the first held action:** run it in `observe`, do the action, and open Live defense > Approvals in the
console: it is listed as "Watched, not held". Set `mode: "block"` and do it again: your app answers `403` with
`{ reason: "approval_required", requestId }` and the request waits in the console. Choose **Approve once** and repeat the
request. A runnable version is in [`examples/approvals`](https://github.com/xtarwall/xdefend/tree/main/examples/approvals).

**The hold is on the action, not on an address.** The check runs right before your handler, so an alias, a redirect inside the app,
a mounted router, a rewritten path or `method-override` all end at the same check. Hold every handler that does the action. If you
cannot wrap the handler, put `approvals.hold("customers.export")` directly before it on the route. The request object is only
read, never changed. A request that reaches no hold is never refused, delayed or answered.

What an approval covers: one person, one action and one exact request (app, host, tenant, method, address, query and body). If your
app rewrote the address, both the one asked for and the one it became count. It works once, on whichever of your servers gets the request. It
lapses 15 minutes after it was given. A request nobody answers lapses after an hour. `app` is required: with one name for
staging and production an approval given in one would count in the other. A request whose body changes every time (a timestamp,
a one-time form token) never matches its approval. Use one hold per route: two holds with different actions need an approval
each and the first one is used up while the second still waits.

**Several customers in one app.** If your app works out the customer from a header, the session or a proxy's forwarded host,
set `tenant`: a function that returns the customer's id or name for a request (at most 100 characters). The approver sees it
and an approval for one customer never counts for another. With `tenant` set, `block` mode refuses a dangerous action that has
none (`no_tenant`). Without it an approval says nothing about the customer. Anything else that changes what the action does and
is not in the address, the method or the body (a header, a cookie, a value your own code puts on the request) belongs in `tenant` too.

What the approver sees: your app name, the host, the tenant, a private tag of the user (print the tag of any user with
`approvals.tag(userId)`), your action name, the method and path (both paths if your app rewrote it), your note and whether there was a query or a body. The query and
the body themselves are never sent. If they matter to the decision, say so in `describe`.

What happens when something is wrong:

| | `observe` | `block` |
|---|---|---|
| Console unreachable, slow, not serving approvals or its answer is not signed | runs | refused (`store_error`) |
| Nobody signed in | runs | refused (`no_identity`) |
| A body that cannot be read: a file upload, `multipart/form-data`, a body nobody parsed, an empty `{}` sent without a length | runs, said once for each action and listed in the console | refused (`unreadable_request`), said once for each action |
| The host is named twice and the two differ (`Host`, HTTP/2 `:authority`, a full address) | runs | refused (`unreadable_request`) |
| One of your functions fails (`identify`, `tenant`, `describe`, `onEvidence`, `onStatus`, `onError`), also when it returns a promise | runs | your app keeps running; without a user or a tenant the action is refused |
| An address in `dangerous` was reached and no hold ran | runs, said once and listed in the console | the same: it runs |
| `consoleUrl`, `orgId` and `tripKey` not set | off, said once | off, said once |
| The console says, signed, that the organization is not on XDefeat | off, said once | off, said once |

The table is about the held handler. In `block` mode it waits for at most two console calls (`timeoutMs` each, 3 seconds by
default), or three until the console has answered once. A refused request gets one `403` and its handler never runs. When approvals are off the handler runs as if the hold were not there.
In `block` mode check at start-up that `approvals.enabled` is `true`.

The app asks for your plan when it starts. Until the console has answered once, the app cannot know whether you are on XDefeat, so in
`block` mode a held action is refused while the console cannot be reached. The app says so once (`onStatus`) and again when the console
is back. After a signed "not on XDefeat" nothing waits and an outage changes nothing. The app asks for your plan again about once a
minute, also when nobody uses it. After you move to XDefeat actions are held within 90 seconds, as long as the app can reach the
console. Restart the app if you do not want to wait. An answer that fails never replaces the last signed one.

An approval cannot say which file it is for, so a held action must not take an upload: upload first, then ask for the action by
the file's id.

**Addresses you know are dangerous.** List them in `dangerous` and mount `approvals.middleware()` before your routes. When one of
them is answered and no hold ran, the app says so once and the console lists it as "No hold in your app". A redirect counts too when
somebody is signed in, an error does not. This only watches: in either mode the request has gone through. With `block` and an address that has no hold, the app names the missing holds when it starts.

**What is not covered.** Only the handlers you hold. Code that does the action somewhere else is not stopped: a scheduled job, a queue
worker, a script, another service, a second handler without a hold or a direct database connection. Work a middleware does before
the hold has already happened. If one held handler does several things, one approval covers all of them, and it covers the whole
request it was given for.

One person can open 10 new requests an hour and an organization 200. Past that the action is refused with `too_many_requests`,
the Approvals page says who was turned away and your owners get one email an hour about each limit. One person's limit does not touch the others.
Requests that reached a listed address without a hold are counted apart, with the same numbers. Past them the requests still go
through, the page and one email say that not all of them were recorded.

**Read limit.** `readLimit` counts reads per signed-in user on routes with `approvals.reads()`. A warning sign halves that
user's limit, down to 5, and it grows back only after 24 hours with no new sign. In `block` mode a read past the limit gets
`429`. You report the signs, for example from the guard's contain hook:
`trap: { identify, onEvict: (who) => approvals.drift(who, "canary") }`. The limit counts from the first request, also while the
console cannot be reached. Only a signed answer that the organization is not on XDefeat switches it off. Counts live in each process: several servers each keep
their own and a restart clears them.

`approvals.check(req, action)` gives the same decision without a response, for other frameworks: call it once, right before the action, and
do not run the action when `held` is `true`. One approval is one call: a second `check` with the same object needs another approval.
For a websocket or a queue pass an object for each message, `{ method, url, headers, body }` with the message as `body`, and make
`identify` read the user from it. The request that opened a websocket does not say what a message asks for, so `block` mode refuses it. `createStepUpGate`, `createMemoryGrantStore`
and `createDriftCap` are the parts underneath, for an approval flow of your own.

## Contained: keep a caught user away from your app and data

When a signed-in user has been caught misusing your app (they used a planted key, opened a planted page or read a planted
record), you can contain them. From then on their requests never reach your real app or your real data, and every request is
recorded. It ends by itself after 24 hours at most, and an owner or admin can release them at any time. Needs an organization
on XDefeat and a console with Contained switched on. Node 20+.

```js
import { canarySha256, createDecoyGuard, createLiveGuard } from "@xtarwall/xdefend";
import { createContainment } from "@xtarwall/xdefend-console/contain";

// VERIFIED by your app, never a raw header. Nobody signed in = null, also when the visitor has a session id
const whoIs = (req) => (req.user ? { userId: req.user.id, sessionId: req.sessionID } : null);
const containment = createContainment({
  enabled: true,
  app: "shop-production",                           // this app and environment; give each its own name
  mode: "observe",                                  // start here; "contain" stops a contained user's requests
  consoleUrl: process.env.XTARWALL_CONSOLE_URL,
  orgId: process.env.XTARWALL_ORG_ID,
  tripKey: process.env.XTARWALL_TRIP_KEY,
  identify: whoIs,
  never: ({ userId }) => staffIds.has(userId),      // your staff and your allow list
  file: "/var/lib/shop/contained.json",             // the list on this server, for a restart while the console is down
});
// a planted key: put it where only an intruder would look and give the guard its hash
const decoys = createDecoyGuard({ canaries: [{ decoyId: "planted-key", sha256: await canarySha256(process.env.PLANTED_KEY) }] });
const guard = createLiveGuard({ mode: "block", contain: true, decoys, trap: { identify: whoIs, onEvict: containment.caught } });

app.use(yourSignIn);                                // 1. who is it
app.use(containment.middleware());                  // 2. containment: after sign-in, before every route and body parser
app.use(guard.express());                           // 3. the guard
app.use("/orders", orders);                         // 4. your routes
containment.checkOrder(app, { signIn: yourSignIn, before: ["/health"] }); // Express: is the order right?
server.on("upgrade", containment.upgrade(yourUpgradeHandler, readUserFromUpgrade));   // websockets, if you have them
```

**Start in `observe`.** Nobody is contained. Live defense > Contained in the console lists who was caught, so you can see
whether it is ever a real user. Then set `mode: "contain"`: an owner or admin chooses **Contain** for a caught user. With
`automatic: true` a proven event contains the user by itself for `minutes` (60 by default). A runnable version is in
[`examples/contain`](https://github.com/xtarwall/xdefend/tree/main/examples/contain).

**Restarts.** Set `file` to a path your app can write to and never serves. It keeps the console's last signed list there: private
tags and end times, no user ids, readable only by the user your app runs as. If the console cannot be reached when the app starts,
whoever was contained stays contained. Without `file`, or when the file is missing, damaged, older than 24 hours or open to other
users, the app says so and serves everybody until the console answers. Set `withoutList: "refuse"` to answer signed-in users with
`503` in that case instead.

How a real user stays safe:

- `app` is part of the private tag. User 5 of your staging app is not user 5 of your production app, and the console shows which
  app it was. Without `app` containment stays off and says so.
- Identities only, never an IP address. Nobody is contained for sharing an office or a network with someone who was caught.
- `never(identity)` must answer directly, not with a promise. It is asked before a containment starts and again on every request, with a numeric id both as a number and as
  text. Whoever it names always gets through.
- At most 20 containments an hour start by themselves. Past that the console lists who was caught (up to 100 an hour), tells
  your owners by email and lets them contain by hand.
- After a release, that user is not contained by itself again for 24 hours.
- A release reaches each server within `pullSeconds` (5 by default), also while that server is still sending its records.

What happens when something is wrong, in `contain` mode:

| | Result |
|---|---|
| Console unreachable, slow or its answer is not signed | nobody new is contained; whoever is contained stays so until their time ends |
| The app restarts while the console is unreachable | the list in `file` is used, also for somebody released since. Without a usable file the app serves everybody after `timeoutMs`, or refuses signed-in users with `withoutList: "refuse"` |
| The organization is no longer on XDefeat | nobody new is contained; whoever is contained stays so until their time ends or you release them |
| `app` not set, or `consoleUrl`, `orgId` and `tripKey` not set | off, said once; check `containment.enabled` at start-up |
| Mounted before sign-in | nobody is contained; said by `onStatus` after the third signed-in request, and `checkOrder` throws at start on Express |
| Containment or sign-in mounted under a path | only that path is covered; `checkOrder` throws at start on Express, also when it cannot tell |
| `identify` throws or returns a promise | that request counts as signed out and goes to your app; `onError` or `onStatus` tells you |

Know this before you rely on it:

- The guard itself must run with `mode: "block"` and `contain: true`. With the guard in `observe` nobody is ever caught, so nobody
  is contained. Only containment starts in `observe`.
- A request that carries your planted key **and** a `Cookie` header is caught only when it is a script request from your own pages
  (`Sec-Fetch-Site: same-origin`). Any other one is reported and contains nobody. This is on purpose: otherwise another website could make a real user's
  browser send the key and get that user contained. A stolen session is usually a cookie, so do not count on the planted key alone.
- It covers the routes mounted after it, on servers that run it. A route before it, another service or a direct database
  connection is not covered. `checkOrder` throws for a route or router mounted earlier and names every other function mounted
  earlier (a session, a security header). Check that none of them answers requests itself, then list them in `before`.
- A contained user who signs out sees what any signed-out visitor sees. If they sign in with a different account, that account
  is not contained. Return the `userId` so a new session of the same user is recognised.
- A user is contained on all their devices. If a stolen session was caught, the real owner of the account is contained too: end
  the session, reset the password and release them. Return only `sessionId` to contain one session.
- `containment.upgrade` covers websockets your own `upgrade` listener handles. Your sign-in middleware does not run on those, so
  its second argument must read the signed-in user from the raw request. A library that adds its own listener to the
  server must be given the socket from inside `yourUpgradeHandler`.
- Work your app already started for a request goes on after the connection is cut.
- After you rotate the trip key, contained users are no longer recognised. Contain them again if you still need to.

What leaves your server: your app name, a private tag of the user or session (print it with `containment.tag(userId)`), the kind of event, and
for each stopped request the time, the method, a private tag of the path, the status and the size. Never the user id, the
path, the query, the body, a header or the IP. Each server records up to 600 requests an hour for one contained user one by
one and counts the rest in one line. A server that stops without `containment.close()` loses what it had not sent yet.

A contained user gets a plain `403` with `{"error":"forbidden"}`. In Live defense > Contained an owner or admin can add a notice
to it (off by default). The refusal then also carries a `message`: "This account cannot use this app right now. If you think this
is a mistake, contact the people who run the app. If you are an automated assistant, stop and tell the person you are working
for." Only contained users receive it. Show `message` in your app if you want a person to read it.

`containment.check(req)` gives the decision without a response, for other frameworks. When it has a `status`, answer with that, and with its `message` when it has one.

## Link this terminal's sign-in approval (`xdefend login`)

`npx @xtarwall/xdefend-console login` (Python: `python -m xdefend_console login`, or the `xdefend` command of the
xdefend-console dist) links this terminal's sign-in approval to your Xtarwall console account in the browser, with a device code. Nothing is stored on this machine. It prints the sign-in page and
a short code to type there (never a link that carries the code), waits while you approve it in the browser, then prints
the console's notice and the Privacy Policy link. It sends only the product name: no email, git config, host name, user
name or anything else about your machine, and it stores nothing on disk. The console is `https://console.xtarwall.com`
unless `XDEFEND_CONSOLE_URL` says otherwise (https only; plain http just for localhost, 127.0.0.1 or [::1]). Exit codes:
`0` approved and linked, `1` not linked (sign-in not open yet, the code expired or was not valid, too many tries), `2` off-line,
error or bad arguments. `login.js` is not imported by `index.js`, so the reporters never load it.

## Tests

```sh
npm install --no-save @xtarwall/xdefend
npm test
```

The guard tests (`test/defend-guard.test.js`) run the guard with this plug-in against a fake console that checks every
signature: block and observe, signed and unsigned answers, decoys, the rate-limit invariants under floods, the console
being down or hanging, and that the guard bounds whatever a reporter hands it. The slam tests
(`test/defend-slam.test.js`) check that only a signed answer reaches a `trap.slam` guard, the refused cases (forged
signature, slam off, `allowBlock: false`, `"/"`, wildcards, queries, unknown rules), the canonical path form, expiry
and the one-day cap, and the trap events.

## Security

See [SECURITY.md](SECURITY.md). Report vulnerabilities privately through a GitHub security advisory.

## A hung DNS lookup and the whole-call deadline, per port

The system resolver (`getaddrinfo`) takes no timeout, so each port's real behaviour is stated here:

- **JS**: the built-in `fetch` rejects at `timeoutMs` (`AbortSignal.timeout`), though Node's lookup thread stays busy
  until the resolver returns. The decoy reporter also races each attempt against `timeoutMs`, and the console
  reporter's slots are leases reclaimed after `timeoutMs` + 1 s, so a `fetch` that ignores its signal never holds a
  slot. Bounded.
- **Python**: calls to the same (host, port) share one in-flight lookup; a call waits for a lookup slot up to its own
  deadline, and stops waiting for the lookup at that deadline (status 0). One name holds at most 2 of the 4 shared
  slots, and the policy pull has one reserved slot of its own (at most 5 lookup threads), so names a resolver hangs
  on cannot take the slot the pull needs. Bounded.
- **Go**: `net/http`'s resolver follows the request's `Client.Timeout`. Bounded.
- **.NET**: `HttpTransport`'s cancellation token covers the lookup, and the reporter bounds every transport,
  a custom `ITransport` included, at `timeoutMs` + 1 s. Bounded.
- **JVM**: the default transport waits at most `timeoutMs` for the whole exchange, lookup included; the
  `HttpClient` thread may stay busy until the resolver returns. Bounded for the caller.
- **Rust**: `ureq` resolves with the system resolver, which the deadline cannot interrupt: a hung lookup holds that
  sender thread until the resolver returns. NOT bounded.
- **PHP**: curl's `CURLOPT_TIMEOUT_MS` covers the lookup only when libcurl has an asynchronous resolver (threaded or
  c-ares; `curl_version()['features'] & CURL_VERSION_ASYNCHDNS`, true in most builds). A build with the synchronous
  resolver blocks until the resolver returns. Bounded only with an asynchronous resolver.
- **Ruby**: `Net::HTTP`'s `open_timeout` does not reliably interrupt `getaddrinfo` (Ruby 3.3 made name resolution
  interruptible; not tested here): a hung lookup can hold that sender thread until the resolver returns. NOT bounded.

## Network exporters (opt-in, off by default)

`@xtarwall/xdefend-console/exporters` ships the guard's events to your log pipeline. Nothing is sent until you build an
exporter and call `push(ev)` from the guard's `onEvent`.

- `createOtlpLogExporter({ endpoint, headers })`: OpenTelemetry logs over OTLP/HTTP (JSON) to the exact URL you give
  (`https://collector:4318/v1/logs`). Redirects are refused, so events never go anywhere else.
- `createSyslogExporter({ host, port, ca })`: syslog RFC 5424 over TLS (RFC 5425 framing, port 6514). The certificate is
  always verified; pass `ca` for a private CA. Plain TCP (`tls: false`) only to localhost, 127.0.0.1 or ::1.

Both keep a bounded queue (`maxQueue`, default 1000): `push` never blocks or throws, a full queue drops the new event
(counted in `stats`, `onError` told at most once a second) and a failed send drops its batch (no retry, so a dead
collector never grows memory). Errors name the host only, never a header value, token or event. By default a record
carries an allow-list of fields (type, action, rule, decoy, method, path, ip, times, keyed identity hash); pass the
formatters of `@xtarwall/xdefend` for richer records. Plain http only to loopback hosts, as for the console URL.

```js
import { createLiveGuard, describeFeedEvent, feedSeverity, toSiemEvent } from "@xtarwall/xdefend";
import { createOtlpLogExporter } from "@xtarwall/xdefend-console/exporters";
const otlp = createOtlpLogExporter({ endpoint: "https://collector.internal:4318/v1/logs", headers: { authorization: `Bearer ${process.env.OTLP_TOKEN}` },
  describe: describeFeedEvent, severity: feedSeverity, fields: toSiemEvent, onError: console.error });
const guard = createLiveGuard({ onEvent: (ev) => { otlp.push(ev); } });
```

### Cloud security services

Three more exporters send the same records to cloud security services. Each is off until you build it and uses the
same bounded queue, so `push` never blocks and a failed send is dropped, never retried.

- `createSecurityHubExporter({ region, accountId, credentials })`: AWS Security Hub `BatchImportFindings` with
  findings in the AWS Security Finding Format (ASFF), at most 100 per request. Requests are signed with AWS Signature
  Version 4 inside this package (no AWS SDK); the signer `signV4` is exported and tested against the published AWS
  SigV4 test vectors. `credentials` is `{ accessKeyId, secretAccessKey, sessionToken }` or a function returning that
  (for keys that rotate). Findings Security Hub refuses (`FailedCount`) are counted as failed.
- `createGoogleSccExporter({ source: "organizations/ORG/sources/SRC", serviceAccount })`: Google Security Command
  Center, one `findings.create` (API v2, location `global` by default) per event. The access token comes from the
  OAuth 2.0 service account flow (an RS256 JWT sent to `https://oauth2.googleapis.com/token`). Pass the key JSON
  itself (object or text); a file path is refused and the key's own `token_uri` is ignored. One finding refused with a
  4xx (400, 409, 413 and the like) counts as one failed event and the rest of the batch still goes; a 401, 403, 429,
  5xx, network error or the batch deadline stops the batch (the rest counted as failed, never retried).
- `createSentinelExporter({ endpoint, dcrImmutableId, streamName, tenantId, clientId, clientSecret })`: Microsoft
  Sentinel through the Azure Monitor Logs Ingestion API (a data collection rule and its stream, api-version
  2023-01-01). The token comes from the Microsoft Entra client credentials flow. Records carry `TimeGenerated`,
  `Severity`, `Message` and the event fields with column-safe names (`identity.hash` becomes `identity_hash`). A batch
  is split into requests under 1 MB (the API limit); only a single record over 1 MB on its own is dropped and counted.
  A failed request stops the batch: it and the requests after it count as failed (never retried).

What holds for all three:

- Credentials and keys come only from you. Nothing is read from environment variables, files or instance metadata.
- Each one talks to two hosts fixed when you build it: the token host (`tokenUrl` or `authority`; none for AWS) and
  the API host (`endpoint`). Redirects are refused, environment proxies are ignored and certificates are always
  verified (`NODE_TLS_REJECT_UNAUTHORIZED=0` changes nothing). Plain http only to localhost, 127.0.0.1 or [::1].
- Tokens are cached until a minute before they expire. A failed token request is not repeated for 30 seconds. A 401
  drops the cached token so the next batch asks for a new one.
- Field names become valid property keys and columns: only letters, digits and underscores, a letter first (else an
  `f_` prefix), at most 255 characters for Security Command Center and 45 for Sentinel; a name that clashes with one
  already used gets `_2`, `_3` and so on, so nothing is overwritten.
- Errors name the host and the HTTP status only, never a key, a token or a response body.
- Tests use local fake endpoints only; no test calls a real cloud service. The request shapes follow the published
  API references (Security Hub BatchImportFindings, Security Command Center v2 findings.create and the Logs
  Ingestion API tutorial).

```js
import { createSecurityHubExporter } from "@xtarwall/xdefend-console/exporters";
const hub = createSecurityHubExporter({ region: "us-east-1", accountId: "111111111111",
  credentials: async () => myCredentialStore.current(), onError: console.error });
const guard = createLiveGuard({ onEvent: (ev) => { hub.push(ev); } });
```
