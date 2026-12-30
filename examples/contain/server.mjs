// A tiny app where a caught user is contained: their requests stop before the app's own code. Node 20+, no framework.
//   npm install @xtarwall/xdefend @xtarwall/xdefend-console
//   XTARWALL_CONSOLE_URL=... XTARWALL_ORG_ID=... XTARWALL_TRIP_KEY=... node server.mjs
import { createServer } from "node:http";
import { canarySha256, createDecoyGuard, createLiveGuard } from "@xtarwall/xdefend";
import { createContainment } from "@xtarwall/xdefend-console/contain";

// a planted key that no real user ever has; whoever presents it found it somewhere they should not have looked
const PLANTED_KEY = process.env.PLANTED_KEY ?? "demo-planted-key-0001";

const containment = createContainment({
  enabled: true,
  app: process.env.APP_NAME ?? "contain-example",     // each app and environment needs its own name; the console shows it
  mode: process.env.CONTAIN_MODE ?? "observe",        // "contain" stops a contained user's requests
  automatic: process.env.CONTAIN_AUTOMATIC === "1",   // otherwise an owner or admin decides in the console
  consoleUrl: process.env.XTARWALL_CONSOLE_URL,
  orgId: process.env.XTARWALL_ORG_ID,
  tripKey: process.env.XTARWALL_TRIP_KEY,
  identify: (req) => req.user,
  never: ({ userId }) => userId === "staff-1",         // your staff and your allow list
  file: process.env.CONTAINED_FILE,                    // optional: the list on this server, for a restart while the console is down
  onError: (e) => console.error("containment:", e.message),
});
const guard = createLiveGuard({
  mode: "block", contain: true,
  decoys: createDecoyGuard({ canaries: [{ decoyId: "planted-key", sha256: await canarySha256(PLANTED_KEY) }] }),
  trap: { identify: (req) => req.user, onEvict: containment.caught },
  onError: (e) => console.error("guard:", e.message),
});
const contain = containment.middleware(), protect = guard.express();

const server = createServer((req, res) => {
  // 1. sign-in. DEMO ONLY: a real app reads the user from a session it has verified, never from a header
  req.user = req.headers["x-demo-user"] ? { userId: req.headers["x-demo-user"] } : null;
  // 2. containment, 3. the guard, 4. your app
  contain(req, res, () => protect(req, res, () => {
    res.setHeader("content-type", "text/plain");
    res.end("order 1: Ada, 42.00\n");
  }));
});
server.listen(Number(process.env.PORT ?? 3000), "127.0.0.1", function () { console.log(`http://127.0.0.1:${this.address().port}`); });
process.once("SIGTERM", async () => { server.close(); await containment.close(); process.exit(0); });
