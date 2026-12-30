// A tiny app with one dangerous action: GET /export. Node 20+, no framework.
//   npm install @xtarwall/xdefend-console
//   XTARWALL_CONSOLE_URL=... XTARWALL_ORG_ID=... XTARWALL_TRIP_KEY=... node server.mjs
import { createServer } from "node:http";
import { createApprovals } from "@xtarwall/xdefend-console/approvals";

const approvals = createApprovals({
  enabled: true,
  app: process.env.APP_NAME ?? "approvals-example",   // each app and environment needs its own name; the approver sees it
  mode: process.env.APPROVALS_MODE ?? "observe",      // "block" holds the action until it is approved
  consoleUrl: process.env.XTARWALL_CONSOLE_URL,
  orgId: process.env.XTARWALL_ORG_ID,
  tripKey: process.env.XTARWALL_TRIP_KEY,
  dangerous: [{ action: "customers.export", path: "/export" }],
  identify: (req) => req.user,
  describe: () => "Export the customer list",
  onError: (e) => console.error("approvals:", e.message),
});
const hold = approvals.middleware();

createServer((req, res) => {
  // DEMO ONLY: a real app reads the user from a session it has verified, never from a header
  req.user = req.headers["x-demo-user"] ? { userId: req.headers["x-demo-user"] } : null;
  hold(req, res, () => {
    res.setHeader("content-type", "text/plain");
    res.end(req.url.startsWith("/export") ? "id,name\n1,Ada\n" : "hello\n");
  });
}).listen(Number(process.env.PORT ?? 3000), "127.0.0.1", function () { console.log(`http://127.0.0.1:${this.address().port}`); });
