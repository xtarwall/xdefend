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
  identify: (req) => req.user,
  describe: () => "Export the customer list",
  onError: (e) => console.error("approvals:", e.message),
});
// the hold is around the code that does it, so it does not matter which address leads here
const exportCustomers = approvals.hold("customers.export", (req, res) => {
  res.setHeader("content-type", "text/plain");
  res.end("id,name\n1,Ada\n");
});

createServer((req, res) => {
  // DEMO ONLY: a real app reads the user from a session it has verified, never from a header
  req.user = req.headers["x-demo-user"] ? { userId: req.headers["x-demo-user"] } : null;
  if (req.url === "/export" || req.url === "/old-export") return exportCustomers(req, res);
  res.end("hello\n");
}).listen(Number(process.env.PORT ?? 3000), "127.0.0.1", function () { console.log(`http://127.0.0.1:${this.address().port}`); });
