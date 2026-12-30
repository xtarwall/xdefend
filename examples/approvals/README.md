# Hold a dangerous action until someone approves it

A small app where exporting the customer list needs an approval. The hold is around the handler, so both of its addresses
(`/export` and `/old-export`) are covered. It needs an organization on XDefeat and a console with Approvals
switched on.

1. `npm install @xtarwall/xdefend-console`
2. Set `XTARWALL_CONSOLE_URL`, `XTARWALL_ORG_ID` and `XTARWALL_TRIP_KEY` (the same three the console reporter uses). Keep the
   trip key on the server.
3. `node server.mjs`, then `curl -H 'x-demo-user: 42' http://127.0.0.1:3000/export`. You get the export: `observe` mode holds
   nothing. In the console, Live defense > Approvals shows it under Recent as "Watched, not held".
4. Start it again with `APPROVALS_MODE=block` and repeat the `curl`. Now it answers 403 and the request waits in the console.
5. Choose **Approve once**. Repeat the `curl` within 15 minutes: the export comes through. Repeat it again: held again.

`x-demo-user` stands in for your sign-in. In a real app `identify` must return a user your app has verified.
