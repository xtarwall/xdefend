# Keep a caught user away from your app and data

A small app with one planted key that no real user ever has. It needs an organization on XDefeat and a console with Contained
switched on.

1. `npm install @xtarwall/xdefend @xtarwall/xdefend-console`
2. Set `XTARWALL_CONSOLE_URL`, `XTARWALL_ORG_ID` and `XTARWALL_TRIP_KEY` (the same three the console reporter uses). Keep the
   trip key on the server.
3. `node server.mjs`, then `curl -H 'x-demo-user: 42' http://127.0.0.1:3000/`. You get the order.
4. Use the planted key: `curl -H 'x-demo-user: 42' -H 'authorization: Bearer demo-planted-key-0001' http://127.0.0.1:3000/`.
   In the console, Live defense > Contained lists the user under "Caught in the last 24 hours". `observe` mode contains
   nobody. The guard in this app is in block mode, so it also blocks the address that presented the key for a while: restart
   the app to use the same computer again.
5. Start it again with `CONTAIN_MODE=contain` and choose **Contain for 1 hour** in the console. Within seconds step 3 no longer
   returns the order for user 42. User 43 still gets it.
6. Optional: start it with `CONTAINED_FILE=/a/private/folder/contained.json` as well. Restart it while the console cannot be
   reached: user 42 is still contained.
7. Choose **Release**. User 42 is back within seconds.

`x-demo-user` stands in for your sign-in. In a real app `identify` must return a user your app has verified.
