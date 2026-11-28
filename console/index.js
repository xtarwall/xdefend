// @xtarwall/xdefend-console: the optional console plug-in for @xtarwall/xdefend. The only part of XDefend that talks to
// the network: it signs and sends the guard's events and decoy touches to your Xtarwall console, pulls the console's
// signed answers and hands the guard only the ones that verify. Plain JavaScript, no dependencies, Web Crypto + fetch.
export { createConsoleReporter, createDecoyReporter, DEFEND_KEY_CONTEXT, DEFEND_SIGNATURE_HEADER, DECOY_SIGNATURE_HEADER } from "./console.js";
