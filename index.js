// @xtarwall/xdefend: the in-app guard (guard.js), its request rules (rules.js) and the decoy guard (client.js).
// Plain JavaScript, no dependencies, Web Crypto + fetch only: Node 20+ (Express, Connect, node:http) and Cloudflare
// Workers. Each file can also be copied into an app on its own (guard.js needs rules.js next to it).
export { createLiveGuard, sourceKey, DEFEND_KEY_CONTEXT, DEFEND_SIGNATURE_HEADER } from "./guard.js";
export { RULES, RULE_IDS, CONSOLE_TOGGLES, requestContext, matchRules } from "./rules.js";
export { createDecoyGuard, canarySha256 } from "./client.js";
