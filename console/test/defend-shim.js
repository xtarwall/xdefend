// Test shim: builds the guard the way an app does now (the core plus the console plug-in) from the option names the
// guard took before the split (consoleUrl, orgId, tripKey, fetch, pullSeconds, ... on the guard itself). Every older
// guard and decoy test runs through it unchanged, which is the parity proof: the plug-in behaves as the built-in
// console code did.
// @ts-ignore: plain JS
import { createLiveGuard as coreLiveGuard } from "@xtarwall/xdefend";
// @ts-ignore: plain JS
import { createDecoyGuard as coreDecoyGuard } from "@xtarwall/xdefend";
// @ts-ignore: plain JS
import { createConsoleReporter, createDecoyReporter } from "../console.js";
export { createConsoleReporter, createDecoyReporter, coreLiveGuard, coreDecoyGuard };

const LIVE_CONSOLE = ["consoleUrl", "orgId", "tripKey", "fetch", "pullSeconds", "timeoutMs", "maxInFlight", "coalesceMs"];
const pick = (o                         , ks          ) => Object.fromEntries(ks.filter((k) => o[k] !== undefined).map((k) => [k, o[k]]));
const omit = (o                         , ks          ) => Object.fromEntries(Object.entries(o).filter(([k]) => !ks.includes(k)));

/** the old createLiveGuard options, mapped onto createLiveGuard({ ..., reporter: createConsoleReporter(...) }). */
export function createLiveGuard(opts      = {}) {
  if (!opts || typeof opts !== "object") return coreLiveGuard(opts);
  const o = { ...opts };  // own properties only, as the guard reads them
  const consoleGiven = ["consoleUrl", "orgId", "tripKey"].some((k) => o[k] !== undefined && o[k] !== null);
  if (!consoleGiven) return coreLiveGuard(omit(o, LIVE_CONSOLE));
  const reporter = createConsoleReporter({ ...pick(o, LIVE_CONSOLE), ...pick(o, ["now"]) });
  return coreLiveGuard({ ...omit(o, LIVE_CONSOLE), reporter });
}
const DECOY_CONSOLE = ["reportUrl", "orgId", "tripKey", "fetch", "maxRetries", "sleep"];
/** the old createDecoyGuard options, mapped onto createDecoyGuard({ ..., reporter: createDecoyReporter(...) }). */
export function createDecoyGuard(opts      = {}) {
  const o = { ...opts };
  if (o.reportUrl === undefined) return coreDecoyGuard(omit(o, DECOY_CONSOLE));
  const reporter = createDecoyReporter({ ...pick(o, DECOY_CONSOLE), ...pick(o, ["now", "onError"]) });
  return coreDecoyGuard({ ...omit(o, DECOY_CONSOLE), reporter });
}
