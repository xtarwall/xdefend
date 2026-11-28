// Type declarations for @xtarwall/xdefend, written by hand from guard.js, rules.js and client.js.

/** What the guard and the rules read from one request. `headers` may be a plain object (node:http) or a Headers. */
export interface RequestInfo {
  method?: string;
  /** a path with query (`/a?b=c`) or an absolute URL */
  url?: string;
  path?: string;
  headers?: Record<string, string | string[] | undefined> | Headers;
  ip?: string;
  asn?: number;
  country?: string;
  /** a parsed body object, or a body text; read only when body inspection is on */
  body?: unknown;
}

/** The request context the rules read (built once per request by requestContext). */
export interface RequestContext {
  method: string;
  /** the path, percent-decoded once, leniently */
  path: string;
  /** the query, each key and value decoded on its own and rejoined */
  query: string;
  params: [string, string | null][];
  /** each raw '&' part that holds a '=', decoded whole */
  parts: string[];
  /** true when the raw URL carries an encoding no browser produces (overlong UTF-8, %u00XX) */
  malformed: boolean;
  header: (name: string) => string;
  /** the body as JSON text, at most maxBody characters, or "" */
  body: string;
  bodyObj?: unknown;
}

export interface Rule {
  id: string;
  family: string;
  title: string;
  test: (c: RequestContext) => boolean;
}

export declare const RULES: Rule[];
export declare const RULE_IDS: string[];
/** the rules an organization may switch off from its console (honoured only from a verified, signed pull) */
export declare const CONSOLE_TOGGLES: readonly string[];
export declare function requestContext(info: RequestInfo, opts?: { inspectBody?: boolean; maxBody?: number }): RequestContext;
/** the first rule the request matches, or null */
export declare function matchRules(ctx: RequestContext, rules?: Rule[]): Rule | null;

export interface DecoyHit { decoyId: string; kind: "route" | "canary" }

export interface DecoyGuardOptions {
  /** https://<your console>/api/decoy/trip */
  reportUrl: string;
  /** your organization id (UUID) */
  orgId: string;
  /** base64url, at least 32 bytes; keep it on the server */
  tripKey: string;
  routes?: { decoyId: string; path: string }[];
  /** sha256 hex of each canary value you planted (canarySha256(value)) */
  canaries?: { decoyId: string; sha256: string }[];
  records?: { decoyId: string; ref: string }[];
  /** default ["authorization", "x-api-key"] */
  credentialHeaders?: string[];
  /** 0 (default) = never block; otherwise hold a decoy toucher's IP with 403 in this process for that long (max 86,400) */
  blockSeconds?: number;
  fetch?: typeof fetch;
  now?: () => number;
  onError?: (e: unknown) => void;
  /** retries of a report the console answers 429 / 5xx or cannot be reached (default 4, max 4) */
  maxRetries?: number;
  sleep?: (ms: number) => Promise<void>;
}

export type NodeMiddleware = (req: any, res: any, next: () => void) => void;
export type WorkerHandler = (request: Request, env?: any, ctx?: { waitUntil(p: Promise<unknown>): void }) => Response | Promise<Response>;

export interface DecoyGuard {
  inspect(req: RequestInfo): Promise<DecoyHit | null>;
  /** report one touch (signed); resolves to the console's HTTP status, or 0 when it could not be reached */
  report(decoyId: string, req: RequestInfo): Promise<number>;
  /** call when your code reads a row; reports (and resolves true) when `ref` is one of your honey records */
  recordRead(ref: string | number, req?: RequestInfo): Promise<boolean>;
  isBlocked(ip: string | undefined): boolean;
  express(): NodeMiddleware;
  worker(handler: WorkerHandler): WorkerHandler;
}

export declare function createDecoyGuard(opts: DecoyGuardOptions): DecoyGuard;
/** sha256 hex of a string: turn a planted canary value into the hash you configure */
export declare function canarySha256(value: string): Promise<string>;

/** The console settings go together: all three = console mode; none = local-only mode (no network call of any kind).
 *  Giving only some of them, or an empty value, throws. */
export type LiveGuardOptions = LiveGuardBaseOptions & (
  | {
      /** https://<your console> */
      consoleUrl: string;
      /** your organization id (UUID) */
      orgId: string;
      /** base64url, at least 32 bytes; keep it on the server */
      tripKey: string;
    }
  | { consoleUrl?: undefined; orgId?: undefined; tripKey?: undefined }
);

export interface LiveGuardBaseOptions {
  /** local-only: the mode; with a console: the mode before a verified console answer (default "observe") */
  mode?: "observe" | "block";
  /** false = this guard never blocks, whatever the console says (default true) */
  allowBlock?: boolean;
  /** rule ids to leave out */
  disable?: string[];
  /** replace the shipped rule list */
  rules?: Rule[];
  /** a decoy guard (createDecoyGuard) whose touchers are blocked too */
  decoys?: Pick<DecoyGuard, "inspect" | "report">;
  /** how long a decoy toucher or a pulled source is blocked (default 600, max 86,400) */
  blockSeconds?: number;
  /** block mode: a source past `matches` in `perSeconds` gets 429 for `holdSeconds`; false = off */
  rateLimit?: { matches?: number; perSeconds?: number; holdSeconds?: number } | false;
  /** how often to pull mode and blocklist from the console (default 30; 0 = never) */
  pullSeconds?: number;
  /** per console call (default 3000) */
  timeoutMs?: number;
  /** console calls at once (default 16) */
  maxInFlight?: number;
  /** repeats of one (rule, action, source) within this window ride along as a count (default 5000) */
  coalesceMs?: number;
  /** check the parsed body in Node (default true) */
  inspectBody?: boolean;
  /** check a JSON body up to maxBody in a Worker (default false) */
  workerInspectBody?: boolean;
  /** body characters read (default 16,384, max 65,536) */
  maxBody?: number;
  /** how to read the client IP in Node (default req.ip, else the socket peer) */
  ipOf?: (req: any) => string | undefined;
  /** proxies you run in front of the app; X-Forwarded-For is then read that many entries from the right (default 0 = never) */
  proxyHops?: number;
  /** size of each in-memory source table (default 50,000) */
  maxSources?: number;
  fetch?: typeof fetch;
  now?: () => number;
  onError?: (e: unknown) => void;
}

export interface Decision {
  respond: null | { status: number; text: string; headers?: Record<string, string> };
  tasks: Promise<unknown>[];
  rule: string | null;
}

export interface LiveGuard {
  /** true in local-only mode (no consoleUrl, orgId or tripKey): the guard makes no network call of any kind */
  readonly local: boolean;
  /** decide one request; never throws */
  decide(info: RequestInfo, bodyOpts?: { inspectBody?: boolean; maxBody?: number }): Promise<Decision>;
  /** Express / Connect / node:http middleware */
  express(): NodeMiddleware;
  /** Cloudflare Worker: export default { fetch: guard.worker(yourHandler) } */
  worker(handler: WorkerHandler): WorkerHandler;
  mode(): "observe" | "block";
  isBlocked(ip: string | undefined): boolean;
  isHeld(ip: string | undefined): boolean;
  /** the rules switched off by the last verified console pull */
  consoleDisabled(): string[];
  pull(): Promise<unknown> | null;
  /** wait for every report still queued or in flight (tests; a graceful shutdown) */
  drain(): Promise<void>;
  sources(): { blocked: number; held: number; counting: number; networks: number; heapNodes: number; overflowTokens: number };
  /** the ids of the rules this guard checks */
  rules: string[];
}

export declare function createLiveGuard(opts?: LiveGuardOptions): LiveGuard;
/** the key a source is blocked and counted by: IPv4 as is, IPv4-mapped IPv6 as its IPv4, other IPv6 as its /64 */
export declare function sourceKey(ip: string): string | undefined;
export declare const DEFEND_KEY_CONTEXT: string;
export declare const DEFEND_SIGNATURE_HEADER: string;
