// @xtarwall/xdefend-console/approvals: a dangerous action waits for one yes from an owner or admin of your organization.
/** who is signed in, from a session or token your app VERIFIED: never a raw header */
export interface ApprovalIdentity { userId?: string | number | null; sessionId?: string | null }
/** an address that leads to a dangerous action. It is only watched: hold() is what stops the action. */
export interface DangerousAddress {
  /** the name you give hold() for it: lowercase letters, digits and _ . : - (at most 64), e.g. "customers.export" */
  action: string;
  /** the path and everything below it, e.g. "/api/export" */
  path: string;
  /** default: every method (a GET rule covers HEAD) */
  methods?: string[];
}
export type HeldReason = "approval_required" | "refused" | "approval_used" | "approval_expired" | "approval_invalid" | "too_many_requests" | "no_identity" | "no_tenant" | "unreadable_request" | "store_error";
export type ApprovalVerdict = { held: false; action: string | null; requestId?: string } | { held: true; status: 403; action: string | null; reason: HeldReason; requestId: string | null };
export interface ApprovalsOptions {
  /** nothing happens unless this is true */
  enabled: boolean;
  /** https://<your console>, your organization id and your trip key (the same three as createConsoleReporter). None set = off, said once. */
  consoleUrl?: string; orgId?: string; tripKey?: string;
  /** "observe" (default): nothing is held, the console shows what would have been. "block": hold until approved; refuse when the console cannot be reached. */
  mode?: "observe" | "block";
  /** a name for this app AND its environment, e.g. "shop-production": lowercase letters, digits and _ . - (at most 64). The
   *  approver sees it, and an approval given in one app is never valid in another. Give each app and environment its own. */
  app: string;
  /** addresses you know are dangerous. Nothing is refused because of them: middleware() lists the requests no hold() covered. */
  dangerous?: DangerousAddress[];
  identify: (req: any) => ApprovalIdentity | null | undefined;
  /** the customer or workspace a request is for, when one app serves several: 1 to 100 characters, returned directly. The approver
   *  sees it and an approval counts for that tenant only. Once set, block mode refuses a dangerous action that has none. */
  tenant?: (req: any) => string | number | null | undefined;
  /** a short note for the approver (at most 200 characters), e.g. "Export 1,204 customers". It is sent to your console: leave personal data out. */
  describe?: (req: any, action: string) => string | null | undefined;
  /** true if your routes are case-sensitive (for dangerous) */
  caseSensitive?: boolean;
  /** reads per signed-in user per hour on routes with reads(); drift() halves it for that user (kept in this process) */
  readLimit?: { perHour: number };
  /** per console call, 200 to 9000 (default 3000). A held action waits for at most two calls, three until the console has answered once */
  timeoutMs?: number;
  /** one line when approvals are off and why, each reason once (default console.warn) */
  onStatus?: (message: string) => void;
  onError?: (e: unknown) => void;
  onEvidence?: (ev: { action: string; payload: Record<string, unknown> }) => void;
  fetch?: typeof fetch; now?: () => number;
}
type Middleware = (req: any, res: any, next: (e?: unknown) => void) => void;
type Handler = (req: any, res: any, next: (e?: unknown) => void) => unknown;
export interface Approvals {
  readonly enabled: boolean;
  /** holds the action itself: app.post("/customers/:id/delete", approvals.hold("customers.delete", deleteCustomer)). In block mode
   *  the handler runs only for an approved request, whichever address led there. Without a handler it is a middleware: put it
   *  directly before the handler, after your sign-in check and body parser. The only thing here that can stop a request. */
  hold(action: string, handler: Handler): Handler;
  hold(action: string): Middleware;
  /** watches the addresses in dangerous and lists what was reached without a hold. It never refuses or delays anything. */
  middleware(): Middleware;
  /** counts a read against readLimit; past it: 429 in block mode, evidence only in observe mode */
  reads(): Middleware;
  /** a warning sign for this user: halves their read limit for 24 hours after the last sign */
  drift(who: string | number | ApprovalIdentity, kind: "owner_scope_miss" | "canary" | "route" | "record"): void;
  /** the private tag the Approvals page shows for this user */
  tag(who: string | number | ApprovalIdentity): string | null;
  /** the decision of hold() without a response, for other frameworks: call it once, right before the action (Node requests, or
   *  { method, url, headers, body, httpVersionMajor }) and do not run the action when held is true. One approval is one call: a
   *  second call with the same object needs another. For a websocket or a queue pass an object for each message, with the message
   *  as body. In block mode the request that opened a websocket is refused */
  check(req: any, action: string): Promise<ApprovalVerdict>;
}
export declare function createApprovals(opts: ApprovalsOptions): Approvals;

// the parts underneath, for an approval flow of your own
export interface GrantStore { spend(grantId: string, identityHash: string, action: string, expiresAtMs: number, nowMs: number): Promise<boolean> }
export interface StepUpGate {
  enabled: boolean;
  issue(a: { identity: string; action: string; scope: string; nowMs?: number }): { token: string; grantId: string; expiresAtMs: number };
  /** call it right before the action */
  check(req: any, action: string): Promise<{ ok: true; action: string | null; observed?: string } | { ok: false; status: 403; action: string; reason: string; scope: string | null }>;
  scopeOf(req: any): string | null;
  describeScope(req: any): { method: string; path: string; askedPath: string | null; hasQuery: boolean; bodyDigest: string; host: string; tenant: string; scope: string } | null;
}
export declare function createStepUpGate(opts: { enabled?: boolean; /** required once enabled: this app and environment */ app?: string; mode?: "observe" | "block" | (() => unknown); secret?: Uint8Array; ttlSeconds?: number; identify?: (req: any) => ApprovalIdentity | null | undefined;
  tenant?: (req: any) => string | number | null | undefined; store?: GrantStore; storeTimeoutMs?: number; onEvidence?: (ev: any) => void; onError?: (e: unknown) => void; now?: () => number }): StepUpGate;
export declare function createMemoryGrantStore(max?: number): GrantStore;
export declare function createDriftCap(opts: { enabled?: boolean; secret?: Uint8Array; base?: number; windowMs?: number; shrink?: number; floor?: number; driftMemoryMs?: number; maxIdentities?: number;
  onEvidence?: (ev: any) => void; onError?: (e: unknown) => void; now?: () => number }): { enabled: boolean; drift(identity: string, kind: string): number; take(identity: string, n?: number): { ok: boolean; ceiling: number; remaining: number }; ceilingOf(identity: string): number };
