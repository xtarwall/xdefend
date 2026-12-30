// @xtarwall/xdefend-console/approvals: a dangerous action waits for one yes from an owner or admin of your organization.
/** who is signed in, from a session or token your app VERIFIED: never a raw header */
export interface ApprovalIdentity { userId?: string | number | null; sessionId?: string | null }
export interface DangerousAction {
  /** your name for it, shown to the approver: lowercase letters, digits and _ . : - (at most 64), e.g. "customers.export" */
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
  dangerous?: DangerousAction[];
  identify: (req: any) => ApprovalIdentity | null | undefined;
  /** the customer or workspace a request is for, when one app serves several: 1 to 100 characters, returned directly. The approver
   *  sees it and an approval counts for that tenant only. Once set, block mode refuses a dangerous action that has none. */
  tenant?: (req: any) => string | number | null | undefined;
  /** a short note for the approver (at most 200 characters), e.g. "Export 1,204 customers". It is sent to your console: leave personal data out. */
  describe?: (req: any, action: string) => string | null | undefined;
  /** true if your routes are case-sensitive */
  caseSensitive?: boolean;
  /** reads per signed-in user per hour on routes with reads(); drift() halves it for that user (kept in this process) */
  readLimit?: { perHour: number };
  /** per console call (default 3000) */
  timeoutMs?: number;
  /** one line when approvals are off and why, each reason once (default console.warn) */
  onStatus?: (message: string) => void;
  onError?: (e: unknown) => void;
  onEvidence?: (ev: { action: string; payload: Record<string, unknown> }) => void;
  fetch?: typeof fetch; now?: () => number;
}
type Middleware = (req: any, res: any, next: (e?: unknown) => void) => void;
export interface Approvals {
  readonly enabled: boolean;
  /** holds the paths listed in dangerous; mount it after your sign-in check, your body parser and whatever rewrites addresses or
   *  methods. A change to a dangerous address or method after it is refused in block mode (403, reason "rewritten"). */
  middleware(): Middleware;
  /** holds the one route it is mounted on, e.g. app.post("/customers/:id/delete", approvals.hold("customers.delete"), handler) */
  hold(action: string): Middleware;
  /** counts a read against readLimit; past it: 429 in block mode, evidence only in observe mode */
  reads(): Middleware;
  /** a warning sign for this user: halves their read limit for 24 hours after the last sign */
  drift(who: string | number | ApprovalIdentity, kind: "owner_scope_miss" | "canary" | "route" | "record"): void;
  /** the private tag the Approvals page shows for this user */
  tag(who: string | number | ApprovalIdentity): string | null;
  /** the decision without a response, for other frameworks: call it once the address and the method are final (Node requests, or { method, url, headers, body, httpVersionMajor }) */
  check(req: any): Promise<ApprovalVerdict>;
}
export declare function createApprovals(opts: ApprovalsOptions): Approvals;

// the parts underneath, for an approval flow of your own
export interface GrantStore { spend(grantId: string, identityHash: string, action: string, expiresAtMs: number, nowMs: number): Promise<boolean> }
export interface StepUpGate {
  enabled: boolean;
  ruleFor(req: any): DangerousAction | null;
  issue(a: { identity: string; action: string; scope: string; nowMs?: number }): { token: string; grantId: string; expiresAtMs: number };
  check(req: any): Promise<{ ok: true; action: string | null; observed?: string } | { ok: false; status: 403; action: string; reason: string; scope: string | null }>;
  scopeOf(req: any): string | null;
  describeScope(req: any): { method: string; path: string; decodedPath: string; query: string; bodyDigest: string; host: string; tenant: string; scope: string } | null;
  /** after req was let through: does this new address or method need an approval of its own? */
  movedTo(req: any, to: { url: string; baseUrl?: string; method?: string }): boolean;
}
export declare function createStepUpGate(opts: { enabled?: boolean; /** required once enabled: this app and environment */ app?: string; mode?: "observe" | "block" | (() => unknown); secret?: Uint8Array; rules?: DangerousAction[]; ttlSeconds?: number; identify?: (req: any) => ApprovalIdentity | null | undefined;
  tenant?: (req: any) => string | number | null | undefined; scopeOf?: (req: any) => string | null; caseSensitive?: boolean; store?: GrantStore; storeTimeoutMs?: number; onEvidence?: (ev: any) => void; onError?: (e: unknown) => void; now?: () => number }): StepUpGate;
export declare function createMemoryGrantStore(max?: number): GrantStore;
export declare function createDriftCap(opts: { enabled?: boolean; secret?: Uint8Array; base?: number; windowMs?: number; shrink?: number; floor?: number; driftMemoryMs?: number; maxIdentities?: number;
  onEvidence?: (ev: any) => void; onError?: (e: unknown) => void; now?: () => number }): { enabled: boolean; drift(identity: string, kind: string): number; take(identity: string, n?: number): { ok: boolean; ceiling: number; remaining: number }; ceilingOf(identity: string): number };
