// @xtarwall/xdefend-console/contain: a caught identity is kept away from your real app and data until its time ends or you release it.
/** who is signed in, from a session or token your app VERIFIED: never a raw header. Give the user id when you have one. */
export interface ContainedIdentity { userId?: string | number | null; sessionId?: string | number | null }
export interface ContainmentOptions {
  /** nothing happens unless this is true */
  enabled: boolean;
  /** https://<your console>, your organization id and your trip key (the same three as createConsoleReporter). None set = off, said once. */
  consoleUrl?: string; orgId?: string; tripKey?: string;
  /** a name for this app AND its environment, e.g. "shop-production": lowercase letters, digits and _ . - (at most 64). It is part
   *  of every private tag, so the same user in another app is somebody else. Without it containment stays off and says so. */
  app: string;
  /** "observe" (default): nothing is stopped, the console shows who was caught. "contain": a contained identity's requests never reach your code. */
  mode?: "observe" | "contain";
  /** synchronous; null when nobody is signed in */
  identify: (req: any) => ContainedIdentity | string | number | null | undefined;
  /** true for your staff, your allow list and anyone who must never be contained; checked at the start and on every request. A
   *  numeric id is asked about as a number and as text */
  never: (identity: any) => boolean;
  /** true: a proven event contains the identity by itself. Default false: an owner or admin decides in the console. */
  automatic?: boolean;
  /** how long an automatic containment lasts: 1 to 1440 (24 hours), default 60 */
  minutes?: number;
  /** where to keep the console's last signed list on this server, so a restart while the console is down still knows who is
   *  contained. A path your app can write to and never serves. Tags and end times only, mode 600. */
  file?: string;
  /** what to do in contain mode while neither the console nor the file says who is contained: "serve" everybody (default) or
   *  "refuse" signed-in users with 503 */
  withoutList?: "serve" | "refuse";
  /** how often the console's list is read: 1 to 30, default 5. A release reaches this server within this time. */
  pullSeconds?: number;
  /** per console call (default 3000); at start, contain mode waits this long at most for the first list */
  timeoutMs?: number;
  /** one line when it is off, or mounted in the wrong place, and why; each reason once (default console.warn) */
  onStatus?: (message: string) => void;
  onError?: (e: unknown) => void;
  fetch?: typeof fetch; now?: () => number;
}
export interface Containment {
  readonly enabled: boolean;
  /** mount it after your sign-in and before every route */
  middleware(): (req: any, res: any, next: (e?: unknown) => void) => void;
  /** wraps your server's "upgrade" listener (websockets). identify reads the signed-in user from the raw upgrade request (your sign-in middleware does not run on it) */
  upgrade(handler: (req: any, socket: any, head: any) => void, identify: ContainmentOptions["identify"]): (req: any, socket: any, head: any) => void;
  /** for other frameworks: when there is a status, answer with it and do not run your handler (503 = withoutList "refuse") */
  check(req: any): Promise<{ contained: false; status?: 503 } | { contained: true; status: 403; message?: string }>;
  /** pass it to the guard as trap.onEvict */
  caught(identity: ContainedIdentity, ctx: { readonly reason: string }): Promise<void>;
  /** Express: call it when every route is mounted. signIn = your sign-in middleware; before = public route paths, routers and
   *  functions that may come first. Both containment and sign-in must be mounted on the whole app, not under a path. A wrong or
   *  unreadable order throws in contain mode and is said in observe mode. Other functions mounted before are named by onStatus. */
  checkOrder(app: any, o: { signIn: (...a: any[]) => unknown; before?: unknown[] }): void;
  /** resolves once the first list was read, or could not be */
  ready(): Promise<void>;
  /** sends what is still unsent and stops; call it when your server shuts down */
  close(): Promise<void>;
  /** the private tag the Contained page shows for this user */
  tag(who: ContainedIdentity | string | number): string | null;
}
/** the fixed words of the optional notice, off until an owner or admin switches it on in the console */
export declare const NOTICE: string;
export declare function createContainment(opts: ContainmentOptions): Containment;
