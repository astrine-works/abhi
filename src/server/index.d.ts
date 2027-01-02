import type { IncomingMessage, ServerResponse } from "node:http";

export type ProtectionLevel = "relaxed" | "balanced" | "strict";
export type BotCategory = "filter" | "scanner" | "ai" | "seo" | "search" | "preview" | "tool" | "headless" | "generic";
export type BotAction = "allow" | "block" | "challenge" | "verify";
export type NetworkList = "allow" | "block" | "filter" | "datacenter";
export type NetworkAction = "allow" | "block" | "risky";
export type Range = string | { cidr: string; label?: string };

export interface Store {
  get(key: string): number | undefined | Promise<number | undefined>;
  set(key: string, value: number, ttlMs: number): unknown;
  /** Atomic. `true` if the key is new. */
  add(key: string, ttlMs: number): boolean | Promise<boolean>;
  /** Atomic. Starts at 1; `ttlMs` only counts from the first call. */
  incr(key: string, ttlMs: number): number | Promise<number>;
}

/** What `protect` and `blocked.handler` get. */
export interface Context {
  method: string;
  url: URL;
  headers: Headers;
  ip: string;
  /** What limits and bans are counted by, such as "203.0.113.9/32". */
  client: string;
  https: boolean;
  /** HTTPS or localhost. */
  secure: boolean;
  /** A page load, as opposed to a script's request. */
  navigation: boolean;
}

export interface LogEvent {
  type: "challenge" | "pass" | "step-up" | "fail" | "block" | "ban" | "allow" | "attack";
  ip: string;
  ua: string;
  path: string;
  reasons: string[];
  score?: number;
  tier?: number;
  ms?: number;
  kind?: "gate" | "widget";
  id?: string;
}

export interface BrandingOptions {
  /** Look of the checking and built-in blocked pages. Default `"ring"`. */
  style?: "ring" | "segments" | "glyphs";
  /** An image path on your site (`"/logo.svg"`), an https URL or a `data:image/…` URI. */
  logo?: string;
  /** Shown instead of the hostname. */
  name?: string;
  /** Accent colour as hex, e.g. `"#1e90ff"`. Also used by the form widget. */
  color?: string;
}

export interface BlockedOptions {
  dir?: string;
  file?: string;
  html?: string;
  redirect?: boolean | string;
  title?: string;
  heading?: string;
  message?: string;
  status?: number;
  csp?: string;
  reload?: boolean;
  handler?: (ctx: Context, info: { id: string; reason: string; code: string }) => Response | null | undefined | Promise<Response | null | undefined>;
}

export interface ShieldOptions {
  attackAt?: number;
  attackMs?: number;
  extraBits?: number;
  attackPassTTL?: number;
  maxNewPerSecond?: number;
  maxUnsolved?: number;
}

export interface Options {
  /** At least 16 characters, the same on every instance. Random if left out. */
  secret?: string;
  protection?: ProtectionLevel;
  protect?: (ctx: Context) => boolean | Promise<boolean>;
  trustProxy?: boolean | number | "cloudflare" | "bunny";
  store?: Store;
  log?: (event: LogEvent) => unknown;
  panel?: string | { password?: string; refresh?: number };
  bots?: Partial<Record<BotCategory, BotAction>>;
  allowSearchEngines?: boolean;
  ranges?: Partial<Record<NetworkList, Range[]>>;
  networks?: Partial<Record<NetworkList, NetworkAction>>;
  tokenTTL?: number;
  bind?: "subnet" | "exact" | "none";
  cookie?: string;
  prefix?: string;
  pow?: { N?: number; r?: number; count?: number; bits?: number[] };
  thresholds?: { stepUp?: number; block?: number };
  /** By reason, without its details: `{ "sig:devtools-protocol": "block", "sig:layout": 0 }`. */
  scores?: Record<string, number | "block">;
  challengeTTL?: number;
  rateLimit?: { windowMs?: number; challenges?: number; verifies?: number };
  passLimit?: number | false;
  clientLimit?: number | false;
  limiter?: (client: string) => boolean | Promise<boolean>;
  strikes?: number;
  banMs?: number;
  shield?: boolean | ShieldOptions;
  blocked?: string | BlockedOptions;
  status?: number;
  title?: string;
  brand?: boolean;
  branding?: BrandingOptions;
}

export type NodeMiddleware = (req: IncomingMessage, res: ServerResponse, next?: (err?: unknown) => void) => Promise<unknown>;
export type FetchHandler = (request: Request, info?: { ip?: string; remoteAddress?: string }) => Promise<Response | null>;

export interface ApiGuard {
  fetch: FetchHandler;
  node(): NodeMiddleware;
}

export interface Guard {
  /** Resolves to the response to send, or `null` to let the request through. */
  fetch: FetchHandler;
  node(): NodeMiddleware;
  api(options?: { limit?: number; windowMs?: number; captcha?: boolean; name?: string }): ApiGuard;
  /** Pass the request too: the token then only works for whoever solved it. */
  validate(token: string | null | undefined, request?: Request | IncomingMessage, info?: { ip?: string; remoteAddress?: string }):
    Promise<{ ok: true; score: number } | { ok: false; replay?: true; binding?: true }>;
  isVerified(request: Request | IncomingMessage, info?: { ip?: string; remoteAddress?: string }): Promise<boolean>;
  preload(): Promise<void>;
  flooding(ip: string): boolean;
  connecting(ip: string): boolean;
  handle(ctx: Context & { readBody(max: number): Promise<string> }): Promise<Response | null>;
  readonly store: Store;
  readonly config: Readonly<Options>;
}

export function abhi(options?: Options): Guard;
export default abhi;

export function memoryStore(options?: { maxKeys?: number; sweepMs?: number }): Store & { close(): void; readonly size: number };
export function classifyUA(ua: string): { cat: BotCategory; name: string } | null;
export function parseUA(ua?: string): { engine: string; browser: string; os: string; mobile: boolean; major: number; webview: boolean };
export const UA_SIGNATURES: { cat: BotCategory; name: string; re: RegExp }[];
export const FILTER_NETWORKS: { cidr: string; label: string }[];
