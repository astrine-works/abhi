import type { Guard, Options, Store } from "./index.js";

/** The Durable Object behind the store. Export it from your Worker. */
export class AbhiStore {
  constructor(ctx: any, env: any);
  get(key: string): number | undefined;
  set(key: string, value: number, ttlMs: number): Promise<void>;
  add(key: string, ttlMs: number): Promise<boolean>;
  incr(key: string, ttlMs: number): Promise<number>;
  alarm(): Promise<void>;
}

export function durableStore(namespace: any, options?: { shards?: number }): Store;
export function cloudflare(options?: Options): (env: object) => Guard;
