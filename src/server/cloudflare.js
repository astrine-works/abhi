// abhi on Cloudflare Workers.
//
//   import { cloudflare, AbhiStore } from "@astrine-works/abhi/cloudflare";
//   export { AbhiStore };
//   const abhiFor = cloudflare({ shield: true });
//
//   export default {
//     async fetch(request, env) {
//       const blocked = await abhiFor(env).fetch(request);
//       return blocked || fetch(request);
//     },
//   };
//
// Bindings, all read from `env`:
//   ABHI_SECRET  secret, required
//   ABHI_STORE   Durable Object namespace for AbhiStore. Without it every
//                isolate keeps its own replay, ban and rate-limit state.
//   ABHI_LIMIT   rate limiting binding, optional: drops floods per client
//                before any other work. Its counts are approximate and per
//                Cloudflare location.
//
// Needs the `nodejs_compat` compatibility flag.

import { DurableObject } from "cloudflare:workers";
import { abhi } from "./index.js";

const SWEEP_MS = 60_000;

/** The store, as a Durable Object: one thread and synchronous SQL, so `add` and `incr` are atomic. */
export class AbhiStore extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.sql.exec("CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v INTEGER NOT NULL, exp INTEGER NOT NULL)");
    this.armed = false;
  }

  get(key) {
    return this.sql.exec("SELECT v FROM kv WHERE k = ? AND exp > ?", key, Date.now()).toArray()[0]?.v;
  }

  async set(key, value, ttlMs) {
    this.sql.exec("INSERT OR REPLACE INTO kv (k, v, exp) VALUES (?, ?, ?)", key, value, Date.now() + ttlMs);
    await this.arm();
  }

  async add(key, ttlMs) {
    if (this.get(key) !== undefined) return false;
    await this.set(key, 1, ttlMs);
    return true;
  }

  async incr(key, ttlMs) {
    const now = Date.now();
    // An expired row restarts at 1 with a fresh window.
    const { v } = this.sql.exec(
      "INSERT INTO kv (k, v, exp) VALUES (?1, 1, ?2) ON CONFLICT(k) DO UPDATE SET " +
        "v = CASE WHEN exp > ?3 THEN v + 1 ELSE 1 END, exp = CASE WHEN exp > ?3 THEN exp ELSE ?2 END RETURNING v",
      key, now + ttlMs, now,
    ).one();
    await this.arm();
    return v;
  }

  async arm() {
    if (this.armed) return;
    this.armed = true;
    // An object that was evicted and is back may still have one. Setting it
    // again each time would keep putting the sweep off.
    if ((await this.ctx.storage.getAlarm()) === null) await this.ctx.storage.setAlarm(Date.now() + SWEEP_MS);
  }

  async alarm() {
    this.armed = false;
    this.sql.exec("DELETE FROM kv WHERE exp <= ?", Date.now());
    if (this.sql.exec("SELECT 1 FROM kv LIMIT 1").toArray().length) await this.arm();
  }
}

// FNV-1a: spreads keys over shards. A key always lands on the same one.
function hash(key) {
  let h = 0x811c9dc5;
  for (let i = 0; i < key.length; i++) h = Math.imul(h ^ key.charCodeAt(i), 0x01000193);
  return h >>> 0;
}

/** An abhi store backed by `AbhiStore`, spread over `shards` objects so no single one is a bottleneck. */
export function durableStore(namespace, { shards = 16 } = {}) {
  const at = (key) => namespace.getByName(`abhi-${hash(key) % shards}`);
  return {
    get: (key) => at(key).get(key),
    set: (key, value, ttlMs) => at(key).set(key, value, ttlMs),
    add: (key, ttlMs) => at(key).add(key, ttlMs),
    incr: (key, ttlMs) => at(key).incr(key, ttlMs),
  };
}

/**
 * Returns `(env) => guard`. The guard is built on first use, because secrets
 * and bindings only exist inside a request, then reused. Takes every `abhi()`
 * option; yours override the ones derived from `env`.
 */
export function cloudflare(options = {}) {
  const guards = new WeakMap();
  return (env) => {
    let guard = guards.get(env);
    if (guard) return guard;
    // A random per-isolate secret would reject challenges issued by other isolates.
    if (!options.secret && !env.ABHI_SECRET) throw new Error("abhi: set the ABHI_SECRET secret");
    guard = abhi({
      secret: env.ABHI_SECRET,
      trustProxy: "cloudflare",
      store: env.ABHI_STORE && durableStore(env.ABHI_STORE),
      limiter: env.ABHI_LIMIT && (async (key) => (await env.ABHI_LIMIT.limit({ key })).success),
      ...options,
    });
    guards.set(env, guard);
    return guard;
  };
}
