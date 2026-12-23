// State abhi needs across requests: spent challenges (replay protection),
// rate-limit counters, honeypot bans, the attack-mode flag and the reverse-DNS
// cache.
//
// Any object with these async methods works, so a Redis / KV / Durable Object
// backed store can be dropped in for multi-instance deployments:
//   get(key) -> value | undefined
//   set(key, value, ttlMs)
//   add(key, ttlMs) -> true if the key was newly created, false if it existed
//   incr(key, ttlMs) -> new count (ttl set when the key is created)

export function memoryStore({ maxKeys = 200_000, sweepMs = 30_000 } = {}) {
  // What a flood pushes out first, second and last: rate-limit counters, spent
  // answers and strikes, then bans. An attacker can fill the first with bare
  // requests and the second with junk answers, but must not lift a ban by it.
  const tiers = [new Map(), new Map(), new Map()];
  const tierOf = (key) => tiers[/^(?:ban|sh):/.test(key) ? 2 : /^(?:sp|wt|st):/.test(key) ? 1 : 0];
  const size = () => tiers[0].size + tiers[1].size + tiers[2].size;
  const live = (e, now) => e && e.exp > now;

  // Swept on write, not on a timer: Workers forbid timers at module scope,
  // which is where guards get built.
  let swept = 0;
  const sweep = (now) => {
    swept = now;
    for (const m of tiers) for (const [k, e] of m) if (e.exp <= now) m.delete(k);
  };

  const room = () => {
    const now = Date.now(), full = size() >= maxKeys;
    // A sweep visits every key, so even a full store gets one a second at most.
    if (now - swept >= (full ? Math.min(1000, sweepMs) : sweepMs)) sweep(now);
    if (!full) return;
    // Still full: evict the oldest insertions (Map keeps insertion order).
    let drop = size() - maxKeys;
    if (drop < 0) return;
    drop += Math.ceil(maxKeys / 20);
    for (const m of tiers) {
      for (const k of m.keys()) {
        if (drop-- <= 0) return;
        m.delete(k);
      }
    }
  };

  return {
    async get(key) {
      const e = tierOf(key).get(key);
      if (!live(e, Date.now())) return undefined;
      return e.v;
    },
    async set(key, v, ttlMs) {
      room();
      tierOf(key).set(key, { v, exp: Date.now() + ttlMs });
    },
    async add(key, ttlMs) {
      const now = Date.now(), m = tierOf(key);
      if (live(m.get(key), now)) return false;
      room();
      m.set(key, { v: 1, exp: now + ttlMs });
      return true;
    },
    async incr(key, ttlMs) {
      const now = Date.now(), m = tierOf(key);
      const e = m.get(key);
      if (live(e, now)) {
        e.v++;
        return e.v;
      }
      room();
      m.set(key, { v: 1, exp: now + ttlMs });
      return 1;
    },
    close() {
      for (const m of tiers) m.clear();
    },
    get size() {
      return size();
    },
  };
}

/**
 * A shared store that stops answering must not collect every request of a
 * flood. After `ms` the call fails, and with it the request, as when the store
 * is down.
 */
export function withDeadline(store, ms) {
  const call = (op) => (...args) => new Promise((resolve, reject) => {
    const answer = store[op](...args);
    const timer = setTimeout(() => reject(new Error(`abhi: the store didn't answer in ${ms} ms`)), ms);
    Promise.resolve(answer).then(resolve, reject).finally(() => clearTimeout(timer));
  });
  return { get: call("get"), set: call("set"), add: call("add"), incr: call("incr") };
}
