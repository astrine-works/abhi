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
  const m = new Map();
  const live = (e, now) => e && e.exp > now;
  // Losing these re-opens replay or lifts a ban, so a flood evicts them last.
  const KEEP = /^(?:sp|wt|ban|sh):/;

  // Swept on write, not on a timer: Workers forbid timers at module scope,
  // which is where guards get built.
  let swept = 0;
  const sweep = (now) => {
    swept = now;
    for (const [k, e] of m) if (e.exp <= now) m.delete(k);
  };

  const room = () => {
    const now = Date.now();
    if (m.size >= maxKeys || now - swept >= sweepMs) sweep(now);
    if (m.size < maxKeys) return;
    // Still full: evict the oldest insertions (Map keeps insertion order).
    let drop = m.size - maxKeys + Math.ceil(maxKeys / 20);
    for (const k of m.keys()) {
      if (drop <= 0) return;
      if (!KEEP.test(k)) { m.delete(k); drop--; }
    }
    for (const k of m.keys()) {
      if (drop-- <= 0) break;
      m.delete(k);
    }
  };

  return {
    async get(key) {
      const e = m.get(key);
      if (!live(e, Date.now())) return undefined;
      return e.v;
    },
    async set(key, v, ttlMs) {
      room();
      m.set(key, { v, exp: Date.now() + ttlMs });
    },
    async add(key, ttlMs) {
      const now = Date.now();
      if (live(m.get(key), now)) return false;
      room();
      m.set(key, { v: 1, exp: now + ttlMs });
      return true;
    },
    async incr(key, ttlMs) {
      const now = Date.now();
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
      m.clear();
    },
    get size() {
      return m.size;
    },
  };
}
