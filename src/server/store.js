// State abhi needs across requests: spent challenges (replay protection),
// rate-limit counters, honeypot bans and the reverse-DNS cache.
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

  const sweep = () => {
    const now = Date.now();
    for (const [k, e] of m) if (e.exp <= now) m.delete(k);
  };
  const timer = setInterval(sweep, sweepMs);
  if (timer && typeof timer.unref === "function") timer.unref();

  const room = () => {
    if (m.size < maxKeys) return;
    sweep();
    // Still full: evict the oldest insertions (Map keeps insertion order).
    let drop = m.size - maxKeys + Math.ceil(maxKeys / 20);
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
      clearInterval(timer);
      m.clear();
    },
    get size() {
      return m.size;
    },
  };
}
