// An abhi store on Redis (or Valkey), for more than one server. No dependency:
// you pass a function that sends a raw command with your own client.
//
//   redisStore((...args) => client.sendCommand(args))   // node-redis
//   redisStore((...args) => client.call(...args))       // ioredis

// INCR and set the window in one step, so a counter can never be left without expiry.
const INCR = "local n = redis.call('INCR', KEYS[1]) if n == 1 then redis.call('PEXPIRE', KEYS[1], ARGV[1]) end return n";

export function redisStore(command, { prefix = "abhi:" } = {}) {
  const ms = (ttlMs) => String(Math.max(1, Math.ceil(ttlMs)));
  return {
    async get(key) {
      const v = await command("GET", prefix + key);
      return v === null ? undefined : Number(v);
    },
    async set(key, value, ttlMs) {
      await command("SET", prefix + key, String(value), "PX", ms(ttlMs));
    },
    async add(key, ttlMs) {
      return (await command("SET", prefix + key, "1", "PX", ms(ttlMs), "NX")) !== null;
    },
    async incr(key, ttlMs) {
      return Number(await command("EVAL", INCR, "1", prefix + key, ms(ttlMs)));
    },
  };
}
