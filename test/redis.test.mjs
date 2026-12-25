import assert from "node:assert/strict";
import test from "node:test";
import { redisStore } from "../src/server/redis.js";

// A stand-in for a Redis client. It keeps its own clock, so a test can jump
// past an expiry instead of sleeping. Only the four commands redis.js sends
// are handled; anything else is a bug in the test or the store.
function fakeRedis() {
  const data = new Map(); // key -> { v, exp }
  let now = 0;
  let expiries = 0; // how often the INCR script set a fresh window

  const live = (key) => {
    const e = data.get(key);
    return e && e.exp > now ? e : null;
  };

  async function command(...args) {
    const [op, key] = args;
    if (op === "GET") return live(key)?.v ?? null;
    if (op === "SET") {
      const v = args[2];
      const px = Number(args[4]);
      if (args[5] === "NX" && live(key)) return null;
      data.set(key, { v, exp: now + px });
      return "OK";
    }
    if (op === "EVAL") {
      // local n = INCR; if n == 1 then PEXPIRE ... end; return n
      const px = Number(args[4]);
      const e = live(key);
      const n = e ? Number(e.v) + 1 : 1;
      if (e) e.v = String(n);
      else data.set(key, { v: String(n), exp: now + px });
      if (n === 1) expiries++;
      return n;
    }
    throw new Error(`fake redis: unexpected command ${op}`);
  }

  return { command, data, advance: (ms) => { now += ms; }, get expiries() { return expiries; } };
}

test("redisStore reads back what it wrote, and a missing key is undefined", async () => {
  const fake = fakeRedis();
  const store = redisStore(fake.command);
  assert.equal(await store.get("nope"), undefined);
  await store.set("k", 7, 60_000);
  assert.equal(await store.get("k"), 7);
  await store.set("k", 8, 60_000);
  assert.equal(await store.get("k"), 8);
});

test("redisStore keys carry the prefix, which can be changed", async () => {
  const fake = fakeRedis();
  await redisStore(fake.command).set("ban:1.2.3.4", 2, 60_000);
  assert.deepEqual([...fake.data.keys()], ["abhi:ban:1.2.3.4"]);
  await redisStore(fake.command, { prefix: "mine:" }).set("k", 1, 60_000);
  assert.equal(fake.data.has("mine:k"), true);
});

test("redisStore ttl is an integer number of milliseconds, at least 1", async () => {
  const fake = fakeRedis();
  const store = redisStore(fake.command);
  await store.set("k", 1, 1500.9); // rounds up to 1501
  fake.advance(1500);
  assert.equal(await store.get("k"), 1);
  fake.advance(1);
  assert.equal(await store.get("k"), undefined);

  await store.set("z", 1, 0); // not 0: that would mean no expiry in real Redis either, but abhi floors it
  fake.advance(1);
  assert.equal(await store.get("z"), undefined);
});

test("redisStore add only wins once, and again after the key expires", async () => {
  const fake = fakeRedis();
  const store = redisStore(fake.command);
  assert.equal(await store.add("sp:abc", 1000), true);
  assert.equal(await store.add("sp:abc", 1000), false);
  assert.equal(await store.get("sp:abc"), 1);
  fake.advance(1001);
  assert.equal(await store.add("sp:abc", 1000), true);
});

test("redisStore incr counts up, sets the window once, and restarts after it", async () => {
  const fake = fakeRedis();
  const store = redisStore(fake.command);
  assert.equal(await store.incr("rl:1.2.3.4", 1000), 1);
  assert.equal(await store.incr("rl:1.2.3.4", 1000), 2);
  assert.equal(await store.incr("rl:1.2.3.4", 1000), 3);
  assert.equal(fake.expiries, 1);
  fake.advance(1001);
  assert.equal(await store.incr("rl:1.2.3.4", 1000), 1);
  assert.equal(fake.expiries, 2);
});
