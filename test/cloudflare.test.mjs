import assert from "node:assert/strict";
import test from "node:test";
import { register } from "node:module";

// src/server/cloudflare.js imports "cloudflare:workers", which plain Node
// cannot resolve. Register the loader first, then import the module.
register("./workers-loader.mjs", import.meta.url);
const { AbhiStore, cloudflare, durableStore } = await import("../src/server/cloudflare.js");

// The handful of statements AbhiStore runs, against a Map. Matching on the
// start of the SQL keeps a changed query failing here instead of passing on
// a fake that no longer resembles it.
function fakeSql() {
  const rows = new Map(); // k -> { v, exp }
  const found = (list) => ({ toArray: () => list, one: () => list[0] });
  return {
    rows,
    exec(sql, ...params) {
      if (sql.startsWith("CREATE TABLE")) return found([]);
      if (sql.startsWith("SELECT v FROM kv")) {
        const [key, now] = params;
        const r = rows.get(key);
        return found(r && r.exp > now ? [{ v: r.v }] : []);
      }
      if (sql.startsWith("INSERT OR REPLACE")) {
        const [key, v, exp] = params;
        rows.set(key, { v, exp });
        return found([]);
      }
      if (sql.startsWith("INSERT INTO kv")) {
        // The upsert: a live row counts up and keeps its window, an expired
        // or missing one starts again at 1 with the new expiry.
        const [key, exp, now] = params;
        const r = rows.get(key);
        const live = r && r.exp > now;
        const v = live ? r.v + 1 : 1;
        rows.set(key, { v, exp: live ? r.exp : exp });
        return found([{ v }]);
      }
      if (sql.startsWith("DELETE FROM kv")) {
        const [now] = params;
        for (const [key, r] of rows) if (r.exp <= now) rows.delete(key);
        return found([]);
      }
      if (sql.startsWith("SELECT 1 FROM kv")) return found(rows.size ? [{ 1: 1 }] : []);
      throw new Error(`fake sql: unexpected statement ${sql}`);
    },
  };
}

function makeStore() {
  const sql = fakeSql();
  const alarms = [];
  const ctx = {
    storage: {
      sql,
      setAlarm: async (at) => { alarms.push(at); },
    },
  };
  return { store: new AbhiStore(ctx, {}), sql, alarms };
}

test("AbhiStore reads back what it wrote, and expired rows are gone", async () => {
  const { store } = makeStore();
  assert.equal(store.get("nope"), undefined);
  await store.set("k", 7, 60_000);
  assert.equal(store.get("k"), 7);
  await store.set("dead", 1, -1); // expiry already in the past
  assert.equal(store.get("dead"), undefined);
});

test("AbhiStore add only wins once", async () => {
  const { store } = makeStore();
  assert.equal(await store.add("sp:abc", 60_000), true);
  assert.equal(await store.add("sp:abc", 60_000), false);
  assert.equal(store.get("sp:abc"), 1);
  await store.set("sp:gone", 1, -1);
  assert.equal(await store.add("sp:gone", 60_000), true);
});

test("AbhiStore incr counts up inside the window and restarts after it", async () => {
  const { store, sql } = makeStore();
  assert.equal(await store.incr("rl:1", 30_000), 1);
  const exp = sql.rows.get("rl:1").exp;
  assert.equal(await store.incr("rl:1", 999_999), 2); // a new ttl must not move the window
  assert.equal(sql.rows.get("rl:1").exp, exp);
  assert.equal(await store.incr("rl:1", 30_000), 3);

  await store.set("rl:2", 41, -1); // an expired row is still in the table
  assert.equal(await store.incr("rl:2", 30_000), 1);
});

test("AbhiStore arms one alarm, sweeps expired rows, and re-arms while rows remain", async () => {
  const { store, sql, alarms } = makeStore();
  await store.set("old", 1, -1);
  await store.set("new", 1, 60_000);
  assert.equal(alarms.length, 1);
  await store.alarm();
  assert.equal(sql.rows.has("old"), false);
  assert.equal(sql.rows.has("new"), true);
  assert.equal(alarms.length, 2);
  sql.rows.get("new").exp = -1;
  await store.alarm();
  assert.equal(sql.rows.size, 0);
  assert.equal(alarms.length, 2);
});

test("durableStore sends a key to one shard and stays inside the shard count", async () => {
  const sql = fakeSql();
  const ctx = { storage: { sql, setAlarm: async () => {} } };
  const byName = new Map();
  const asked = [];
  const namespace = {
    getByName(name) {
      asked.push(name);
      if (!byName.has(name)) byName.set(name, new AbhiStore(ctx, {}));
      return byName.get(name);
    },
  };
  const store = durableStore(namespace, { shards: 4 });
  assert.equal(await store.add("k1", 60_000), true);
  assert.equal(await store.add("k1", 60_000), false);
  assert.equal(await store.get("k1"), 1);
  assert.equal(await store.incr("k1", 60_000), 2);
  assert.ok(asked.length > 0);
  for (const name of asked) assert.match(name, /^abhi-[0-3]$/);
  assert.equal(new Set(asked).size, 1); // every call for "k1" found the same object
});

test("cloudflare() refuses a missing secret and reuses the guard per env", () => {
  const forEnv = cloudflare();
  assert.throws(() => forEnv({}), /ABHI_SECRET/);
  const env = { ABHI_SECRET: "a long enough secret for tests" };
  const guard = forEnv(env);
  assert.equal(typeof guard.fetch, "function");
  assert.equal(forEnv(env), guard);
  assert.notEqual(forEnv({ ABHI_SECRET: "a long enough secret for tests" }), guard);
});
