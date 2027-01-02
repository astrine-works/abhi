import assert from "node:assert/strict";
import { once } from "node:events";
import http from "node:http";
import http2 from "node:http2";
import net from "node:net";
import test from "node:test";
import { abhi, classifyUA, parseUA } from "../src/server/index.js";
import { harden } from "../src/server/node.js";
import { signalRisk } from "../src/server/risk.js";

const SECRET = "test-secret-0123456789";
const visit = (g, headers, ip = "198.51.100.5", origin = "http://x.test") =>
  g.fetch(new Request(origin + "/", { headers: { accept: "text/html", ...headers } }), { ip });

test("a huge User-Agent is turned away without running the patterns over it", () => {
  const ua = "Mozilla/5.0 applewebkit " + "yandex".repeat(2500);
  assert.deepEqual(classifyUA(ua), { cat: "tool", name: "oversized-ua" });
  const t = performance.now();
  for (let i = 0; i < 200; i++) { classifyUA(ua); parseUA("android".repeat(2500)); }
  // 200 unguarded rounds take over 10 seconds.
  assert.ok(performance.now() - t < 1000);
});

test("a mistyped range is refused instead of matching every address", () => {
  for (const bad of ["203.0.113.5/", "203.0.113.5/ ", "10.0.0.0/8/8", "10.0.0.0/0x8", "2001:db8::/"]) {
    assert.throws(() => abhi({ secret: SECRET, ranges: { allow: [bad] } }), /bad CIDR/, bad);
  }
});

test("an allowed bot's User-Agent doesn't get past a block list", async () => {
  const g = abhi({ secret: SECRET, ranges: { block: ["198.51.100.0/24"] }, bots: { preview: "allow" } });
  const slack = { "user-agent": "Slackbot 1.0" };
  assert.equal((await visit(g, slack))?.status, 403);
  assert.equal(await visit(g, slack, "203.0.113.5"), null);
});

test("the panel password isn't asked for over plain HTTP through a proxy", async () => {
  const g = abhi({ secret: SECRET, panel: "correct horse battery" });
  const panel = (headers) => g.fetch(new Request("http://localhost/.abhi/panel", { headers }), { ip: "127.0.0.1" });
  assert.equal((await panel({})).status, 401);
  assert.equal((await panel({ "x-forwarded-for": "203.0.113.9" })).status, 403);
});

test("an exempted folder can't be left through an encoded slash", async () => {
  const g = abhi({ secret: SECRET, protect: (ctx) => !ctx.url.pathname.startsWith("/webhooks/") });
  const get = (path) => g.fetch(new Request("http://x.test" + path, { headers: { "user-agent": "curl/8.0" } }), { ip: "198.51.100.5" });
  for (const path of ["/webhooks/..%2Fadmin", "/webhooks/%2e%2e%2fadmin", "/webhooks/a%2F..%2F..%2Fadmin", "/webhooks/..%5cadmin", "/webhooks%2F..%2Fx"]) {
    assert.notEqual(await get(path), null, path);
  }
  for (const path of ["/webhooks/github", "/webhooks/a%2Fb", "/webhooks/..hidden", "/webhooks/v1..v2%2Fdiff"]) {
    assert.equal(await get(path), null, path);
  }
});

// A clean report from a real browser with this User-Agent.
const BOXES = [10, 20, 300, 40, -5.25, 60, 70, 80];
function report(ua, extra = {}) {
  const sig = {
    ua, pl: "Win32", lang: ["en-US"], tz: "Europe/Paris", hc: 8, scr: [1920, 1080, 1920, 1040, 1920, 1040, 1920, 960],
    plg: 5, gl: ["Google Inc.", "ANGLE (NVIDIA)"], chr: true, all: true, nat: true, eng: "blink", box: BOXES, ...extra,
  };
  return signalRisk(sig, { headers: new Headers({ "user-agent": ua }) }, BOXES);
}
const CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

test("a scaled or zoomed screen isn't mistaken for a missing layout engine", () => {
  // They round every box to a fraction of a device pixel.
  for (const off of [-1, 1, 2]) assert.equal(report(CHROME, { box: BOXES.map((v) => v + off) }).block, null, `off by ${off}`);
  for (const box of [undefined, null, "", [], {}, BOXES.slice(1), [...BOXES, 0]]) assert.equal(report(CHROME, { box }).block, "sig:layout", JSON.stringify(box));
  for (const [i, v] of [[0, 16], [5, NaN], [6, null], [7, "80"], [7, [80]]]) {
    assert.match(report(CHROME, { box: BOXES.with(i, v) }).block, /^sig:layout:1-of-2$/, `${i} ${v}`);
  }
});

test("an iPad asking for desktop sites isn't taken for a faked Chrome", () => {
  const ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/131.0.6778.73 Version/17.0 Safari/605.1.15";
  const r = report(ua, { pl: "MacIntel", eng: "webkit", chr: false, plg: 0, sc: true, mtp: 5 });
  assert.equal(r.block, null);
  assert.ok(r.score < 30, r.reasons.join(" "));
});

test("an iPad reporting zero outer size and a different worker platform or GPU isn't blocked", () => {
  const ua = "Mozilla/5.0 (iPad; CPU OS 26_6_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/159.0.8154.57 Mobile/15E148 Safari/604.1";
  const sig = {
    ua, pl: "MacIntel", lang: ["en-US", "en"], tz: "America/New_York", hc: 4, mtp: 5, sc: true,
    scr: [820, 1180, 820, 1180, 0, 0, 820, 1180, 2, 24], plg: 0, gl: ["Apple Inc.", "Apple GPU"],
    glp: ["Apple Inc.", "Apple GPU"], auto: [], csp: false, tamp: [], nat: true, rlm: [], rwd: null,
    chr: false, all: true, eng: "webkit", box: BOXES, fr: false, ptr: [false, false, false],
    rtt: -1, hl: 2, ref: false, wua: ua, wpl: "iPad", whc: 4, wlang: "en-US,en", wgl: ["Apple GPU"],
  };
  const r = signalRisk(sig, { headers: new Headers({ "user-agent": ua }) }, BOXES);
  assert.equal(r.block, null);
  assert.ok(r.score < 30, r.reasons.join(" "));
});

test("Opera's own version number isn't a mismatch with its Chromium one", () => {
  const ua = CHROME + " OPR/117.0.0.0";
  const r = report(ua, { sc: true, uad: { b: ["Opera/117", "Chromium/131", "Not_A Brand/24"], m: false } });
  assert.ok(!r.reasons.includes("sig:uadata-version-mismatch"), r.reasons.join(" "));
});

test("a path respelled to slip past protect is still guarded", async () => {
  const g = abhi({ secret: SECRET, protect: (ctx) => ctx.url.pathname.startsWith("/members/") });
  const get = (path) => g.fetch(new Request("http://x.test" + path, { headers: { "user-agent": "curl/8.0" } }), { ip: "198.51.100.5" });
  for (const path of ["/members/x", "/%6Dembers/x", "/member%73/x", "//members/x", "/members%5F/../members/x"]) {
    assert.notEqual(await get(path), null, path);
  }
  for (const path of ["/", "/blog/a%2Fb", "/blog//post", "/%62log"]) assert.equal(await get(path), null, path);
});

test("an allowed bot's User-Agent doesn't open an API route", async () => {
  const g = abhi({ secret: SECRET, bots: { preview: "allow" }, ranges: { allow: ["10.9.9.9"] } });
  const call = (api, ip) => api.fetch(new Request("http://x.test/api", { method: "POST", headers: { "user-agent": "Discordbot 2.0", origin: "https://evil.test" } }), { ip });
  assert.equal((await call(g.api({ captcha: true }), "198.51.100.5")).status, 403);
  assert.equal((await call(g.api(), "198.51.100.5")).status, 403);
  assert.equal(await call(g.api(), "10.9.9.9"), null, "an allowed network still does");
  assert.equal(await visit(g, { "user-agent": "Discordbot 2.0" }), null, "pages stay open to it");
});

test("settings that would quietly trust or allow too much are refused", () => {
  const bad = [
    { trustProxy: "false" }, { trustProxy: "true" }, { trustProxy: "Cloudflare" }, { trustProxy: -1 },
    { bots: { ai: "blocked" } }, { bots: { crawlers: "block" } }, { networks: { block: "Block" } }, { ranges: { deny: ["203.0.113.0/24"] } },
    { thresholds: { block: NaN } }, { thresholds: { stepup: 10 } }, { strikes: NaN }, { rateLimit: { challenge: 5 } },
  ];
  for (const options of bad) assert.throws(() => abhi({ secret: SECRET, ...options }), /abhi: /, JSON.stringify(options));
  abhi({ secret: SECRET, trustProxy: 2, strikes: undefined, thresholds: { block: Infinity }, bots: { ai: undefined } });
});

test("a patched language setting with DevTools open gets a harder puzzle, not a block", () => {
  const score = (tamp) => report(CHROME, { sc: true, uad: { b: ["Google Chrome/131"], m: false }, tamp, cdp: true }).score;
  assert.ok(score(["languages", "language"]) < 70);
  assert.ok(score(["languages", "userAgent"]) >= 70, "anything more than the locale still blocks");
});

// One big write, as `res.send(buffer)` does: its length shows no progress until all of it is out.
const BIG = Buffer.alloc(16 * 1024 * 1024);
async function hardened(t, module) {
  const server = module.createServer((req, res) => res.end(BIG));
  harden(server, abhi({ secret: SECRET }), { stalledMs: 1000 });
  const sockets = new Set();
  server.on("connection", (socket) => sockets.add(socket));
  t.after(() => { for (const socket of sockets) socket.destroy(); server.close(); });
  await once(server.listen(0, "127.0.0.1"), "listening");
  return { port: server.address().port, sockets };
}

// A few MB a second at most, never stopping.
function readSlowly(t, stream) {
  let size = 0;
  const timer = setInterval(() => {
    for (let n = 0, chunk; n < 64 * 1024 && (chunk = stream.read()); n += chunk.length) size += chunk.length;
    stream.read(0);
  }, 20);
  t.after(() => clearInterval(timer));
  return new Promise((resolve) => {
    stream.on("readable", () => {});
    stream.on("error", () => {});
    stream.once("close", () => resolve(size));
    stream.once("end", () => resolve(size));
  });
}

test("harden lets a slow download that's still moving finish", { timeout: 30_000 }, async (t) => {
  await Promise.all([
    t.test("HTTP/1", async (t) => {
      const { port } = await hardened(t, http);
      const socket = net.connect(port, "127.0.0.1");
      socket.write("GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
      assert.ok((await readSlowly(t, socket)) > BIG.length);
    }),
    t.test("HTTP/2", async (t) => {
      const { port } = await hardened(t, http2);
      const session = http2.connect(`http://127.0.0.1:${port}`);
      session.on("error", () => {});
      t.after(() => session.destroy());
      assert.equal(await readSlowly(t, session.request()), BIG.length);
    }),
  ]);
});

test("harden cuts a client that stopped reading, PINGs or not", { timeout: 30_000 }, async (t) => {
  await Promise.all([
    t.test("HTTP/1", async (t) => {
      const { port, sockets } = await hardened(t, http);
      const socket = net.connect(port, "127.0.0.1");
      socket.on("error", () => {});
      t.after(() => socket.destroy());
      socket.pause();
      socket.write("GET / HTTP/1.1\r\nHost: x\r\n\r\n");
      // A paused client can't see the reset, so watch our end of it.
      while (!sockets.size) await new Promise((r) => setTimeout(r, 10));
      await once([...sockets][0], "close");
    }),
    t.test("HTTP/2", async (t) => {
      const { port } = await hardened(t, http2);
      const session = http2.connect(`http://127.0.0.1:${port}`, { maxOutstandingPings: 10_000 });
      session.on("error", () => {});
      t.after(() => session.destroy());
      session.request().on("error", () => {}); // never read: its window fills and stays full
      // Far more answers than a still-reading client has to take.
      const pings = setInterval(() => { for (let i = 0; i < 200 && !session.destroyed; i++) session.ping(() => {}); }, 50);
      t.after(() => clearInterval(pings));
      await new Promise((resolve) => session.once("close", resolve)); // with ECONNRESET
    }),
  ]);
});
