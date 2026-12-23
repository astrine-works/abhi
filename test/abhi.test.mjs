import { test } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { mkdtempSync, writeFileSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createServer, request as httpRequest } from "node:http";

import dns from "node:dns/promises";
import { EventEmitter, once } from "node:events";
import { connect as connectH2, createServer as createH2 } from "node:http2";
import { syncBuiltinESMExports } from "node:module";
import { connect } from "node:net";
import { gunzipSync } from "node:zlib";

import { abhi, classifyUA, memoryStore } from "../src/server/index.js";
import { harden } from "../src/server/node.js";
import { createScrypt, leadingZeroBits, powInput } from "../src/shared/pow.js";
import { maskSignals } from "../src/shared/mask.js";
import { createRangeSet, networkKey, parseIP } from "../src/server/ip.js";

const CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const ORIGIN = "http://localhost:8787";
const IP = "203.0.113.9";

const navHeaders = (extra = {}) => ({
  "user-agent": CHROME,
  accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
  "accept-language": "en-US,en;q=0.9",
  "accept-encoding": "gzip, deflate, br, zstd",
  "sec-ch-ua": '"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"',
  "sec-ch-ua-mobile": "?0",
  "sec-ch-ua-platform": '"Windows"',
  "sec-fetch-dest": "document",
  "sec-fetch-mode": "navigate",
  "sec-fetch-site": "none",
  ...extra,
});

const cleanSignals = (cfg) => ({
  ua: CHROME, pl: "Win32", ven: "Google Inc.", lang: ["en-US", "en"], tz: "America/New_York", hc: 8, dm: 8, mtp: 0,
  wd: false, sc: true, uad: { b: ["Google Chrome/131", "Chromium/131", "Not_A Brand/24"], m: false, p: "Windows" },
  scr: [1920, 1080, 1920, 1040, 1920, 1040, 1920, 960, 1, 24], plg: 5, mime: 2,
  gl: ["Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)"],
  auto: [], cdp: false, perm: false, tamp: [], nat: true, chr: true, all: true, lay: cfg.lw + 2 * cfg.lp + 2,
  eng: "blink", fr: false, hl: 2, ref: false, wua: CHROME, wpl: "Win32", whc: 8, wlang: "en-US,en", ev: 3,
});

const b64u = (b) => Buffer.from(b).toString("base64url");
const unb64u = (s) => new Uint8Array(Buffer.from(s, "base64url"));

function solveChallenge(cfg) {
  const fn = createScrypt(cfg.n, cfg.r);
  const seed = unb64u(cfg.s);
  const out = [];
  for (let i = 0; i < cfg.c; i++) {
    let nonce = 0;
    while (leadingZeroBits(fn(powInput(seed, i, nonce), seed)) < cfg.b) nonce++;
    out.push(nonce);
  }
  return out;
}

const encode = (sig, cfg) => b64u(maskSignals(new TextEncoder().encode(JSON.stringify(sig)), unb64u(cfg.s)));

function configFrom(html) {
  const m = html.match(/<script type="application\/json" id="abhi-d">(.*?)<\/script>/);
  assert.ok(m, "challenge page carries its config");
  return JSON.parse(m[1]);
}

const easy = { N: 16, r: 1, count: 4, bits: [2, 3, 4] };
const mk = (opts = {}) => abhi({ secret: "test-secret-0123456789", pow: easy, ...opts });
const get = (g, path, headers = navHeaders(), ip = IP) => g.fetch(new Request(ORIGIN + path, { headers }), { ip });
const post = (g, path, body, ip = IP, extra = {}) => g.fetch(new Request(ORIGIN + path, {
  method: "POST", body: JSON.stringify(body),
  headers: { ...navHeaders(), "content-type": "application/json", origin: ORIGIN, "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors", "sec-fetch-dest": "empty", ...extra },
}), { ip });

async function challenge(g, ip = IP) {
  const res = await get(g, "/", navHeaders(), ip);
  assert.equal(res.status, 403);
  assert.equal(res.headers.get("x-abhi"), "challenge");
  return configFrom(await res.text());
}

// ---------------------------------------------------------------------------

test("JS scrypt matches native scrypt", () => {
  for (const [N, r] of [[16, 1], [1024, 1], [256, 2], [64, 8]]) {
    const fn = createScrypt(N, r);
    for (let i = 0; i < 4; i++) {
      const seed = crypto.randomBytes(16);
      const p = powInput(seed, i, i * 104729 + 7);
      assert.deepEqual(Buffer.from(fn(p, seed)), crypto.scryptSync(p, seed, 32, { N, r, p: 1 }));
    }
  }
});

test("IP parsing and ranges", () => {
  assert.deepEqual([...parseIP("::ffff:10.1.2.3").b], [10, 1, 2, 3]);
  assert.equal(parseIP("2001:db8::1").v, 6);
  assert.equal(parseIP("999.1.1.1"), null);
  const set = createRangeSet(["146.112.0.0/16", "2a04:e4c0::/29"]);
  assert.ok(set.match("146.112.33.4"));
  assert.ok(set.match("2a04:e4c3::5"));
  assert.equal(set.match("146.113.0.1"), null);
  assert.equal(networkKey("203.0.113.77", "subnet"), "203.0.113.0/24");
});

test("UA classifier catches filters, tools and bots but not browsers", () => {
  const bots = {
    "Mozilla/5.0 (compatible; SecurlyBot/1.0)": "filter",
    "Deledao-Crawler/2.1": "filter",
    "Mozilla/5.0 (compatible; Cisco Umbrella)": "filter",
    "Mozilla/5.0 (compatible; GoGuardian)": "filter",
    // Cisco's documented crawler token (help.webex.com). Securly / Deledao don't publish theirs.
    "Mozilla/5.0 (compatible; CiscoWebexAIAgentCrawler/1.0)": "filter",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/120.0 Safari/537.36": "headless",
    "curl/8.5.0": "tool",
    "python-requests/2.31.0": "tool",
    "Go-http-client/2.0": "tool",
    "Mozilla/5.0 (compatible; GPTBot/1.2; +https://openai.com/gptbot)": "ai",
    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)": "search",
    "Mozilla/5.0 (compatible; AhrefsBot/7.0)": "seo",
    "": "tool",
  };
  for (const [ua, cat] of Object.entries(bots)) assert.equal(classifyUA(ua)?.cat, cat, ua);
  const humans = [
    CHROME,
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/131.0 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 13; Cubot X30) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Linux; Android 14; SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/25.0 Chrome/121.0 Mobile Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 Instagram 330.0",
  ];
  for (const ua of humans) assert.equal(classifyUA(ua), null, ua);
});

test("full gate flow: challenge -> solve -> cookie -> pass", async () => {
  const g = mk();
  const cfg = await challenge(g);
  const res = await post(g, "/.abhi/verify", { t: cfg.t, n: solveChallenge(cfg), g: encode(cleanSignals(cfg), cfg) });
  const data = await res.json();
  assert.equal(res.status, 200, JSON.stringify(data));
  assert.equal(data.ok, true);
  const cookie = res.headers.get("set-cookie").split(";")[0];
  assert.match(cookie, /^abhi_pass=/);
  assert.equal(await get(g, "/page", navHeaders({ cookie })), null, "verified request passes through");
  // Token is bound to the network and the UA.
  assert.notEqual(await get(g, "/page", navHeaders({ cookie }), "198.51.100.1"), null);
  assert.notEqual(await get(g, "/page", navHeaders({ cookie, "user-agent": CHROME.replace("131", "130") })), null);
});

test("default difficulty is solvable", async () => {
  const g = abhi({ secret: "test-secret-0123456789" });
  const cfg = await challenge(g);
  assert.equal(cfg.n, 1024);
  const res = await post(g, "/.abhi/verify", { t: cfg.t, n: solveChallenge(cfg), g: encode(cleanSignals(cfg), cfg) });
  assert.equal((await res.json()).ok, true);
});

test("replayed solutions are rejected", async () => {
  const g = mk();
  const cfg = await challenge(g);
  const body = { t: cfg.t, n: solveChallenge(cfg), g: encode(cleanSignals(cfg), cfg) };
  assert.equal((await post(g, "/.abhi/verify", body)).status, 200);
  assert.equal((await post(g, "/.abhi/verify", body)).status, 409);
});

test("bad proof is rejected", async () => {
  const g = mk({ pow: { ...easy, bits: [12, 12, 12] } });
  const cfg = await challenge(g);
  const res = await post(g, "/.abhi/verify", { t: cfg.t, n: [1, 2, 3, 4], g: encode(cleanSignals(cfg), cfg) });
  assert.equal(res.status, 403);
  assert.equal((await res.json()).r, "bad-proof");
});

test("tampered challenge is rejected", async () => {
  const g = mk();
  const cfg = await challenge(g);
  const res = await post(g, "/.abhi/verify", { t: cfg.t.slice(0, -2) + "xx", n: solveChallenge(cfg), g: encode(cleanSignals(cfg), cfg) });
  assert.equal(res.status, 400);
});

test("automation signals block and send the browser to the blocked screen", async () => {
  const g = mk();
  for (const patch of [{ wd: true }, { all: false }, { lay: 0 }, { auto: ["__pwInitScripts"] }]) {
    const ip = "198.51.100." + Math.floor(Math.random() * 200);
    const cfg = await challenge(g, ip);
    const sig = { ...cleanSignals(cfg), ...patch };
    const res = await post(g, "/.abhi/verify", { t: cfg.t, n: solveChallenge(cfg), g: encode(sig, cfg) }, ip);
    const data = await res.json();
    assert.equal(res.status, 403, JSON.stringify(patch));
    assert.equal(data.r, "blocked");
    assert.match(data.to, /^\/\.abhi\/blocked\?id=[\w-]+&c=env$/);
  }
});

test("suspicious-but-not-definitive signals get a harder step-up puzzle", async () => {
  const g = mk({ log: process.env.DBG ? (e) => console.log(e.type, e.reasons, e.score) : undefined });
  const cfg = await challenge(g);
  const sig = { ...cleanSignals(cfg), gl: ["Google Inc.", "Google SwiftShader"], tz: "UTC", ev: 0 };
  const data = await (await post(g, "/.abhi/verify", { t: cfg.t, n: solveChallenge(cfg), g: encode(sig, cfg) })).json();
  assert.equal(data.ok, false);
  assert.ok(data.retry, "step-up challenge issued");
  assert.ok(data.retry.b > cfg.b);
  const ok = await (await post(g, "/.abhi/verify", { t: data.retry.t, n: solveChallenge(data.retry), g: encode({ ...sig, lay: data.retry.lw + 2 * data.retry.lp + 2 }, data.retry) })).json();
  assert.equal(ok.ok, true, JSON.stringify(ok));
});

test("worker/UA inconsistency (spoofed UA) is caught", async () => {
  const g = mk();
  const cfg = await challenge(g);
  const sig = { ...cleanSignals(cfg), wua: "Mozilla/5.0 (X11; Linux x86_64) HeadlessChrome/131", eng: "gecko", pl: "Linux x86_64" };
  const res = await post(g, "/.abhi/verify", { t: cfg.t, n: solveChallenge(cfg), g: encode(sig, cfg) });
  assert.equal(res.status, 403);
});

test("known bots get the built-in blocked page", async () => {
  const g = mk();
  const res = await get(g, "/", { "user-agent": "Mozilla/5.0 (compatible; SecurlyBot/1.0)", accept: "text/html" });
  assert.equal(res.status, 403);
  assert.equal(res.headers.get("x-abhi"), "blocked");
  const html = await res.text();
  assert.match(html, /you&#39;ve been blocked/);
  assert.doesNotMatch(html, /abhi-d/, "no challenge for known bots");
});

test("plain HTTP clients never see content", async () => {
  const g = mk();
  const res = await get(g, "/secret", { "user-agent": CHROME, accept: "*/*" });
  assert.notEqual(res, null);
  assert.ok(res.status >= 400);
});

test("custom blocked page from a folder, with assets and placeholders", async () => {
  const dir = mkdtempSync(join(tmpdir(), "abhi-blocked-"));
  writeFileSync(join(dir, "index.html"), "<!doctype html><html><head><link rel=stylesheet href=style.css></head><body>blocked {{id}} on {{host}}: {{reason}}</body></html>");
  writeFileSync(join(dir, "style.css"), "body{color:red}");
  mkdirSync(join(dir, "img"));
  writeFileSync(join(dir, "img", "x.svg"), "<svg/>");
  writeFileSync(join(dir, "secret.env"), "nope");

  const g = mk({ blocked: dir });
  const res = await get(g, "/", { "user-agent": "curl/8.0", accept: "text/html" });
  assert.equal(res.status, 403);
  const html = await res.text();
  assert.match(html, /<base href="\/\.abhi\/blocked\/">/);
  assert.match(html, /blocked [\w-]+ on localhost:8787: automated clients aren&#39;t allowed here/);

  const css = await get(g, "/.abhi/blocked/style.css", { "user-agent": "curl/8.0" });
  assert.equal(css.status, 200);
  assert.equal(css.headers.get("content-type"), "text/css; charset=utf-8");
  assert.equal((await get(g, "/.abhi/blocked/img/x.svg")).status, 200);
  assert.equal((await get(g, "/.abhi/blocked/secret.env")).status, 404, "unknown file types aren't served");
  assert.equal((await get(g, "/.abhi/blocked/..%2F..%2Fetc%2Fpasswd")).status, 404);
});

test("blocked redirect modes", async () => {
  const bot = { "user-agent": "python-requests/2.31", accept: "text/html" };
  const internal = mk({ blocked: { redirect: true, html: "<p>gone {{code}}</p>" } });
  let res = await get(internal, "/", bot);
  assert.equal(res.status, 303);
  const loc = res.headers.get("location");
  assert.match(loc, /^\/\.abhi\/blocked\?id=[\w-]+&c=bot$/);
  res = await get(internal, loc, bot);
  assert.equal(res.status, 403);
  assert.match(await res.text(), /gone bot/);

  const own = mk({ blocked: { redirect: "/denied" } });
  res = await get(own, "/", bot);
  assert.equal(res.status, 303);
  assert.equal(res.headers.get("location"), "/denied");
  assert.equal(await get(own, "/denied", bot), null, "the redirect target is exempt so it can't loop");

  const reworded = mk({ blocked: { heading: "go away", message: "bots not welcome" } });
  const html = await (await get(reworded, "/", bot)).text();
  assert.match(html, /go away/);
  assert.match(html, /bots not welcome/);

  const custom = mk({ blocked: { handler: (ctx, info) => new Response(`custom ${info.code}`, { status: 451 }) } });
  res = await get(custom, "/", bot);
  assert.equal(res.status, 451);
  assert.equal(await res.text(), "custom bot");
});

test("honeypot link bans the client", async () => {
  const g = mk();
  const res = await get(g, "/", navHeaders(), "192.0.2.50");
  const trap = (await res.text()).match(/class="hp" href="([^"]+)"/)[1];
  assert.equal((await get(g, trap, navHeaders(), "192.0.2.50")).status, 404);
  const after = await get(g, "/", navHeaders(), "192.0.2.50");
  assert.equal(after.headers.get("x-abhi"), "blocked");
});

test("filter-vendor networks get a harder puzzle", async () => {
  const g = mk();
  const cfg = await challenge(g, "146.112.10.20");
  assert.equal(cfg.b, easy.bits[2]);
  const blocking = mk({ networks: { filter: "block" } });
  const res = await get(blocking, "/", navHeaders(), "146.112.10.20");
  assert.equal(res.headers.get("x-abhi"), "blocked");
});

test("cross-origin verify is refused", async () => {
  const g = mk();
  const cfg = await challenge(g);
  const res = await post(g, "/.abhi/verify", { t: cfg.t, n: solveChallenge(cfg), g: encode(cleanSignals(cfg), cfg) }, IP, { origin: "https://evil.example", "sec-fetch-site": "cross-site" });
  assert.equal(res.status, 403);
});

test("widget flow issues one-time tokens", async () => {
  const g = mk();
  const ch = (await (await post(g, "/.abhi/challenge", {})).json()).challenge;
  const data = await (await post(g, "/.abhi/verify", { t: ch.t, n: solveChallenge(ch), g: encode(cleanSignals(ch), ch) })).json();
  assert.equal(data.ok, true);
  assert.ok(data.token);
  assert.equal((await g.validate(data.token)).ok, true);
  assert.equal((await g.validate(data.token)).ok, false, "tokens are single use");
  assert.equal((await g.validate("garbage.token")).ok, false);
});

test("assets are served", async () => {
  const g = mk();
  const w = await get(g, "/.abhi/w.js");
  assert.equal(w.status, 200);
  assert.match(w.headers.get("content-type"), /javascript/);
  assert.equal((await get(g, "/.abhi/widget.js")).status, 200);
});

async function passCookie(g, ip = IP) {
  const cfg = await challenge(g, ip);
  const res = await post(g, "/.abhi/verify", { t: cfg.t, n: solveChallenge(cfg), g: encode(cleanSignals(cfg), cfg) }, ip);
  return res.headers.get("set-cookie").split(";")[0];
}

test("a spoofed X-Forwarded-For can't borrow an allowed address", async () => {
  const g = mk({ trustProxy: true, ranges: { allow: ["10.9.9.9/32"] } });
  const via = (xff) => g.fetch(new Request(ORIGIN + "/", { headers: navHeaders({ "x-forwarded-for": xff }) }), { remoteAddress: "127.0.0.1" });
  assert.notEqual(await via("10.9.9.9, 203.0.113.9"), null, "client-supplied left entry is ignored");
  assert.equal(await via("203.0.113.9, 10.9.9.9:443"), null, "the proxy's own entry counts, port and all");
});

test("IPv6 clients are limited per /64", async () => {
  const g = mk({ rateLimit: { challenges: 2 } });
  assert.equal((await get(g, "/", navHeaders(), "2001:db8:1:2::1")).status, 403);
  assert.equal((await get(g, "/", navHeaders(), "2001:db8:1:2::2")).status, 403);
  assert.equal((await get(g, "/", navHeaders(), "2001:db8:1:2:ffff::3")).status, 429);
  assert.equal((await get(g, "/", navHeaders(), "2001:db8:1:3::1")).status, 403);
});

test("a honeypot URL from someone else's page can't ban a visitor", async () => {
  const g = mk();
  const attackers = (await (await get(g, "/", navHeaders(), "192.0.2.1")).text()).match(/class="hp" href="([^"]+)"/)[1];
  await get(g, attackers, navHeaders(), "192.0.2.2");
  await get(g, "/.abhi/h/anything", navHeaders(), "192.0.2.2");
  assert.equal((await get(g, "/", navHeaders(), "192.0.2.2")).headers.get("x-abhi"), "challenge");
});

test("framing from another site doesn't spend the visitor's rate limit", async () => {
  const g = mk({ rateLimit: { challenges: 1 } });
  const framed = navHeaders({ "sec-fetch-dest": "iframe", "sec-fetch-site": "cross-site" });
  for (let i = 0; i < 3; i++) assert.equal((await get(g, "/", framed)).status, 403);
  assert.equal((await get(g, "/")).headers.get("x-abhi"), "challenge");
});

test("an expired challenge is renewed only for its own client, at current risk", async () => {
  const g = mk({ challengeTTL: -1 });
  const cfg = await challenge(g);
  const body = { t: cfg.t, n: [], g: "" };
  assert.equal((await post(g, "/.abhi/verify", body, "198.51.100.7")).status, 403);
  const same = await post(g, "/.abhi/verify", body);
  assert.equal(same.status, 410);
  assert.ok((await same.json()).retry);
  const risky = await (await post(g, "/.abhi/verify", body, IP, { "accept-language": "" })).json();
  assert.ok(risky.retry.b > cfg.b, "a worse-looking client gets a harder renewal");
});

test("hostile verify input is rejected, not thrown", async () => {
  const g = mk();
  const cfg = await challenge(g);
  const sig = { ...cleanSignals(cfg), ua: { toString: 1, valueOf: 1 } };
  assert.equal((await post(g, "/.abhi/verify", { t: cfg.t, n: solveChallenge(cfg), g: encode(sig, cfg) })).status, 403);
  assert.equal((await post(g, "/.abhi/verify", { t: "x".repeat(100_000) })).status, 400);
  assert.equal((await get(g, "/.abhi/blocked/%")).status, 404);
  assert.doesNotMatch(await (await get(g, "/.abhi/blocked?c=constructor")).text(), /native code/);
  assert.throws(() => mk({ pow: { ...easy, bits: [] } }), /pow\.bits/);
});

test("flooding the memory store can't evict replay or ban records", async () => {
  const s = memoryStore({ maxKeys: 100 });
  await s.add("sp:used", 60_000);
  await s.set("ban:203.0.113.1/32", 1, 60_000);
  for (let i = 0; i < 1000; i++) await s.incr(`rc:${i}`, 60_000);
  assert.equal(await s.add("sp:used", 60_000), false);
  assert.equal(await s.get("ban:203.0.113.1/32"), 1);
  assert.ok(s.size <= 100);
});

test("node adapter: odd request targets and Host headers can't dodge the guard", async () => {
  const g = mk({ blocked: { redirect: "/denied" } });
  const mw = g.node();
  const server = createServer((req, res) => mw(req, res, (err) => res.end(err ? "error" : "content")));
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const hit = (path, headers = {}) => new Promise((resolve, reject) => {
    httpRequest({ port: server.address().port, host: "127.0.0.1", path, headers: { "user-agent": "curl/8.0", ...headers } }, (res) => {
      let body = "";
      res.on("data", (c) => (body += c));
      res.on("end", () => resolve(res.statusCode === 200 ? body : res.statusCode));
    }).on("error", reject).end();
  });
  try {
    assert.equal(await hit("/denied"), "content");
    assert.equal(await hit("//x/denied"), 303, "'//x' is part of the path, not a host");
    assert.equal(await hit("/private/../denied"), 303, "dot segments never earn an exemption");
    assert.equal(await hit("/", { host: "[" }), 303);
  } finally {
    server.close();
  }
});

test("api(): verified visitors only, no cross-origin writes, rate limited", async () => {
  const g = mk();
  const api = g.api({ limit: 4 });
  const cookie = await passCookie(g);
  const call = (headers = { cookie }, method = "POST") =>
    api.fetch(new Request(ORIGIN + "/api/x", { method, headers: navHeaders({ origin: ORIGIN, "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors", "sec-fetch-dest": "empty", ...headers }) }), { ip: IP });

  assert.equal(await call(), null);
  assert.equal((await call({})).status, 401);
  assert.equal((await call({ cookie, origin: "https://evil.example", "sec-fetch-site": "cross-site" })).status, 403);
  assert.equal((await call({ cookie, "user-agent": "python-requests/2.31" })).status, 403, "bots never reach the limit");
  assert.equal(await call(), null);
  const limited = await call();
  assert.equal(limited.status, 429);
  assert.equal(limited.headers.get("retry-after"), "60");
});

test("api({ captcha: true }) spends one widget token per call", async () => {
  const g = mk();
  const api = g.api({ captcha: true });
  const ch = (await (await post(g, "/.abhi/challenge", {})).json()).challenge;
  const { token } = await (await post(g, "/.abhi/verify", { t: ch.t, n: solveChallenge(ch), g: encode(cleanSignals(ch), ch) })).json();
  const call = () => api.fetch(new Request(ORIGIN + "/api/signup", { method: "POST", headers: navHeaders({ origin: ORIGIN, "sec-fetch-site": "same-origin", "x-abhi-token": token }) }), { ip: IP });
  assert.equal(await call(), null);
  assert.equal((await call()).status, 403);
});

test("one pass can't buy unlimited requests", async () => {
  const g = mk({ passLimit: 2 });
  const cookie = await passCookie(g);
  const hit = () => get(g, "/page", navHeaders({ cookie }));
  assert.equal(await hit(), null);
  assert.equal(await hit(), null);
  assert.equal((await hit()).status, 429);
});

test("a custom limiter drops a client before anything else", async () => {
  const seen = [];
  const g = mk({ limiter: (key) => (seen.push(key), false) });
  assert.equal((await get(g, "/", navHeaders(), "2001:db8:1:2::9")).status, 429);
  assert.equal((await get(g, "/.abhi/w.js")).status, 429);
  assert.equal(seen[0], "2001:db8:1:2:0:0:0:0/64");
});

test("shield: a spike turns on attack mode, which later wears off", async () => {
  const events = [];
  const g = mk({ shield: { attackAt: 2, attackMs: 50, extraBits: 2, attackPassTTL: 60 }, log: (e) => events.push(e.type) });
  assert.equal((await challenge(g, "198.51.100.1")).b, easy.bits[0]);
  assert.equal((await challenge(g, "198.51.100.2")).b, easy.bits[0]);
  const hard = await challenge(g, "198.51.100.3");
  assert.equal(hard.b, easy.bits[0] + 2);
  assert.ok(events.includes("attack"));
  const res = await post(g, "/.abhi/verify", { t: hard.t, n: solveChallenge(hard), g: encode(cleanSignals(hard), hard) }, "198.51.100.3");
  assert.match(res.headers.get("set-cookie"), /Max-Age=60;/);
  await new Promise((r) => setTimeout(r, 80));
  assert.equal((await challenge(g, "198.51.100.4")).b, easy.bits[0]);
});

test("shield: excess new visitors are turned away, verified ones aren't", async (t) => {
  const g = mk({ shield: { maxNewPerSecond: 1 } });
  const cookie = await passCookie(g);
  t.mock.method(Date, "now", () => 2_000_000_000_000);
  await challenge(g, "198.51.100.1");
  const shed = await get(g, "/", navHeaders(), "198.51.100.2");
  assert.equal(shed.status, 503);
  assert.equal(shed.headers.get("refresh"), shed.headers.get("retry-after"));
  assert.equal((await post(g, "/.abhi/challenge", {}, "198.51.100.3")).status, 503);
});

test("shield: whoever waits with a ticket gets in ahead of a flood", async (t) => {
  const g = mk({ shield: { maxNewPerSecond: 1 } });
  let now = 2_000_000_000_000;
  t.mock.method(Date, "now", () => now);
  await challenge(g, "198.51.100.1");
  const shed = await get(g, "/", navHeaders(), "198.51.100.2");
  assert.equal(shed.status, 503);
  const cookie = shed.headers.get("set-cookie").split(";")[0];
  // The flood fills every later second before our visitor arrives.
  const visit = async (ip, headers = {}) => {
    await get(g, "/", navHeaders(), "198.51.100.1");
    return (await get(g, "/", navHeaders(headers), ip)).status;
  };
  now += 1000;
  assert.equal(await visit("198.51.100.2", { cookie }), 503, "coming back early doesn't count");
  now += 5000;
  assert.equal(await visit("198.51.100.3", { cookie }), 503, "someone else's ticket is worthless");
  assert.equal(await visit("198.51.100.2"), 503, "no ticket, no priority");
  assert.equal(await visit("198.51.100.2", { cookie }), 403, "gets the challenge");
  now += 60_000;
  assert.equal(await visit("198.51.100.2", { cookie }), 503, "tickets expire");
});

test("shield: a flood of known bots gets a tiny answer", async (t) => {
  t.mock.method(Date, "now", () => 2_000_000_000_000);
  const g = mk({ shield: { maxNewPerSecond: 1 } });
  const bot = () => get(g, "/", { "user-agent": "curl/8.0", accept: "text/html" });
  assert.match(await (await bot()).text(), /<html/);
  const second = await bot();
  assert.equal(second.status, 403);
  assert.ok((await second.text()).length < 100);
});

test("clientLimit: many passes from one address don't add up", async () => {
  const events = [];
  const g = mk({ clientLimit: 60, passLimit: false, log: (e) => events.push(e.reasons[0]) });
  const cookies = [await passCookie(g), await passCookie(g)]; // 4 answered requests, weight 6
  let served = 0;
  for (let i = 0; i < 100; i++) if ((await get(g, "/", navHeaders({ cookie: cookies[i % 2] }))) === null) served++;
  assert.equal(served, 60 - 4 * 6);
  assert.equal(events.filter((r) => r === "rate-limit:client").length, 1, "logged once, not per request");
  assert.ok(g.flooding(IP));
  assert.ok(g.flooding(`::ffff:${IP}`));
  assert.ok(!g.flooding("203.0.113.10"));
  assert.notEqual((await get(g, "/", navHeaders(), "203.0.113.10")).status, 429);
});

test("clientLimit: one request counts once across middlewares, and private addresses are exempt", async () => {
  const g = mk({ clientLimit: 8 });
  const api = g.api();
  for (let i = 0; i < 20; i++) assert.equal((await get(g, "/", navHeaders(), "10.0.0.1")).status, 403);
  assert.ok(!g.flooding("10.0.0.1"));
  const request = new Request(ORIGIN + "/", { headers: navHeaders() });
  await g.fetch(request, { ip: IP }); // 6
  await api.fetch(request, { ip: IP }); // +5: refused again, but the same request
  assert.ok(g.flooding(IP));
  assert.throws(() => mk({ clientLimit: 0 }), /clientLimit/);
});

test("rotating /64s inside one /48 doesn't reset the limits", async () => {
  const g = mk({ rateLimit: { challenges: 2 } });
  const statuses = [];
  for (let i = 0; i < 25; i++) statuses.push((await get(g, "/", navHeaders(), `2001:db8:1:${i.toString(16)}::1`)).status);
  assert.equal(statuses[19], 403);
  assert.equal(statuses[20], 429);
  assert.equal((await get(g, "/", navHeaders(), "2001:db8:2::1")).status, 403, "the next /48 is someone else");
});

test("abhi's own files are compressed and limited per client", async () => {
  const g = mk({ rateLimit: { challenges: 1 }, clientLimit: false });
  const plain = await get(g, "/.abhi/widget.js", { "accept-encoding": "identity" });
  const zipped = await get(g, "/.abhi/widget.js");
  assert.equal(plain.headers.get("content-encoding"), null);
  assert.equal(zipped.headers.get("content-encoding"), "gzip");
  assert.equal(gunzipSync(await zipped.arrayBuffer()).toString(), await plain.text());
  for (let i = 0; i < 8; i++) assert.equal((await get(g, "/.abhi/w.js")).status, 200);
  assert.equal((await get(g, "/.abhi/blocked")).status, 429);
  assert.equal((await get(g, "/.abhi/c.js", undefined, "198.51.100.9")).status, 200);
});

test("verify: when too many answers are being checked, the challenge isn't spent", async () => {
  // 4 x scrypt(16384, 8) keeps each answer busy long enough to pile up.
  const slow = mk({ pow: { N: 16384, r: 8, count: 4, bits: [0] }, rateLimit: { verifies: 1000, challenges: 1000 }, clientLimit: false });
  const answers = [];
  for (let i = 0; i < 70; i++) {
    const cfg = await challenge(slow);
    answers.push({ t: cfg.t, n: [1, 2, 3, 4], g: encode(cleanSignals(cfg), cfg) });
  }
  const results = await Promise.all(answers.map((a) => post(slow, "/.abhi/verify", a)));
  const busy = results.map((r, i) => (r.status === 503 ? i : -1)).filter((i) => i >= 0);
  assert.equal(busy.length, 6);
  assert.equal(results[busy[0]].headers.get("retry-after"), "1");
  assert.equal((await post(slow, "/.abhi/verify", answers[busy[0]])).status, 200, "the same answer works a moment later");
});

test("isVerified takes Node's req, as in a WebSocket upgrade", async () => {
  const g = mk();
  const cookie = await passCookie(g);
  const req = (headers) => ({ method: "GET", url: "/ws", headers: { host: "localhost", "user-agent": CHROME, ...headers }, socket: { remoteAddress: IP } });
  assert.equal(await g.isVerified(req({ cookie })), true);
  assert.equal(await g.isVerified(req({})), false);
});

// A server that never listens, and sockets from any address we like.
function fakeServer(options, guard = mk()) {
  const server = harden(Object.assign(new EventEmitter(), { keepAliveTimeout: 5000 }), guard, options);
  let port = 1000;
  return {
    server,
    open(remoteAddress = IP) {
      const socket = Object.assign(new EventEmitter(), { remoteAddress, remotePort: port++, writableLength: 0, alive: true });
      socket.resetAndDestroy = socket.destroy = () => { socket.alive = false; socket.emit("close"); };
      server.emit("connection", socket);
      return socket;
    },
    request(socket) {
      const res = new EventEmitter();
      server.emit("request", { socket }, res);
      return res;
    },
  };
}

test("harden: connection limits per client and in total", (t) => {
  t.after(() => server.emit("close"));
  const { server, open, request } = fakeServer({ perClient: 2, maxConnections: 4 });
  const [a, b, c] = [open(), open(), open()];
  assert.deepEqual([a.alive, b.alive, c.alive], [true, true, false]);
  a.destroy();
  assert.ok(open().alive, "a closed connection frees its slot");
  request(b);
  const waiting = open("198.51.100.1"), other = open("198.51.100.2");
  // Full. The longest wait goes; a connection with a request in progress stays.
  assert.ok(open("198.51.100.3").alive);
  assert.ok(open("198.51.100.4").alive);
  assert.ok(b.alive);
  assert.deepEqual([waiting.alive, other.alive], [false, true]);
});

test("harden: refuses connections from clients over clientLimit", async (t) => {
  t.after(() => server.emit("close"));
  const g = mk({ clientLimit: 1 });
  const { server, open } = fakeServer({}, g);
  assert.ok(open().alive);
  await get(g, "/");
  assert.ok(!open().alive);
  assert.ok(open("198.51.100.1").alive);
});

test("harden: drops slow headers and stalled readers, not slow handlers or WebSockets", (t) => {
  t.after(() => server.emit("close"));
  t.mock.timers.enable({ apis: ["setInterval", "Date"], now: 1_000_000 });
  const { server, open, request } = fakeServer({ headersMs: 2000, stalledMs: 4000 });
  const slow = open(), working = open(), stalled = open(), reading = open(), socket = open();
  request(working);
  request(stalled);
  request(reading);
  stalled.writableLength = 500;
  server.on("upgrade", () => {});
  server.emit("upgrade", { socket });
  for (let i = 0; i < 20; i++) {
    reading.writableLength = 500 + (i % 2);
    t.mock.timers.tick(1000);
  }
  assert.deepEqual([slow, working, stalled, reading, socket].map((s) => s.alive), [false, true, false, true, true]);
});

test("harden: works on a real server, over TCP", async () => {
  const g = mk();
  const mw = g.node();
  const server = harden(createServer((req, res) => mw(req, res, () => res.end("content"))), g, { headersMs: 1000 });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  try {
    const drip = connect(server.address().port, "127.0.0.1");
    drip.on("error", () => {});
    drip.write("GET / HTTP/1.1\r\nhost: x\r\nx-a: ");
    const timer = setInterval(() => drip.write("b"), 100);
    const t0 = Date.now();
    await new Promise((r) => drip.on("close", r));
    clearInterval(timer);
    assert.ok(Date.now() - t0 < 4000);
    const status = await new Promise((resolve) => httpRequest({ port: server.address().port, host: "127.0.0.1", headers: navHeaders() }, (res) => { res.resume(); resolve(res.statusCode); }).end());
    assert.equal(status, 403);
  } finally {
    server.close();
  }
});

const GOOGLEBOT = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)";
const crawl = (g, ip, ua = GOOGLEBOT) => get(g, "/", { "user-agent": ua, accept: "text/html" }, ip);

// `ptr` maps an in-addr.arpa name, and `a` a host name, to its records or an error code.
function fakeDNS(t, ptr, a = {}) {
  const asked = [];
  const answer = (zone) => async (name) => {
    asked.push(name);
    const v = await zone[name] ?? "ENOTFOUND";
    if (typeof v === "string") throw Object.assign(new Error(v), { code: v });
    return v;
  };
  for (const [method, zone] of [["resolvePtr", ptr], ["resolve4", a], ["resolve6", a]]) t.mock.method(dns, method, answer(zone));
  syncBuiltinESMExports();
  t.after(() => { t.mock.restoreAll(); syncBuiltinESMExports(); });
  return asked;
}

test("search engines are let in by default, once DNS proves them", async (t) => {
  const asked = fakeDNS(t, {
    "1.66.249.66.in-addr.arpa": ["crawl-66-249-66-1.googlebot.com"],
    "77.90.249.66.in-addr.arpa": ["rate-limited-proxy-66-249-90-77.google.com"],
    "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.1.0.8.4.0.6.8.4.1.0.0.2.ip6.arpa": ["crawl-v6.googlebot.com"],
  }, {
    "crawl-66-249-66-1.googlebot.com": ["66.249.66.1"],
    "rate-limited-proxy-66-249-90-77.google.com": ["66.249.90.77"],
    "crawl-v6.googlebot.com": ["2001:4860:4801::1"],
  });
  const g = mk();
  assert.equal(await crawl(g, "66.249.66.1"), null);
  assert.equal(await crawl(g, "66.249.90.77"), null);
  assert.equal(await crawl(g, "2001:4860:4801::1"), null);
  const lookups = asked.length;
  assert.equal(await crawl(g, "66.249.66.1"), null);
  assert.equal(asked.length, lookups, "the answer is cached");
});

test("pretending to be a search engine doesn't work", async (t) => {
  fakeDNS(t, {
    "1.113.0.203.in-addr.arpa": ["1.113.0.203.bc.googleusercontent.com"], // a rented Google Cloud server
    "2.113.0.203.in-addr.arpa": ["google-proxy-203-0-113-2.google.com"], // fetches what its users ask for
    "3.113.0.203.in-addr.arpa": ["crawl-66-249-66-1.googlebot.com"], // a made-up reverse record
    "4.113.0.203.in-addr.arpa": ["googlebot.com.evil.example"],
    "5.113.0.203.in-addr.arpa": ["evilgooglebot.com"],
  }, {
    "1.113.0.203.bc.googleusercontent.com": ["203.0.113.1"],
    "google-proxy-203-0-113-2.google.com": ["203.0.113.2"],
    "crawl-66-249-66-1.googlebot.com": ["66.249.66.1"],
    "googlebot.com.evil.example": ["203.0.113.4"],
    "evilgooglebot.com": ["203.0.113.5"],
  });
  const g = mk();
  for (let i = 1; i <= 6; i++) assert.equal((await crawl(g, `203.0.113.${i}`)).status, 403, `203.0.113.${i}`);
});

test("allowSearchEngines: false and bots.search keep search engines out, without a lookup", async (t) => {
  const asked = fakeDNS(t, { "1.66.249.66.in-addr.arpa": ["crawl-66-249-66-1.googlebot.com"] }, { "crawl-66-249-66-1.googlebot.com": ["66.249.66.1"] });
  for (const opts of [{ allowSearchEngines: false }, { bots: { search: "block" } }]) assert.equal((await crawl(mk(opts), "66.249.66.1")).status, 403);
  assert.equal(asked.length, 0);
  assert.equal(await crawl(mk({ allowSearchEngines: undefined }), "66.249.66.1"), null);
});

test("a DNS failure tells the crawler to come back, and isn't remembered", async (t) => {
  const zone = { "1.66.249.66.in-addr.arpa": "ETIMEOUT" };
  fakeDNS(t, zone, { "crawl-66-249-66-1.googlebot.com": ["66.249.66.1"] });
  const g = mk();
  const res = await crawl(g, "66.249.66.1");
  assert.equal(res.status, 503);
  assert.equal(res.headers.get("retry-after"), "5");
  zone["1.66.249.66.in-addr.arpa"] = ["crawl-66-249-66-1.googlebot.com"];
  assert.equal(await crawl(g, "66.249.66.1"), null);
});

test("a flood of fake crawlers can't pile up DNS lookups", async (t) => {
  let release;
  const slow = new Promise((r) => { release = r; }).then(() => "ENOTFOUND");
  const asked = fakeDNS(t, new Proxy({}, { get: () => slow }));
  const g = mk();
  const flood = Array.from({ length: 200 }, (_, i) => crawl(g, `198.51.100.${i}`));
  flood.push(crawl(g, "198.51.100.0")); // the same address again, mid-lookup
  await new Promise((r) => setTimeout(r, 100));
  assert.equal(asked.length, 50);
  release();
  const statuses = (await Promise.all(flood)).map((r) => r.status);
  assert.equal(statuses.filter((s) => s === 403).length, 50);
  assert.equal(statuses.filter((s) => s === 503).length, 151);
  assert.equal((await crawl(g, "198.51.100.150")).status, 403, "slots are free again");
});

test("api() created per request still shares one limit", async () => {
  const g = mk();
  const call = () => g.api({ limit: 1 }).fetch(new Request(ORIGIN + "/api/x", { headers: navHeaders() }), { ip: IP });
  assert.equal((await call()).status, 401);
  assert.equal((await call()).status, 429);
});

const PASSWORD = "correct horse battery";
const basic = (password) => ({ authorization: `Basic ${Buffer.from(`admin:${password}`).toString("base64")}` });
const panelPage = (g, headers = basic(PASSWORD), origin = ORIGIN) =>
  g.fetch(new Request(origin + "/.abhi/panel", { headers: navHeaders(headers) }), { ip: IP });

test("panel: off unless configured, and behind its password over HTTPS only", async () => {
  assert.equal((await panelPage(mk())).status, 404);
  assert.throws(() => mk({ panel: { password: "short" } }), /panel\.password/);
  const g = mk({ panel: { password: PASSWORD } });
  const anonymous = await panelPage(g, {});
  assert.equal(anonymous.status, 401);
  assert.match(anonymous.headers.get("www-authenticate"), /^Basic /);
  assert.equal((await panelPage(g, basic("wrong password!!"))).status, 401);
  assert.equal((await panelPage(g, { authorization: "Basic %%%" })).status, 401);
  assert.equal((await panelPage(g)).status, 200);
  assert.equal((await panelPage(g, basic(PASSWORD), "http://example.com")).status, 403);
});

test("panel: guessing the password gets cut off, even once it's right", async () => {
  const g = mk({ panel: PASSWORD });
  for (let i = 0; i < 120; i++) assert.equal((await panelPage(g, basic(`guess number ${i}`))).status, 401);
  assert.equal((await panelPage(g)).status, 429);
});

test("panel: request data is escaped", async () => {
  const g = mk({ panel: PASSWORD });
  await get(g, "/<script>", { "user-agent": 'curl/8 <img src=x onerror="alert(1)">', accept: "text/html" });
  const html = await (await panelPage(g)).text();
  assert.match(html, /ua:tool:tool/);
  assert.match(html, /&lt;img src=x/);
  assert.doesNotMatch(html, /<img|<script(?! nonce=)/);
  const searched = await (await g.fetch(new Request(ORIGIN + '/.abhi/panel?view=activity&q="><script>', { headers: navHeaders(basic(PASSWORD)) }), { ip: IP })).text();
  assert.match(searched, /value="&quot;&gt;&lt;script&gt;"/);
  assert.doesNotMatch(searched, /<script(?! nonce=)|curl\/8/, "escaped, and rows that don't match are left out");
});

test("detectFilters: the checking screen reports, the guard counts passes only", async () => {
  const g = mk({ detectFilters: true });
  const page = await get(g, "/");
  assert.match(page.headers.get("content-security-policy"), /connect-src 'self' chrome-extension:;/);
  const cfg = configFrom(await page.text());
  assert.equal(cfg.x, 1);
  const send = (c, sig) => post(g, "/.abhi/verify", { t: c.t, n: solveChallenge(c), g: encode({ ...cleanSignals(c), ...sig }, c) });
  await send(cfg, { ext: ["linewize_connect", "linewize_connect", "made-up"] });
  await send(await challenge(g), { wd: true, ext: ["gaggle"] }); // a bot
  await send(await challenge(g), {}); // couldn't probe: not a scan
  const s = g.filterStats();
  assert.deepEqual([s.totalScans, s.filteredUsers], [1, 1]);
  assert.deepEqual(s.items.filter((i) => i.users).map((i) => [i.slug, i.users]), [["linewize_connect", 1]]);

  const off = mk();
  const plain = await get(off, "/");
  assert.doesNotMatch(plain.headers.get("content-security-policy"), /chrome-extension/);
  assert.equal(configFrom(await plain.text()).x, undefined);
  assert.equal(off.filterStats(), null);
});

test("report values are trimmed and printable before they reach logs", async () => {
  const reasons = [];
  const g = mk({ log: (e) => reasons.push(...(e.reasons || [])) });
  const cfg = await challenge(g);
  const sig = { ...cleanSignals(cfg), pl: "x\n[abhi] pass " + "y".repeat(5000) };
  await post(g, "/.abhi/verify", { t: cfg.t, n: solveChallenge(cfg), g: encode(sig, cfg) });
  const reason = reasons.find((r) => r.startsWith("sig:platform:"));
  assert.ok(reason.length < 80 && !reason.includes("\n"), reason);
});

test("api({ captcha: true }): a token solved elsewhere is refused", async () => {
  const g = mk();
  const ch = (await (await post(g, "/.abhi/challenge", {})).json()).challenge;
  const { token } = await (await post(g, "/.abhi/verify", { t: ch.t, n: solveChallenge(ch), g: encode(cleanSignals(ch), ch) })).json();
  const call = (ip) => g.api({ captcha: true }).fetch(new Request(ORIGIN + "/api/signup", { method: "POST", headers: navHeaders({ origin: ORIGIN, "sec-fetch-site": "same-origin", "x-abhi-token": token }) }), { ip });
  assert.equal((await call("198.51.100.77")).status, 403);
  assert.equal(await call(IP), null, "the stranger didn't spend it");
});

test("settings that would fail silently are refused", () => {
  assert.throws(() => mk({ bind: "Exact" }), /bind/);
  for (const prefix of ["", "/", "abhi"]) assert.throws(() => mk({ prefix }), /prefix/);
  mk({ prefix: "/_guard/" });
});

test("node adapter works behind HTTP/2", async () => {
  const mw = mk().node();
  const server = createH2((req, res) => mw(req, res, (err) => res.end(err ? "error" : "content")));
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const session = connectH2(`http://127.0.0.1:${server.address().port}`);
  try {
    const stream = session.request({ ":path": "/", ...navHeaders() });
    const [headers] = await once(stream, "response");
    stream.resume();
    assert.equal(headers[":status"], 403);
    assert.equal(headers["x-abhi"], "challenge");
  } finally {
    session.close();
    server.close();
  }
});

test("WASM scrypt matches native scrypt", async () => {
  const { createScryptWasm } = await import("../src/shared/wasm.js");
  for (const [N, r] of [[16, 1], [1024, 1], [256, 2], [64, 8]]) {
    const fn = createScryptWasm(N, r);
    for (let i = 0; i < 4; i++) {
      const seed = crypto.randomBytes(16);
      const p = powInput(seed, i, i * 7919 + 3);
      assert.deepEqual(Buffer.from(fn(p, seed)), crypto.scryptSync(p, seed, 32, { N, r, p: 1 }));
    }
  }
});
