// Ways past the check that worked once, or that someone would try next.
import assert from "node:assert/strict";
import { createHash, createHmac, scryptSync } from "node:crypto";
import dns from "node:dns/promises";
import { syncBuiltinESMExports } from "node:module";
import test from "node:test";
import { abhi } from "../src/server/index.js";
import { createProbe, wrongBoxes } from "../src/server/probe.js";

const SECRET = "test-secret-0123456789", ORIGIN = "https://site.test";
const UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const BROWSER = {
  "user-agent": UA, accept: "text/html", "accept-language": "en-US,en;q=0.9", "accept-encoding": "gzip, br",
  "sec-fetch-site": "none", "sec-fetch-dest": "document", "sec-fetch-mode": "navigate",
  "sec-ch-ua": '"Google Chrome";v="131", "Chromium";v="131"', "sec-ch-ua-mobile": "?0",
};
const API = { ...BROWSER, accept: "*/*", "sec-fetch-site": "same-origin", "sec-fetch-dest": "empty", "sec-fetch-mode": "cors" };
const mk = (options) => abhi({ secret: SECRET, strikes: 1000, pow: { N: 16, count: 4, bits: [2, 2, 2] }, ...options });
const send = (g, path, headers, body, ip = "203.0.113.9") =>
  g.fetch(new Request(ORIGIN + path, { headers, ...(body && { method: "POST", body: JSON.stringify(body) }) }), { ip });
const page = async (g) => JSON.parse(/id="abhi-d">(.*?)<\/script>/.exec(await (await send(g, "/", BROWSER)).text())[1]);

// The script that got through 0.6.0: no browser, the puzzle solved natively, and
// a report that says what a clean Chrome would. It uses nothing from src/.
function forge(c, extra) {
  const seed = Buffer.from(c.s, "base64url"), n = [];
  for (let i = 0; i < c.c; i++) {
    for (let x = 0; ; x++) {
      const p = Buffer.alloc(21);
      seed.copy(p);
      p[16] = i;
      p.writeUInt32LE(x, 17);
      if (scryptSync(p, seed, 32, { N: c.n, r: c.r, p: 1 }).readUInt32BE() >>> (32 - c.b) === 0) { n.push(x); break; }
    }
  }
  const sig = Buffer.from(JSON.stringify({
    ua: UA, pl: "Win32", lang: ["en-US", "en"], tz: "Europe/Paris", hc: 8, sc: true, uad: { b: ["Chromium/131"], m: false },
    scr: [1920, 1080, 1920, 1040, 1920, 1040, 1920, 960], plg: 5, gl: ["Google Inc.", "ANGLE (NVIDIA)"], chr: true, all: true, nat: true,
    eng: "blink", hl: 2, ev: 3, wua: UA, csp: false, ...extra,
  }));
  for (let o = 0; o < sig.length; o += 32) {
    const counter = Buffer.alloc(4);
    counter.writeUInt32BE(o / 32);
    const key = createHash("sha256").update(Buffer.concat([seed, Buffer.from("abhi-sig"), counter])).digest();
    for (let i = 0; i < 32 && o + i < sig.length; i++) sig[o + i] ^= key[i];
  }
  return { t: c.t, n, g: sig.toString("base64url") };
}
const idOf = (c) => JSON.parse(Buffer.from(c.t.split(".")[0], "base64url")).id;
const right = (c) => createProbe(createHmac("sha256", SECRET).update(`probe.${idOf(c)}`).digest()).boxes;
const asked = (tree) => (tree[2] ? 4 : 0) + tree[1].reduce((n, kid) => n + asked(kid), 0);

test("a script without a browser gets no pass, whatever it says about itself", async () => {
  const g = mk();
  const earlier = right(await page(g));
  const tries = {
    "the original": () => ({}),
    "nothing measured": () => ({ box: null }),
    "jsdom, which has no layout": (c) => ({ box: Array(asked(c.d)).fill(0) }),
    "a guess": (c) => ({ box: Array(asked(c.d)).fill(100) }),
    "the answer to another challenge": () => ({ box: earlier }),
    "our own code, without the secret": (c) => ({ box: createProbe(Buffer.from(idOf(c))).boxes }),
    "all but one box": (c) => ({ box: right(c).with(2, -1) }),
  };
  for (const [name, extra] of Object.entries(tries)) {
    const c = await page(g);
    const res = await send(g, "/.abhi/verify", API, forge(c, extra(c)));
    assert.equal(res.status, 403, name);
    assert.equal(res.headers.get("set-cookie"), null, name);
    assert.equal((await res.json()).cookie, undefined, name);
  }
  // The same script with the right boxes does pass: it's them that stop it.
  const c = await page(g);
  assert.equal((await send(g, "/.abhi/verify", API, forge(c, { box: right(c) }))).status, 200);
});

test("nor by the ways around the checking page: the widget and the GET for CDNs", async () => {
  const g = mk();
  const { challenge } = await (await send(g, "/.abhi/challenge", API, {})).json();
  const widget = await send(g, "/.abhi/verify", API, forge(challenge));
  assert.equal(widget.status, 403);
  assert.equal((await widget.json()).token, undefined);
  const c = await page(g);
  assert.equal((await send(g, "/.abhi/verify/x", { ...API, "x-abhi-body": JSON.stringify(forge(c)) })).status, 403);
});

test("the answer is judged by its own headers, not only by those of the page", async () => {
  const events = [];
  const g = mk({ log: (e) => events.push(e) });
  const c = await page(g);
  const data = await (await send(g, "/.abhi/verify", { "user-agent": UA }, forge(c, { box: right(c) }))).json();
  assert.notEqual(data.ok, true);
  assert.equal(data.cookie, undefined);
  assert.notEqual(events.at(-1).type, "pass");
});

test("a challenge from another release reloads the page instead of blocking the visitor", async () => {
  const g = mk();
  const c = await page(g);
  const body = Buffer.from(JSON.stringify({ ...JSON.parse(Buffer.from(c.t.split(".")[0], "base64url")), v: "other" })).toString("base64url");
  c.t = `${body}.${createHmac("sha256", SECRET).update(`chl.${body}`).digest().subarray(0, 24).toString("base64url")}`;
  const res = await send(g, "/.abhi/verify", API, forge(c));
  assert.equal((await res.json()).r, "binding");
  assert.equal(await g.store.get("st:203.0.113.9/32"), undefined, "no strike");
});

test("no challenge is easier than the others: each uses every layout rule", () => {
  const seen = new Set();
  for (let i = 0; i < 500; i++) {
    const { tree, boxes } = createProbe(createHash("sha256").update(`rules ${i}`).digest());
    const css = JSON.stringify(tree);
    for (const rule of ["display:flex", "display:grid", "display:inline-block", "float:", "margin-block-end:auto|margin-(?:block|top|left|right)", "position:absolute;(?:left|right|top|bottom|width|height)"]) {
      assert.match(css, new RegExp(rule), `${i}: ${rule}`);
    }
    assert.equal(css.match(/box-sizing/g).length, 6, "one container per rule");
    assert.equal(asked(tree), boxes.length);
    assert.ok(boxes.every(Number.isFinite));
    assert.doesNotMatch(css, /NaN|undefined|Infinity|null/);
    seen.add(css);
  }
  assert.equal(seen.size, 500);
});

// Measured by Chrome 150. If one of these fails, real visitors would be blocked:
// check the new rules with scripts/probe.mjs before replacing the numbers.
const MEASURED = [
  [5,302,995,94,688,363,169,18,563,363,125,16,402,364,161,17,160,366,205,15,5,435,995,140,154,448,408,53,475,483,87,7,388,448,174,29,388,490,49,5,493,490,69,10,25,436,348,38,403,478,169,49,546,485,13,16,518,491,21,14,473,483,18,33,439,485,31,16,5,575,259,219,169,498,62,62,85,677,49,56,134,540,57,85,128,671,54,79],
  [677,-3,353,174,989,25,34,23,972,54,51,23,935,77,82,35,935,112,88,55,1012,65,12,4,946,65,12,8,958,65,30,12,1000,65,12,18,49,187,400,115,205,218,92,35,233,192,120,17,105,234,192,33,49,-3,599,174,145,8,62,77,124,42,22,13,127,53,66,16,144,69,41,15,130,74,44,17,207,8,94,77,301,8,86,77,677,432,177,112],
  [2,81,266,203,167,146,91,29,91,146,76,38,172,184,96,40,108,184,64,25,2,284,296,508,-22,717,154,83,-51,613,202,142,-19,733,20,12,-23,717,19,11,7,700,45,41,-47,657,38,22,-144,633,247,157,-112,673,63,101,-40,671,55,71,-2,685,49,49,22,640,42,55,2,11,987,70,13,21,89,8,13,29,123,7,135,40,118,9,135,21,98,10],
];
test("the server expects what a browser measures", () => {
  MEASURED.forEach((boxes, i) => {
    assert.equal(wrongBoxes(createProbe(createHash("sha256").update(`fixture ${i}`).digest()).boxes, boxes), 0, `fixture ${i}`);
  });
});

const IP = "203.0.113.9", ELSEWHERE = "198.51.100.77";
const passed = async (g) => {
  const c = await page(g);
  return (await send(g, "/.abhi/verify", API, forge(c, { box: right(c) }))).headers.get("set-cookie").split(";")[0];
};
const formToken = async (g) => {
  const c = (await (await send(g, "/.abhi/challenge", API, {})).json()).challenge;
  return (await (await send(g, "/.abhi/verify", API, forge(c, { box: right(c) }))).json()).token;
};

test("a form token only works for whoever solved it, given the request", async () => {
  const g = mk(), token = await formToken(g);
  const form = (headers) => new Request(`${ORIGIN}/signup`, { method: "POST", headers: { ...API, ...headers }, body: "x" });
  assert.deepEqual(await g.validate(token, form(), { ip: ELSEWHERE }), { ok: false, binding: true });
  assert.deepEqual(await g.validate(token, form({ "user-agent": "curl/8" }), { ip: IP }), { ok: false, binding: true });
  assert.equal((await g.validate(token, form(), { ip: IP })).ok, true, "and wasn't used up by the others");
  const req = { method: "POST", url: "/signup", headers: { host: "site.test", "user-agent": UA }, socket: { remoteAddress: IP } };
  assert.equal((await g.validate(await formToken(g), req)).ok, true, "Node's req");
  assert.equal((await g.validate(await formToken(g))).ok, true, "without a request, as before");
});

test("a pass copied into an HTTP library is refused", async () => {
  const g = mk(), cookie = await passed(g);
  const without = (name) => Object.fromEntries(Object.entries(BROWSER).filter(([k]) => !k.startsWith(name)));
  assert.equal(await send(g, "/", { ...BROWSER, cookie }), null);
  assert.notEqual(await send(g, "/", { "user-agent": UA, accept: "*/*", "accept-encoding": "gzip, deflate", cookie }), null, "python-requests");
  assert.notEqual(await send(g, "/", { ...without("sec-fetch"), cookie }), null);
  assert.notEqual(await send(g, "/", { ...without("accept-language"), cookie }), null);
  // What Chrome 150 sends for a download and for a WebSocket.
  assert.equal(await send(g, "/f.zip", { ...without("sec-ch"), accept: "", cookie }), null);
  assert.equal(await send(g, "/ws", { ...without("sec-"), upgrade: "websocket", cookie }), null);
});

test("a pass from a browser that never sent those headers still works", async () => {
  const g = mk(), old = Object.fromEntries(Object.entries(BROWSER).filter(([k]) => !k.startsWith("sec-fetch")));
  const c = JSON.parse(/id="abhi-d">(.*?)<\/script>/.exec(await (await send(g, "/", old)).text())[1]);
  const res = await send(g, "/.abhi/verify", { ...old, origin: ORIGIN }, forge(c, { box: right(c) }));
  const { retry } = await res.json(); // no fetch metadata from a new Chrome is suspicious, so one harder puzzle
  const cookie = (retry ? await send(g, "/.abhi/verify", { ...old, origin: ORIGIN }, forge(retry, { box: right(retry) })) : res).headers.get("set-cookie").split(";")[0];
  assert.equal(await send(g, "/", { ...old, cookie }), null);
});

test("a sibling subdomain's cookie of the same name doesn't lock a visitor out", async () => {
  const g = mk(), cookie = await passed(g);
  assert.equal(await send(g, "/", { ...BROWSER, cookie: `abhi_pass=junk; abhi_pass=a.b; ${cookie}` }), null);
});

test("another site can't use up its visitors' allowances", async () => {
  const g = mk({ rateLimit: { challenges: 3 } }), away = { ...API, "sec-fetch-site": "cross-site" };
  for (let i = 0; i < 9; i++) assert.equal((await send(g, `/?${i}`, { ...away, "sec-purpose": "prefetch" })).status, 403);
  assert.equal((await send(g, "/", BROWSER)).headers.get("x-abhi"), "challenge", "prefetches");
  const h = mk(), cookie = await passed(h), api = h.api({ limit: 3 });
  const buy = (headers) => api.fetch(new Request(`${ORIGIN}/buy`, { method: "POST", headers: { ...headers, cookie }, body: "x" }), { ip: IP });
  for (let i = 0; i < 9; i++) assert.equal((await buy(away)).status, 403);
  assert.equal(await buy(API), null, "api()");
});

test("the panel limits guesses without an address, too", async () => {
  const g = mk({ panel: "correct horse battery" });
  const guess = (i) => g.fetch(new Request(`${ORIGIN}/.abhi/panel`, { headers: { ...BROWSER, authorization: `Basic ${btoa(`x:guess ${i}`)}` } }));
  for (let i = 0; i < 120; i++) assert.equal((await guess(i)).status, 401);
  assert.equal((await guess(121)).status, 429);
});

test("one network with slow reverse DNS doesn't keep real crawlers out", async (t) => {
  const { resolvePtr, resolve4 } = dns;
  t.after(() => { Object.assign(dns, { resolvePtr, resolve4 }); syncBuiltinESMExports(); });
  let release;
  const stuck = new Promise((r) => { release = () => r([]); });
  dns.resolvePtr = (name) => (name === "1.66.249.66.in-addr.arpa" ? Promise.resolve(["crawl-66-249-66-1.googlebot.com"]) : stuck);
  dns.resolve4 = async () => ["66.249.66.1"];
  syncBuiltinESMExports();
  const g = mk(), bot = { ...BROWSER, "user-agent": "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)" };
  const flood = Array.from({ length: 60 }, (_, i) => send(g, "/", bot, null, `2001:db8:1:${i.toString(16)}::1`));
  assert.equal(await send(g, "/", bot, null, "66.249.66.1"), null);
  release();
  await Promise.all(flood);
});

test("trustProxy set too high doesn't make every visitor the proxy", async () => {
  for (const [header, hops, ip] of [["198.51.100.9", 2, "198.51.100.9"], ["198.51.100.9, 10.0.0.2", 3, "198.51.100.9"], ["6.6.6.6, 198.51.100.9, 10.0.0.2", 2, "198.51.100.9"]]) {
    const seen = [], g = mk({ trustProxy: hops, log: (e) => seen.push(e.ip) });
    await g.fetch(new Request(ORIGIN, { headers: { ...BROWSER, "x-forwarded-for": header } }), { remoteAddress: "127.0.0.1" });
    assert.deepEqual(seen, [ip], `${header} with ${hops}`);
  }
});

test("protect: a path the app reads differently than we do is still guarded", async () => {
  const g = mk({ protect: (ctx) => /^\/(?:members|@staff)\//.test(ctx.url.pathname) });
  const curl = { "user-agent": "curl/8" };
  const guarded = [
    "/members%2Fx", "/members%2fx", "/members%5Cx", "/%2Fmembers%2Fx", "/%6Dembers%2Fx", // file servers
    "/%40staff/x", "/%40staff%2Fx",
    "//h/members/x", "///h/members/x", "//h//members/x", "//h/%6Dembers/x", "//h/members%2Fx", // new URL(req.url, base)
  ];
  for (const path of guarded) assert.equal((await send(g, path, curl))?.status, 403, path);
  for (const path of ["/", "/blog/a%2Fb", "//cdn/x", "/caf%C3%A9", "/100%25", "/%FF", "/a%3Fb%23c", "/%2Fblog"]) assert.equal(await send(g, path, curl), null, path);
  // Node hands us the raw target, which is what the app sees too.
  const passes = (url) => new Promise((resolve) => {
    const req = { method: "GET", url, headers: { host: "site.test", ...curl }, socket: { remoteAddress: "203.0.113.9" }, complete: true };
    g.node()(req, { req, writeHead() {}, end: () => resolve(false) }, () => resolve(true));
  });
  assert.equal(await passes("//h/members/x"), false);
  assert.equal(await passes("/members%2Fx"), false);
  assert.equal(await passes("/open"), true);
});

test("an old challenge isn't an endless supply of new ones, nor a way past the waiting line", async (t) => {
  let now = 2_000_000_000_000;
  t.mock.method(Date, "now", () => now);
  const g = mk({ shield: { maxNewPerSecond: 1 } });
  const late = async (c) => send(g, "/.abhi/verify", API, { t: c.t, n: [], g: "" });
  const a = await page(g);
  now += 1000;
  const b = await page(g);
  now += 301_000;
  await send(g, "/", BROWSER, null, "198.51.100.1"); // this second's only place
  const shed = await late(a);
  assert.equal(shed.status, 503);
  now += 6000;
  const cookie = shed.headers.get("set-cookie").split(";")[0];
  await send(g, "/", BROWSER, null, "198.51.100.1");
  assert.equal((await send(g, "/.abhi/verify", { ...API, cookie }, { t: a.t, n: [], g: "" })).status, 410, "whoever waited gets one, with the same answer");
  now += 1000;
  assert.equal((await late(a)).status, 409, "once");
  now += 600_000;
  const old = await late(b);
  assert.equal(old.status, 403);
  assert.equal((await old.json()).r, "binding", "too old: the page reloads");
});

test("a spent challenge stays spent on a server whose clock runs behind", async (t) => {
  let now = 2_000_000_000_000;
  t.mock.method(Date, "now", () => now);
  const seen = [], store = { get: async () => undefined, set: async () => {}, incr: async () => 1, add: async (key, ttl) => { seen.push([key, ttl]); return true; } };
  const g = mk({ store }), c = await page(g);
  now += 299_000;
  await send(g, "/.abhi/verify", API, forge(c, { box: right(c) }));
  const [[key, ttl]] = seen;
  assert.equal(key, `sp:${idOf(c)}`);
  assert.ok(ttl >= 1000 + 30_000, `kept for ${ttl} ms`);
});

test("claiming plain HTTP in X-Forwarded-Proto doesn't switch off the HTTPS header checks", async () => {
  const seen = [], g = mk({ trustProxy: 1, log: (e) => seen.push(e.reasons) });
  const headers = { "user-agent": UA, accept: "text/html", "accept-language": "en", "accept-encoding": "gzip", "x-forwarded-for": IP };
  for (const proto of ["https", "http, https", "http"]) await g.fetch(new Request("http://site.test/", { headers: { ...headers, "x-forwarded-proto": proto } }));
  const missing = ["hdr:no-fetch-metadata", "hdr:no-client-hints"];
  assert.deepEqual(seen, [missing, missing, []]);
});

test("a browser that can't answer two of the checks gets a harder puzzle", async () => {
  const g = mk(), attempt = async (extra) => {
    const c = await page(g);
    return (await send(g, "/.abhi/verify", API, forge(c, { box: right(c), ev: 0, ...extra }))).json();
  };
  assert.equal((await attempt({ csp: null })).ok, true, "a slow device");
  assert.equal((await attempt({ wua: undefined })).ok, true, "workers switched off");
  assert.ok((await attempt({ csp: null, wua: undefined })).retry, "jsdom has neither");
  const { challenge } = await (await send(g, "/.abhi/challenge", API, {})).json();
  const form = await send(g, "/.abhi/verify", API, forge(challenge, { box: right(challenge), ev: 0, csp: null, wua: undefined }));
  assert.equal((await form.json()).ok, true, "a form's page may have a policy against both");
});

test("isVerified: a network blocked after it got a pass is out, as it is for pages", async () => {
  const cookie = await passed(mk());
  const g = mk({ ranges: { block: ["203.0.113.0/24"] } }), socket = { ...BROWSER, cookie, upgrade: "websocket" };
  assert.equal((await send(g, "/", socket)).status, 403);
  assert.equal(await g.isVerified(new Request(`${ORIGIN}/ws`, { headers: socket }), { ip: IP }), false);
  assert.equal(await mk().isVerified(new Request(`${ORIGIN}/ws`, { headers: socket }), { ip: IP }), true);
});

test("a limit of 0 is refused instead of meaning no limit", () => {
  assert.throws(() => mk({ passLimit: 0 }), /passLimit/);
  assert.throws(() => mk({ rateLimit: { windowMs: 0 } }), /windowMs/);
  mk({ passLimit: false });
});

test("scores: findings can be made to block, or be ignored", async () => {
  const attempt = async (scores, extra) => {
    const g = mk({ scores }), c = await page(g);
    return (await send(g, "/.abhi/verify", API, forge(c, { box: right(c), ev: 0, ...extra }))).json();
  };
  assert.ok((await attempt({}, { cdp: true })).retry, "a debugger: one harder puzzle");
  assert.equal((await attempt({ "sig:devtools-protocol": "block" }, { cdp: true })).r, "blocked");
  assert.equal((await attempt({ "sig:layout": 0 }, { box: null })).ok, true);
  assert.equal((await attempt({ "sig:tampered-language": 70 }, { tamp: ["language"] })).r, "blocked");
  assert.throws(() => mk({ scores: { "sig:devtool-protocol": "block" } }), /unknown scores/);
  assert.throws(() => mk({ scores: { "sig:layout": NaN } }), /must be a number/);
});

test("protect, logo and redirect: a web request whose path was sent unnormalised is still guarded", async () => {
  // Deno, and Bun for an absolute target, keep dot segments in request.url, and
  // routers match on that. `new Request()` would clean them up, so stand in.
  const raw = (url) => ({ url, method: "GET", headers: new Headers({ ...BROWSER }), body: null });
  for (const [options, path] of [
    [{ branding: { logo: "/logo.svg" } }, "/admin/x/../../logo.svg"],
    [{ branding: { logo: "/logo.svg" } }, "/admin/x/%2e%2e/%2E%2E/logo.svg"],
    [{ blocked: { redirect: "/denied" } }, "/admin/x/../../denied"],
    [{ protect: (ctx) => !ctx.url.pathname.startsWith("/webhooks/") }, "/admin/../webhooks/x"],
  ]) {
    const g = mk(options);
    assert.notEqual(await g.fetch(raw(ORIGIN + path), { ip: "203.0.113.9" }), null, path);
    assert.equal(await g.fetch(raw(ORIGIN + new URL(ORIGIN + path).pathname), { ip: "203.0.113.9" }), null, `${path}, cleaned up`);
  }
});

test("shield: a new second starting mid-request doesn't let a visitor in without a pass", async (t) => {
  let now = 1_800_000_000_000;
  t.mock.method(Date, "now", () => ++now); // every reading is later, so seconds turn over between two of them
  const g = mk({ shield: { maxNewPerSecond: 1, attackAt: 1e9 }, rateLimit: { challenges: 1e9, verifies: 1e9 }, clientLimit: false });
  for (let i = 0; i < 5000; i++) assert.notEqual(await send(g, "/", BROWSER), null, `page load ${i}`);
});

test("challengeTTL that would expire every puzzle at once is refused", () => {
  for (const challengeTTL of ["5m", "300", 0, -1, NaN, Infinity, null]) assert.throws(() => mk({ challengeTTL }), /challengeTTL/, String(challengeTTL));
  mk({ challengeTTL: 1 });
});
