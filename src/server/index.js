// abhi: proof-of-work bot protection.
//
//   const guard = abhi({ secret: process.env.ABHI_SECRET });
//
//   // Web-standard runtimes (Bun, Deno, Cloudflare Workers, Hono, ...):
//   const blocked = await guard.fetch(request, { ip });
//   if (blocked) return blocked;
//
//   // Node / Express / Connect:
//   app.use(guard.node());
//
//   // Extra limits for one API route:
//   app.post("/api/signup", guard.api({ limit: 5, captcha: true }).node(), handler);
//
//   // Flood protection:
//   abhi({ secret, shield: true });
//
//   // A Node server with no CDN in front: see ./node.js
//   harden(server, guard);
//
//   // Cloudflare Workers with shared state: see ./cloudflare.js
//
// See README.md for the full option list.

import { FILTER_NETWORKS } from "./bots.js";
import { createCrawlerCheck } from "./crawlers.js";
import { CLIENT_JS, WORKER_JS, WIDGET_JS, ASSET_VERSION } from "./assets.js";
import {
  b64u, constantTimeEqual, hmac, importHmacKey, open, randomBytes, randomInt, scrypt, seal, sha256, unb64u,
} from "./crypto.js";
import { clientKey, createRangeSet, isPrivateIP, networkKey, parseIP } from "./ip.js";
import { createBranding, renderChallenge } from "./page.js";
import { createProbe } from "./probe.js";
import { createBlocked } from "./blocked.js";
import { createShield, SHIELD_DEFAULTS } from "./shield.js";
import { PROTECTION_LEVELS, PROTECTION_PRESETS } from "./protection.js";
import { createClientLimit, siteOf } from "./flood.js";
import { createStats } from "./stats.js";
import { createPanel } from "./panel.js";
import { Reply, toResponse } from "./reply.js";
import { parseUA, requestRisk, SCORES, signalRisk } from "./risk.js";
import { memoryStore, withDeadline } from "./store.js";
import { leadingZeroBits, powInput } from "../shared/pow.js";
import { decodeSignals } from "./signals.js";

export { memoryStore } from "./store.js";
export { classifyUA, UA_SIGNATURES, FILTER_NETWORKS } from "./bots.js";
export { parseUA } from "./risk.js";

const BOT_ACTIONS = ["allow", "block", "challenge", "verify"];
const NETWORK_ACTIONS = ["allow", "block", "risky"];
const BOT_CATEGORIES = ["filter", "scanner", "ai", "seo", "search", "preview", "tool", "headless", "generic"];
const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);
const MAX_PROVING = 64; // answers being checked at once; one takes ~16 scrypts
const MAX_BODY = 64 * 1024;
const BODY_MS = 10_000; // to send an answer
const MAX_COOKIES = 8; // of one name to look at
const STORE_MS = 2000; // for a shared store to answer
const RENEW_MS = 10 * 60_000; // after it expired, how long a challenge can be swapped for a new one
const SKEW_MS = 60_000; // that the clocks of servers sharing a store may differ
const REFUSED_WEIGHT = 6; // towards clientLimit. Browsers rarely get refused, floods always do.
// ".." next to an encoded slash: a parser leaves it alone, but a proxy or file server may decode and resolve it.
const HIDDEN_DOTS = /(?:%2f|%5c)(?:\.|%2e){2}(?=$|\/|%2f|%5c)|\/(?:\.|%2e){2}(?:%2f|%5c)/i;
// Value of a `ban:` key that abhi sets itself (strikes, trap link). Visitors with a pass are spared, because
// a crowd can share one address. Any other value, such as a ban set by hand, is total.
const SHARED_BAN = 2;
const tierFor = (score) => (score >= 40 ? 2 : score >= 20 ? 1 : 0);

const DEFAULTS = {
  protection: "balanced",
  prefix: "/.abhi",
  cookie: "abhi_pass",
  tokenTTL: 6 * 3600,
  challengeTTL: 300,
  allowSearchEngines: true,
  bind: "subnet",
  pow: { N: 1024, r: 1, count: 16, bits: [8, 10, 11] },
  thresholds: { stepUp: 30, block: 70 },
  networks: { filter: "risky", datacenter: "risky", block: "block", allow: "allow" },
  trustProxy: false,
  status: 403,
  rateLimit: { windowMs: 60_000, challenges: 40, verifies: 30 },
  passLimit: 1200, // requests per minute per pass
  clientLimit: 6000, // requests per minute per client, with or without a pass
  strikes: 4,
  banMs: 3600_000,
  title: "One moment…",
  brand: true,
};

// `{ strikes: env.X && +env.X }` must not replace a default with nothing.
const defined = (o = {}) => Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined));

export function abhi(input = {}) {
  const options = defined(input);
  const level = options.protection ?? DEFAULTS.protection;
  const preset = Object.hasOwn(PROTECTION_PRESETS, level) ? PROTECTION_PRESETS[level] : PROTECTION_PRESETS.balanced;
  const apiLimit = preset.apiLimit;
  const cfg = {
    ...DEFAULTS,
    ...preset.guard,
    ...options,
    pow: { ...DEFAULTS.pow, ...preset.pow, ...defined(options.pow) },
    thresholds: { ...DEFAULTS.thresholds, ...preset.thresholds, ...defined(options.thresholds) },
    networks: { ...DEFAULTS.networks, ...defined(options.networks) },
    rateLimit: { ...DEFAULTS.rateLimit, ...preset.rateLimit, ...defined(options.rateLimit) },
    scores: { ...SCORES, ...defined(options.scores) },
  };
  if (cfg.shield) {
    cfg.shield = {
      ...SHIELD_DEFAULTS,
      ...preset.shield,
      ...(cfg.shield === true ? {} : defined(cfg.shield)),
    };
  }
  cfg.bots = Object.fromEntries(BOT_CATEGORIES.map((c) => [c, "block"]));
  if (options.allowSearchEngines ?? DEFAULTS.allowSearchEngines) cfg.bots.search = "verify";
  Object.assign(cfg.bots, defined(options.bots));
  validate(cfg);
  const branding = createBranding(cfg.branding);

  let secret = options.secret;
  if (!secret) {
    secret = b64u(randomBytes(32));
    console.warn("[abhi] no `secret` set: using a random one. Tokens won't survive restarts or work across instances.");
  }
  const keyP = importHmacKey(secret);
  const store = cfg.store ? withDeadline(cfg.store, STORE_MS) : memoryStore();
  const prefix = cfg.prefix.replace(/\/+$/, "");
  const ranges = buildRanges(cfg.ranges);
  const log = typeof cfg.log === "function" ? cfg.log : null;
  const rcfg = { bots: cfg.bots, networks: cfg.networks, scores: cfg.scores, ranges };
  const blocked = createBlocked(cfg.blocked, prefix, cfg.brand, branding);
  const shield = createShield(cfg.shield, store);
  const isCrawler = createCrawlerCheck(store);
  const requests = cfg.clientLimit ? createClientLimit(cfg.clientLimit) : null;
  // One check loads the script plus a worker per core, all cached afterwards.
  const files = createClientLimit(cfg.rateLimit.challenges * 10);
  // How often one client's ticket works, so a few patient bots can't hold the
  // lane. Follows `challenges`, which gets raised for crowds behind one address.
  const tickets = createClientLimit(Math.max(10, cfg.rateLimit.challenges / 4));
  // An address over `clientLimit` can still use the passes it has. All of them
  // together get `clientLimit` a minute, counted from the start, so that
  // collecting passes buys nothing. (- 1: checked first, counted once served.)
  const members = createClientLimit(cfg.clientLimit - 1);
  // While over: requests per pass, and new connections to send them over.
  const passes = createClientLimit(cfg.passLimit === false ? Infinity : cfg.passLimit);
  const late = createClientLimit(cfg.clientLimit / 4);
  // Answers per client before the store is asked. Loose enough to never refuse
  // what `rateLimit` allows: its windows can overlap ours by one more, and it
  // gives a /24 or /48 10 times the room instead of 8.
  const answers = createClientLimit(1.25 * cfg.rateLimit.verifies * (Math.ceil(60_000 / cfg.rateLimit.windowMs) + 1));
  const waitCookie = `${cfg.cookie}_wait`;
  const panel = createPanel(cfg.panel);
  const stats = panel ? createStats() : null;
  let warnedNoIP = false, warnedProxy = false;
  let proving = 0;

  // Strikes only shut out visitors without a `pass`: a crowd can share one
  // address, and any of them could collect strikes for all.
  const banned = async (ctx, pass) => {
    const ban = ctx.client && (await store.get(`ban:${ctx.client}`));
    return !!ban && !(ban === SHARED_BAN && pass);
  };
  const overLimit = async (ctx, bucket, limit, windowMs = cfg.rateLimit.windowMs) => {
    if (!ctx.client) return false;
    if ((await store.incr(`${bucket}:${ctx.client}`, windowMs)) > limit) return true;
    return !!ctx.site && (await store.incr(`${bucket}:${ctx.site}`, windowMs)) > limit * 10;
  };

  // Count a request towards `clientLimit`. Returns whether its client is over.
  // Private addresses are exempt, because a crowd behind one is a proxy that
  // trustProxy doesn't know about.
  function charge(ip, weight, toCtx) {
    if (!requests || !ip || isPrivateIP(ip)) return false;
    const over = requests.hit(ip, weight);
    if (over === 1) emit("block", toCtx(), { reasons: ["rate-limit:client"] });
    return over > 0;
  }

  // The outermost check. Counts a request once, however many middlewares it meets.
  const counted = new WeakSet();
  function flooded(request, ip, cookies, toCtx) {
    if (counted.has(request)) return false;
    counted.add(request);
    return charge(ip, 1, toCtx) && refused(ip, cookies, toCtx);
  }

  // Over `clientLimit`, but maybe because of someone else at that address. Only
  // now is a pass worth checking before anything else.
  async function refused(ip, cookies, toCtx) {
    if (!cookies?.includes(`${cfg.cookie}=`) || members.over(ip)) return true;
    const pass = await passId(await keyP, toCtx());
    return !pass || passes.hit(pass) > 0;
  }

  // Once per request again. What `passLimit` refuses doesn't count: one busy
  // pass must not use up what the address has for all of them.
  const served = new WeakSet();
  function countServed(request, ctx) {
    if (!requests || !ctx.passed || served.has(request)) return;
    served.add(request);
    members.hit(ctx.ip);
  }

  // Did this visitor wait in line? Ask once per request: it uses up the ticket.
  async function hasWaited(ctx, key) {
    const now = Date.now();
    const [cookie] = readCookies(ctx.headers.get("cookie"), waitCookie);
    const ticket = await open(key, "que", cookie);
    return !!ticket && ticket.c === ctx.client && ticket.from <= now && now < ticket.to && !tickets.hit(ctx.ip);
  }

  // Count a visitor without a pass towards the site-wide shield. Resolves to
  // the answer for those who have to wait, else null.
  // `full`: shield.full() has refused already. A new second may have started
  // since, and arrive() must not turn that refusal into "let through".
  async function shedding(ctx, key, waited, full) {
    if (!shield) return null;
    const now = Date.now();
    const { shed, started } = await shield.arrive(waited, isPrivateIP(ctx.ip) ? null : ctx.site || ctx.client);
    if (started) emit("attack", ctx, { reasons: ["shield:attack-mode"] });
    if (!shed && !full) return null;
    // Jitter keeps the retries from arriving all at once.
    const secs = randomInt(2, 5);
    const next = await seal(key, "que", { c: ctx.client, from: now + secs * 1000 - 500, to: now + 60_000 });
    return busy(ctx, secs, `${waitCookie}=${next}; Path=/; Max-Age=60; HttpOnly; SameSite=Lax${ctx.https ? "; Secure" : ""}`);
  }

  const emit = (type, ctx, extra) => {
    if (!log && !stats) return;
    const event = { type, ip: ctx.ip, ua: ctx.headers.get("user-agent") || "", path: ctx.url.pathname, ...extra };
    stats?.add(event);
    try {
      log?.(event)?.catch?.(() => {}); // an async one may fail later, which would end a Node process
    } catch {}
  };

  // ------------------------------------------------------------------ core
  async function handle(ctx) {
    const key = await keyP;
    const path = ctx.url.pathname;

    // First, so that a flood from one client costs as little as possible.
    if (cfg.limiter && ctx.client && !(await cfg.limiter(ctx.client))) {
      emit("block", ctx, { reasons: ["rate-limit:limiter"] });
      return path.startsWith(prefix + "/") ? tooMany() : dropped(429, 60);
    }
    if (path === prefix || path.startsWith(prefix + "/")) return endpoint(ctx, key, path.slice(prefix.length));
    // A path the URL parser rewrote ("/admin/../open") routes differently in the
    // app than it reads here, so it never qualifies for an exemption.
    if (!ctx.rewritten && !HIDDEN_DOTS.test(path)) {
      if (blocked.exemptPath && path === blocked.exemptPath) return null;
      if (path === branding.exemptPath && (ctx.method === "GET" || ctx.method === "HEAD")) return null;
      if (cfg.protect && !(await cfg.protect(ctx)) && (await exemptPlainly(ctx))) return null;
    }

    // From here to the ban check nothing asks the store, so that the bulk of a
    // flood costs it nothing.
    const risk = requestRisk(ctx, rcfg);
    if (risk.verdict === "block") {
      const id = b64u(randomBytes(6));
      emit("block", ctx, { reasons: risk.reasons, id });
      return deny(ctx, risk.bot ? `bot:${risk.bot.name}` : "blocked", id);
    }
    // Already verified?
    const pass = risk.verdict === "challenge" ? await passId(key, ctx) : null;
    const newcomer = risk.verdict === "challenge" && !pass && ctx.navigation;
    // The checking page refuses to be framed and nobody sees a prefetched one, so
    // another site asking for either can only burn this visitor's rate limit.
    if (newcomer && (ctx.prefetch || /^i?frame$/.test(ctx.headers.get("sec-fetch-dest"))) && ctx.headers.get("sec-fetch-site") === "cross-site") {
      return new Reply(null, { status: 403 });
    }
    // Takes checking pages and never answers them: nothing more to send it.
    if (newcomer && shield && !isPrivateIP(ctx.ip) && shield.ignoring(ctx.client) && (await shield.underAttack())) {
      return dropped(429, 60);
    }
    const waited = newcomer && !!shield && (await hasWaited(ctx, key));
    if (newcomer && shield?.full(waited)) return shedding(ctx, key, waited, true);

    const script = risk.verdict === "challenge" && !pass && !ctx.navigation;
    if (!(script && shield?.scriptsFlooding()) && await banned(ctx, pass)) {
      const id = b64u(randomBytes(6));
      emit("block", ctx, { reasons: ["banned"], id });
      return deny(ctx, "banned", id);
    }

    if (risk.verdict === "allow") {
      emit("allow", ctx, { reasons: risk.reasons });
      return null;
    }
    if (risk.verdict === "verify") {
      const real = await isCrawler(ctx.ip, risk.bot.name);
      if (real) {
        emit("allow", ctx, { reasons: [...risk.reasons, "rdns:verified"] });
        return null;
      }
      if (real === null) { // 503: crawlers try again later, where a 403 costs a site its ranking
        emit("block", ctx, { reasons: [...risk.reasons, "rdns:unavailable"] });
        return busy(ctx, 5);
      }
      const id = b64u(randomBytes(6));
      emit("block", ctx, { reasons: [...risk.reasons, "rdns:failed"], id });
      return deny(ctx, "unverified-crawler", id);
    }

    if (pass) {
      // One solved puzzle must not buy unlimited requests.
      if (cfg.passLimit && (await store.incr(`pb:${pass}`, 60_000)) > cfg.passLimit) {
        emit("block", ctx, { reasons: ["rate-limit:pass"] });
        return dropped(429, 60);
      }
      return null;
    }

    if (script) {
      emit("challenge", ctx, { reasons: ["non-navigation"], score: risk.score });
      return json(401, { error: "abhi_required", challenge: `${prefix}` }, { "x-abhi": "challenge" });
    }
    if (await overLimit(ctx, "rc", cfg.rateLimit.challenges)) {
      emit("block", ctx, { reasons: ["rate-limit:challenge"] });
      return dropped(429, 60);
    }
    const wait = await shedding(ctx, key, waited);
    if (wait) return wait;

    shield?.handed(ctx.client);
    const tier = tierFor(risk.score);
    const ch = await issueChallenge(key, ctx, tier, risk.score, 0, "gate");
    emit("challenge", ctx, { reasons: risk.reasons, score: risk.score, tier });
    const nonce = b64u(randomBytes(16));
    const html = renderChallenge({
      config: ch.client, prefix, nonce, version: ASSET_VERSION, title: cfg.title, brand: cfg.brand, branding,
      trap: `${prefix}/h/${await trapId(key, ctx)}`, id: ch.id, host: ctx.url.host,
    });
    return new Reply(ctx.method === "HEAD" ? null : html, {
      status: cfg.status,
      headers: pageHeaders(nonce, branding.imgSrc),
    });
  }

  // An exemption has to hold however the app reads the path.
  async function exemptPlainly(ctx) {
    for (const path of otherReadings(ctx.url.pathname)) {
      const url = new URL(ctx.url);
      url.pathname = path;
      if (await cfg.protect({ ...ctx, url })) return false;
    }
    return true;
  }

  // ------------------------------------------------------------ endpoints
  async function endpoint(ctx, key, sub) {
    const isBlockedPage = sub === "/blocked" || sub.startsWith("/blocked/");
    if (Object.hasOwn(ASSETS, sub) || isBlockedPage) {
      if (ctx.method !== "GET" && !(isBlockedPage && ctx.method === "HEAD")) return new Reply("not found", { status: 404, headers: { "content-type": "text/plain" } });
      // Small requests with big answers: unlimited, they'd fill our uplink.
      if (ctx.ip && files.hit(ctx.ip) && !isPrivateIP(ctx.ip)) return tooMany();
      return isBlockedPage ? blocked.serve(ctx, sub.slice("/blocked".length), b64u(randomBytes(16))) : asset(ASSETS[sub], ctx);
    }
    if (sub.startsWith("/h/")) {
      // Honeypot: only reachable by following an invisible, nofollow link.
      // The path is signed per client, so another site can't get its visitors
      // banned by pointing an <img> or a redirect at it.
      if (ctx.client && !isPrivateIP(ctx.ip) && constantTimeEqual(sub.slice(3), await trapId(key, ctx))) {
        // Never replaces a ban that's there already: it may be a total one.
        if (!(await banned(ctx))) await store.set(`ban:${ctx.client}`, SHARED_BAN, cfg.banMs);
        emit("ban", ctx, { reasons: ["honeypot"] });
      }
      return new Reply("not found", { status: 404, headers: { "content-type": "text/plain", "x-robots-tag": "noindex" } });
    }
    // A CDN in front may not deliver a POST. The page then sends a GET, with the
    // body in a header that another site can't set, to "/verify/<random>".
    const action = ctx.method === "POST" ? sub
      : ctx.method === "GET" && ctx.headers.get("x-abhi-body") !== null ? sub.slice(0, sub.lastIndexOf("/")) : "";
    if (action === "/challenge") return widgetChallenge(ctx, key);
    if (action === "/verify") return verify(ctx, key);
    if (panel && sub === "/panel" && ctx.method === "GET") return showPanel(ctx, key);
    return new Reply("not found", { status: 404, headers: { "content-type": "text/plain" } });
  }

  async function showPanel(ctx, key) {
    if (await banned(ctx, await passId(key, ctx))) return json(403, { error: "abhi_blocked" });
    const refused = await panel.deny(ctx, async () => {
      // Without an address, all guesses count together: there must be some limit.
      const over = ctx.client ? await overLimit(ctx, "pa", 120, 60_000) : (await store.incr("pa:", 60_000)) > 120;
      if (over) emit("block", ctx, { reasons: ["rate-limit:panel"] });
      return over;
    });
    if (refused) return refused;
    return panel.page({
      ...stats.snapshot(),
      host: ctx.url.host,
      attack: shield ? await shield.underAttack() : null,
    }, b64u(randomBytes(16)), ctx.url.searchParams);
  }

  async function widgetChallenge(ctx, key) {
    if (!sameOrigin(ctx)) return json(403, { ok: false, r: "cross-origin" });
    const risk = requestRisk(ctx, rcfg);
    if (risk.verdict === "block" || risk.verdict === "verify") return json(403, { ok: false, r: "blocked" });
    const waited = !!shield && (await hasWaited(ctx, key));
    if (shield?.full(waited)) return shedding(ctx, key, waited, true);
    if (await banned(ctx)) return json(403, { ok: false, r: "banned" });
    if (await overLimit(ctx, "rc", cfg.rateLimit.challenges)) return tooMany();
    const wait = await shedding(ctx, key, waited);
    if (wait) return wait;
    const ch = await issueChallenge(key, ctx, tierFor(risk.score), risk.score, 0, "widget");
    // `theme`: the widget has no page of ours to take its colour from.
    return json(200, { ok: true, challenge: ch.client, ...(branding.theme && { theme: branding.theme }) }, { "cache-control": "no-store" });
  }

  async function verify(ctx, key) {
    const t0 = Date.now();
    if (!sameOrigin(ctx)) return json(403, { ok: false, r: "cross-origin" });
    if (ctx.ip && answers.hit(ctx.ip)) return tooMany();

    let body;
    try {
      const raw = ctx.method === "GET" ? ctx.headers.get("x-abhi-body") : await ctx.readBody(MAX_BODY);
      if (typeof raw !== "string" || raw.length > MAX_BODY) return json(400, { ok: false, r: "bad-request" });
      body = JSON.parse(raw);
    } catch {
      return json(400, { ok: false, r: "bad-request" });
    }
    const ch = await open(key, "chl", body && body.t);
    if (!ch) return fail(ctx, 400, "bad-challenge");
    if (!(await bindingMatches(ch.nk, ch.uh, ctx))) return fail(ctx, 403, "binding");
    // Junk stops above, without costing the store anything.
    if (await overLimit(ctx, "rv", cfg.rateLimit.verifies)) return tooMany();
    if (await banned(ctx)) return json(403, { ok: false, r: "banned", to: blocked.url(b64u(randomBytes(6)), "ban") });
    // Judged again: the page and the answer to it may come from different programs.
    const risk = requestRisk(ctx, rcfg);
    if (risk.verdict === "block" || risk.verdict === "verify") return fail(ctx, 403, "blocked", risk.reasons);
    ch.sr = Math.max(ch.sr, risk.score);
    if (ch.e < t0) return renew(ctx, key, ch, t0);
    // From another release, while instances are being updated. The page reloads.
    if (ch.v !== ASSET_VERSION) return fail(ctx, 403, "binding");
    // Before the challenge is spent: the browser sends the same answer again.
    if (proving >= MAX_PROVING) return busy(ctx, 1);
    proving++;
    try {
      return await prove(ctx, key, ch, body, t0);
    } finally {
      proving--;
    }
  }

  async function prove(ctx, key, ch, body, t0) {
    if (!(await store.add(`sp:${ch.id}`, ch.e - t0 + SKEW_MS))) return fail(ctx, 409, "replay");

    // Environment report.
    const sig = decodeSignals(body.g, unb64u(ch.s));
    const { boxes } = createProbe(await probeSeed(key, ch.id));
    let srisk;
    try {
      srisk = signalRisk(sig, ctx, boxes, cfg.scores, ch.k === "gate");
    } catch {
      // The report is attacker-authored: wrong-typed fields must not be a 500.
      return fail(ctx, 403, "blocked", ["sig:malformed"], true, undefined, "env");
    }
    if (srisk.block) return fail(ctx, 403, "blocked", srisk.reasons, true, undefined, "env");

    // Proof of work. Cheap structural checks first, then one scrypt per
    // sub-puzzle, bailing on the first bad one.
    const n = body.n;
    if (!Array.isArray(n) || n.length !== ch.c || !n.every((x) => Number.isInteger(x) && x >= 0 && x <= 0xffffffff)) {
      return fail(ctx, 400, "bad-proof");
    }
    const seed = unb64u(ch.s);
    for (let i = 0; i < ch.c; i++) {
      const h = await scrypt(powInput(seed, i, n[i]), seed, ch.n, ch.r);
      if (leadingZeroBits(h) < ch.b) return fail(ctx, 403, "bad-proof", [`pow:index-${i}`], true);
    }

    // Solved implausibly fast for a browser: a native / GPU solver farm.
    const elapsed = Math.max(1, t0 - ch.t);
    const rate = (ch.c * 2 ** ch.b) / (elapsed / 1000);
    const reasons = [...srisk.reasons];
    let score = ch.sr + srisk.score;
    const tooFast = cfg.scores["pow:too-fast"];
    if (tooFast && rate > (48_000 * 1024) / (ch.n * ch.r)) {
      reasons.push("pow:too-fast");
      score += tooFast === "block" ? Infinity : tooFast;
    }
    const strikes = ctx.client ? (await store.get(`st:${ctx.client}`)) || 0 : 0;
    score += strikes * 10;

    if (score >= cfg.thresholds.block) return fail(ctx, 403, "blocked", reasons, true, score, "env");
    if (score >= cfg.thresholds.stepUp && ch.su < 1) {
      const next = await issueChallenge(key, ctx, Math.min(2, ch.tier + 1), ch.sr, ch.su + 1, ch.k);
      emit("step-up", ctx, { reasons, score, tier: next.tier });
      return json(200, { ok: false, retry: next.client });
    }

    shield?.solved(ctx.client);
    emit("pass", ctx, { reasons, score, tier: ch.tier, ms: elapsed, kind: ch.k });
    let ttl = Math.round(cfg.tokenTTL / (1 + ch.su * 2 + (score >= cfg.thresholds.stepUp ? 1 : 0)));
    if (ch.a && shield) ttl = Math.min(ttl, shield.attackPassTTL);
    if (ch.k === "widget") {
      const id = b64u(randomBytes(12));
      const token = await seal(key, "wtk", { id, exp: Date.now() + 5 * 60_000, s: score, nk: ch.nk, uh: ch.uh });
      return json(200, { ok: true, token });
    }
    const token = await issueToken(key, ctx, ch.tier, ttl);
    const cookie = `${cfg.cookie}=${token}; Path=/; Max-Age=${ttl}; SameSite=Lax${ctx.https ? "; Secure" : ""}`;
    // In the body too, for the page to set itself: some CDNs strip Set-Cookie.
    return json(200, { ok: true, cookie }, { "set-cookie": `${cookie}; HttpOnly` });
  }

  async function fail(ctx, status, r, reasons = [], strike = false, score, code) {
    const id = b64u(randomBytes(6));
    emit("fail", ctx, { reasons: [r, ...reasons], score, id });
    if (strike && ctx.client) {
      const s = await store.incr(`st:${ctx.client}`, cfg.banMs);
      // Never replaces a ban that's there already: it may be a total one.
      if (s >= cfg.strikes && !isPrivateIP(ctx.ip) && !(await banned(ctx))) {
        await store.set(`ban:${ctx.client}`, SHARED_BAN, cfg.banMs);
        emit("ban", ctx, { reasons: ["strikes"] });
      }
    }
    return json(status, code ? { ok: false, r, to: blocked.url(id, code) } : { ok: false, r });
  }

  // A stale challenge earns a fresh look, not a free renewal of its old score.
  // It works once and not for long, and waits in line like any newcomer: else
  // one old challenge would be an endless supply of new ones during a flood.
  async function renew(ctx, key, ch, t0) {
    if (ch.e + RENEW_MS < t0) return fail(ctx, 403, "binding"); // the page reloads
    const waited = !!shield && (await hasWaited(ctx, key));
    if (shield?.full(waited)) return shedding(ctx, key, waited, true);
    if (await overLimit(ctx, "rc", cfg.rateLimit.challenges)) return tooMany();
    const wait = await shedding(ctx, key, waited);
    if (wait) return wait;
    if (!(await store.add(`sp:${ch.id}`, ch.e + RENEW_MS - t0 + SKEW_MS))) return fail(ctx, 409, "replay");
    const next = await issueChallenge(key, ctx, Math.max(ch.tier, tierFor(ch.sr)), ch.sr, ch.su, ch.k);
    return json(410, { ok: false, r: "expired", retry: next.client });
  }

  async function trapId(key, ctx) {
    return b64u((await hmac(key, `trap.${ctx.client}`)).subarray(0, 9));
  }

  // ----------------------------------------------------------- challenges
  // Not in the challenge itself, which anyone can read: whoever has it has the answer.
  const probeSeed = (key, id) => hmac(key, `probe.${id}`);

  async function issueChallenge(key, ctx, tier, serverScore, stepUps, kind) {
    const { N, r, count, bits } = cfg.pow;
    const now = Date.now();
    const id = b64u(randomBytes(12));
    const attack = !!shield && (await shield.underAttack());
    const b = Math.min(24, bits[Math.min(tier, bits.length - 1)] + (attack ? shield.extraBits : 0));
    const ch = {
      v: ASSET_VERSION, id, k: kind, s: b64u(randomBytes(16)), t: now, e: now + cfg.challengeTTL * 1000,
      n: N, r, c: count, b, tier, sr: serverScore, su: stepUps, a: attack ? 1 : 0,
      nk: await bindHash(ctx), uh: await uaHash(ctx),
    };
    const t = await seal(key, "chl", ch);
    const { tree } = createProbe(await probeSeed(key, id));
    const client = { t, s: ch.s, n: N, r, c: count, b, d: tree, p: prefix, v: ASSET_VERSION };
    return { id, tier, client };
  }

  // ---------------------------------------------------------------- tokens
  async function issueToken(key, ctx, tier, ttl) {
    return seal(key, "tok", { v: 1, exp: Date.now() + ttl * 1000, nk: await bindHash(ctx), uh: await uaHash(ctx), h: habits(ctx), tier });
  }

  // The signature of a valid pass cookie (a stable id for that pass), else null.
  // A sibling subdomain can put a cookie of the same name in front of ours.
  async function passId(key, ctx) {
    ctx.passed = false;
    for (const tok of readCookies(ctx.headers.get("cookie"), cfg.cookie)) {
      if (!(await checkToken(key, tok, ctx))) continue;
      ctx.passed = true;
      return tok.slice(tok.indexOf(".") + 1);
    }
    return null;
  }

  async function checkToken(key, str, ctx) {
    const t = await open(key, "tok", str);
    if (!t || t.v !== 1 || !(t.exp > Date.now()) || (t.h & ~habits(ctx))) return false;
    return bindingMatches(t.nk, t.uh, ctx);
  }

  // Headers that a browser sends with every request or with none. A pass whose
  // owner sent them is no good without: another program has copied the cookie.
  // Only these two are that regular. Chrome leaves client hints out for workers
  // and downloads, and fetch metadata out for WebSockets. Desktop Chromium and
  // Firefox only: on phones and in Safari, the system may load media by itself.
  function habits(ctx) {
    const h = ctx.headers, { engine, os, mobile } = parseUA(h.get("user-agent") || "");
    if ((engine !== "blink" && engine !== "gecko") || mobile || os === "android") return 0;
    return (h.get("accept-language") ? 1 : 0) | (h.get("sec-fetch-mode") || /^websocket$/i.test(h.get("upgrade")) ? 2 : 0);
  }

  async function bindingMatches(nk, uh, ctx) {
    return constantTimeEqual(String(nk), await bindHash(ctx)) && constantTimeEqual(String(uh), await uaHash(ctx));
  }

  async function bindHash(ctx) {
    if (cfg.bind === "none" || !ctx.ip) return "-";
    return b64u((await sha256(`n:${networkKey(ctx.ip, cfg.bind)}`)).subarray(0, 9));
  }
  async function uaHash(ctx) {
    return b64u((await sha256(`u:${ctx.headers.get("user-agent") || ""}`)).subarray(0, 9));
  }

  // -------------------------------------------------------------- helpers
  function deny(ctx, reason, id = b64u(randomBytes(6))) {
    if (shield && shield.blocksFlooding()) return dropped(403, undefined, { "x-abhi": "blocked" });
    return blocked.respond(ctx, { id, reason, nonce: b64u(randomBytes(16)), json });
  }

  function sameOrigin(ctx) {
    // The browser's own verdict, which no script can forge. It also holds behind
    // a CDN that sends the origin's name as Host, where Origin and ours differ.
    const site = ctx.headers.get("sec-fetch-site");
    if (site) return site === "same-origin";
    const origin = ctx.headers.get("origin");
    if (origin) {
      try {
        if (new URL(origin).host !== ctx.url.host) return false;
      } catch {
        return false;
      }
    }
    return true;
  }

  // ------------------------------------------------------------ API routes
  async function checkAPI(ctx, { bucket, limit, windowMs, captcha }) {
    const key = await keyP;
    const refuse = (status, error, headers) => {
      emit("block", ctx, { reasons: [`api:${error}`] });
      return json(status, { error: `abhi_${error}` }, headers);
    };
    const pass = await passId(key, ctx);
    if (await banned(ctx, pass)) return refuse(403, "blocked");
    const risk = requestRisk(ctx, rcfg);
    // An allow by User-Agent alone lets a bot read pages, not post to your API.
    if (risk.verdict === "allow" && !risk.claimed) return null;
    if (risk.verdict === "block") return refuse(403, "blocked");
    // Before counting, or another site could use up its visitors' allowance here.
    if (!SAFE_METHODS.has(ctx.method) && !sameOrigin(ctx)) return refuse(403, "cross_origin");
    if (await overLimit(ctx, bucket, limit, windowMs)) {
      return refuse(429, "rate_limited", { "retry-after": String(Math.ceil(windowMs / 1000)) });
    }
    if (captcha) {
      // The request is right here, so the token must be used by whoever solved it.
      const token = ctx.headers.get("x-abhi-token");
      const t = await open(key, "wtk", token);
      const ok = !!t && (await bindingMatches(t.nk, t.uh, ctx)) && (await guard.validate(token)).ok;
      return ok ? null : refuse(403, "captcha_required");
    }
    return pass ? null : refuse(401, "required", { "x-abhi": "challenge" });
  }

  // ------------------------------------------------------------- adapters
  async function readCapped(request, max) {
    if (+request.headers.get("content-length") > max) throw new Error("too large");
    if (!request.body) return "";
    const chunks = [], reader = request.body.getReader();
    let size = 0, slow = false;
    const timer = setTimeout(() => { slow = true; reader.cancel().catch(() => {}); }, BODY_MS); // ends the read below
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (slow) throw new Error("too slow");
        if (done) return await new Blob(chunks).text();
        size += value.length;
        if (size > max) { reader.cancel().catch(() => {}); throw new Error("too large"); }
        chunks.push(value);
      }
    } finally {
      clearTimeout(timer);
    }
  }

  const requestIP = (request, info = {}) => info.ip || clientIP(request.headers, info.remoteAddress, cfg.trustProxy);

  function fromRequest(request, info) {
    // Bun and Deno can hand over the target as it was sent, dot segments and
    // all, and routers read it that way.
    const url = new URL(request.url);
    return makeCtx({
      method: request.method, url, headers: request.headers, ip: requestIP(request, info),
      rewritten: isRewritten(url, pathAndQuery(request.url)),
      readBody: (max) => readCapped(request, max),
    });
  }

  // abhi's own files and endpoints are not traffic for the app, either way.
  function tally(request, path, reply) {
    if (path !== prefix && !path.startsWith(prefix + "/")) stats?.traffic(request, !reply);
  }

  function webHandler(check) {
    return async (request, info) => {
      const ip = requestIP(request, info), toCtx = () => fromRequest(request, info);
      if (await flooded(request, ip, request.headers.get("cookie"), toCtx)) {
        stats?.traffic(request, false);
        return dropped(429, 60).toResponse();
      }
      const ctx = toCtx(), reply = await check(ctx);
      tally(request, ctx.url.pathname, reply);
      if (reply) charge(ip, REFUSED_WEIGHT - 1, toCtx);
      else countServed(request, ctx);
      return toResponse(reply);
    };
  }

  function makeCtx(base) {
    const h = base.headers;
    // Any entry will do. The first may be the client's own, and calling itself
    // plain HTTP would get it out of the header checks that need HTTPS.
    const https = base.url.protocol === "https:" || (!!cfg.trustProxy && /\bhttps\b/i.test(h.get("x-forwarded-proto") || ""));
    const secure = https || /^(?:localhost|127\.0\.0\.1|\[::1\])$/.test(base.url.hostname) || base.url.hostname.endsWith(".localhost");
    const dest = h.get("sec-fetch-dest");
    const accept = h.get("accept") || "";
    const prefetch = /prefetch|prerender/i.test(h.get("sec-purpose") || h.get("purpose") || "");
    const navigation = (base.method === "GET" || base.method === "HEAD") &&
      (dest ? dest === "document" || dest === "iframe" || dest === "frame" || prefetch : !accept || /text\/html|\*\/\*/.test(accept));
    if (!base.ip && !warnedNoIP) {
      warnedNoIP = true;
      console.warn("[abhi] no client IP: rate limits, bans and IP binding are off. Pass { ip } to guard.fetch().");
    }
    if (!cfg.trustProxy && !warnedProxy && h.get("x-forwarded-for") && isPrivateIP(base.ip)) {
      warnedProxy = true;
      console.warn("[abhi] requests come through a proxy, so all visitors share its address and its rate limits. Set `trustProxy`.");
    }
    const client = base.ip && clientKey(base.ip);
    const site = client ? siteOf(base.ip, client) : null;
    return { ...base, client, site, https, secure, navigation, prefetch };
  }

  function middleware(check) {
    return async (req, res, next) => {
      try {
        // Answered before anything is parsed, and the connection goes too.
        const ip = nodeIP(req), toCtx = () => fromNode(req);
        if (await flooded(req, ip, req.headers.cookie, toCtx)) {
          stats?.traffic(req, false);
          const session = req.stream?.session; // HTTP/2, which has no such header
          res.writeHead(429, { "retry-after": "60", "content-length": "0", ...(!session && { connection: "close" }) });
          res.end();
          session?.close();
          return;
        }
        const ctx = toCtx(), reply = await check(ctx);
        tally(req, ctx.url.pathname, reply);
        if (reply) {
          charge(ip, REFUSED_WEIGHT - 1, toCtx);
          return await sendNode(res, reply);
        }
        countServed(req, ctx);
      } catch (err) {
        if (next) return next(err);
        res.statusCode = 500;
        return res.end();
      }
      // Outside the try: a throwing handler must not run next() a second time.
      if (next) return next();
    };
  }

  /** Takes a Request, or Node's `req`. */
  const contextOf = (request, info) => (typeof request.headers.get === "function" ? fromRequest(request, info) : fromNode(request));

  const guard = {
    config: cfg,
    store: cfg.store || store,
    /** Load the custom blocked page now (so a bad path fails at boot, not on the first block). */
    preload: () => blocked.preload(),
    handle: async (ctx) => toResponse(await handle(ctx)),
    /** Is this address over `clientLimit` right now? Synchronous. */
    flooding: (ip) => !!requests && requests.over(strip(ip)) && !isPrivateIP(ip),
    /**
     * For `harden`: count a new connection as a request, since a TLS handshake
     * costs us more than most of those. True: drop it. We can't see a pass yet,
     * so an address over its limit gets a few more, for whoever there has one.
     */
    connecting(ip) {
      ip = strip(ip);
      return charge(ip, 1, () => ({ ip, headers: new Headers(), url: { pathname: "" } })) && late.hit(ip) > 0;
    },
    /** Web-standard handler. Resolves to a Response to send, or null to let the request through. */
    fetch: webHandler(handle),
    /** Node / Express / Connect middleware. */
    node() {
      return middleware(handle);
    },
    /**
     * Extra protection for one API route: needs a verified visitor, refuses
     * cross-origin writes and rate limits each client. With `captcha: true` it
     * needs a fresh widget token in the `x-abhi-token` header instead of the
     * pass cookie. Routes with the same settings share one rate limit; give
     * them different `name`s to count them separately.
     */
    api({ limit = apiLimit, windowMs = 60_000, captcha = false, name } = {}) {
      if (!(limit >= 1 && windowMs >= 1)) throw new Error("abhi: api limit and windowMs must be positive");
      // Derived from the settings, not a counter: in a Worker this is called
      // inside each request, and a new bucket every time would limit nothing.
      const rule = { bucket: `api:${name ?? `${limit}/${windowMs}/${captcha}`}`, limit, windowMs, captcha };
      return {
        /** Resolves to a Response refusing the request, or null to let it through. */
        fetch: webHandler((ctx) => checkAPI(ctx, rule)),
        node: () => middleware((ctx) => checkAPI(ctx, rule)),
      };
    },
    /**
     * Validate a one-time widget token (from <abhi-widget>) on form submission.
     * With the request it came in, it also has to come from whoever solved it.
     */
    async validate(token, request, info) {
      const key = await keyP;
      const t = await open(key, "wtk", token);
      if (!t || !(t.exp > Date.now())) return { ok: false };
      if (request && !(await bindingMatches(t.nk, t.uh, contextOf(request, info)))) return { ok: false, binding: true };
      if (!(await store.add(`wt:${t.id}`, 6 * 60_000))) return { ok: false, replay: true };
      return { ok: true, score: t.s };
    },
    /** Does this request carry a valid pass? Takes a Request, or Node's `req` (as in a WebSocket "upgrade"). */
    async isVerified(request, info) {
      const key = await keyP;
      const ctx = contextOf(request, info);
      const pass = await passId(key, ctx);
      // A network or bot blocked since then loses its pass here as well.
      return !!pass && requestRisk(ctx, rcfg).verdict !== "block" && !(await banned(ctx, pass));
    },
  };

  const nodeIP = (req) =>
    clientIP({ get: (name) => req.headers[name] || "" }, req.socket && req.socket.remoteAddress, cfg.trustProxy);

  function fromNode(req) {
    const headers = new Headers();
    for (const [k, v] of Object.entries(req.headers)) {
      if (k.startsWith(":")) continue; // HTTP/2 pseudo-headers; Headers refuses them
      if (Array.isArray(v)) for (const x of v) headers.append(k, x);
      else if (v !== undefined) headers.set(k, v);
    }
    const tls = !!(req.socket && req.socket.encrypted);
    const host = headers.get("host") || req.headers[":authority"] || "localhost";
    // Concatenate, don't resolve: "//x/api" must stay a path (not become host
    // "x"), and a junk Host header must not throw.
    const raw = pathAndQuery(req.originalUrl || req.url || "/");
    const url = new URL(`${tls ? "https" : "http"}://localhost${raw}`);
    url.host = host;
    return makeCtx({
      method: req.method, url, headers, ip: nodeIP(req), rewritten: isRewritten(url, raw),
      readBody: (max) => new Promise((resolve, reject) => {
        if (typeof req.body === "string") return req.body.length > max ? reject(new Error("too large")) : resolve(req.body);
        if (req.body instanceof Uint8Array) {
          return req.body.length > max ? reject(new Error("too large")) : resolve(Buffer.from(req.body).toString("utf8"));
        }
        if (req.body && typeof req.body === "object") {
          const text = JSON.stringify(req.body);
          return text.length > max ? reject(new Error("too large")) : resolve(text);
        }
        // Something upstream already drained the stream: "end" will never fire.
        if (req.readableEnded) return reject(new Error("body already read"));
        const slow = setTimeout(() => { reject(new Error("too slow")); req.destroy(); }, BODY_MS);
        req.on("close", () => clearTimeout(slow));
        let size = 0;
        const chunks = [];
        req.on("data", (c) => {
          size += c.length;
          if (size > max) { reject(new Error("too large")); req.destroy(); } else chunks.push(c);
        });
        req.on("end", () => { clearTimeout(slow); resolve(Buffer.concat(chunks).toString("utf8")); });
        req.on("error", reject);
      }),
    });
  }

  return guard;
}

// -------------------------------------------------------------------------

// A request target without its scheme and host, otherwise as it was sent.
function pathAndQuery(target) {
  const rest = target.replace(/^[a-z][a-z0-9+.-]*:\/\/[^/?#]*/i, "");
  return rest.startsWith("/") ? rest : `/${rest}`;
}

// Did the URL parser change the path the app will route on?
const isRewritten = (url, raw) => url.pathname !== raw.split(/[?#]/, 1)[0];

function validate(cfg) {
  const { N, r, count, bits } = cfg.pow;
  if (!(N >= 16 && (N & (N - 1)) === 0)) throw new Error("abhi: pow.N must be a power of two >= 16");
  if (!(r >= 1 && r <= 16)) throw new Error("abhi: pow.r must be 1..16");
  if (!(count >= 1 && count <= 64)) throw new Error("abhi: pow.count must be 1..64");
  // An empty list would compare every hash against `undefined` and accept any nonce.
  if (!Array.isArray(bits) || !bits.length || !bits.every((b) => b >= 0 && b <= 24)) throw new Error("abhi: pow.bits must be a non-empty array of 0..24");
  // A typo in any of these would fail silently, and open.
  if (!["subnet", "exact", "none"].includes(cfg.bind)) throw new Error('abhi: bind must be "subnet", "exact" or "none"');
  if (!PROTECTION_LEVELS.includes(cfg.protection)) throw new Error(`abhi: protection must be one of ${PROTECTION_LEVELS.join(", ")}`);
  if (!/^\/[^?#]*[^?#/]\/*$/.test(cfg.prefix)) throw new Error('abhi: prefix must be a path such as "/.abhi"');
  if (cfg.secret !== undefined && String(cfg.secret).length < 16) throw new Error("abhi: secret must be at least 16 characters");
  if (!(cfg.passLimit === false || cfg.passLimit >= 1)) throw new Error("abhi: passLimit must be a number of requests per minute, or false");
  if (!(cfg.clientLimit === false || cfg.clientLimit >= 1)) throw new Error("abhi: clientLimit must be a number of requests per minute, or false");
  // "false" from an environment variable is truthy, and would let anyone write their own address.
  const t = cfg.trustProxy;
  if (!(t === false || t === true || t === "cloudflare" || t === "bunny" || (Number.isInteger(t) && t >= 0))) throw new Error('abhi: trustProxy must be false, true, a number of proxies, "cloudflare" or "bunny"');
  const known = (name, object, keys) => {
    for (const k of Object.keys(object)) if (!keys.includes(k)) throw new Error(`abhi: unknown ${name}.${k}`);
  };
  known("bots", cfg.bots, BOT_CATEGORIES);
  known("networks", cfg.networks, Object.keys(DEFAULTS.networks));
  known("ranges", cfg.ranges || {}, Object.keys(DEFAULTS.networks));
  known("thresholds", cfg.thresholds, Object.keys(DEFAULTS.thresholds));
  known("rateLimit", cfg.rateLimit, Object.keys(DEFAULTS.rateLimit));
  known("scores", cfg.scores, Object.keys(SCORES));
  for (const [k, v] of Object.entries(cfg.scores)) if (v !== "block" && !Number.isFinite(v)) throw new Error(`abhi: scores["${k}"] must be a number or "block"`);
  for (const [k, v] of Object.entries(cfg.bots)) if (!BOT_ACTIONS.includes(v)) throw new Error(`abhi: bots.${k} must be one of ${BOT_ACTIONS.join(", ")}`);
  for (const [k, v] of Object.entries(cfg.networks)) if (!NETWORK_ACTIONS.includes(v)) throw new Error(`abhi: networks.${k} must be one of ${NETWORK_ACTIONS.join(", ")}`);
  if (!(cfg.rateLimit.windowMs >= 1)) throw new Error("abhi: rateLimit.windowMs must be a number >= 1"); // counters that expire at once limit nothing
  // "5m" or 0 would hand out puzzles that have expired already, and visitors would loop.
  if (!(Number.isFinite(cfg.challengeTTL) && cfg.challengeTTL >= 1)) throw new Error("abhi: challengeTTL must be a number of seconds >= 1");
  // NaN compares false to everything: a threshold of NaN never blocks.
  const numbers = { ...cfg.thresholds, strikes: cfg.strikes, banMs: cfg.banMs, tokenTTL: cfg.tokenTTL, ...cfg.rateLimit };
  for (const [k, v] of Object.entries(numbers)) if (!(typeof v === "number" && v >= 0)) throw new Error(`abhi: ${k} must be a number >= 0`);
}

// What else a path can mean to the app or a proxy. Routers decode "%6D" and
// merge "//" before they match, file servers decode "%2F" and the rest as well,
// and `new URL(req.url, base)` takes "//x/api" for "/api" on a host named x.
function otherReadings(path) {
  if (!path.includes("%") && !path.includes("//")) return [];
  const decode = (from, plain) => from.replace(/%([0-7][0-9a-f])/gi, (escaped, hex) => {
    const c = String.fromCharCode(parseInt(hex, 16));
    return plain.test(c) ? c : escaped;
  }).replace(/[\\/]{2,}/g, "/");
  const found = new Set();
  for (const from of path.startsWith("//") ? [path, path.replace(/^\/+[^/]*/, "") || "/"] : [path]) {
    found.add(from).add(decode(from, /[\w.~-]/)).add(decode(from, /[^%\x00-\x1f\x7f]/));
  }
  found.delete(path);
  return found;
}

function buildRanges(user = {}) {
  const entries = [];
  const push = (group, list) => {
    for (const e of list || []) {
      const cidr = typeof e === "string" ? e : e.cidr;
      const label = typeof e === "string" ? e : e.label || e.cidr;
      entries.push({ cidr, label: { group, label } });
    }
  };
  push("allow", user.allow);
  push("block", user.block);
  push("filter", user.filter === undefined ? FILTER_NETWORKS : user.filter);
  push("datacenter", user.datacenter);
  return createRangeSet(entries);
}

function clientIP(headers, remote, trust) {
  if (trust) {
    const claimed = forwardedIP(headers, trust);
    if (parseIP(claimed)) return strip(claimed);
  }
  return strip(remote);
}

function forwardedIP(headers, trust) {
  if (trust === "cloudflare") return headers.get("cf-connecting-ip");
  // Bunny sets it on every request, and proxies behind it pass it on.
  if (trust === "bunny") return headers.get("x-real-ip");
  const xff = (headers.get("x-forwarded-for") || "").split(",").map((s) => s.trim()).filter(Boolean);
  // Count from the right: only what our own proxies appended is real, anything
  // further left is whatever the client chose to send. `true` means one proxy.
  // Fewer entries than proxies: all of them are real, and the first is the
  // closest to the visitor.
  const ip = xff.length ? xff[Math.max(0, xff.length - Number(trust))] : headers.get("x-real-ip");
  return ip && ip.replace(/^(\d+\.\d+\.\d+\.\d+):\d+$/, "$1");
}

function strip(ip) {
  if (!ip) return "";
  return ip.startsWith("::ffff:") && ip.includes(".") ? ip.slice(7) : ip;
}

function readCookies(header, name) {
  const found = [];
  if (!header) return found;
  for (const part of header.split(";")) {
    const i = part.indexOf("=");
    if (i === -1 || part.slice(0, i).trim() !== name) continue;
    if (found.push(part.slice(i + 1).trim()) === MAX_COOKIES) break;
  }
  return found;
}

function json(status, obj, headers = {}) {
  return new Reply(JSON.stringify(obj), {
    status,
    headers: { "content-type": "application/json", "cache-control": "no-store", "x-robots-tag": "noindex", ...headers },
  });
}

// What a flood gets: no body. Over HTTP/2 a client can refuse to read one, and
// the server, or the proxy in front, then holds the request in memory.
function dropped(status, retryAfter, headers) {
  return new Reply(null, {
    status,
    headers: {
      "cache-control": "no-store", "x-robots-tag": "noindex",
      ...(retryAfter && { "retry-after": String(retryAfter) }), ...headers,
    },
  });
}

// Deliberately tiny, and it retries by itself.
function busy(ctx, secs, cookie) {
  const headers = { ...(cookie && { "set-cookie": cookie }) };
  if (!ctx.navigation) return json(503, { ok: false, r: "busy" }, { "retry-after": String(secs), ...headers });
  return dropped(503, secs, { refresh: String(secs), ...headers });
}

function tooMany() {
  return json(429, { ok: false, r: "rate-limited" }, { "retry-after": "60" });
}

const ASSETS = { "/c.js": CLIENT_JS, "/w.js": WORKER_JS, "/widget.js": WIDGET_JS };
const gzipped = new Map();

async function gzip(text) {
  let bytes = gzipped.get(text);
  if (!bytes) {
    const stream = new Blob([text]).stream().pipeThrough(new CompressionStream("gzip"));
    bytes = new Uint8Array(await new Response(stream).arrayBuffer());
    gzipped.set(text, bytes);
  }
  return bytes;
}

async function asset(code, ctx) {
  // Only versioned URLs are immutable. The bare /widget.js that sites embed
  // has to pick up fixes after an upgrade.
  const versioned = ctx.url.searchParams.get("v") === ASSET_VERSION;
  const zip = typeof CompressionStream === "function" && /\bgzip\b/.test(ctx.headers.get("accept-encoding") || "");
  return new Reply(zip ? await gzip(code) : code, {
    status: 200,
    headers: {
      ...(zip && { "content-encoding": "gzip" }),
      vary: "accept-encoding",
      "content-type": "text/javascript; charset=utf-8",
      "cache-control": versioned ? "public, max-age=31536000, immutable" : "public, max-age=300",
      "x-content-type-options": "nosniff",
      "content-security-policy": "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'",
    },
  });
}

function pageHeaders(nonce, imgSrc) {
  return {
    "content-type": "text/html; charset=utf-8",
    "cache-control": "no-store, max-age=0",
    "x-robots-tag": "noindex, nofollow, noarchive, nosnippet",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
    "x-content-type-options": "nosniff",
    "x-abhi": "challenge",
    "content-security-policy":
      `default-src 'none'; script-src 'nonce-${nonce}' 'wasm-unsafe-eval'; style-src 'nonce-${nonce}'; ` +
      `connect-src 'self'; worker-src 'self'; img-src 'self' data:${imgSrc ? ` ${imgSrc}` : ""}; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
  };
}

async function sendNode(res, reply) {
  let { headers, body } = reply;
  if (!(reply instanceof Reply)) { // a Response from a custom blocked handler
    headers = {};
    reply.headers.forEach((v, k) => { if (k !== "set-cookie") headers[k] = v; });
    // Node before 18.15 has no getSetCookie().
    const cookies = reply.headers.getSetCookie?.() ?? [reply.headers.get("set-cookie")].filter(Boolean);
    if (cookies.length) headers["set-cookie"] = cookies;
    body = body && Buffer.from(await reply.arrayBuffer());
  }
  if (res.req.method !== "HEAD") headers = { ...headers, "content-length": body ? Buffer.byteLength(body) : 0 };
  res.writeHead(reply.status, headers);
  res.end(body);
  // Refused, but still uploading. Leave a moment for the answer to be read.
  const { req } = res;
  if (!req.complete) setTimeout(() => { if (!req.complete) req.destroy(); }, 5000).unref();
}

export default abhi;
