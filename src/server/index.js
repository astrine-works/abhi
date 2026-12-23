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
//   // Admin panel at /.abhi/panel, with web-filter extension counts:
//   abhi({ secret, panel: { password }, detectFilters: true });
//
// See README.md for the full option list.

import { FILTER_NETWORKS } from "./bots.js";
import { createCrawlerCheck } from "./crawlers.js";
import { CLIENT_JS, WORKER_JS, WIDGET_JS, ASSET_VERSION } from "./assets.js";
import {
  b64u, constantTimeEqual, hmac, importHmacKey, open, randomBytes, randomInt, scrypt, seal, sha256, unb64u,
} from "./crypto.js";
import { clientKey, createRangeSet, isPrivateIP, networkKey, parseIP } from "./ip.js";
import { renderChallenge } from "./page.js";
import { createBlocked } from "./blocked.js";
import { createShield } from "./shield.js";
import { createClientLimit } from "./flood.js";
import { createStats } from "./stats.js";
import { createPanel } from "./panel.js";
import { Reply, toResponse } from "./reply.js";
import { parseUA, requestRisk, signalRisk } from "./risk.js";
import { memoryStore } from "./store.js";
import { leadingZeroBits, powInput } from "../shared/pow.js";
import { decodeSignals } from "./signals.js";
import { createFilterTracker } from "../shared/filters.js";

export { memoryStore } from "./store.js";
export { classifyUA, UA_SIGNATURES, FILTER_NETWORKS } from "./bots.js";
export { parseUA } from "./risk.js";
export { FILTER_EXTENSIONS, detectFilterExtensions, createFilterTracker } from "../shared/filters.js";

const BOT_CATEGORIES = ["filter", "scanner", "ai", "seo", "search", "preview", "tool", "headless", "generic"];
const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);
const MAX_PROVING = 64; // answers being checked at once; one takes ~16 scrypts
const BODY_MS = 10_000; // to send an answer
const REFUSED_WEIGHT = 6; // towards clientLimit. Browsers rarely get refused, floods always do.
const tierFor = (score) => (score >= 40 ? 2 : score >= 20 ? 1 : 0);

const DEFAULTS = {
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

export function abhi(options = {}) {
  const cfg = {
    ...DEFAULTS,
    ...options,
    pow: { ...DEFAULTS.pow, ...options.pow },
    thresholds: { ...DEFAULTS.thresholds, ...options.thresholds },
    networks: { ...DEFAULTS.networks, ...options.networks },
    rateLimit: { ...DEFAULTS.rateLimit, ...options.rateLimit },
  };
  cfg.bots = Object.fromEntries(BOT_CATEGORIES.map((c) => [c, "block"]));
  if (options.allowSearchEngines ?? DEFAULTS.allowSearchEngines) cfg.bots.search = "verify";
  Object.assign(cfg.bots, options.bots);
  validate(cfg);

  let secret = options.secret;
  if (!secret) {
    secret = b64u(randomBytes(32));
    console.warn("[abhi] no `secret` set: using a random one. Tokens won't survive restarts or work across instances.");
  }
  const keyP = importHmacKey(secret);
  const store = cfg.store || memoryStore();
  const prefix = cfg.prefix.replace(/\/+$/, "");
  const ranges = buildRanges(cfg.ranges);
  const log = typeof cfg.log === "function" ? cfg.log : null;
  const rcfg = { bots: cfg.bots, networks: cfg.networks, ranges };
  const blocked = createBlocked(cfg.blocked, prefix, cfg.brand);
  const shield = createShield(cfg.shield, store);
  const isCrawler = createCrawlerCheck(store);
  const requests = cfg.clientLimit ? createClientLimit(cfg.clientLimit) : null;
  // One check loads the script plus a worker per core, all cached afterwards.
  const files = createClientLimit(cfg.rateLimit.challenges * 10);
  // How often one client's ticket works, so a few patient bots can't hold the lane.
  const tickets = createClientLimit(10);
  const waitCookie = `${cfg.cookie}_wait`;
  const panel = createPanel(cfg.panel);
  const stats = panel ? createStats() : null;
  const filters = cfg.detectFilters ? createFilterTracker() : null;
  let warnedNoIP = false, warnedProxy = false;
  let proving = 0;

  const banned = async (ctx) => !!ctx.client && !!(await store.get(`ban:${ctx.client}`));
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
  function flooded(request, ip, toCtx) {
    if (counted.has(request)) return false;
    counted.add(request);
    return charge(ip, 1, toCtx);
  }

  // Count a visitor without a pass towards the site-wide shield. Resolves to
  // the answer for those who have to wait, else null.
  async function shedding(ctx, key) {
    if (!shield) return null;
    const now = Date.now();
    const ticket = await open(key, "que", readCookie(ctx.headers.get("cookie"), waitCookie));
    const waited = !!ticket && ticket.c === ctx.client && ticket.from <= now && now < ticket.to && !tickets.hit(ctx.ip);
    const { shed, started } = await shield.arrive(waited);
    if (started) emit("attack", ctx, { reasons: ["shield:attack-mode"] });
    if (!shed) return null;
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
      log?.(event);
    } catch {}
  };

  // ------------------------------------------------------------------ core
  async function handle(ctx) {
    const key = await keyP;
    const path = ctx.url.pathname;

    // First, so that a flood from one client costs as little as possible.
    if (cfg.limiter && ctx.client && !(await cfg.limiter(ctx.client))) {
      emit("block", ctx, { reasons: ["rate-limit:limiter"] });
      return tooMany();
    }
    if (path === prefix || path.startsWith(prefix + "/")) return endpoint(ctx, key, path.slice(prefix.length));
    // A path the URL parser rewrote ("/admin/../open") routes differently in the
    // app than it reads here, so it never qualifies for an exemption.
    if (!ctx.rewritten) {
      if (blocked.exemptPath && path === blocked.exemptPath) return null;
      if (cfg.protect && !(await cfg.protect(ctx))) return null;
    }

    if (await banned(ctx)) {
      const id = b64u(randomBytes(6));
      emit("block", ctx, { reasons: ["banned"], id });
      return deny(ctx, "banned", id);
    }

    const risk = requestRisk(ctx, rcfg);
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
    if (risk.verdict === "block") {
      const id = b64u(randomBytes(6));
      emit("block", ctx, { reasons: risk.reasons, id });
      return deny(ctx, risk.bot ? `bot:${risk.bot.name}` : "blocked", id);
    }

    // Already verified?
    const pass = await passId(key, ctx);
    if (pass) {
      // One solved puzzle must not buy unlimited requests.
      if (cfg.passLimit && (await store.incr(`pb:${pass}`, 60_000)) > cfg.passLimit) {
        emit("block", ctx, { reasons: ["rate-limit:pass"] });
        return tooMany();
      }
      return null;
    }

    if (!ctx.navigation) {
      emit("challenge", ctx, { reasons: ["non-navigation"], score: risk.score });
      return json(401, { error: "abhi_required", challenge: `${prefix}` }, { "x-abhi": "challenge" });
    }
    // The checking page refuses to be framed, so another site framing it can
    // only be burning this visitor's rate limit.
    if (/^i?frame$/.test(ctx.headers.get("sec-fetch-dest")) && ctx.headers.get("sec-fetch-site") === "cross-site") {
      return new Reply(null, { status: 403 });
    }
    if (await overLimit(ctx, "rc", cfg.rateLimit.challenges)) {
      emit("block", ctx, { reasons: ["rate-limit:challenge"] });
      return tooMany();
    }
    const wait = await shedding(ctx, key);
    if (wait) return wait;

    const tier = tierFor(risk.score);
    const ch = await issueChallenge(key, ctx, tier, risk.score, 0, "gate");
    emit("challenge", ctx, { reasons: risk.reasons, score: risk.score, tier });
    const nonce = b64u(randomBytes(16));
    const html = renderChallenge({
      config: ch.client, prefix, nonce, version: ASSET_VERSION, title: cfg.title, brand: cfg.brand,
      trap: `${prefix}/h/${await trapId(key, ctx)}`, id: ch.id, host: ctx.url.host,
    });
    return new Reply(ctx.method === "HEAD" ? null : html, {
      status: cfg.status,
      headers: pageHeaders(nonce, !!filters),
    });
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
        await store.set(`ban:${ctx.client}`, 1, cfg.banMs);
        emit("ban", ctx, { reasons: ["honeypot"] });
      }
      return new Reply("not found", { status: 404, headers: { "content-type": "text/plain", "x-robots-tag": "noindex" } });
    }
    if (sub === "/challenge" && ctx.method === "POST") return widgetChallenge(ctx, key);
    if (sub === "/verify" && ctx.method === "POST") return verify(ctx, key);
    if (panel && sub === "/panel" && ctx.method === "GET") return showPanel(ctx);
    return new Reply("not found", { status: 404, headers: { "content-type": "text/plain" } });
  }

  async function showPanel(ctx) {
    if (await banned(ctx)) return json(403, { error: "abhi_blocked" });
    const refused = await panel.deny(ctx, async () => {
      const over = await overLimit(ctx, "pa", 120, 60_000);
      if (over) emit("block", ctx, { reasons: ["rate-limit:panel"] });
      return over;
    });
    if (refused) return refused;
    return panel.page({
      ...stats.snapshot(),
      host: ctx.url.host,
      attack: shield ? await shield.underAttack() : null,
      filters: filters && filters.summary(),
    }, b64u(randomBytes(16)), ctx.url.searchParams);
  }

  async function widgetChallenge(ctx, key) {
    if (!sameOrigin(ctx)) return json(403, { ok: false, r: "cross-origin" });
    if (await banned(ctx)) return json(403, { ok: false, r: "banned" });
    const risk = requestRisk(ctx, rcfg);
    if (risk.verdict === "block" || risk.verdict === "verify") return json(403, { ok: false, r: "blocked" });
    if (await overLimit(ctx, "rc", cfg.rateLimit.challenges)) return tooMany();
    const wait = await shedding(ctx, key);
    if (wait) return wait;
    const ch = await issueChallenge(key, ctx, tierFor(risk.score), risk.score, 0, "widget");
    return json(200, { ok: true, challenge: ch.client }, { "cache-control": "no-store" });
  }

  async function verify(ctx, key) {
    const t0 = Date.now();
    if (!sameOrigin(ctx)) return json(403, { ok: false, r: "cross-origin" });
    if (await overLimit(ctx, "rv", cfg.rateLimit.verifies)) return tooMany();
    if (await banned(ctx)) return json(403, { ok: false, r: "banned", to: blocked.url(b64u(randomBytes(6)), "ban") });

    let body;
    try {
      const raw = await ctx.readBody(64 * 1024);
      body = JSON.parse(raw);
    } catch {
      return json(400, { ok: false, r: "bad-request" });
    }
    const ch = await open(key, "chl", body && body.t);
    if (!ch) return fail(ctx, 400, "bad-challenge");
    if (!(await bindingMatches(ch.nk, ch.uh, ctx))) return fail(ctx, 403, "binding");
    if (ch.e < t0) return renew(ctx, key, ch);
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
    if (!(await store.add(`sp:${ch.id}`, Math.max(1000, ch.e - t0 + 1000)))) return fail(ctx, 409, "replay");

    // Environment report.
    const sig = decodeSignals(body.g, unb64u(ch.s));
    let srisk;
    try {
      srisk = signalRisk(sig, ctx, ch);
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
    if (rate > (48_000 * 1024) / (ch.n * ch.r)) { score += 25; reasons.push("pow:too-fast"); }
    const strikes = ctx.client ? (await store.get(`st:${ctx.client}`)) || 0 : 0;
    score += strikes * 10;

    if (score >= cfg.thresholds.block) return fail(ctx, 403, "blocked", reasons, true, score, "env");
    if (score >= cfg.thresholds.stepUp && ch.su < 1) {
      const next = await issueChallenge(key, ctx, Math.min(2, ch.tier + 1), ch.sr, ch.su + 1, ch.k);
      emit("step-up", ctx, { reasons, score, tier: next.tier });
      return json(200, { ok: false, retry: next.client });
    }

    emit("pass", ctx, { reasons, score, tier: ch.tier, ms: elapsed, kind: ch.k });
    let ttl = Math.round(cfg.tokenTTL / (1 + ch.su * 2 + (score >= cfg.thresholds.stepUp ? 1 : 0)));
    if (ch.a && shield) ttl = Math.min(ttl, shield.attackPassTTL);
    if (ch.k === "widget") {
      const id = b64u(randomBytes(12));
      const token = await seal(key, "wtk", { id, exp: Date.now() + 5 * 60_000, s: score, nk: ch.nk, uh: ch.uh });
      return json(200, { ok: true, token });
    }
    // Only the checking screen looks for filters, and only says so when it did.
    if (filters && Array.isArray(sig.ext)) {
      filters.record(null, sig.ext, { chromeOs: parseUA(ctx.headers.get("user-agent") || "").os === "chromeos" });
    }
    const token = await issueToken(key, ctx, ch.tier, ttl);
    return json(200, { ok: true }, {
      "set-cookie": `${cfg.cookie}=${token}; Path=/; Max-Age=${ttl}; HttpOnly; SameSite=Lax${ctx.https ? "; Secure" : ""}`,
    });
  }

  async function fail(ctx, status, r, reasons = [], strike = false, score, code) {
    const id = b64u(randomBytes(6));
    emit("fail", ctx, { reasons: [r, ...reasons], score, id });
    if (strike && ctx.client) {
      const s = await store.incr(`st:${ctx.client}`, cfg.banMs);
      if (s >= cfg.strikes && !isPrivateIP(ctx.ip)) {
        await store.set(`ban:${ctx.client}`, 1, cfg.banMs);
        emit("ban", ctx, { reasons: ["strikes"] });
      }
    }
    return json(status, code ? { ok: false, r, to: blocked.url(id, code) } : { ok: false, r });
  }

  // A stale challenge earns a fresh look, not a free renewal of its old score.
  async function renew(ctx, key, ch) {
    const risk = requestRisk(ctx, rcfg);
    if (risk.verdict === "block" || risk.verdict === "verify") return fail(ctx, 403, "blocked", risk.reasons);
    if (await overLimit(ctx, "rc", cfg.rateLimit.challenges)) return tooMany();
    const score = Math.max(ch.sr, risk.score);
    const next = await issueChallenge(key, ctx, Math.max(ch.tier, tierFor(score)), score, ch.su, ch.k);
    return json(410, { ok: false, r: "expired", retry: next.client });
  }

  async function trapId(key, ctx) {
    return b64u((await hmac(key, `trap.${ctx.client}`)).subarray(0, 9));
  }

  // ----------------------------------------------------------- challenges
  async function issueChallenge(key, ctx, tier, serverScore, stepUps, kind) {
    const { N, r, count, bits } = cfg.pow;
    const now = Date.now();
    const id = b64u(randomBytes(12));
    const attack = !!shield && (await shield.underAttack());
    const b = Math.min(24, bits[Math.min(tier, bits.length - 1)] + (attack ? shield.extraBits : 0));
    const ch = {
      v: 1, id, k: kind, s: b64u(randomBytes(16)), t: now, e: now + cfg.challengeTTL * 1000,
      n: N, r, c: count, b, tier, sr: serverScore, su: stepUps, a: attack ? 1 : 0,
      nk: await bindHash(ctx), uh: await uaHash(ctx),
      lw: randomInt(24, 180), lp: randomInt(1, 9),
    };
    const t = await seal(key, "chl", ch);
    const client = { t, s: ch.s, n: N, r, c: count, b, lw: ch.lw, lp: ch.lp, p: prefix, v: ASSET_VERSION };
    if (filters && kind === "gate") client.x = 1;
    return { id, tier, client };
  }

  // ---------------------------------------------------------------- tokens
  async function issueToken(key, ctx, tier, ttl) {
    return seal(key, "tok", { v: 1, exp: Date.now() + ttl * 1000, nk: await bindHash(ctx), uh: await uaHash(ctx), tier });
  }

  // The signature of a valid pass cookie (a stable id for that pass), else null.
  async function passId(key, ctx) {
    const tok = readCookie(ctx.headers.get("cookie"), cfg.cookie);
    return tok && (await checkToken(key, tok, ctx)) ? tok.slice(tok.indexOf(".") + 1) : null;
  }

  async function checkToken(key, str, ctx) {
    const t = await open(key, "tok", str);
    if (!t || t.v !== 1 || !(t.exp > Date.now())) return false;
    return bindingMatches(t.nk, t.uh, ctx);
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
    if (shield && shield.blocksFlooding()) return json(403, { error: "abhi_blocked", id }, { "x-abhi": "blocked" });
    return blocked.respond(ctx, { id, reason, nonce: b64u(randomBytes(16)), json });
  }

  function sameOrigin(ctx) {
    const site = ctx.headers.get("sec-fetch-site");
    if (site && site !== "same-origin") return false;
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
    if (await banned(ctx)) return refuse(403, "blocked");
    const risk = requestRisk(ctx, rcfg);
    if (risk.verdict === "allow") return null;
    if (risk.verdict === "block") return refuse(403, "blocked");
    if (await overLimit(ctx, bucket, limit, windowMs)) {
      return refuse(429, "rate_limited", { "retry-after": String(Math.ceil(windowMs / 1000)) });
    }
    if (!SAFE_METHODS.has(ctx.method) && !sameOrigin(ctx)) return refuse(403, "cross_origin");
    if (captcha) {
      // The request is right here, so the token must be used by whoever solved it.
      const token = ctx.headers.get("x-abhi-token");
      const t = await open(key, "wtk", token);
      const ok = !!t && (await bindingMatches(t.nk, t.uh, ctx)) && (await guard.validate(token)).ok;
      return ok ? null : refuse(403, "captcha_required");
    }
    return (await passId(key, ctx)) ? null : refuse(401, "required", { "x-abhi": "challenge" });
  }

  // ------------------------------------------------------------- adapters
  async function readCapped(request, max) {
    if (+request.headers.get("content-length") > max) throw new Error("too large");
    const chunks = [];
    let size = 0;
    for await (const chunk of request.body || []) {
      size += chunk.length;
      if (size > max) throw new Error("too large"); // leaving the loop cancels the stream
      chunks.push(chunk);
    }
    return new Blob(chunks).text();
  }

  const requestIP = (request, info = {}) => info.ip || clientIP(request.headers, info.remoteAddress, cfg.trustProxy);

  function fromRequest(request, info) {
    return makeCtx({
      method: request.method, url: new URL(request.url), headers: request.headers, ip: requestIP(request, info),
      readBody: (max) => readCapped(request, max),
    });
  }

  function webHandler(check) {
    return async (request, info) => {
      const ip = requestIP(request, info), toCtx = () => fromRequest(request, info);
      if (flooded(request, ip, toCtx)) return tooMany().toResponse();
      const reply = await check(toCtx());
      if (reply) charge(ip, REFUSED_WEIGHT - 1, toCtx);
      return toResponse(reply);
    };
  }

  function makeCtx(base) {
    const h = base.headers;
    const proto = cfg.trustProxy ? (h.get("x-forwarded-proto") || "").split(",")[0].trim() : "";
    const https = base.url.protocol === "https:" || proto === "https";
    const secure = https || /^(?:localhost|127\.0\.0\.1|\[::1\])$/.test(base.url.hostname) || base.url.hostname.endsWith(".localhost");
    const dest = h.get("sec-fetch-dest");
    const accept = h.get("accept") || "";
    const navigation = (base.method === "GET" || base.method === "HEAD") &&
      (dest ? dest === "document" || dest === "iframe" || dest === "frame" : !accept || /text\/html|\*\/\*/.test(accept));
    if (!base.ip && !warnedNoIP) {
      warnedNoIP = true;
      console.warn("[abhi] no client IP: rate limits, bans and IP binding are off. Pass { ip } to guard.fetch().");
    }
    if (!cfg.trustProxy && !warnedProxy && h.get("x-forwarded-for") && isPrivateIP(base.ip)) {
      warnedProxy = true;
      console.warn("[abhi] requests come through a proxy, so all visitors share its address and its rate limits. Set `trustProxy`.");
    }
    const client = base.ip && clientKey(base.ip);
    // IPv6 only: the /48 around the client's /64.
    const site = client && client.endsWith("/64") ? networkKey(base.ip, "subnet") : null;
    return { ...base, client, site, https, secure, navigation };
  }

  function middleware(check) {
    return async (req, res, next) => {
      try {
        // Answered before anything is parsed, and the connection goes too.
        const ip = nodeIP(req), toCtx = () => fromNode(req);
        if (flooded(req, ip, toCtx)) {
          res.writeHead(429, { "retry-after": "60", "content-length": "0", connection: "close" });
          return res.end();
        }
        const reply = await check(toCtx());
        if (reply) {
          charge(ip, REFUSED_WEIGHT - 1, toCtx);
          return await sendNode(res, reply);
        }
      } catch (err) {
        if (next) return next(err);
        res.statusCode = 500;
        return res.end();
      }
      // Outside the try: a throwing handler must not run next() a second time.
      if (next) return next();
    };
  }

  const guard = {
    config: cfg,
    store,
    /** Counts of web-filter extensions seen by this instance, or null without `detectFilters`. */
    filterStats: () => (filters ? filters.summary() : null),
    /** Load the custom blocked page now (so a bad path fails at boot, not on the first block). */
    preload: () => blocked.preload(),
    handle: async (ctx) => toResponse(await handle(ctx)),
    /** Is this address over `clientLimit` right now? Synchronous; used to drop connections. */
    flooding: (ip) => !!requests && requests.over(strip(ip)) && !isPrivateIP(ip),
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
    api({ limit = 60, windowMs = 60_000, captcha = false, name } = {}) {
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
    /** Validate a one-time widget token (from <abhi-widget>) on form submission. */
    async validate(token) {
      const key = await keyP;
      const t = await open(key, "wtk", token);
      if (!t || !(t.exp > Date.now())) return { ok: false };
      if (!(await store.add(`wt:${t.id}`, 6 * 60_000))) return { ok: false, replay: true };
      return { ok: true, score: t.s };
    },
    /** Does this request carry a valid pass? Takes a Request, or Node's `req` (as in a WebSocket "upgrade"). */
    async isVerified(request, info) {
      const key = await keyP;
      const ctx = typeof request.headers.get === "function" ? fromRequest(request, info) : fromNode(request);
      return !(await banned(ctx)) && !!(await passId(key, ctx));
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
    const target = (req.originalUrl || req.url || "/").replace(/^[a-z][a-z0-9+.-]*:\/\/[^/?#]*/i, "");
    const raw = target.startsWith("/") ? target : `/${target}`;
    const url = new URL(`${tls ? "https" : "http"}://localhost${raw}`);
    url.host = host;
    const rewritten = url.pathname !== raw.split(/[?#]/, 1)[0];
    return makeCtx({
      method: req.method, url, headers, ip: nodeIP(req), rewritten,
      readBody: (max) => new Promise((resolve, reject) => {
        if (typeof req.body === "string") return resolve(req.body);
        if (req.body instanceof Uint8Array) return resolve(Buffer.from(req.body).toString("utf8"));
        if (req.body && typeof req.body === "object") return resolve(JSON.stringify(req.body));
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

function validate(cfg) {
  const { N, r, count, bits } = cfg.pow;
  if (!(N >= 16 && (N & (N - 1)) === 0)) throw new Error("abhi: pow.N must be a power of two >= 16");
  if (!(r >= 1 && r <= 16)) throw new Error("abhi: pow.r must be 1..16");
  if (!(count >= 1 && count <= 64)) throw new Error("abhi: pow.count must be 1..64");
  // An empty list would compare every hash against `undefined` and accept any nonce.
  if (!Array.isArray(bits) || !bits.length || !bits.every((b) => b >= 0 && b <= 24)) throw new Error("abhi: pow.bits must be a non-empty array of 0..24");
  // A typo in any of these would fail silently, and open.
  if (!["subnet", "exact", "none"].includes(cfg.bind)) throw new Error('abhi: bind must be "subnet", "exact" or "none"');
  if (!/^\/[^?#]*[^?#/]\/*$/.test(cfg.prefix)) throw new Error('abhi: prefix must be a path such as "/.abhi"');
  if (cfg.secret !== undefined && String(cfg.secret).length < 16) throw new Error("abhi: secret must be at least 16 characters");
  if (!(cfg.passLimit === false || cfg.passLimit >= 0)) throw new Error("abhi: passLimit must be a number of requests per minute, or false");
  if (!(cfg.clientLimit === false || cfg.clientLimit >= 1)) throw new Error("abhi: clientLimit must be a number of requests per minute, or false");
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
  const xff = (headers.get("x-forwarded-for") || "").split(",").map((s) => s.trim()).filter(Boolean);
  // Count from the right: only what our own proxies appended is real, anything
  // further left is whatever the client chose to send. `true` means one proxy.
  const ip = xff.length ? xff[xff.length - (trust === true ? 1 : trust)] : headers.get("x-real-ip");
  return ip && ip.replace(/^(\d+\.\d+\.\d+\.\d+):\d+$/, "$1");
}

function strip(ip) {
  if (!ip) return "";
  return ip.startsWith("::ffff:") && ip.includes(".") ? ip.slice(7) : ip;
}

function readCookie(header, name) {
  if (!header) return null;
  for (const part of header.split(";")) {
    const i = part.indexOf("=");
    if (i === -1) continue;
    if (part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return null;
}

function json(status, obj, headers = {}) {
  return new Reply(JSON.stringify(obj), {
    status,
    headers: { "content-type": "application/json", "cache-control": "no-store", "x-robots-tag": "noindex", ...headers },
  });
}

// Deliberately tiny, and it retries by itself.
function busy(ctx, secs, cookie) {
  const headers = { "retry-after": String(secs), ...(cookie && { "set-cookie": cookie }) };
  if (!ctx.navigation) return json(503, { ok: false, r: "busy" }, headers);
  return new Reply("Busy right now. This page retries by itself.", {
    status: 503,
    headers: {
      "content-type": "text/plain; charset=utf-8", "cache-control": "no-store", "x-robots-tag": "noindex",
      refresh: String(secs), ...headers,
    },
  });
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

function pageHeaders(nonce, probing) {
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
      `connect-src 'self'${probing ? " chrome-extension:" : ""}; worker-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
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
