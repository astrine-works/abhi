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
//   // Cloudflare Workers with shared state: see ./cloudflare.js
//
// See README.md for the full option list.

import { FILTER_NETWORKS, VERIFY_DOMAINS } from "./bots.js";
import { CLIENT_JS, WORKER_JS, WIDGET_JS, ASSET_VERSION } from "./assets.js";
import {
  b64u, constantTimeEqual, hmac, importHmacKey, loadScrypt, open, randomBytes, randomInt, scrypt, seal, sha256, unb64u,
} from "./crypto.js";
import { clientKey, createRangeSet, isPrivateIP, networkKey, parseIP } from "./ip.js";
import { renderChallenge } from "./page.js";
import { createBlocked } from "./blocked.js";
import { createShield } from "./shield.js";
import { requestRisk, signalRisk } from "./risk.js";
import { memoryStore } from "./store.js";
import { leadingZeroBits, powInput } from "../shared/pow.js";
import { decodeSignals } from "./signals.js";

export { memoryStore } from "./store.js";
export { classifyUA, UA_SIGNATURES, FILTER_NETWORKS } from "./bots.js";
export { parseUA } from "./risk.js";

const BOT_CATEGORIES = ["filter", "scanner", "ai", "seo", "search", "preview", "tool", "headless", "generic"];
const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);
const tierFor = (score) => (score >= 40 ? 2 : score >= 20 ? 1 : 0);

const DEFAULTS = {
  prefix: "/.abhi",
  cookie: "abhi_pass",
  tokenTTL: 6 * 3600,
  challengeTTL: 300,
  bind: "subnet",
  pow: { N: 1024, r: 1, count: 16, bits: [8, 10, 11] },
  thresholds: { stepUp: 30, block: 70 },
  networks: { filter: "risky", datacenter: "risky", block: "block", allow: "allow" },
  trustProxy: false,
  status: 403,
  rateLimit: { windowMs: 60_000, challenges: 40, verifies: 30 },
  passLimit: 1200, // requests per minute per pass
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
  Object.assign(cfg.bots, options.bots);
  if (options.allowSearchEngines) cfg.bots.search = "verify";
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
  let warnedNoIP = false;

  const banned = async (ctx) => !!ctx.client && !!(await store.get(`ban:${ctx.client}`));
  const overLimit = async (ctx, bucket, limit, windowMs = cfg.rateLimit.windowMs) =>
    !!ctx.client && (await store.incr(`${bucket}:${ctx.client}`, windowMs)) > limit;

  // Count a visitor without a pass towards the site-wide shield.
  async function shedding(ctx) {
    if (!shield) return false;
    const { shed, started } = await shield.arrive();
    if (started) emit("attack", ctx, { reasons: ["shield:attack-mode"] });
    return shed;
  }

  const emit = (type, ctx, extra) => {
    if (!log) return;
    try {
      log({ type, ip: ctx.ip, ua: ctx.headers.get("user-agent") || "", path: ctx.url.pathname, ...extra });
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
      if (await verifyCrawler(ctx, risk.bot)) {
        emit("allow", ctx, { reasons: [...risk.reasons, "rdns:verified"] });
        return null;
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
      return new Response(null, { status: 403 });
    }
    if (await overLimit(ctx, "rc", cfg.rateLimit.challenges)) {
      emit("block", ctx, { reasons: ["rate-limit:challenge"] });
      return tooMany();
    }
    if (await shedding(ctx)) return busy(ctx);

    const tier = tierFor(risk.score);
    const ch = await issueChallenge(key, ctx, tier, risk.score, 0, "gate");
    emit("challenge", ctx, { reasons: risk.reasons, score: risk.score, tier });
    const nonce = b64u(randomBytes(16));
    const html = renderChallenge({
      config: ch.client, prefix, nonce, version: ASSET_VERSION, title: cfg.title, brand: cfg.brand,
      trap: `${prefix}/h/${await trapId(key, ctx)}`, id: ch.id, host: ctx.url.host,
    });
    return new Response(ctx.method === "HEAD" ? null : html, {
      status: cfg.status,
      headers: pageHeaders(nonce),
    });
  }

  // ------------------------------------------------------------ endpoints
  async function endpoint(ctx, key, sub) {
    if (sub === "/w.js" && ctx.method === "GET") return asset(WORKER_JS, ctx);
    if (sub === "/c.js" && ctx.method === "GET") return asset(CLIENT_JS, ctx);
    if (sub === "/widget.js" && ctx.method === "GET") return asset(WIDGET_JS, ctx);
    if ((sub === "/blocked" || sub.startsWith("/blocked/")) && (ctx.method === "GET" || ctx.method === "HEAD")) {
      return blocked.serve(ctx, sub.slice("/blocked".length), b64u(randomBytes(16)));
    }
    if (sub.startsWith("/h/")) {
      // Honeypot: only reachable by following an invisible, nofollow link.
      // The path is signed per client, so another site can't get its visitors
      // banned by pointing an <img> or a redirect at it.
      if (ctx.client && !isPrivateIP(ctx.ip) && constantTimeEqual(sub.slice(3), await trapId(key, ctx))) {
        await store.set(`ban:${ctx.client}`, 1, cfg.banMs);
        emit("ban", ctx, { reasons: ["honeypot"] });
      }
      return new Response("not found", { status: 404, headers: { "content-type": "text/plain", "x-robots-tag": "noindex" } });
    }
    if (sub === "/challenge" && ctx.method === "POST") return widgetChallenge(ctx, key);
    if (sub === "/verify" && ctx.method === "POST") return verify(ctx, key);
    return new Response("not found", { status: 404 });
  }

  async function widgetChallenge(ctx, key) {
    if (!sameOrigin(ctx)) return json(403, { ok: false, r: "cross-origin" });
    if (await banned(ctx)) return json(403, { ok: false, r: "banned" });
    const risk = requestRisk(ctx, rcfg);
    if (risk.verdict === "block" || risk.verdict === "verify") return json(403, { ok: false, r: "blocked" });
    if (await overLimit(ctx, "rc", cfg.rateLimit.challenges)) return tooMany();
    if (await shedding(ctx)) return busy(ctx);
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
    await loadScrypt();
    const seed = unb64u(ch.s);
    for (let i = 0; i < ch.c; i++) {
      const h = scrypt(powInput(seed, i, n[i]), seed, ch.n, ch.r);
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
      const token = await seal(key, "wtk", { id, exp: Date.now() + 5 * 60_000, s: score });
      return json(200, { ok: true, token });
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
    return { id, tier, client: { t, s: ch.s, n: N, r, c: count, b, lw: ch.lw, lp: ch.lp, p: prefix, v: ASSET_VERSION } };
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

  // ---------------------------------------------- verified search engines
  async function verifyCrawler(ctx, bot) {
    const domains = bot && VERIFY_DOMAINS[bot.name];
    if (!domains || !ctx.ip) return false;
    const cacheKey = `rdns:${ctx.ip}:${bot.name}`;
    const cached = await store.get(cacheKey);
    if (cached !== undefined) return cached === 1;
    let ok = false;
    try {
      const dns = await import("node:dns/promises");
      const names = await dns.reverse(ctx.ip);
      for (const name of names) {
        const host = name.toLowerCase().replace(/\.$/, "");
        if (!domains.some((d) => host.endsWith(d))) continue;
        const fwd = parseIP(ctx.ip).v === 4 ? await dns.resolve4(host) : await dns.resolve6(host);
        const want = parseIP(ctx.ip);
        if (fwd.some((a) => { const p = parseIP(a); return p && p.v === want.v && p.b.every((x, i) => x === want.b[i]); })) {
          ok = true;
          break;
        }
      }
    } catch {
      ok = false;
    }
    await store.set(cacheKey, ok ? 1 : 0, ok ? 86_400_000 : 3_600_000);
    return ok;
  }

  // -------------------------------------------------------------- helpers
  function deny(ctx, reason, id = b64u(randomBytes(6))) {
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
      const { ok } = await guard.validate(ctx.headers.get("x-abhi-token"));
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

  function fromRequest(request, info = {}) {
    const url = new URL(request.url);
    const headers = request.headers;
    const ip = info.ip || clientIP(headers, info.remoteAddress, cfg.trustProxy);
    return makeCtx({
      method: request.method, url, headers, ip,
      readBody: (max) => readCapped(request, max),
    });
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
    return { ...base, client: base.ip && clientKey(base.ip), https, secure, navigation };
  }

  function middleware(check) {
    return async (req, res, next) => {
      try {
        const response = await check(fromNode(req));
        if (response) return await sendNode(res, response);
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
    /** Load the custom blocked page now (so a bad path fails at boot, not on the first block). */
    preload: () => blocked.preload(),
    handle,
    /** Web-standard handler. Resolves to a Response to send, or null to let the request through. */
    fetch(request, info) {
      return handle(fromRequest(request, info));
    },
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
        fetch: (request, info) => checkAPI(fromRequest(request, info), rule),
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
    /** Was this request already verified (valid gate cookie)? */
    async isVerified(request, info) {
      const key = await keyP;
      const ctx = fromRequest(request, info);
      return !(await banned(ctx)) && !!(await passId(key, ctx));
    },
  };

  function fromNode(req) {
    const headers = new Headers();
    for (const [k, v] of Object.entries(req.headers)) {
      if (Array.isArray(v)) for (const x of v) headers.append(k, x);
      else if (v !== undefined) headers.set(k, v);
    }
    const tls = !!(req.socket && req.socket.encrypted);
    const host = headers.get("host") || "localhost";
    // Concatenate, don't resolve: "//x/api" must stay a path (not become host
    // "x"), and a junk Host header must not throw.
    const target = (req.originalUrl || req.url || "/").replace(/^[a-z][a-z0-9+.-]*:\/\/[^/?#]*/i, "");
    const raw = target.startsWith("/") ? target : `/${target}`;
    const url = new URL(`${tls ? "https" : "http"}://localhost${raw}`);
    url.host = host;
    const rewritten = url.pathname !== raw.split(/[?#]/, 1)[0];
    const ip = clientIP(headers, req.socket && req.socket.remoteAddress, cfg.trustProxy);
    return makeCtx({
      method: req.method, url, headers, ip, rewritten,
      readBody: (max) => new Promise((resolve, reject) => {
        if (typeof req.body === "string") return resolve(req.body);
        if (req.body instanceof Uint8Array) return resolve(Buffer.from(req.body).toString("utf8"));
        if (req.body && typeof req.body === "object") return resolve(JSON.stringify(req.body));
        // Something upstream already drained the stream: "end" will never fire.
        if (req.readableEnded) return reject(new Error("body already read"));
        let size = 0;
        const chunks = [];
        req.on("data", (c) => {
          size += c.length;
          if (size > max) { reject(new Error("too large")); req.destroy(); } else chunks.push(c);
        });
        req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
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
  if (cfg.secret !== undefined && String(cfg.secret).length < 16) throw new Error("abhi: secret must be at least 16 characters");
  if (!(cfg.passLimit === false || cfg.passLimit >= 0)) throw new Error("abhi: passLimit must be a number of requests per minute, or false");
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
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "content-type": "application/json", "cache-control": "no-store", "x-robots-tag": "noindex", ...headers },
  });
}

// Deliberately tiny, and it retries by itself. Jitter keeps the retries from
// arriving all at once.
function busy(ctx) {
  const wait = String(3 + Math.floor(Math.random() * 8));
  if (!ctx.navigation) return json(503, { ok: false, r: "busy" }, { "retry-after": wait });
  return new Response("Busy right now. This page retries by itself.", {
    status: 503,
    headers: {
      "content-type": "text/plain; charset=utf-8", "cache-control": "no-store", "x-robots-tag": "noindex",
      "retry-after": wait, refresh: wait,
    },
  });
}

function tooMany() {
  return json(429, { ok: false, r: "rate-limited" }, { "retry-after": "60" });
}

function asset(code, ctx) {
  // Only versioned URLs are immutable. The bare /widget.js that sites embed
  // has to pick up fixes after an upgrade.
  const versioned = ctx.url.searchParams.get("v") === ASSET_VERSION;
  return new Response(code, {
    status: 200,
    headers: {
      "content-type": "text/javascript; charset=utf-8",
      "cache-control": versioned ? "public, max-age=31536000, immutable" : "public, max-age=300",
      "x-content-type-options": "nosniff",
      "content-security-policy": "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'",
    },
  });
}

function pageHeaders(nonce) {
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
      `connect-src 'self'; worker-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
  };
}

async function sendNode(res, response) {
  const headers = {};
  response.headers.forEach((v, k) => {
    if (k === "set-cookie") return;
    headers[k] = v;
  });
  const cookies = typeof response.headers.getSetCookie === "function" ? response.headers.getSetCookie() : [];
  if (!cookies.length && response.headers.get("set-cookie")) cookies.push(response.headers.get("set-cookie"));
  if (cookies.length) headers["set-cookie"] = cookies;
  res.writeHead(response.status, headers);
  const body = response.body ? Buffer.from(await response.arrayBuffer()) : null;
  res.end(body);
}

export default abhi;
