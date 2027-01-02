// The "you've been blocked" screen.
//
//   blocked: "./blocked"                     // folder with index.html (+ css, images, fonts...)
//   blocked: { dir: "./blocked" }            // same thing
//   blocked: { file: "./blocked.html" }      // a single HTML file
//   blocked: { html: "<!doctype html>..." }  // inline (runtimes without a filesystem)
//   blocked: { redirect: true }              // 303 to /.abhi/blocked, which shows the page
//   blocked: { redirect: "/denied" }         // 303 to your own route (auto-exempted from abhi)
//   blocked: { redirect: "https://..." }     // 303 anywhere
//   blocked: { title, heading, message }     // just reword the built-in page
//   blocked: { handler: (ctx, info) => new Response(...) }
//
// Files in the folder are served at /.abhi/blocked/<name>, and the page gets
// a <base href> pointing there, so relative links like "style.css" just work.
// Placeholders in the HTML: {{id}} {{reason}} {{code}} {{host}} {{path}} {{asset}} {{time}}

import { renderBlocked } from "./page.js";
import { Reply } from "./reply.js";

const TYPES = {
  html: "text/html; charset=utf-8", htm: "text/html; charset=utf-8", css: "text/css; charset=utf-8",
  js: "text/javascript; charset=utf-8", mjs: "text/javascript; charset=utf-8", json: "application/json",
  txt: "text/plain; charset=utf-8", svg: "image/svg+xml", png: "image/png", jpg: "image/jpeg", jpeg: "image/jpeg",
  gif: "image/gif", webp: "image/webp", avif: "image/avif", ico: "image/x-icon", woff: "font/woff",
  woff2: "font/woff2", ttf: "font/ttf", otf: "font/otf", mp4: "video/mp4", webm: "video/webm",
  mp3: "audio/mpeg", ogg: "audio/ogg", wav: "audio/wav",
};
const MAX_FILES = 300;
const MAX_BYTES = 25 * 1024 * 1024;

// Coarse, public explanation. Detailed reasons stay in your logs: telling a
// bot exactly which check it failed only helps it fix that check.
const REASONS = {
  bot: "automated clients aren't allowed here",
  ban: "too many failed checks from your network",
  env: "your browser didn't pass the security check",
  crawler: "this crawler couldn't be verified",
  blocked: "this request looked automated",
};

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);

export function codeFor(reason = "") {
  if (reason.startsWith("bot:")) return "bot";
  if (reason === "banned") return "ban";
  if (reason === "unverified-crawler") return "crawler";
  if (reason === "env") return "env";
  return "blocked";
}

export function createBlocked(input, prefix, brand, branding) {
  const opt = typeof input === "string" ? { dir: input } : { ...(input || {}) };
  const base = `${prefix}/blocked`;
  const status = opt.status || 403;
  const files = new Map();
  let loading = null;
  let warned = false;

  const external = typeof opt.redirect === "string" ? opt.redirect : null;
  // A same-site redirect target must be reachable by blocked clients.
  const exemptPath = external && external.startsWith("/") && !external.startsWith("//")
    ? external.split(/[?#]/)[0] : null;

  async function load() {
    files.clear();
    if (typeof opt.html === "string") {
      files.set("index.html", { body: new TextEncoder().encode(opt.html), type: TYPES.html });
      return;
    }
    if (!opt.dir && !opt.file) return;
    const fs = await import("node:fs/promises");
    const path = await import("node:path");
    if (opt.file) {
      files.set("index.html", { body: await fs.readFile(opt.file), type: TYPES.html });
      return;
    }
    const root = path.resolve(opt.dir);
    let total = 0;
    const walk = async (dir, rel, depth) => {
      if (depth > 5) return;
      for (const ent of await fs.readdir(dir, { withFileTypes: true })) {
        if (ent.name.startsWith(".")) continue;
        const abs = path.join(dir, ent.name);
        const r = rel ? `${rel}/${ent.name}` : ent.name;
        if (ent.isDirectory()) { await walk(abs, r, depth + 1); continue; }
        if (!ent.isFile()) continue;
        const ext = ent.name.split(".").pop().toLowerCase();
        if (!TYPES[ext]) continue;
        if (files.size >= MAX_FILES) throw new Error(`more than ${MAX_FILES} files`);
        const body = await fs.readFile(abs);
        total += body.length;
        if (total > MAX_BYTES) throw new Error("folder is larger than 25MB");
        files.set(r, { body, type: TYPES[ext] });
      }
    };
    await walk(root, "", 0);
    if (!files.has("index.html")) {
      const first = [...files.keys()].find((k) => !k.includes("/") && /\.html?$/i.test(k));
      if (!first) throw new Error(`no index.html in ${root}`);
      files.set("index.html", files.get(first));
    }
  }

  async function ensure() {
    if (opt.reload) loading = null;
    if (!loading) {
      loading = load().catch((err) => {
        files.clear();
        if (!warned || opt.reload) console.warn(`[abhi] couldn't load blocked page (${err.message}); using the built-in one.`);
        warned = true;
      });
    }
    await loading;
  }

  function fill(html, ctx, id, code) {
    const vals = {
      id, code, reason: REASONS[code] || REASONS.blocked, host: ctx.url.host, path: ctx.url.pathname,
      asset: `${base}/`, time: new Date().toISOString(),
    };
    let out = html.replace(/\{\{\s*(id|reason|code|host|path|asset|time)\s*\}\}/g, (_, k) => esc(vals[k]));
    if (!/<base[\s>]/i.test(out)) {
      const tag = `<base href="${esc(base)}/">`;
      out = /<head[^>]*>/i.test(out) ? out.replace(/<head[^>]*>/i, (m) => m + tag) : tag + out;
    }
    return out;
  }

  const pageHeaders = (extra) => ({
    "content-type": "text/html; charset=utf-8",
    "cache-control": "no-store, max-age=0",
    "x-robots-tag": "noindex, nofollow, noarchive, nosnippet",
    "referrer-policy": "no-referrer",
    "x-content-type-options": "nosniff",
    "x-abhi": "blocked",
    ...extra,
  });

  // The page itself (used both for direct blocks and at /.abhi/blocked).
  async function page(ctx, id, code, nonce) {
    await ensure();
    const custom = files.get("index.html");
    if (custom) {
      const html = fill(new TextDecoder().decode(custom.body), ctx, id, code);
      return new Reply(ctx.method === "HEAD" ? null : html, {
        status,
        headers: pageHeaders({ "content-security-policy": opt.csp || "frame-ancestors 'none'; base-uri 'self'; form-action 'self'" }),
      });
    }
    const html = renderBlocked({
      nonce, id, brand, branding, title: opt.title, heading: opt.heading, message: opt.message || REASONS[code],
    });
    return new Reply(ctx.method === "HEAD" ? null : html, {
      status,
      headers: pageHeaders({
        "x-frame-options": "DENY",
        "content-security-policy": `default-src 'none'; style-src 'nonce-${nonce}'; img-src 'self' data:${branding.imgSrc ? ` ${branding.imgSrc}` : ""}; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
      }),
    });
  }

  return {
    exemptPath,
    /** Where the client script sends a browser that failed the in-page checks. */
    url(id, code) {
      if (external) return external;
      return `${base}?id=${encodeURIComponent(id)}&c=${encodeURIComponent(code)}`;
    },
    /** Respond to a blocked request. */
    async respond(ctx, { id, reason, nonce, json }) {
      const code = codeFor(reason);
      if (typeof opt.handler === "function") {
        const res = await opt.handler(ctx, { id, reason, code });
        if (res) return res;
      }
      if (!ctx.navigation) return json(403, { error: "abhi_blocked", id }, { "x-abhi": "blocked" });
      if (opt.redirect) {
        return new Reply(null, {
          status: 303,
          headers: { location: this.url(id, code), "cache-control": "no-store", "x-robots-tag": "noindex", "x-abhi": "blocked" },
        });
      }
      return page(ctx, id, code, nonce);
    },
    /** GET /.abhi/blocked and /.abhi/blocked/<file>. */
    async serve(ctx, sub, nonce) {
      if (sub === "" || sub === "/") {
        const q = ctx.url.searchParams;
        const id = /^[\w-]{1,24}$/.test(q.get("id") || "") ? q.get("id") : "-";
        const code = Object.hasOwn(REASONS, q.get("c")) ? q.get("c") : "blocked";
        return page(ctx, id, code, nonce);
      }
      await ensure();
      let name = "";
      try { name = decodeURIComponent(sub.slice(1)); } catch {} // bad %-escape: 404
      const f = name !== "index.html" && files.get(name); // only files we loaded: no traversal possible
      if (!f) return new Reply("not found", { status: 404, headers: { "content-type": "text/plain" } });
      return new Reply(ctx.method === "HEAD" ? null : f.body, {
        status: 200,
        headers: { "content-type": f.type, "cache-control": "public, max-age=300", "x-content-type-options": "nosniff" },
      });
    },
    /** Load the folder now instead of on the first block (surfaces errors at boot). */
    preload: ensure,
  };
}
