// The interstitial ("checking your browser") and the blocked page.
// Deliberately tiny, so a flood of unverified hits is cheap to answer: inline
// CSS, the script in one cacheable file under a nonce CSP, no external fonts,
// no images but the site's own logo, and no site content for crawlers to classify.

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
const safeJSON = (o) => JSON.stringify(o).replace(/</g, "\\u003c").replace(/\u2028/g, "\\u2028").replace(/\u2029/g, "\\u2029");

const STYLES = ["ring", "segments", "glyphs"];
const KEYS = ["style", "logo", "name", "color"];

/** Checks the `branding` option and works out what the pages need for it. */
export function createBranding(input = {}) {
  if (!input || typeof input !== "object") throw new Error("abhi: branding must be an object");
  for (const k of Object.keys(input)) if (!KEYS.includes(k)) throw new Error(`abhi: unknown branding.${k}`);
  const { style = "ring", logo, name, color } = input;
  if (!STYLES.includes(style)) throw new Error(`abhi: branding.style must be one of ${STYLES.join(", ")}`);
  if (name !== undefined && (typeof name !== "string" || !name.trim())) throw new Error("abhi: branding.name must be a non-empty string");
  // It goes into a <style> block: nothing but a plain hex colour may get there.
  if (color !== undefined && !/^#(?:[0-9a-f]{3}){1,2}$/i.test(color)) throw new Error('abhi: branding.color must be a hex colour such as "#1e90ff"');

  let exemptPath = null, imgSrc = "";
  if (logo !== undefined) {
    if (typeof logo !== "string") throw new Error("abhi: branding.logo must be a string");
    if (/^\/(?![\/\\])/.test(logo)) {
      // Visitors without a pass have to load it. Only image names qualify, so
      // that a slip here can't leave a page unguarded.
      exemptPath = new URL(logo, "http://x").pathname;
      if (!/\.(?:svg|png|jpe?g|gif|webp|avif|ico)$/i.test(exemptPath)) throw new Error("abhi: branding.logo must name an image file");
    } else if (/^https:\/\//i.test(logo)) imgSrc = new URL(logo).origin;
    else if (!/^data:image\//i.test(logo)) throw new Error('abhi: branding.logo must be a path such as "/logo.svg", an https URL or a data:image URI');
  }

  let theme = null;
  if (color) {
    const hex = color.length === 4 ? color.replace(/[0-9a-f]/gi, "$&$&") : color;
    const [r, g, b] = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16));
    theme = { color: hex, on: r * 0.299 + g * 0.587 + b * 0.114 > 150 ? "#18181b" : "#fff" };
  }
  return { style, logo, name, theme, exemptPath, imgSrc };
}

const BASE_CSS = `
:root{--bg:#fafaf9;--fg:#18181b;--mut:#71717a;--trk:#e7e5e4;--err:#dc2626;--acc:var(--fg);--on:var(--bg);color-scheme:light dark}
@media (prefers-color-scheme:dark){:root{--bg:#0b0b0c;--fg:#f4f4f5;--mut:#8a8a93;--trk:#232326;--err:#f87171}}
*{box-sizing:border-box;margin:0;padding:0}
html,body{height:100%}
body{background:var(--bg);color:var(--fg);font:14px/1.4 ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",sans-serif;display:grid;place-content:center;justify-items:center;-webkit-font-smoothing:antialiased;transition:opacity .4s ease,filter .4s ease}
body.out{opacity:0;filter:blur(2px)}
.a{display:flex;align-items:center;gap:14px;padding:24px;max-width:100vw;animation:in .7s cubic-bezier(.16,1,.3,1) both}
.h,.m{overflow-wrap:anywhere}
@keyframes in{from{opacity:0;transform:translateY(8px) scale(.985)}}
.h{font-weight:600;letter-spacing:-.011em;font-size:15px}
.m{color:var(--mut);font-size:13px;min-height:18px;transition:opacity .2s ease}
.m.f{opacity:0}
.m button{font:inherit;color:var(--fg);background:none;border:0;padding:0;margin-left:6px;cursor:pointer;text-decoration:underline;text-underline-offset:2px}
.lo{display:block;object-fit:contain}
body>.lo{height:56px;max-width:min(220px,70vw);margin-bottom:4px}
.ft{position:fixed;left:0;right:0;bottom:16px;text-align:center;font-size:11px;color:var(--mut);opacity:.75;letter-spacing:.03em;font-variant-numeric:tabular-nums}
.ft a{color:inherit;text-decoration:none}
.ft a:hover{text-decoration:underline}
.ft b{font-weight:600;color:var(--fg);opacity:.8}
.hp{position:absolute;left:-10000px;top:auto;width:1px;height:1px;overflow:hidden}
@media (prefers-reduced-motion:reduce){*,*::before,*::after{animation-duration:1ms!important;animation-iteration-count:1!important;transition-duration:1ms!important}}
`;

const RING_CSS = `
.r{width:34px;height:34px;flex:none}
.r svg{display:block;width:100%;height:100%;overflow:visible}
.r circle,.r path{fill:none;stroke-width:3;stroke-linecap:round;stroke-linejoin:round}
.t{stroke:var(--trk)}
.b{stroke:var(--acc);stroke-dasharray:113.1;stroke-dashoffset:113.1;transform:rotate(-90deg);transform-origin:24px 24px;transition:stroke .3s ease,opacity .3s ease}
.a[data-s=work] .b{animation:br 2.4s ease-in-out infinite}
@keyframes br{50%{opacity:.62}}
.k{stroke:var(--on);stroke-dasharray:24;stroke-dashoffset:24;transition:stroke-dashoffset .42s cubic-bezier(.65,0,.35,1) .14s}
.x{stroke:var(--err);stroke-dasharray:34;stroke-dashoffset:34;transition:stroke-dashoffset .4s cubic-bezier(.65,0,.35,1) .05s}
.a[data-s=ok] .b{opacity:0}
.a[data-s=ok] .t{stroke:var(--acc);transition:stroke .35s ease}
.a[data-s=ok] .k{stroke-dashoffset:0}
.a[data-s=ok] .r circle.t{fill:var(--acc);transition:fill .3s ease,stroke .3s ease}
.a[data-s=err] .b{stroke:var(--err);animation:none;stroke-dashoffset:0!important;transition:stroke-dashoffset .45s cubic-bezier(.65,0,.35,1),stroke .3s ease}
.a[data-s=err] .x{stroke-dashoffset:0}
`;

// "segments" and "glyphs": a dial of arcs around a mark, text underneath.
const DIAL_CSS = `
.a{flex-direction:column;text-align:center;gap:10px}
.dl{display:grid;place-items:center;width:128px;height:128px;margin-bottom:12px}
.dl>*{grid-area:1/1}
.dl>svg{width:100%;height:100%;overflow:visible;fill:none;stroke-linecap:round;stroke-linejoin:round}
.dl>.lo{width:54px;height:54px}
.sg path{stroke:var(--trk);stroke-width:6;transition:stroke .2s}
.sg path.on,.a[data-s=ok] .sg path{stroke:var(--acc)}
.a[data-s=err] .sg path{stroke:var(--err)}
.sd{stroke:var(--mut);stroke-width:5;transition:stroke .3s}
.a[data-s=ok] .sd{stroke:var(--acc)}
.a[data-s=err] .sd{stroke:var(--err)}
.st{display:flex;justify-content:center;gap:1ch}
#abhi-n{white-space:nowrap}
.a[data-s=ok] #abhi-n,.a[data-s=err] #abhi-n{display:none}
.mono{font-family:ui-monospace,SFMono-Regular,"JetBrains Mono",Menlo,Consolas,monospace}
.mono button{font-family:inherit}
`;

const GLYPH_CSS = `
.sg path{stroke-width:11;stroke-linecap:butt}
.dc{fill:var(--acc);transition:fill .3s}
.a[data-s=err] .dc{fill:var(--err)}
.pc{fill:var(--on);font:600 19px ui-sans-serif,system-ui,sans-serif;font-variant-numeric:tabular-nums;text-anchor:middle;dominant-baseline:central}
.k,.x{stroke:var(--on);stroke-width:6;stroke-dasharray:70;stroke-dashoffset:70;transition:stroke-dashoffset .42s cubic-bezier(.65,0,.35,1)}
.a[data-s=ok] .pc,.a[data-s=err] .pc{display:none}
.a[data-s=ok] .k,.a[data-s=err] .x{stroke-dashoffset:0}
#abhi-g{position:fixed;inset:0;width:100%;height:100%;z-index:-1;pointer-events:none;color:var(--fg);-webkit-mask-image:radial-gradient(circle at center,transparent 150px,#000 370px);mask-image:radial-gradient(circle at center,transparent 150px,#000 370px)}
.ft{width:fit-content;margin:auto;padding:4px 10px;border-radius:99px;background:var(--bg);opacity:1}
`;

const css = (...parts) => parts.join("").replace(/\n/g, "");
const SHEETS = { ring: css(BASE_CSS, RING_CSS), segments: css(BASE_CSS, DIAL_CSS), glyphs: css(BASE_CSS, DIAL_CSS, GLYPH_CSS) };

const RING = `<div class="r" aria-hidden="true"><svg viewBox="0 0 48 48"><circle class="t" cx="24" cy="24" r="18"/><circle class="b" id="abhi-b" cx="24" cy="24" r="18"/><path class="k" d="M16.8 24.6l4.7 4.7 9.7-10.4"/><path class="x" d="M18 18l12 12M30 18L18 30"/></svg></div>`;

// `n` arcs round a circle, each leaving `gap` of its share empty at both ends.
function arcs(n, gap) {
  const at = (turn) => {
    const a = (turn / n) * Math.PI * 2 - Math.PI / 2;
    return `${(60 + 52 * Math.cos(a)).toFixed(2)} ${(60 + 52 * Math.sin(a)).toFixed(2)}`;
  };
  let out = "";
  for (let i = 0; i < n; i++) out += `<path d="M${at(i + gap)}A52 52 0 ${n === 1 ? 1 : 0} 1 ${at(i + 1 - gap)}"/>`;
  return `<g class="sg">${out}</g>`;
}

const SHIELD = `<path class="sd" d="M60 40l17 6.4v13c0 9.6-6.8 16.6-17 19.2-10.2-2.6-17-9.6-17-19.2v-13zM52 59.500l5.500 5.500 10.500-11"/>`;
const disc = (percent) => `<circle class="dc" cx="60" cy="60" r="38"/>${percent ? `<text class="pc" id="abhi-p" x="60" y="60">0%</text>` : ""}<path class="k" d="M44 61l11 11 22-23"/><path class="x" d="M48 48l24 24M72 48L48 72"/>`;
const SEGMENTS = arcs(16, 0.2);
const TICKS = arcs(56, 0.28);

const logoImg = (logo) => (logo ? `<img class="lo" src="${esc(logo)}" alt="">` : "");

// The dial of "segments" and "glyphs". In "segments" a logo replaces the shield;
// the disc of "glyphs" shows the progress, so there it goes above instead.
function dial(style, logo, count, percent) {
  const inside = style === "glyphs" ? TICKS + disc(percent) : (count === 16 ? SEGMENTS : arcs(count, 0.2)) + (logo ? "" : SHIELD);
  return `<div class="dl" aria-hidden="true"><svg viewBox="0 0 120 120">${inside}</svg>${style === "segments" ? logoImg(logo) : ""}</div>`;
}

function shell({ nonce, title, body, brand, id, branding }) {
  const { style, theme } = branding;
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">` +
    `<meta name="robots" content="noindex,nofollow,noarchive,nosnippet,noimageindex"><meta name="referrer" content="no-referrer">` +
    `<title>${esc(title)}</title><style nonce="${nonce}">${SHEETS[style]}${theme ? `:root{--acc:${theme.color};--on:${theme.on}}` : ""}</style></head>` +
    `<body${style === "segments" ? ' class="mono"' : ""}>${body}` +
    (brand ? `<div class="ft"><a href="https://github.com/astrine-works/abhi/" target="_blank" rel="noopener noreferrer">protected by <b>abhi</b></a> · ${esc(id)}</div>` : "") + `</body></html>`;
}

export function renderChallenge({ config, prefix, nonce, version, title, brand, branding, trap, id, host }) {
  const { style, logo, name } = branding;
  const ring = style === "ring";
  const status = `<p class="m" id="abhi-m" role="status" aria-live="polite">checking your browser${style === "segments" ? "…" : ""}</p>`;
  const text =
    `<div><p class="h" id="abhi-h"${name ? " data-fixed" : ""}>${esc(name || host || "")}</p>` +
    (style === "segments" ? `<div class="st">${status}<p class="m" id="abhi-n" aria-hidden="true">0/${config.c}</p></div>` : status) +
    `<noscript><style nonce="${nonce}">#abhi-m,#abhi-n,#abhi-p{display:none}.b{animation:none!important}</style><p class="m">enable javascript to continue</p></noscript></div>`;
  const body =
    (style === "glyphs" ? `<canvas id="abhi-g" aria-hidden="true"></canvas>` : "") +
    (style === "segments" ? "" : logoImg(logo)) +
    `<main class="a" id="abhi" data-s="work">${ring ? RING : dial(style, logo, config.c, true)}${text}</main>` +
    `<a class="hp" href="${esc(trap)}" rel="nofollow" tabindex="-1" aria-hidden="true">status</a>` +
    `<script type="application/json" id="abhi-d">${safeJSON({ ...config, p: prefix })}</script>` +
    `<script nonce="${nonce}" src="${esc(prefix)}/c.js?v=${version}"></script>`;
  return shell({ nonce, title, body, brand, id, branding });
}

export function renderBlocked({ nonce, id, brand, branding, title, heading, message }) {
  const { style, logo } = branding;
  const ring = style === "ring";
  const body =
    (style === "segments" ? "" : logoImg(logo)) +
    `<main class="a" data-s="err">${ring ? RING : dial(style, logo, 16)}` +
    `<div><p class="h">${esc(heading || "you've been blocked")}</p><p class="m">${esc(message || "this request looked automated")}</p></div></main>`;
  return shell({ nonce, title: title || "Blocked", body, brand, id, branding });
}
