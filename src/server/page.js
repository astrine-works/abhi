// The interstitial ("checking your browser") and the blocked page.
// Deliberately tiny, so a flood of unverified hits is cheap to answer: inline
// CSS, the script in one cacheable file under a nonce CSP, no external fonts
// or images, and no site content for crawlers to classify.

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
const safeJSON = (o) => JSON.stringify(o).replace(/</g, "\\u003c").replace(/\u2028/g, "\\u2028").replace(/\u2029/g, "\\u2029");

const CSS = `
:root{--bg:#fafaf9;--fg:#18181b;--mut:#71717a;--trk:#e7e5e4;--err:#dc2626;color-scheme:light dark}
@media (prefers-color-scheme:dark){:root{--bg:#0b0b0c;--fg:#f4f4f5;--mut:#8a8a93;--trk:#232326;--err:#f87171}}
*{box-sizing:border-box;margin:0;padding:0}
html,body{height:100%}
body{background:var(--bg);color:var(--fg);font:14px/1.4 ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",sans-serif;display:grid;place-items:center;-webkit-font-smoothing:antialiased;transition:opacity .4s ease,filter .4s ease}
body.out{opacity:0;filter:blur(2px)}
.a{display:flex;align-items:center;gap:14px;padding:24px;max-width:100vw;animation:in .7s cubic-bezier(.16,1,.3,1) both}
.h,.m{white-space:nowrap}
@media (max-width:380px){.h,.m{white-space:normal}}
@keyframes in{from{opacity:0;transform:translateY(8px) scale(.985)}}
.r{width:34px;height:34px;flex:none}
.r svg{display:block;width:100%;height:100%;overflow:visible}
.r circle,.r path{fill:none;stroke-width:3;stroke-linecap:round;stroke-linejoin:round}
.t{stroke:var(--trk)}
.b{stroke:var(--fg);stroke-dasharray:113.1;stroke-dashoffset:113.1;transform:rotate(-90deg);transform-origin:24px 24px;transition:stroke .3s ease,opacity .3s ease}
.a[data-s=work] .b{animation:br 2.4s ease-in-out infinite}
@keyframes br{50%{opacity:.62}}
.k{stroke:var(--bg);stroke-dasharray:24;stroke-dashoffset:24;transition:stroke-dashoffset .42s cubic-bezier(.65,0,.35,1) .14s}
.x{stroke:var(--err);stroke-dasharray:34;stroke-dashoffset:34;transition:stroke-dashoffset .4s cubic-bezier(.65,0,.35,1) .05s}
.a[data-s=ok] .b{opacity:0}
.a[data-s=ok] .t{stroke:var(--fg);transition:stroke .35s ease}
.a[data-s=ok] .k{stroke-dashoffset:0}
.a[data-s=ok] .r circle.t{fill:var(--fg);transition:fill .3s ease,stroke .3s ease}
.a[data-s=err] .b{stroke:var(--err);animation:none;stroke-dashoffset:0!important;transition:stroke-dashoffset .45s cubic-bezier(.65,0,.35,1),stroke .3s ease}
.a[data-s=err] .x{stroke-dashoffset:0}
.h{font-weight:600;letter-spacing:-.011em;font-size:15px}
.m{color:var(--mut);font-size:13px;min-height:18px;transition:opacity .2s ease}
.m.f{opacity:0}
.m button{font:inherit;color:var(--fg);background:none;border:0;padding:0;margin-left:6px;cursor:pointer;text-decoration:underline;text-underline-offset:2px}
.ft{position:fixed;left:0;right:0;bottom:16px;text-align:center;font-size:11px;color:var(--mut);opacity:.75;letter-spacing:.03em;font-variant-numeric:tabular-nums}
.ft a{color:inherit;text-decoration:none}
.ft a:hover{text-decoration:underline}
.ft b{font-weight:600;color:var(--fg);opacity:.8}
.hp{position:absolute;left:-10000px;top:auto;width:1px;height:1px;overflow:hidden}
@media (prefers-reduced-motion:reduce){*,*::before,*::after{animation-duration:1ms!important;animation-iteration-count:1!important;transition-duration:1ms!important}}
`.replace(/\n/g, "");

const RING = `<div class="r" aria-hidden="true"><svg viewBox="0 0 48 48"><circle class="t" cx="24" cy="24" r="18"/><circle class="b" id="abhi-b" cx="24" cy="24" r="18"/><path class="k" d="M16.8 24.6l4.7 4.7 9.7-10.4"/><path class="x" d="M18 18l12 12M30 18L18 30"/></svg></div>`;

function shell({ nonce, title, body, brand, id }) {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">` +
    `<meta name="robots" content="noindex,nofollow,noarchive,nosnippet,noimageindex"><meta name="referrer" content="no-referrer">` +
    `<title>${esc(title)}</title><style nonce="${nonce}">${CSS}</style></head><body>${body}` +
    (brand ? `<div class="ft"><a href="https://github.com/astrine-works/abhi/" target="_blank" rel="noopener noreferrer">protected by <b>abhi</b></a> · ${esc(id)}</div>` : "") + `</body></html>`;
}

export function renderChallenge({ config, prefix, nonce, version, title, brand, trap, id, host }) {
  const body =
    `<main class="a" id="abhi" data-s="work">${RING}<div><p class="h" id="abhi-h">${esc(host || "")}</p>` +
    `<p class="m" id="abhi-m" role="status" aria-live="polite">checking your browser</p>` +
    `<noscript><style nonce="${nonce}">#abhi-m{display:none}.b{animation:none!important}</style><p class="m">enable javascript to continue</p></noscript>` +
    `</div></main><a class="hp" href="${esc(trap)}" rel="nofollow" tabindex="-1" aria-hidden="true">status</a>` +
    `<script type="application/json" id="abhi-d">${safeJSON({ ...config, p: prefix })}</script>` +
    `<script nonce="${nonce}" src="${esc(prefix)}/c.js?v=${version}"></script>`;
  return shell({ nonce, title, body, brand, id });
}

export function renderBlocked({ nonce, id, brand, title, heading, message }) {
  const body =
    `<main class="a" data-s="err">${RING}` +
    `<div><p class="h">${esc(heading || "you've been blocked")}</p><p class="m">${esc(message || "this request looked automated")}</p></div></main>`;
  return shell({ nonce, title: title || "Blocked", body, brand, id });
}
