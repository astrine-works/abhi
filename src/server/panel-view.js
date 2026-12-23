// The panel's markup and style: a Vercel-dashboard look, with soft corners and
// a lot of motion. It works without JavaScript; ./panel-live.js makes it live.
// Geist is used where installed; the CSP loads nothing from anywhere.
import { panelLive } from "./panel-live.js";

const LIVE_JS = `(${panelLive})()`;

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);

// No style="" anywhere: the CSP refuses it. Geometry is in SVG attributes.
const CSS = `
:root{--bg:#000;--surface:#0a0a0a;--raised:#111;--hover:#1f1f1f;--border:#242424;--border-strong:#3d3d3d;--text:#ededed;--muted:#a1a1a1;--faint:#707070;--blue:#0070f3;--green:#62c073;--red:#ff6166;--r:10px;--r-lg:14px;--font:"Geist","Inter",system-ui,sans-serif;--mono:"Geist Mono",ui-monospace,monospace;--ease:cubic-bezier(.16,1,.3,1);--spring:cubic-bezier(.34,1.56,.64,1);color-scheme:dark}
*{box-sizing:border-box;margin:0;padding:0}
[hidden]{display:none!important}
body{background:var(--bg);color:var(--text);font:14px/1.45 var(--font);font-variant-numeric:tabular-nums;display:flex;min-height:100vh;-webkit-font-smoothing:antialiased}
a{color:inherit;text-decoration:none}
a:focus-visible,.search:focus-within{outline:0;border-color:var(--border-strong);box-shadow:0 0 0 3px rgb(255 255 255 / .12)}
svg{display:block;flex:none}
.i{width:16px;height:16px;fill:none;stroke:currentColor;stroke-width:1.4;stroke-linecap:round;stroke-linejoin:round}

aside{width:256px;flex:none;border-right:1px solid var(--border);display:flex;flex-direction:column;position:sticky;top:0;height:100vh;view-transition-name:side}
.brand{margin:10px 8px 6px;padding:10px;display:flex;align-items:center;gap:12px;border-radius:var(--r);transition:background .2s}
.brand:hover{background:var(--raised)}
.mark{width:32px;height:32px;flex:none;display:grid;place-items:center;border:1px solid var(--border);border-radius:var(--r);background:var(--surface)}
.mark svg{width:18px;height:18px;fill:none;stroke:var(--text);stroke-width:1.5;stroke-linecap:round;stroke-linejoin:round}
.alarm .mark svg{stroke:var(--red)}
.who{display:block;min-width:0}
.word{display:block;font-size:15px;font-weight:600;letter-spacing:-.02em;line-height:1.25}
.host{display:block;color:var(--faint);font-size:12px;line-height:17px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}

nav{position:relative;display:flex;flex-direction:column;gap:2px;padding:6px 8px}
nav a{position:relative;z-index:1;white-space:nowrap;height:36px;display:flex;align-items:center;gap:12px;padding:0 12px;border-radius:var(--r);color:var(--muted);transition:color .2s,background .2s}
nav a:hover{background:var(--raised);color:var(--text)}
nav a[aria-current]{background:var(--hover);color:var(--text)}
nav a .pill{margin-left:auto}
.glide{position:absolute;left:0;top:0;border-radius:var(--r);background:var(--hover);pointer-events:none;opacity:0}
.glide.on{opacity:1;transition:transform .5s var(--ease),width .5s var(--ease),height .5s var(--ease)}
.js nav a[aria-current],.js .seg a[aria-current]{background:none}
.me{margin-top:auto;display:flex;align-items:center;gap:10px;padding:14px 18px;color:var(--muted);font-size:13px}

main{flex:1;min-width:0}
.top{position:sticky;top:0;z-index:5;height:56px;background:rgb(0 0 0 / .7);backdrop-filter:blur(12px);-webkit-backdrop-filter:blur(12px);border-bottom:1px solid var(--border);display:grid;grid-template-columns:1fr auto 1fr;align-items:center;gap:12px;padding:0 24px}
.top::before,.top::after{content:"";position:absolute;left:0;bottom:-1px;height:1px;width:100%;pointer-events:none;opacity:0;background:linear-gradient(90deg,transparent,var(--blue),#50e3c2,transparent) 0 0/40% 100% no-repeat}
.loading .top::before{opacity:1;animation:sweep .9s linear infinite}
.beat .top::after{animation:sweep 1.1s var(--ease)}
h1{font-size:14px;font-weight:500;view-transition-name:title}
.top>:first-child{color:var(--muted)}
.top>:last-child{justify-self:end}
.top .seg{height:34px}
.page{max-width:1080px;margin:0 auto;padding:24px;display:flex;flex-direction:column;gap:20px;view-transition-name:page}
.page>*,.col>*{animation:rise .7s var(--ease) both}
.page>:nth-child(2),.col>:nth-child(2){animation-delay:.07s}
.page>:nth-child(3),.col>:nth-child(3){animation-delay:.14s}
.col+.col>:nth-child(1){animation-delay:.1s}
.col+.col>:nth-child(2){animation-delay:.18s}
.page>.cols{animation:none}

.tools{display:flex;gap:8px;align-items:center}
.tools .grow{flex:1;min-width:0}
.search{height:40px;display:flex;align-items:center;gap:10px;padding:0 12px;border:1px solid var(--border);border-radius:var(--r);background:var(--surface);color:var(--faint);transition:border-color .25s,box-shadow .35s var(--ease),color .25s}
.search:focus-within{color:var(--text)}
.search input{flex:1;min-width:0;background:none;border:0;outline:0;color:var(--text);font:inherit}
kbd{font:11px var(--mono);border:1px solid var(--border);border-radius:6px;padding:1px 7px;color:var(--muted)}
.btn{height:40px;display:inline-flex;align-items:center;gap:8px;padding:0 14px;border-radius:var(--r);border:1px solid var(--border);background:var(--surface);color:var(--text);font:500 14px var(--font);white-space:nowrap;cursor:pointer;transition:background .2s,border-color .2s}
.btn:hover{background:var(--raised);border-color:var(--border-strong)}
.btn:active{transform:scale(.98)}
.btn.primary{height:28px;padding:0 10px;gap:6px;font-size:13px;border-radius:8px;background:var(--text);border-color:var(--text);color:#000}
.btn.primary:hover{background:#fff}
.btn .i{width:14px;height:14px}
.spinning .i{animation:spin .7s var(--ease)}
.seg{position:relative;display:flex;padding:3px;gap:2px;height:40px;border:1px solid var(--border);border-radius:var(--r);background:var(--surface)}
.seg .glide{border-radius:7px}
.seg a{position:relative;z-index:1;display:flex;align-items:center;gap:7px;padding:0 12px;border-radius:7px;color:var(--muted);font-size:13px;transition:color .25s}
.seg a:hover{color:var(--text)}
.seg a[aria-current]{background:var(--hover);color:var(--text)}
.seg a[data-live="1"][aria-current] .dot{background:var(--green);animation:breathe 1.6s ease-in-out infinite}
.pill{display:inline-flex;align-items:center;gap:7px;padding:0 8px;height:22px;border:1px solid var(--border);border-radius:99px;background:var(--raised);color:var(--muted);font-size:12px;white-space:nowrap}
.dot{position:relative;width:7px;height:7px;flex:none;border-radius:50%;background:var(--faint);transition:background .3s}
.ok .dot,.me .dot{background:var(--green)}
.ok .dot::after,.me .dot::after,.bad .dot::after{content:"";position:absolute;inset:0;border-radius:50%;background:inherit;animation:ping 2s var(--ease) infinite}
.bad{color:var(--red)}
.bad .dot{background:var(--red)}
.bad .dot::after{animation-duration:.8s}
.off{display:none}
.offline .off{display:inline-flex;animation:pop .4s var(--spring)}
.offline .on-air{display:none}
.offline .me .dot{background:var(--red)}

.cols{display:grid;grid-template-columns:minmax(0,2fr) minmax(0,3fr);gap:24px;align-items:start}
.col{display:flex;flex-direction:column;gap:24px;min-width:0}
section h2{font-size:14px;font-weight:500;margin:0 0 10px 6px;display:flex;justify-content:space-between;gap:12px}
section h2 a,section h2 span{color:var(--faint);font-weight:400;font-size:13px;margin-right:6px}
section h2 a{transition:color .2s}
section h2 a:hover{color:var(--text)}
.card{position:relative;background:var(--surface);border:1px solid var(--border);border-radius:var(--r-lg);overflow:hidden;transition:border-color .3s}
.card::before{content:"";position:absolute;inset:0;pointer-events:none;opacity:0;transition:opacity .4s;background:radial-gradient(320px circle at var(--x,50%) var(--y,0),rgb(255 255 255 / .035),transparent 60%)}
.card:hover{border-color:#333}
.card:hover::before{opacity:1}
.card:has(.usage)::before{display:none}
.card:has(.usage):hover{border-color:var(--border)}
.head{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:8px 10px 8px 16px;border-bottom:1px solid var(--border);color:var(--muted);font-size:13px;min-height:45px}
.head>span{display:flex;align-items:center;gap:8px}
ul{list-style:none}
.usage{padding:8px 0}
.usage li{display:flex;align-items:center;gap:10px;padding:5px 16px}
.usage b{margin-left:auto;font-weight:400}
.bump{display:inline-block;animation:bump .7s var(--spring)}
.ring{width:16px;height:16px;fill:none;stroke-width:2;transform:rotate(-90deg)}
.ring .track{stroke:var(--border-strong)}
.ring .used{stroke:var(--blue)}
.list li{position:relative;display:flex;align-items:center;gap:14px;min-height:64px;padding:10px 16px;transition:background .2s}
.list li+li{border-top:1px solid var(--border)}
.list li:hover{background:var(--raised)}
.list li.new{animation:arrive .6s var(--ease),flash 2.4s ease-out}
.list li.new::after{content:"";position:absolute;left:0;top:10px;bottom:10px;width:2px;border-radius:2px;background:var(--blue);animation:fade 3s forwards}
.tile{width:32px;height:32px;flex:none;display:grid;place-items:center;border:1px solid var(--border);border-radius:var(--r);background:var(--raised);color:var(--muted);font:12px var(--mono);transition:color .2s}
li:hover>.tile{color:var(--text)}
.main{flex:1;min-width:0}
.main p{overflow-wrap:anywhere}
.sub{color:var(--faint);font-size:13px}
.clip{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.val{white-space:nowrap;text-align:right;color:var(--muted);font-size:13px}
.bar{width:96px;height:4px;border-radius:2px;overflow:hidden}
.bar .track{fill:var(--hover)}
.bar .used{fill:var(--blue)}
.list li.row{min-height:44px}
.row .main{font:13px var(--mono);overflow-wrap:anywhere}
.row .main.plain{font:14px var(--font)}

.legend{display:flex;gap:16px;align-items:center}
.legend span{display:flex;align-items:center;gap:7px}
.legend b{color:var(--text);font-weight:500}
.key{width:8px;height:8px;border-radius:3px;background:var(--blue)}
.key.no{background:var(--red)}
.plot{padding:14px 16px 8px}
.chart{display:block;width:100%;height:132px;overflow:visible}
.chart .hit{fill:transparent}
.chart g:hover .hit{fill:rgb(255 255 255 / .07)}
.chart .served{fill:var(--blue)}
.chart .refused{fill:var(--red)}
.chart .idle{fill:var(--hover)}
.chart g:hover rect:not(.hit){filter:brightness(1.35)}
.chart g:last-child .idle{fill:var(--blue);animation:breathe 1.2s ease-in-out infinite}
.axis{display:flex;justify-content:space-between;color:var(--faint);font-size:11px;padding-top:8px;gap:8px}
[data-readout]{color:var(--text)}

.empty{display:flex;flex-direction:column;align-items:center;gap:14px;padding:28px 24px;color:var(--muted);text-align:center}
.empty p{max-width:32ch;text-wrap:balance}
.note{color:var(--faint);font-size:13px;padding:0 6px}

::view-transition{pointer-events:none}
::view-transition-old(title){animation:leave .18s ease-in forwards}
::view-transition-new(title){animation:enter .45s var(--ease) both}
::view-transition-old(page){animation:leave .18s ease-in forwards}
::view-transition-new(page){animation:enter .5s var(--ease) both}

nav a,.who,.me{animation:sharpen .7s var(--ease) backwards}
nav a:nth-of-type(2){animation-delay:.05s}
nav a:nth-of-type(3){animation-delay:.1s}
@keyframes sharpen{from{opacity:0;filter:blur(8px)}}
@keyframes spin{to{transform:rotate(360deg)}}
@keyframes sweep{0%{background-position:-60% 0;opacity:1}100%{background-position:170% 0;opacity:1}}
@keyframes rise{from{opacity:0;transform:translateY(8px);filter:blur(8px)}}
@keyframes enter{from{opacity:0;transform:translateY(6px);filter:blur(8px)}}
@keyframes leave{to{opacity:0;filter:blur(6px)}}
@keyframes arrive{from{opacity:0;transform:translateX(-8px);filter:blur(6px)}}
@keyframes flash{0%,15%{background:rgb(0 112 243 / .16)}}
@keyframes fade{70%{opacity:1}to{opacity:0}}
@keyframes bump{30%{filter:blur(3px);color:var(--blue)}}
@keyframes pop{from{opacity:0;transform:scale(.6)}}
@keyframes ping{0%{opacity:.7;transform:scale(1)}70%,100%{opacity:0;transform:scale(3)}}
@keyframes breathe{50%{opacity:.35}}

@media (max-width:980px){.cols{grid-template-columns:minmax(0,1fr)}}
@media (max-width:760px){body{flex-direction:column}aside{width:auto;height:auto;position:static;border-right:0;border-bottom:1px solid var(--border)}nav{flex-direction:row;overflow-x:auto}.me{display:none}.top{padding:0 16px;grid-template-columns:auto 1fr}.top>:first-child{display:none}.page{padding:16px}.tools{flex-wrap:wrap}.tools .grow{flex-basis:100%}.bar{display:none}}
@media (prefers-reduced-motion:reduce){*,*::before,*::after{animation:none!important;transition:none!important}}
`.replace(/\n/g, "");

const ICONS = {
  overview: "M2.5 2.5h4.5v4.5h-4.5zM9 2.5h4.5v4.5H9zM2.5 9h4.5v4.5h-4.5zM9 9h4.5v4.5H9z",
  filters: "M2.5 3.5h11L9.5 8.3v4.2l-3 1.2V8.3z",
  activity: "M1.5 8h3l2-5 3 10 2-5h3",
  search: "M7 2.5a4.5 4.5 0 1 0 0 9 4.5 4.5 0 0 0 0-9zM10.4 10.4l3.1 3.1",
  clock: "M8 2a6 6 0 1 0 0 12A6 6 0 0 0 8 2zM8 4.8V8l2.2 1.4",
  refresh: "M13.5 8a5.5 5.5 0 1 1-1.6-3.9M13.5 2v3h-3",
  block: "M8 2a6 6 0 1 0 0 12A6 6 0 0 0 8 2zM3.8 3.8l8.4 8.4",
  fail: "M4 4l8 8M12 4l-8 8",
  ban: "M4 7h8v6.5H4zM5.5 7V5a2.5 2.5 0 0 1 5 0v2",
  allow: "M3 8.5l3.2 3.2L13 5",
  attack: "M8 2l6.5 11.5h-13zM8 6.5v3M8 11.5v.1",
  "step-up": "M8 13V3M4 7l4-4 4 4",
};
const icon = (name) => `<svg class="i" viewBox="0 0 16 16" aria-hidden="true"><path d="${ICONS[name]}"/></svg>`;

const VIEWS = { overview: "Overview", filters: "Web filters", activity: "Activity" };

// `data-k` keys what the live script must keep, move or animate in; `data-n`
// is a number it counts towards, `data-at` a time it shows the age of.
const num = (n) => `<b data-n="${n}">${n.toLocaleString("en-US")}</b>`;
const age = (at, now) => {
  const s = Math.max(0, Math.round((now - at) / 1000));
  return `<span data-at="${at}">${s < 60 ? `${s}s` : s < 3600 ? `${Math.floor(s / 60)}m` : s < 86_400 ? `${Math.floor(s / 3600)}h` : `${Math.floor(s / 86_400)}d`}</span>`;
};
const bar = (percent) => `<svg class="bar" aria-hidden="true"><rect class="track" width="100%" height="4"/><rect class="used" width="${percent}%" height="4"/></svg>`;
const ring = (percent) => `<svg class="ring" viewBox="0 0 16 16" aria-hidden="true"><circle class="track" cx="8" cy="8" r="6"/>` +
  `<circle class="used" cx="8" cy="8" r="6" pathLength="100" stroke-dasharray="${percent} 100"/></svg>`;
const section = (key, title, aside, body) => `<section data-k="${key}"><h2>${title}${aside}</h2><div class="card">${body}</div></section>`;
const empty = (text) => `<div class="empty"><p>${text}</p></div>`;

// Stacked bars, one per five seconds: served below, refused on top.
function chart(series) {
  const most = Math.max(4, ...series.map(([a, b]) => a + b));
  const rect = (kind, x, y, h) => `<rect class="${kind}" data-y x="${x}" y="${y}" width="7" height="${h}" rx="2"/>`;
  return `<svg class="chart" viewBox="0 0 ${series.length * 10} 100" preserveAspectRatio="none" role="img" aria-label="Requests over the last five minutes">` +
    series.map(([served, refused], i) => {
      const x = i * 10 + 1.5;
      const a = served ? Math.max(3, (served / most) * 96) : 0, b = refused ? Math.max(3, (refused / most) * 96) : 0;
      const before = (series.length - 1 - i) * 5;
      return `<g data-tip="${before ? `${before}s ago` : "now"}: ${served} served, ${refused} refused"><rect class="hit" x="${i * 10}" width="10" height="100"/>` +
        rect("idle", x, 98, a || b ? 0 : 2) + rect("served", x, 100 - a, a) + rect("refused", x, 100 - a - b - (a && b ? 1.5 : 0), b) + `</g>`;
    }).join("") + `</svg>`;
}

export function renderPanel(data, nonce, refresh, query) {
  const now = Date.now();
  const asked = query.get("view");
  const view = Object.hasOwn(VIEWS, asked) ? asked : "overview";
  const live = refresh > 0 && query.get("live") !== "0";
  const search = view === "overview" ? "" : (query.get("q") || "").slice(0, 100);
  const needle = search.trim().toLowerCase();
  const found = (text) => text.includes(needle);
  const href = (v, on = live) => `?view=${v}${on || !refresh ? "" : "&amp;live=0"}` +
    (v === view && search ? `&amp;q=${encodeURIComponent(search)}` : "");

  const events = (list, none) => (list.length
    ? `<ul class="list" data-k="events">${list.map((e) => {
      const why = e.reasons.join(" ") || e.type;
      return `<li data-k="e${e.id}" data-s="${esc(`${e.type} ${e.ip} ${e.path} ${e.ua} ${why}`.toLowerCase())}"><span class="tile">${icon(e.type)}</span>` +
        `<div class="main"><p>${esc(why)}</p><p class="sub clip" title="${esc(e.ua)}">${esc(e.ip || "-")} · ${esc(e.path)} · ${esc(e.ua)}</p></div>` +
        `<span class="pill${e.type === "allow" ? " ok" : e.type === "attack" || e.type === "ban" ? " bad" : ""}">${e.type}</span>` +
        `<span class="val">${age(e.at, now)}</span></li>`;
    }).join("")}</ul>`
    : empty(none));

  const toggle = refresh > 0
    ? `<div class="seg" data-glide data-k="seg"><i class="glide"></i><a data-live="1" href="${href(view, true)}"${live ? ` aria-current="page"` : ""}><span class="dot"></span>Live</a>` +
      `<a data-live="0" href="${href(view, false)}"${live ? "" : ` aria-current="page"`}>Paused</a></div>`
    : "";
  const reload = (kind) => `<a class="btn spin${kind}" href="${href(view)}">${icon("refresh")}Refresh</a>`;
  const tools = () => `<form class="tools" method="get" role="search" data-k="tools"><label class="search grow">${icon("search")}` +
    `<input type="search" name="q" value="${esc(search)}" placeholder="Search ${VIEWS[view].toLowerCase()}" aria-label="Search ${VIEWS[view].toLowerCase()}" autocomplete="off">` +
    `<kbd>/</kbd></label><input type="hidden" name="view" value="${view}">${live || !refresh ? "" : `<input type="hidden" name="live" value="0">`}${toggle}${reload("")}</form>`;
  const since = (label) => `<div class="head"><span>${icon("clock")}<span>${label} ${age(data.since, now)}</span></span>${reload(" primary")}</div>`;

  const f = data.filters;
  let body = "";
  if (view === "overview") {
    const t = data.totals;
    const counts = [
      ["Challenges", t.challenge], ["Passes", t.pass], ["Step-ups", t["step-up"]], ["Failed checks", t.fail],
      ["Blocked", t.block], ["Let through", t.allow], ["Bans", t.ban], ["Attack alerts", t.attack],
    ];
    const most = Math.max(1, ...counts.map(([, n]) => n));
    const top = Math.max(1, ...data.reasons.map(([, n]) => n));
    const seen = f ? f.items.filter((i) => i.users).slice(0, 4) : [];
    const [served, refused] = data.series.reduce(([a, b], [c, d]) => [a + c, b + d], [0, 0]);
    const attack = data.attack === null ? "The shield is off. Set <code>shield: true</code> to be warned about floods."
      : data.attack ? "A flood is in progress. New visitors get a harder puzzle." : "No attack in progress.";
    body = section("traffic", "Traffic", "<span>last 5 minutes</span>",
      `<div class="head"><div class="legend"><span><i class="key"></i>${num(served)} served</span><span><i class="key no"></i>${num(refused)} refused</span></div></div>` +
      `<div class="plot">${chart(data.series)}<div class="axis"><span>5 min ago</span><span data-readout></span><span>now</span></div></div>`) +
      `<div class="cols" data-k="cols"><div class="col">` +
      section("usage", "Usage", "", since("Up") +
        `<ul class="usage">${counts.map(([k, n]) => `<li>${ring(Math.round((n / most) * 100))}${k}${num(n)}</li>`).join("")}</ul>`) +
      section("alerts", "Alerts", "", empty(attack)) +
      section("seen", "Web filters", f ? `<a href="${href("filters")}">View all</a>` : "",
        seen.length
          ? `<ul class="list">${seen.map((i) => `<li class="row" data-k="${i.slug}"><span class="main plain">${esc(i.name)}</span>${bar(i.percent)}<span class="val">${i.percent}%</span></li>`).join("")}</ul>`
          : empty(f ? "Filters found in your visitors' browsers will appear here." : "Filter detection is off.")) +
      `</div><div class="col">` +
      section("latest", "Latest activity", `<a href="${href("activity")}">View all</a>`, events(data.recent.slice(0, 5), "Refusals and exceptions will appear here.")) +
      section("reasons", "Top reasons", data.reasons.length ? "<span>events</span>" : "", data.reasons.length
        ? `<ul class="list">${data.reasons.map(([r, n]) => `<li class="row" data-k="${esc(r)}"><span class="main">${esc(r)}</span>${bar(Math.round((n / top) * 100))}<span class="val">${num(n)}</span></li>`).join("")}</ul>`
        : empty("Nothing refused yet.")) +
      `</div></div>`;
  } else if (view === "activity") {
    const list = data.recent.filter((e) => found(`${e.type} ${e.ip} ${e.path} ${e.ua} ${e.reasons.join(" ")}`.toLowerCase()));
    body = tools() + section("events", "Refusals and exceptions", `<span data-tally>${list.length} of the last ${data.recent.length}</span>`,
      events(list, search ? "Nothing matches your search." : "Refusals and exceptions will appear here.") +
      `<div class="none" hidden>${empty("Nothing matches your search.")}</div>`);
  } else if (!f) {
    body = `<div class="card" data-k="nofilters">${empty("Filter detection is off. Set <code>detectFilters: true</code> to count them.")}</div>`;
  } else {
    const match = (i) => found(`${i.name} ${i.vendor}`.toLowerCase());
    const shown = f.items.filter((i) => i.detectable && match(i));
    const hidden = f.items.filter((i) => !i.detectable);
    body = tools() + `<div class="cols" data-k="cols"><div class="col">` +
      section("scans", "Scans", "", since("Counting for") + `<ul class="usage">` +
        [["Browsers scanned", f.totalScans], ["With a filter", f.filteredUsers], ["None found", f.unfilteredUsers], ["ChromeOS", f.chromeOsUsers]]
          .map(([k, n]) => `<li>${ring(f.totalScans ? Math.round((n / f.totalScans) * 100) : 0)}${k}${num(n)}</li>`).join("") + `</ul>`) +
      `<p class="note">Desktop Chromium visitors who passed, once a day per browser. Lower bounds: a filter can go unnoticed.</p>` +
      `<p class="note">Not detectable from a web page: ${hidden.map((i) => esc(i.name)).join(", ")}.</p>` +
      `</div><div class="col">` +
      section("detectable", "Detectable filters", "<span>browsers · share</span>", `<ul class="list">${shown.map((i) =>
        `<li data-k="${i.slug}" data-s="${esc(`${i.name} ${i.vendor}`.toLowerCase())}"><span class="tile">${esc(i.vendor.slice(0, 2))}</span><div class="main"><p>${esc(i.name)}</p>` +
        `<p class="sub">${esc(i.vendor)}${i.verified ? "" : " · untested probe"}</p></div>${bar(i.percent)}<span class="val">${num(i.users)} · ${i.percent}%</span></li>`).join("")}</ul>` +
        `<div class="none"${shown.length ? " hidden" : ""}>${empty("No detectable filter matches your search.")}</div>`) +
      `</div></div>`;
  }

  const brand = `<a class="brand${data.attack ? " alarm" : ""}" href="${href("overview")}" data-k="brand">` +
    `<span class="mark"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3l7.5 2.8v5.7c0 4.7-3.1 8.3-7.5 9.9-4.4-1.6-7.5-5.2-7.5-9.9V5.8z"/><path d="M8.6 12.2l2.4 2.4 4.6-4.9"/></svg></span>` +
    `<span class="who"><span class="word">abhi</span><span class="host">guarding ${esc(data.host)}</span></span></a>`;

  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">` +
    `<meta name="robots" content="noindex,nofollow">` + (live ? `<noscript><meta http-equiv="refresh" content="${Math.max(refresh, 5)}"></noscript>` : "") +
    `<title>${VIEWS[view]} · abhi</title><style nonce="${nonce}">${CSS}</style></head><body data-now="${now}" data-refresh="${refresh}">` +
    `<aside>${brand}<nav data-glide><i class="glide"></i>${Object.entries(VIEWS).map(([v, label]) =>
      `<a data-view="${v}" href="${href(v)}"${v === view ? ` aria-current="page"` : ""}>${icon(v)}${label}` +
      (v === "activity" && data.recent.length ? `<span class="pill">${num(data.recent.length)}</span>` : "") + `</a>`).join("")}</nav>` +
    `<p class="me"><span class="dot"></span><span>This instance · up ${age(data.since, now)}</span></p></aside>` +
    `<main><div class="top"><span>This instance</span><h1>${VIEWS[view]}</h1><div class="tools">${view === "overview" ? toggle : ""}` +
    (data.attack ? `<span class="pill bad on-air"><span class="dot"></span>Under attack</span>` : `<span class="pill ok on-air"><span class="dot"></span>Healthy</span>`) +
    `<span class="pill bad off"><span class="dot"></span>Reconnecting</span></div></div>` +
    `<div class="page" data-k="page-${view}">${body}</div></main><script nonce="${nonce}">${LIVE_JS}</script></body></html>`;
}
