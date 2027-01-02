// Risk scoring.
//
//   requestRisk(): runs on every unauthenticated request, before any
//                  challenge. Looks at the UA, headers and network.
//   signalRisk():  runs on /verify. Looks at the environment report the
//                  challenge script collected inside the browser.
//
// The report is whatever the client says it is. Everything in it can be made up
// by a program that knows what to say, and only catches those that don't bother,
// such as automated browsers that run our script as it is. The exception is
// `sig:layout`: that one has to be worked out (see probe.js).
//
// Scores add up; `block` short-circuits. Each finding is recorded as a short
// reason string so decisions are explainable in logs.

import { classifyUA, MAX_UA } from "./bots.js";
import { wrongBoxes } from "./probe.js";

/** What each finding is worth: points, or "block". The `scores` option changes them. */
export const SCORES = {
  // From the request.
  "hdr:headless-brand": "block",
  "hdr:hints-on-non-chromium": 30, "hdr:hints-version-mismatch": 30,
  "hdr:no-accept-language": 25, "hdr:no-fetch-metadata": 25, "ua:unknown-engine": 25,
  "hdr:no-accept": 20, "hdr:no-client-hints": 20, "ua:ancient-chrome": 20, "ua:ancient-firefox": 20, "ua:compatible-token": 20,
  "hdr:accept-any": 15, "hdr:no-compression": 15, "hdr:hints-mobile-mismatch": 15,
  "hdr:proxy-or-crawler": 10,
  // From the browser: only under automation, fake DOMs or rewriting proxies.
  "sig:automation": "block", "sig:webdriver": "block", "sig:webdriver-hidden": "block", "sig:headless": "block",
  "sig:layout": "block", "sig:no-html-dda": "block", "sig:patched-natives": "block", "sig:csp-ignored": "block",
  // Identity inconsistencies.
  "sig:realm-mismatch": 50, "sig:gpu-spoofed": 50, "sig:ua-differs-from-http": 50, "sig:engine": 50,
  "sig:worker-ua-differs": 45,
  "sig:tampered": 40, "sig:worker-gpu-differs": 40,
  // Language switchers, privacy tools and Tern's browser patch just the locale.
  // With DevTools open that must stay under a block. Automation kits patch more.
  "sig:tampered-language": 20,
  "sig:devtools-protocol": 30,
  "sig:worker-platform-differs": 35, "sig:platform": 35, "sig:permission-inconsistency": 35, "sig:no-pointer-device": 35,
  "sig:uadata-on-non-chromium": 30, "sig:uadata-version-mismatch": 30,
  "sig:worker-cores-differ": 25, "sig:worker-lang-differs": 25, "sig:no-window-chrome": 25,
  "sig:uadata-mobile-mismatch": 20, "sig:no-uadata": 20, "sig:mobile-without-touch": 20,
  // Headless and VM environments.
  "sig:software-gl": 30, "sig:no-screen": 30, "sig:zero-outer-window": 30, "sig:no-languages": 30,
  "sig:viewport-wider-than-screen": 15, "sig:default-800x600": 15, "sig:no-plugins": 15,
  "sig:no-cores": 10, "sig:no-webgl": 10,
  // Checks that gave no answer. Every browser we know answers them on our page,
  // so one alone is bad luck, and both together a program without the parts.
  "sig:no-worker": 20, "sig:csp-unknown": 15,
  "sig:utc-timezone": 8, "sig:zero-rtt": 5, "sig:fresh-tab": 3,
  "sig:human-input": -10,
  "pow:too-fast": 25,
};

export function parseUA(ua = "") {
  ua = ua.slice(0, MAX_UA);
  const r = { engine: "?", browser: "?", os: "?", mobile: false, major: 0, webview: false };
  if (/iphone|ipad|ipod/i.test(ua)) r.os = "ios";
  else if (/android/i.test(ua)) r.os = "android";
  else if (/windows/i.test(ua)) r.os = "windows";
  else if (/mac os x|macintosh/i.test(ua)) r.os = "mac";
  else if (/cros/i.test(ua)) r.os = "chromeos";
  else if (/linux|x11/i.test(ua)) r.os = "linux";
  r.mobile = /mobile|iphone|ipod|android.*mobile/i.test(ua) || r.os === "ios";
  r.webview = /; wv\)|FBAN|FBAV|Instagram|Line\/|KAKAOTALK|Snapchat|GSA\//.test(ua);
  let m;
  // Every browser on iOS is WebKit, including an iPad asking for the desktop site, which calls itself a Mac.
  if (r.os === "ios" || /crios\/|fxios\/|edgios\//i.test(ua)) {
    r.engine = "webkit";
    r.browser = /crios/i.test(ua) ? "chrome" : /fxios/i.test(ua) ? "firefox" : /edgios/i.test(ua) ? "edge" : "safari";
  } else if ((m = ua.match(/firefox\/(\d+)/i))) {
    r.engine = "gecko"; r.browser = "firefox"; r.major = +m[1];
  } else if ((m = ua.match(/(?:chrome|chromium|crios)\/(\d+)/i))) {
    r.engine = "blink"; r.major = +m[1];
    r.browser = /edg\//i.test(ua) ? "edge" : /opr\//i.test(ua) ? "opera" : /samsungbrowser/i.test(ua) ? "samsung" : "chrome";
  } else if (/applewebkit/i.test(ua) && /safari/i.test(ua)) {
    r.engine = "webkit"; r.browser = "safari";
  }
  return r;
}

// ---------------------------------------------------------------------------

export function requestRisk(ctx, cfg) {
  const h = ctx.headers;
  const ua = h.get("user-agent") || "";
  const out = { score: 0, reasons: [], verdict: "challenge", bot: null, network: null };
  const add = (why) => {
    const n = cfg.scores[why];
    if (n === 0) return;
    out.reasons.push(why);
    if (n === "block") out.verdict = "block"; else out.score += n;
  };

  const net = ctx.ip ? cfg.ranges.match(ctx.ip) : null;
  const netAction = net && (cfg.networks[net.group] || "risky");
  if (net) out.network = net.label;
  // Block lists come first: no user agent talks its way past one.
  if (netAction === "block") {
    out.verdict = "block";
    out.reasons.push(`net:${net.group}:${net.label}`);
    return out;
  }

  // 1. Self-identified automated clients.
  const bot = classifyUA(ua);
  if (bot) {
    out.bot = bot;
    const action = cfg.bots[bot.cat] || "block";
    out.reasons.push(`ua:${bot.cat}:${bot.name}`);
    // `claimed`: only the User-Agent, which anyone can write, says so.
    if (action === "allow") { out.verdict = "allow"; out.claimed = netAction !== "allow"; return out; }
    if (action === "verify") { out.verdict = "verify"; return out; }
    if (action === "block") { out.verdict = "block"; return out; }
    out.score += 40;
    out.reasons.push("ua:challenge");
  }

  // 2. Networks.
  if (net) {
    out.reasons.push(`net:${net.group}:${net.label}`);
    if (netAction === "allow") { out.verdict = "allow"; return out; }
    out.score += net.group === "datacenter" ? 30 : 45;
    out.reasons.push("net:risky");
  }

  // 3. Header consistency. Browsers are extremely regular about these;
  //    HTTP libraries and hand-rolled scrapers almost never get them right.
  const p = parseUA(ua);
  const accept = h.get("accept") || "";
  const lang = h.get("accept-language");
  const enc = h.get("accept-encoding") || "";
  if (!lang) add("hdr:no-accept-language");
  if (!accept) add("hdr:no-accept");
  else if (ctx.navigation && !/text\/html/.test(accept) && accept.trim() === "*/*") add("hdr:accept-any");
  if (!/gzip|br|zstd/.test(enc)) add("hdr:no-compression");

  const secure = ctx.secure;
  const chUA = h.get("sec-ch-ua");
  if (chUA && /headless/i.test(chUA)) add("hdr:headless-brand");
  if (secure) {
    // Fetch metadata: Chrome 76+, Firefox 90+, Safari 16.4+.
    const fetchMeta = h.get("sec-fetch-mode") || h.get("sec-fetch-site") || h.get("sec-fetch-dest");
    const expectsMeta = (p.engine === "blink" && p.major >= 80) || (p.engine === "gecko" && p.major >= 90);
    if (expectsMeta && !fetchMeta) add("hdr:no-fetch-metadata");
    // Client hints: every Chromium 90+ except some webviews; never Firefox/Safari.
    if (p.engine === "blink" && p.major >= 90 && !p.webview && !chUA && p.browser !== "samsung") add("hdr:no-client-hints");
    if ((p.engine === "gecko" || p.engine === "webkit") && chUA) add("hdr:hints-on-non-chromium");
    if (chUA && p.major) {
      const m = chUA.match(/"(?:Google Chrome|Chromium|Microsoft Edge|Brave)";v="(\d+)"/);
      if (m && Math.abs(+m[1] - p.major) > 1) add("hdr:hints-version-mismatch");
    }
    const chMobile = h.get("sec-ch-ua-mobile");
    if (chMobile && (chMobile === "?1") !== p.mobile && p.os !== "ios") add("hdr:hints-mobile-mismatch");
  }
  if (p.engine === "?") add("ua:unknown-engine");
  if (p.engine === "blink" && p.major && p.major < 100) add("ua:ancient-chrome");
  if (p.engine === "gecko" && p.major && p.major < 100) add("ua:ancient-firefox");
  if (/compatible;/i.test(ua) && !/msie|trident/i.test(ua)) add("ua:compatible-token");
  if (h.get("via") || h.get("x-crawler") || h.get("from")) add("hdr:proxy-or-crawler");

  return out;
}

// ---------------------------------------------------------------------------

// Names a site's own page may well have (a polyfill, a test tool, an element with
// that id). On the checking page, which is ours, they still count.
const PAGE_NAMES = new Set([
  "emit", "spawn", "Buffer", "webdriver", "geb", "awesomium", "RunPerfTest", "fmget_targets",
  "domAutomation", "__coverage__", "Cypress", "__cypress", "node", "stack",
]);

const SOFTWARE_GL = /swiftshader|llvmpipe|softpipe|lavapipe|mesa offscreen|microsoft basic render|vmware|virtualbox|parallels|svga3d|apple software renderer/i;
const MAX_SIGNAL_SIZE = 16 * 1024;
// Report values end up in reasons, and reasons in logs: keep them short and printable.
const short = (v) => String(v).slice(0, 40).replace(/[^\w .:/@$-]/g, "?");
const names = (list) => list.slice(0, 4).map((v) => short(v)).join(",");

/**
 * `boxes`: where the layout probe's boxes should be. `ownPage`: the report comes
 * from the checking page. A form's page can have a policy that stops our checks.
 */
export function signalRisk(sig, ctx, boxes, scores = SCORES, ownPage = false) {
  const out = { score: 0, reasons: [], block: null };
  const add = (key, detail) => {
    const n = scores[key], why = detail === undefined ? key : `${key}:${detail}`;
    if (n === 0) return;
    out.reasons.push(why);
    if (n === "block") out.block ??= why; else out.score += n;
  };

  if (!sig || typeof sig !== "object" || JSON.stringify(sig).length > MAX_SIGNAL_SIZE) {
    out.block = "sig:missing";
    out.reasons.push("sig:missing");
    return out;
  }
  const httpUA = ctx.headers.get("user-agent") || "";
  const p = parseUA(httpUA);
  const ua = String(sig.ua || "");
  const touchOS = p.os === "ios" || (p.os === "mac" && sig.mtp > 1);

  // --- definitive: only under automation, fake DOMs or rewriting proxies ---
  const auto = !Array.isArray(sig.auto) ? [] : ownPage ? sig.auto : sig.auto.filter((n) => !PAGE_NAMES.has(n));
  if (auto.length) add("sig:automation", names(auto));
  if (sig.wd === true) add("sig:webdriver");
  if (sig.all !== true) add("sig:no-html-dda"); // document.all quirk: jsdom, happy-dom, linkedom...
  const wrong = wrongBoxes(boxes, sig.box); // no layout engine, or a guess
  if (wrong !== 0) add("sig:layout", wrong === null ? undefined : `${wrong}-of-${boxes.length / 4}`);
  if (/headless/i.test(ua) || (sig.uad && JSON.stringify(sig.uad.b || "").match(/headless/i))) add("sig:headless");
  // A form's page may wrap Function.prototype.toString itself: Zone.js and Sentry do.
  if (ownPage && sig.nat === false) add("sig:patched-natives");
  if (sig.rwd === true) add("sig:webdriver-hidden"); // true in a clean realm, hidden in the page
  if (sig.csp === true) add("sig:csp-ignored"); // a web proxy, or CSP switched off
  else if (ownPage && sig.csp !== false) add("sig:csp-unknown");
  if (ownPage && !sig.wua) add("sig:no-worker"); // nothing to compare the page's own word with
  if (Array.isArray(sig.rlm) && sig.rlm.length) add("sig:realm-mismatch", names(sig.rlm));

  // --- strong: identity inconsistencies -----------------------------------
  if (ua !== httpUA) add("sig:ua-differs-from-http");
  if (sig.wua && sig.wua !== ua) add("sig:worker-ua-differs");
  if (!touchOS && sig.wpl && sig.pl && sig.wpl !== sig.pl) add("sig:worker-platform-differs");
  if (sig.whc && sig.hc && sig.whc !== sig.hc) add("sig:worker-cores-differ");
  if (sig.wlang && sig.lang && sig.wlang !== (sig.lang || []).join(",")) add("sig:worker-lang-differs");
  if (sig.eng && p.engine !== "?" && sig.eng !== p.engine) add("sig:engine", `${short(sig.eng)}-vs-${p.engine}`);
  if (Array.isArray(sig.tamp) && sig.tamp.length) {
    add(sig.tamp.every((p) => p === "language" || p === "languages") ? "sig:tampered-language" : "sig:tampered", names(sig.tamp));
  }
  if (sig.cdp === true) add("sig:devtools-protocol");
  if (sig.perm === true) add("sig:permission-inconsistency");

  // --- platform consistency ------------------------------------------------
  const pl = String(sig.pl || "");
  const plOK = {
    windows: /^win/i, mac: /^mac/i, linux: /linux|x11/i, chromeos: /linux|cros/i,
    android: /linux|android|arm|aarch/i, ios: /iphone|ipad|ipod|mac/i,
  }[p.os];
  if (plOK && pl && !plOK.test(pl)) add("sig:platform", `${short(pl)}-vs-${p.os}`);
  if (sig.uad) {
    if (p.engine !== "blink") add("sig:uadata-on-non-chromium");
    const brands = Array.isArray(sig.uad.b) ? sig.uad.b : [];
    const ver = brands.map((b) => String(b).match(/^(?:Google Chrome|Chromium|Microsoft Edge|Brave)\/(\d+)/)).find(Boolean);
    if (ver && p.major && Math.abs(+ver[1] - p.major) > 1) add("sig:uadata-version-mismatch");
    if (typeof sig.uad.m === "boolean" && sig.uad.m !== p.mobile && p.os !== "ios") add("sig:uadata-mobile-mismatch");
  } else if (p.engine === "blink" && p.major >= 90 && sig.sc === true && !p.webview && p.browser !== "samsung") {
    add("sig:no-uadata");
  }

  // --- headless / VM environment hints -------------------------------------
  const scr = Array.isArray(sig.scr) ? sig.scr : [];
  const [sw, sh, , , ow, oh, iw, ih] = scr;
  if (!sw || !sh) add("sig:no-screen");
  if (ow === 0 && oh === 0 && !sig.fr && !sig.hid && !p.mobile && !touchOS) add("sig:zero-outer-window");
  if (iw > sw + 8 && sw > 0 && !p.mobile) add("sig:viewport-wider-than-screen");
  if (sw === 800 && sh === 600 && !p.mobile) add("sig:default-800x600");
  if (!Array.isArray(sig.lang) || sig.lang.length === 0) add("sig:no-languages");
  if (p.engine === "blink" && !p.mobile && sig.plg === 0) add("sig:no-plugins");
  if (p.engine === "blink" && sig.chr === false && !p.webview && p.os !== "ios") add("sig:no-window-chrome");
  if (p.mobile && sig.mtp === 0) add("sig:mobile-without-touch");
  if (Array.isArray(sig.ptr) && sig.ptr[2] === true && !p.mobile) add("sig:no-pointer-device");
  if (sig.rtt === 0 && !p.mobile) add("sig:zero-rtt");
  if (!sig.hc) add("sig:no-cores");
  const glStr = (g) => (Array.isArray(g) ? g.join(" | ") : null);
  if (sig.gl === null) add("sig:no-webgl");
  else if (SOFTWARE_GL.test(String(glStr(sig.gl))) || SOFTWARE_GL.test(String(glStr(sig.wgl)))) add("sig:software-gl");
  if (glStr(sig.glp) && glStr(sig.gl) && glStr(sig.glp) !== glStr(sig.gl)) add("sig:gpu-spoofed");
  else if (!touchOS && glStr(sig.wgl) && glStr(sig.gl) && glStr(sig.wgl) !== glStr(sig.gl)) add("sig:worker-gpu-differs");
  if (/^(?:utc|etc\/utc|gmt|etc\/gmt|universal)$/i.test(String(sig.tz || ""))) add("sig:utc-timezone");
  if (sig.hl === 1 && sig.ref === false) add("sig:fresh-tab");

  // --- humans move -----------------------------------------------------------
  // It only vouches for a clean report: one mouse move must not undo a finding.
  if (sig.ev > 0 && !out.reasons.some((r) => r.startsWith("sig:"))) add("sig:human-input");

  return out;
}
