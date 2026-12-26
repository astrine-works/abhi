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
  const add = (n, why) => { out.score += n; out.reasons.push(why); };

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
    add(40, "ua:challenge");
  }

  // 2. Networks.
  if (net) {
    out.reasons.push(`net:${net.group}:${net.label}`);
    if (netAction === "allow") { out.verdict = "allow"; return out; }
    add(net.group === "datacenter" ? 30 : 45, "net:risky");
  }

  // 3. Header consistency. Browsers are extremely regular about these;
  //    HTTP libraries and hand-rolled scrapers almost never get them right.
  const p = parseUA(ua);
  const accept = h.get("accept") || "";
  const lang = h.get("accept-language");
  const enc = h.get("accept-encoding") || "";
  if (!lang) add(25, "hdr:no-accept-language");
  if (!accept) add(20, "hdr:no-accept");
  else if (ctx.navigation && !/text\/html/.test(accept) && accept.trim() === "*/*") add(15, "hdr:accept-any");
  if (!/gzip|br|zstd/.test(enc)) add(15, "hdr:no-compression");

  const secure = ctx.secure;
  const chUA = h.get("sec-ch-ua");
  if (chUA && /headless/i.test(chUA)) { out.verdict = "block"; out.reasons.push("hdr:headless-brand"); return out; }
  if (secure) {
    // Fetch metadata: Chrome 76+, Firefox 90+, Safari 16.4+.
    const fetchMeta = h.get("sec-fetch-mode") || h.get("sec-fetch-site") || h.get("sec-fetch-dest");
    const expectsMeta = (p.engine === "blink" && p.major >= 80) || (p.engine === "gecko" && p.major >= 90);
    if (expectsMeta && !fetchMeta) add(25, "hdr:no-fetch-metadata");
    // Client hints: every Chromium 90+ except some webviews; never Firefox/Safari.
    if (p.engine === "blink" && p.major >= 90 && !p.webview && !chUA && p.browser !== "samsung") add(20, "hdr:no-client-hints");
    if ((p.engine === "gecko" || p.engine === "webkit") && chUA) add(30, "hdr:hints-on-non-chromium");
    if (chUA && p.major) {
      const m = chUA.match(/"(?:Google Chrome|Chromium|Microsoft Edge|Brave)";v="(\d+)"/);
      if (m && Math.abs(+m[1] - p.major) > 1) add(30, "hdr:hints-version-mismatch");
    }
    const chMobile = h.get("sec-ch-ua-mobile");
    if (chMobile && (chMobile === "?1") !== p.mobile && p.os !== "ios") add(15, "hdr:hints-mobile-mismatch");
  }
  if (p.engine === "?") add(25, "ua:unknown-engine");
  if (p.engine === "blink" && p.major && p.major < 100) add(20, "ua:ancient-chrome");
  if (p.engine === "gecko" && p.major && p.major < 100) add(20, "ua:ancient-firefox");
  if (/compatible;/i.test(ua) && !/msie|trident/i.test(ua)) add(20, "ua:compatible-token");
  if (h.get("via") || h.get("x-crawler") || h.get("from")) add(10, "hdr:proxy-or-crawler");

  return out;
}

// ---------------------------------------------------------------------------

const SOFTWARE_GL = /swiftshader|llvmpipe|softpipe|lavapipe|mesa offscreen|microsoft basic render|vmware|virtualbox|parallels|svga3d|apple software renderer/i;
const MAX_SIGNAL_SIZE = 16 * 1024;
// Report values end up in reasons, and reasons in logs: keep them short and printable.
const short = (v) => String(v).slice(0, 40).replace(/[^\w .:/@$-]/g, "?");
const names = (list) => list.slice(0, 4).map((v) => short(v)).join(",");

/** `boxes`: where the layout probe's boxes should be. */
export function signalRisk(sig, ctx, boxes) {
  const out = { score: 0, reasons: [], block: null };
  const add = (n, why) => { out.score += n; out.reasons.push(why); };
  const block = (why) => { out.block = out.block || why; out.reasons.push(why); };

  if (!sig || typeof sig !== "object" || JSON.stringify(sig).length > MAX_SIGNAL_SIZE) {
    block("sig:missing");
    return out;
  }
  const httpUA = ctx.headers.get("user-agent") || "";
  const p = parseUA(httpUA);
  const ua = String(sig.ua || "");
  const touchOS = p.os === "ios" || (p.os === "mac" && sig.mtp > 1);

  // --- definitive: only under automation, fake DOMs or rewriting proxies ---
  if (Array.isArray(sig.auto) && sig.auto.length) block(`sig:automation:${names(sig.auto)}`);
  if (sig.wd === true) block("sig:webdriver");
  if (sig.all !== true) block("sig:no-html-dda"); // document.all quirk: jsdom, happy-dom, linkedom...
  const wrong = wrongBoxes(boxes, sig.box); // no layout engine, or a guess
  if (wrong !== 0) block(wrong === null ? "sig:layout" : `sig:layout:${wrong}-of-${boxes.length / 4}`);
  if (/headless/i.test(ua) || (sig.uad && JSON.stringify(sig.uad.b || "").match(/headless/i))) block("sig:headless");
  if (sig.nat === false) block("sig:patched-natives");
  if (sig.rwd === true) block("sig:webdriver-hidden"); // true in a clean realm, hidden in the page
  if (sig.csp === true) block("sig:csp-ignored"); // a web proxy, or CSP switched off
  if (Array.isArray(sig.rlm) && sig.rlm.length) add(50, `sig:realm-mismatch:${names(sig.rlm)}`);

  // --- strong: identity inconsistencies -----------------------------------
  if (ua !== httpUA) add(50, "sig:ua-differs-from-http");
  if (sig.wua && sig.wua !== ua) add(45, "sig:worker-ua-differs");
  if (!touchOS && sig.wpl && sig.pl && sig.wpl !== sig.pl) add(35, "sig:worker-platform-differs");
  if (sig.whc && sig.hc && sig.whc !== sig.hc) add(25, "sig:worker-cores-differ");
  if (sig.wlang && sig.lang && sig.wlang !== (sig.lang || []).join(",")) add(25, "sig:worker-lang-differs");
  if (sig.eng && p.engine !== "?" && sig.eng !== p.engine) add(50, `sig:engine:${short(sig.eng)}-vs-${p.engine}`);
  // Language switchers, privacy tools and Tern's browser patch just the locale.
  // With DevTools open that must stay under a block. Automation kits patch more.
  if (Array.isArray(sig.tamp) && sig.tamp.length) {
    add(sig.tamp.every((p) => p === "language" || p === "languages") ? 20 : 40, `sig:tampered:${names(sig.tamp)}`);
  }
  if (sig.cdp === true) add(30, "sig:devtools-protocol");
  if (sig.perm === true) add(35, "sig:permission-inconsistency");

  // --- platform consistency ------------------------------------------------
  const pl = String(sig.pl || "");
  const plOK = {
    windows: /^win/i, mac: /^mac/i, linux: /linux|x11/i, chromeos: /linux|cros/i,
    android: /linux|android|arm|aarch/i, ios: /iphone|ipad|ipod|mac/i,
  }[p.os];
  if (plOK && pl && !plOK.test(pl)) add(35, `sig:platform:${short(pl)}-vs-${p.os}`);
  if (sig.uad) {
    if (p.engine !== "blink") add(30, "sig:uadata-on-non-chromium");
    const brands = Array.isArray(sig.uad.b) ? sig.uad.b : [];
    const ver = brands.map((b) => String(b).match(/^(?:Google Chrome|Chromium|Microsoft Edge|Brave)\/(\d+)/)).find(Boolean);
    if (ver && p.major && Math.abs(+ver[1] - p.major) > 1) add(30, "sig:uadata-version-mismatch");
    if (typeof sig.uad.m === "boolean" && sig.uad.m !== p.mobile && p.os !== "ios") add(20, "sig:uadata-mobile-mismatch");
  } else if (p.engine === "blink" && p.major >= 90 && sig.sc === true && !p.webview && p.browser !== "samsung") {
    add(20, "sig:no-uadata");
  }

  // --- headless / VM environment hints -------------------------------------
  const scr = Array.isArray(sig.scr) ? sig.scr : [];
  const [sw, sh, , , ow, oh, iw, ih] = scr;
  if (!sw || !sh) add(30, "sig:no-screen");
  if (ow === 0 && oh === 0 && !sig.fr && !p.mobile && !touchOS) add(30, "sig:zero-outer-window");
  if (iw > sw + 8 && sw > 0 && !p.mobile) add(15, "sig:viewport-wider-than-screen");
  if (sw === 800 && sh === 600 && !p.mobile) add(15, "sig:default-800x600");
  if (!Array.isArray(sig.lang) || sig.lang.length === 0) add(30, "sig:no-languages");
  if (p.engine === "blink" && !p.mobile && sig.plg === 0) add(15, "sig:no-plugins");
  if (p.engine === "blink" && sig.chr === false && !p.webview && p.os !== "ios") add(25, "sig:no-window-chrome");
  if (p.mobile && sig.mtp === 0) add(20, "sig:mobile-without-touch");
  if (Array.isArray(sig.ptr) && sig.ptr[2] === true && !p.mobile) add(35, "sig:no-pointer-device");
  if (sig.rtt === 0 && !p.mobile) add(5, "sig:zero-rtt");
  if (!sig.hc) add(10, "sig:no-cores");
  const glStr = (g) => (Array.isArray(g) ? g.join(" | ") : null);
  if (sig.gl === null) add(10, "sig:no-webgl");
  else if (SOFTWARE_GL.test(String(glStr(sig.gl))) || SOFTWARE_GL.test(String(glStr(sig.wgl)))) add(30, "sig:software-gl");
  if (glStr(sig.glp) && glStr(sig.gl) && glStr(sig.glp) !== glStr(sig.gl)) add(50, "sig:gpu-spoofed");
  else if (!touchOS && glStr(sig.wgl) && glStr(sig.gl) && glStr(sig.wgl) !== glStr(sig.gl)) add(40, "sig:worker-gpu-differs");
  if (/^(?:utc|etc\/utc|gmt|etc\/gmt|universal)$/i.test(String(sig.tz || ""))) add(8, "sig:utc-timezone");
  if (sig.hl === 1 && sig.ref === false) add(3, "sig:fresh-tab");

  // --- humans move -----------------------------------------------------------
  if (sig.ev > 0) add(-10, "sig:human-input");

  return out;
}
