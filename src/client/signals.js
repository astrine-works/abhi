import { measure } from "./probe.js";

// Environment report. Every probe is wrapped so a hostile or broken
// environment produces a *signal*, never an exception that stalls the page.

const safe = (f, d) => {
  try {
    const v = f();
    return v === undefined ? d : v;
  } catch {
    return d;
  }
};

const AUTOMATION_GLOBALS = [
  "_phantom", "callPhantom", "__phantomas", "__nightmare", "_selenium", "callSelenium", "_Selenium_IDE_Recorder",
  "__selenium_unwrapped", "__selenium_evaluate", "__webdriver_evaluate", "__driver_evaluate", "__webdriver_script_fn",
  "__webdriver_script_func", "__fxdriver_evaluate", "__driver_unwrapped", "__webdriver_unwrapped", "__fxdriver_unwrapped",
  "__lastWatirAlert", "__lastWatirConfirm", "__lastWatirPrompt", "domAutomation", "domAutomationController",
  "__playwright__binding__", "__pwInitScripts", "__playwright_evaluate", "__puppeteer_evaluation_script__",
  "$chrome_asyncScriptInfo", "__$webdriverAsyncExecutor", "webdriver", "geb", "awesomium", "RunPerfTest", "fmget_targets",
  "spawn", "emit", "Buffer", "__coverage__", "wdioElectron", "__cypress", "Cypress",
];
const AUTOMATION_RE = /^(?:\$?cdc_|\$wdc_|__pw|__playwright|__puppeteer|__selenium|__webdriver|__driver|__nightmare)/;

function automation() {
  const w = window, d = document, hits = [];
  for (const k of AUTOMATION_GLOBALS) if (safe(() => k in w, false)) hits.push(k);
  safe(() => {
    for (const k of Object.getOwnPropertyNames(w)) if (AUTOMATION_RE.test(k)) hits.push(k);
    for (const k of Object.getOwnPropertyNames(d)) if (AUTOMATION_RE.test(k)) hits.push("d." + k);
  });
  const de = d.documentElement;
  for (const a of ["webdriver", "selenium", "driver"]) if (safe(() => de.getAttribute(a) !== null, false)) hits.push("@" + a);
  if (safe(() => typeof process === "object" && !!process.versions && !!process.versions.node, false)) hits.push("node");
  // Without the scripts' addresses: a site's own name may have "playwright" in it.
  if (safe(() => /puppeteer|playwright|__pw|pptr:/i.test(new Error().stack.replace(/\b(?:https?|file):\/\/[^\s)]*/gi, "")), false)) hits.push("stack");
  return hits;
}

// A getter that has been redefined in JS (stealth plugins, UA spoofers)
// stops looking like a native accessor, even through a fresh realm's
// Function.prototype.toString.
function tampered() {
  const out = [];
  let frame;
  safe(() => {
    frame = document.createElement("iframe");
    frame.style.display = "none";
    frame.setAttribute("aria-hidden", "true");
    document.documentElement.appendChild(frame);
  });
  // window.frames[] rather than .contentWindow: the getter is a stealth-kit favourite.
  const fw = safe(() => window.frames[window.frames.length - 1], null) || safe(() => frame.contentWindow, null);
  const fts = safe(() => fw.Function.prototype.toString, null) || Function.prototype.toString;
  const isNative = (fn, name) => {
    const s = safe(() => fts.call(fn), "");
    return new RegExp(`^function\\s+(?:get\\s+)?${name}\\s*\\(\\)\\s*\\{\\s*\\[native code\\]\\s*\\}$`).test(s);
  };
  const N = safe(() => Navigator.prototype, null);
  if (N) {
    for (const p of ["userAgent", "platform", "languages", "webdriver", "hardwareConcurrency", "plugins", "vendor", "maxTouchPoints", "deviceMemory", "language"]) {
      const d = safe(() => Object.getOwnPropertyDescriptor(N, p), null);
      if (!d) continue;
      if (!d.get || !isNative(d.get, p)) out.push(p);
    }
  }
  if (safe(() => Object.getOwnPropertyNames(navigator), []).some((p) => p in Navigator.prototype)) out.push("own-props");
  // Methods stealth kits like to wrap (WebGL vendor spoofing, permission
  // and media-query fakes). A Proxy loses the function name in toString.
  const methods = [
    [() => window.matchMedia, "matchMedia"],
    [() => WebGLRenderingContext.prototype.getParameter, "getParameter"],
    [() => Permissions.prototype.query, "query"],
    [() => MediaDevices.prototype.enumerateDevices, "enumerateDevices"],
    [() => HTMLCanvasElement.prototype.toDataURL, "toDataURL"],
    [() => Element.prototype.getBoundingClientRect, "getBoundingClientRect"],
    [() => Date.prototype.getTimezoneOffset, "getTimezoneOffset"],
    [() => Intl.DateTimeFormat.prototype.resolvedOptions, "resolvedOptions"],
  ];
  for (const [get, name] of methods) {
    const fn = safe(get, null);
    if (typeof fn === "function" && !isNative(fn, name)) out.push(name);
  }
  const native = safe(() => isNative(Function.prototype.toString, "toString"), true);

  // Clean-realm reads: call the iframe's pristine native getters on *this*
  // page's objects. JS-level overrides of the page's prototypes can't
  // intercept them, so any difference is a spoof.
  const realm = [];
  let cleanWebdriver = null, getParam = null;
  safe(() => {
    const FN = fw.Navigator.prototype;
    const real = (p) => fw.Object.getOwnPropertyDescriptor(FN, p).get.call(navigator);
    for (const p of ["userAgent", "platform", "vendor", "hardwareConcurrency", "maxTouchPoints"]) {
      const a = safe(() => real(p), undefined), b = safe(() => navigator[p], undefined);
      if (a !== undefined && a !== b) realm.push(p);
    }
    const la = safe(() => real("languages").join(","), null), lb = safe(() => navigator.languages.join(","), null);
    if (la !== null && la !== lb) realm.push("languages");
    cleanWebdriver = safe(() => real("webdriver"), null);
    if (cleanWebdriver !== null && cleanWebdriver !== navigator.webdriver) realm.push("webdriver");
  });
  safe(() => { getParam = fw.WebGLRenderingContext.prototype.getParameter; });
  // While the frame is still there: a removed one's console reaches nobody.
  const cdp = devtools(safe(() => fw.console, null) || console);
  if (frame) safe(() => frame.remove());
  return { list: out, native, realm, cleanWebdriver, getParam, cdp };
}

// Chrome DevTools Protocol (Puppeteer / Playwright / Selenium 4 all enable
// the Runtime domain): the inspector serializes console arguments. Older
// Chromes read `stack` on errors; current ones read `name` one extra time.
// `console` is a clean frame's: a page that wraps its own (error trackers do)
// reads what it's given, too.
function devtools(console) {
  let stack = false, names = 0;
  safe(() => {
    const e = new Error("");
    Object.defineProperty(e, "stack", { configurable: false, enumerable: false, get() { stack = true; return ""; } });
    console.debug(e);
  });
  safe(() => {
    const e = new Error("");
    Object.defineProperty(e, "name", { configurable: true, enumerable: false, get() { names++; return "Error"; } });
    console.debug(e);
  });
  return stack || names > 1;
}

async function permissions() {
  try {
    // On plain http, Firefox and Safari always report this mismatch.
    if (!window.isSecureContext || !navigator.permissions || !window.Notification) return false;
    const st = await navigator.permissions.query({ name: "notifications" });
    return Notification.permission === "denied" && st.state === "prompt";
  } catch {
    return false;
  }
}

// A web proxy that rewrites pages has to get rid of their Content Security
// Policy to run its own script in them (dynamo and friends drop the header and
// disarm the <meta>). So give a frame a policy that forbids eval, and try it.
// The frame carries its own <meta>: no CDN or host page can take it away.
// true: eval ran anyway. null: couldn't tell.
function cspIgnored() {
  return new Promise((resolve) => {
    let frame, timer;
    const done = (v) => {
      clearTimeout(timer);
      safe(() => frame.remove());
      resolve(v);
    };
    try {
      frame = document.createElement("iframe");
      frame.style.display = "none";
      frame.setAttribute("aria-hidden", "true");
      frame.srcdoc = `<meta http-equiv="Content-Security-Policy" content="script-src 'none'">`;
      frame.onload = () => {
        const w = safe(() => frame.contentWindow, null);
        // Only the srcdoc page has the policy: an about:blank would inherit ours, or none.
        if (safe(() => w.document.URL, "") !== "about:srcdoc") return done(null);
        try {
          w.eval("1");
          done(true);
        } catch {
          done(false);
        }
      };
      document.documentElement.appendChild(frame);
      timer = setTimeout(done, 2000, null);
    } catch {
      done(null); // Trusted Types on the host page, say
    }
  });
}

// Returns [pageRealm, cleanRealm] renderer strings. A stealth kit that
// fakes the GPU only fakes the first.
function webgl(cleanGetParam) {
  return safe(() => {
    const c = document.createElement("canvas");
    const gl = c.getContext("webgl") || c.getContext("experimental-webgl");
    if (!gl) return [null, null];
    const ext = gl.getExtension("WEBGL_debug_renderer_info");
    const read = (get) => (ext ? [get.call(gl, ext.UNMASKED_VENDOR_WEBGL), get.call(gl, ext.UNMASKED_RENDERER_WEBGL)]
      : [get.call(gl, gl.VENDOR), get.call(gl, gl.RENDERER)]).map((x) => String(x).slice(0, 120));
    const page = read(gl.getParameter);
    const clean = cleanGetParam ? safe(() => read(cleanGetParam), page) : page;
    safe(() => gl.getExtension("WEBGL_lose_context").loseContext());
    return [page, clean];
  }, [null, null]);
}

// The JS engine names itself in its error messages, whatever the UA says.
function engine(probe) {
  let msg = "";
  try {
    probe[0].x;
  } catch (e) {
    msg = String(e && e.message);
  }
  if (/cannot read prop/i.test(msg)) return "blink";
  if (/is not an object|undefined is not/i.test(msg)) return "webkit";
  if (/has no properties|is undefined|is null/i.test(msg)) return "gecko";
  return "?";
}

// document.all is the one "undetectable" object ([[IsHTMLDDA]]). Only real
// browser engines implement it; jsdom / happy-dom / linkedom cannot.
function htmlDDA() {
  return safe(() => typeof document.all === "undefined" && document.all !== undefined && document.all.length > 0, false);
}

export async function collectSignals(cfg, worker) {
  const csp = cspIgnored();
  const n = navigator, w = window, s = screen;
  const tamp = tampered();
  const [glPage, glClean] = webgl(tamp.getParam);
  const sig = {
    ua: safe(() => n.userAgent, ""),
    pl: safe(() => n.platform, ""),
    ven: safe(() => n.vendor, ""),
    lang: safe(() => Array.from(n.languages || []), []),
    tz: safe(() => Intl.DateTimeFormat().resolvedOptions().timeZone, ""),
    hc: safe(() => n.hardwareConcurrency | 0, 0),
    dm: safe(() => n.deviceMemory || 0, 0),
    mtp: safe(() => n.maxTouchPoints | 0, 0),
    wd: safe(() => (n.webdriver === true ? true : n.webdriver === false ? false : null), null),
    sc: safe(() => w.isSecureContext === true, false),
    uad: safe(() => (n.userAgentData ? {
      b: n.userAgentData.brands.map((b) => `${b.brand}/${b.version}`),
      m: n.userAgentData.mobile, p: n.userAgentData.platform,
    } : null), null),
    scr: safe(() => [s.width, s.height, s.availWidth, s.availHeight, w.outerWidth, w.outerHeight, w.innerWidth, w.innerHeight, w.devicePixelRatio, s.colorDepth], []),
    plg: safe(() => n.plugins.length, -1),
    mime: safe(() => n.mimeTypes.length, -1),
    gl: glClean,
    glp: glPage,
    auto: automation(),
    cdp: tamp.cdp,
    perm: await permissions(),
    csp: await csp,
    tamp: tamp.list,
    nat: tamp.native,
    rlm: tamp.realm,
    rwd: tamp.cleanWebdriver,
    chr: safe(() => typeof w.chrome === "object" && w.chrome !== null, false),
    all: htmlDDA(),
    box: safe(() => measure(cfg.d), null),
    eng: engine([null]),
    fr: safe(() => w.self !== w.top, true),
    // [pointer:fine, hover:hover, any-pointer:none]: headless has no pointing device at all.
    ptr: safe(() => [matchMedia("(pointer:fine)").matches, matchMedia("(hover:hover)").matches, matchMedia("(any-pointer:none)").matches], null),
    rtt: safe(() => (n.connection ? n.connection.rtt : -1), -1),
    foc: safe(() => document.hasFocus(), true),
    // A tab that was never shown may have no window size yet.
    hid: safe(() => document.visibilityState !== "visible", false),
    hl: safe(() => history.length, 0),
    ref: safe(() => !!document.referrer, false),
  };
  if (worker) {
    sig.wua = worker.ua;
    sig.wpl = worker.pl;
    sig.whc = worker.hc;
    sig.wlang = worker.lang;
    sig.wgl = worker.gl;
  }
  return sig;
}

// Count genuine (isTrusted) input while the challenge runs. Not required:
// abhi is invisible. It only lowers the risk score a little.
export function watchInput() {
  let n = 0;
  const on = (e) => { if (e.isTrusted) n++; };
  const types = ["pointermove", "pointerdown", "touchstart", "keydown", "wheel", "scroll", "focus"];
  for (const t of types) safe(() => addEventListener(t, on, { passive: true, capture: true }));
  return {
    get count() { return n; },
    stop() { for (const t of types) safe(() => removeEventListener(t, on, { capture: true })); },
  };
}
