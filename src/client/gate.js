// Drives the interstitial: collect signals + solve, verify, then fade into
// the real page. Progress is eased per frame so the ring never jumps.
import { maskSignals } from "../shared/mask.js";
import { collectSignals, watchInput } from "./signals.js";
import { b64u, post, shutdown, solve, unb64u, warmup } from "./solver.js";

(function () {
  const $ = (id) => document.getElementById(id);
  const root = $("abhi"), bar = $("abhi-b"), msg = $("abhi-m"), host = $("abhi-h");
  const dataEl = $("abhi-d"), counter = $("abhi-n"), canvas = $("abhi-g"), percent = $("abhi-p");
  if (!root || !dataEl) return;
  let cfg = JSON.parse(dataEl.textContent);
  const C = 2 * Math.PI * 18;
  // `branding.style`: "ring" has `bar`; the dials light arcs instead, by
  // sub-puzzles solved ("segments", with a counter) or by progress ("glyphs",
  // with a percentage).
  const arcs = root.querySelectorAll(".sg path");
  const light = (n) => arcs.forEach((a, i) => a.classList.toggle("on", i < n));
  if (!("fixed" in host.dataset) && host.textContent !== location.host) host.textContent = location.host;

  // The row is centered, so a shorter message ("verified") would shrink it
  // and make the ring jump sideways. Lock a min-width that only ever grows:
  // text never gets clipped, and the row never shrinks.
  let lockedW = 0;
  const lockWidth = () => {
    root.style.minWidth = "";
    // offsetWidth = layout width, unaffected by the entry animation's scale().
    lockedW = Math.min(Math.max(lockedW, Math.ceil(root.offsetWidth)), innerWidth);
    root.style.minWidth = `min(${lockedW}px, 100vw)`; // the phone may be turned
  };
  lockWidth();

  // --- smooth progress -----------------------------------------------------
  // Round one fills to 72%: the rest is the success sweep, or room for a
  // step-up puzzle to keep visibly moving instead of sitting "almost done".
  let shown = 0, target = 0, base = 0, span = 0.72, raf = 0;
  const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const paint = () => {
    if (bar) bar.style.strokeDashoffset = String(C * (1 - shown));
    else if (!counter) light(Math.round(shown * arcs.length));
    if (percent) percent.textContent = `${Math.round(shown * 100)}%`;
  };
  if (canvas) glyphs(canvas, reduce);
  const tick = () => {
    const d = target - shown;
    shown = reduce ? target : shown + d * 0.14 + (d > 0 ? 0.0006 : 0);
    if (shown > target) shown = target;
    paint();
    raf = Math.abs(target - shown) > 0.0005 ? requestAnimationFrame(tick) : 0;
  };
  const setProgress = (f, solved) => {
    if (counter) {
      light(solved);
      counter.textContent = `${solved}/${arcs.length}`;
    }
    target = Math.max(target, base + span * Math.min(f, 1));
    if (!raf) raf = requestAnimationFrame(tick);
  };
  const say = (text, html) => {
    msg.classList.add("f");
    setTimeout(() => {
      if (html) msg.innerHTML = html; else msg.textContent = text;
      lockWidth();
      msg.classList.remove("f");
    }, 160);
  };

  // A reload loop means cookies are blocked. Browsers that block all storage
  // can't count one, but they do say so.
  const loops = (() => {
    try {
      const k = "abhi:l", now = Date.now();
      const v = JSON.parse(sessionStorage.getItem(k) || "[]").filter((t) => now - t < 60_000);
      v.push(now);
      sessionStorage.setItem(k, JSON.stringify(v));
      return v.length;
    } catch { return 0; }
  })();
  if (loops > 4 || navigator.cookieEnabled === false) {
    root.dataset.s = "err";
    say("", "cookies seem to be blocked. enable them for this site to continue.");
    return;
  }

  const input = watchInput();
  const hi = warmup(cfg.p, cfg.v);
  const t0 = performance.now();

  async function round(ch) {
    const [nonces, sig] = await Promise.all([
      solve(ch, setProgress),
      hi.then((w) => collectSignals(ch, w)),
    ]);
    sig.ev = input.count;
    sig.ms = Math.round(performance.now() - t0);
    const g = b64u(maskSignals(new TextEncoder().encode(JSON.stringify(sig)), unb64u(ch.s)));
    return post(`${cfg.p}/verify`, { t: ch.t, n: nonces, g, m: sig.ms });
  }

  function fail(text, retry) {
    shutdown();
    root.dataset.s = "err";
    say("", `${text}${retry ? ' <button type="button" id="abhi-r">try again</button>' : ""}`);
    if (retry) setTimeout(() => {
      const b = $("abhi-r");
      if (b) b.onclick = () => {
        try { sessionStorage.removeItem("abhi:l"); } catch {} // asked for, so not a cookie loop
        location.reload();
      };
    }, 200);
  }

  (async () => {
    let ch = cfg;
    for (let attempt = 0; attempt < 3; attempt++) {
      const data = await round(ch);
      if (data.ok) {
        // For a CDN that strips Set-Cookie. Where the HttpOnly one arrived, the
        // browser ignores this.
        document.cookie = data.cookie;
        shutdown();
        input.stop();
        target = 1;
        if (!raf) raf = requestAnimationFrame(tick);
        setTimeout(() => {
          root.dataset.s = "ok";
          say("verified");
          setTimeout(() => {
            document.body.classList.add("out");
            // Not replace(location.href): with a #hash in the URL that only scrolls.
            setTimeout(() => location.reload(), reduce ? 0 : 380);
          }, reduce ? 0 : 520);
        }, reduce ? 0 : 260);
        return;
      }
      if (data.to) {
        shutdown();
        location.replace(data.to);
        return;
      }
      if (data.retry) {
        // Step-up: a harder puzzle. Keep the ring moving forward, never back.
        ch = { ...data.retry, p: cfg.p, v: cfg.v };
        base = Math.max(shown, target);
        span = 0.97 - base;
        if (data.r !== "expired") say("one more moment");
        continue;
      }
      // The network changed under us (Wi-Fi to mobile, say). A fresh page fixes it.
      if (data.r === "binding") return location.reload();
      if (data.r === "rate-limited") return fail("too many attempts. wait a minute.", true);
      return fail("couldn't verify your browser.", true);
    }
    fail("couldn't verify your browser.", true);
  })().catch(() => fail("something went wrong.", true));

  // The backdrop of the "glyphs" style: a screen of characters, a few of which
  // change at a time. Cheap, as it shares the machine with the puzzle.
  function glyphs(el, still) {
    const g = el.getContext("2d");
    if (!g) return;
    const SET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789#$%&*+-=/<>[]{}()_:;!?@.,";
    const W = 18, H = 22;
    let cols = 0, rows = 0;
    const cell = (x, y) => {
      g.clearRect(x * W, y * H, W, H);
      g.globalAlpha = 0.07 + Math.random() ** 3 * 0.35;
      g.fillText(SET[(Math.random() * SET.length) | 0], x * W + W / 2, y * H + H / 2);
    };
    const draw = () => {
      const d = Math.min(devicePixelRatio || 1, 2);
      el.width = innerWidth * d;
      el.height = innerHeight * d;
      g.setTransform(d, 0, 0, d, 0, 0);
      g.font = "13px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace";
      g.textAlign = "center";
      g.textBaseline = "middle";
      g.fillStyle = getComputedStyle(el).color;
      cols = Math.ceil(innerWidth / W);
      rows = Math.ceil(innerHeight / H);
      for (let y = 0; y < rows; y++) for (let x = 0; x < cols; x++) cell(x, y);
    };
    draw();
    addEventListener("resize", draw);
    matchMedia("(prefers-color-scheme: dark)").addEventListener?.("change", draw);
    if (!still) setInterval(() => {
      for (let i = (cols * rows) >> 6; i >= 0; i--) cell((Math.random() * cols) | 0, (Math.random() * rows) | 0);
    }, 90);
  }
})();
