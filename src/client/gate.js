// Drives the interstitial: collect signals + solve, verify, then fade into
// the real page. Progress is eased per frame so the ring never jumps.
import { detectFilterExtensions } from "../shared/filters.js";
import { maskSignals } from "../shared/mask.js";
import { collectSignals, watchInput } from "./signals.js";
import { b64u, post, shutdown, solve, unb64u, warmup } from "./solver.js";

(function () {
  const $ = (id) => document.getElementById(id);
  const root = $("abhi"), bar = $("abhi-b"), msg = $("abhi-m"), host = $("abhi-h");
  const dataEl = $("abhi-d");
  if (!root || !dataEl) return;
  let cfg = JSON.parse(dataEl.textContent);
  const C = 2 * Math.PI * 18;
  if (host.textContent !== location.host) host.textContent = location.host;

  // The row is centered, so a shorter message ("verified") would shrink it
  // and make the ring jump sideways. Lock a min-width that only ever grows:
  // text never gets clipped, and the row never shrinks.
  let lockedW = 0;
  const lockWidth = () => {
    root.style.minWidth = "";
    // offsetWidth = layout width, unaffected by the entry animation's scale().
    lockedW = Math.min(Math.max(lockedW, Math.ceil(root.offsetWidth)), innerWidth);
    root.style.minWidth = `${lockedW}px`;
  };
  lockWidth();

  // --- smooth progress -----------------------------------------------------
  // Round one fills to 72%: the rest is the success sweep, or room for a
  // step-up puzzle to keep visibly moving instead of sitting "almost done".
  let shown = 0, target = 0, base = 0, span = 0.72, raf = 0;
  const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const paint = () => { bar.style.strokeDashoffset = String(C * (1 - shown)); };
  const tick = () => {
    const d = target - shown;
    shown = reduce ? target : shown + d * 0.14 + (d > 0 ? 0.0006 : 0);
    if (shown > target) shown = target;
    paint();
    raf = Math.abs(target - shown) > 0.0005 ? requestAnimationFrame(tick) : 0;
  };
  const setProgress = (f) => {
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

  // Only desktop Chromium runs extensions. One count a day per browser, which
  // the browser remembers itself, so the server needs no visitor ID for it.
  const counted = "abhi:f";
  const probe = cfg.x && /Chrome\//.test(navigator.userAgent) && !/Android|Mobile/.test(navigator.userAgent) &&
    !(() => { try { return Date.now() - localStorage.getItem(counted) < 86_400_000; } catch { return false; } })()
    ? detectFilterExtensions() : null;

  async function round(ch) {
    const [nonces, sig, found] = await Promise.all([
      solve(ch, setProgress),
      hi.then((w) => collectSignals(ch, w)),
      probe,
    ]);
    if (found) sig.ext = found;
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
        if (probe) try { localStorage.setItem(counted, Date.now()); } catch {}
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
})();
