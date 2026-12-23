// The panel's browser script, inlined into the page with `toString()`, so it
// must not use anything from outside its own body. It polls the same page the
// server renders and morphs it in place: what stays keeps its node (and its
// scroll position, focus and hover), what's new animates in, what changed
// counts, grows or slides to its new value.
export function panelLive() {
  const doc = document, root = doc.documentElement, body = doc.body;
  const calm = matchMedia("(prefers-reduced-motion: reduce)");
  const EASE = "cubic-bezier(.16,1,.3,1)";
  const refresh = +body.dataset.refresh;
  let skew = +body.dataset.now - Date.now();
  let timer = 0, turn = 0, typing = 0;
  root.classList.add("js");

  const $ = (sel, from = doc) => from.querySelector(sel);
  const $$ = (sel, from = doc) => [...from.querySelectorAll(sel)];
  const params = () => new URLSearchParams(location.search);
  const live = () => refresh > 0 && params().get("live") !== "0";

  // --- tweening ------------------------------------------------------------
  const running = new WeakMap(); // node -> { property: frame }
  function tween(node, prop, from, to, apply, ms = 700) {
    let frames = running.get(node);
    if (!frames) running.set(node, (frames = {}));
    cancelAnimationFrame(frames[prop]);
    if (calm.matches || from === to || doc.hidden) return apply(to);
    const t0 = performance.now();
    const step = (t) => {
      const p = Math.min(1, Math.max(0, (t - t0) / ms));
      apply(from + (to - from) * (1 - (1 - p) ** 4));
      if (p < 1) frames[prop] = requestAnimationFrame(step);
    };
    apply(from);
    frames[prop] = requestAnimationFrame(step);
  }
  const count = (el, from, to) => tween(el, "n", from, to, (v) => { el.textContent = Math.round(v).toLocaleString("en-US"); });
  const TWEENED = ["y", "height", "width", "stroke-dasharray"];
  function setShape(el, name, from, to) {
    const rest = name === "stroke-dasharray" ? " 100" : String(to).endsWith("%") ? "%" : "";
    tween(el, name, parseFloat(from) || 0, parseFloat(to) || 0, (v) => el.setAttribute(name, v + rest), 800);
  }

  // Numbers, bars and rings grow from nothing when they first appear.
  function grow(scope) {
    for (const el of $$("[data-n]", scope)) count(el, 0, +el.dataset.n);
    for (const el of $$(".bar .used", scope)) setShape(el, "width", "0%", el.getAttribute("width"));
    for (const el of $$(".ring .used", scope)) setShape(el, "stroke-dasharray", "0", el.getAttribute("stroke-dasharray"));
    $$(".chart rect[data-y]", scope).forEach((el, i) => {
      const y = el.getAttribute("y"), h = el.getAttribute("height");
      setTimeout(() => { setShape(el, "y", 100, y); setShape(el, "height", 0, h); }, calm.matches ? 0 : (i % 120) * 4);
      el.setAttribute("y", 100);
      el.setAttribute("height", 0);
    });
  }

  // --- morphing -------------------------------------------------------------
  function morph(a, b) {
    if (a.nodeType !== b.nodeType || a.nodeName !== b.nodeName || a.dataset?.k !== b.dataset?.k) {
      const fresh = doc.importNode(b, true);
      a.replaceWith(fresh);
      if (fresh.nodeType === 1) grow(fresh);
      return;
    }
    if (a.nodeType !== 1) {
      if (a.nodeValue !== b.nodeValue) a.nodeValue = b.nodeValue;
      return;
    }
    for (const { name } of [...a.attributes]) {
      if (name !== "style" && name !== "hidden" && !b.hasAttribute(name)) a.removeAttribute(name);
    }
    for (const { name, value } of [...b.attributes]) {
      const old = a.getAttribute(name);
      // The search box belongs to whoever is typing in it.
      if (old === value || (a.nodeName === "INPUT" && name === "value")) continue;
      if (old !== null && a.ownerSVGElement && TWEENED.includes(name)) setShape(a, name, old, value);
      else a.setAttribute(name, value);
      if (name === "data-n" && old !== null) {
        count(a, +old, +value);
        if (+value > +old) flash(a, "bump");
      }
    }
    // A counting number's text is the tween's to write.
    if (!a.hasAttribute("data-n")) children(a, b);
  }

  function children(a, b) {
    const keyed = new Map();
    for (const c of a.children) if (c.dataset.k) keyed.set(c.dataset.k, c);
    let at = a.firstChild;
    const had = a.childNodes.length > 0;
    for (const next of [...b.childNodes]) {
      const key = next.dataset?.k;
      let match = key ? keyed.get(key) : at && !at.dataset?.k && at.nodeName === next.nodeName ? at : null;
      if (match) {
        keyed.delete(key);
        if (match === at) at = at.nextSibling;
        else a.insertBefore(match, at);
        morph(match, next);
      } else {
        match = doc.importNode(next, true);
        a.insertBefore(match, at);
        if (match.nodeType === 1) {
          if (had && key) match.classList.add("new");
          grow(match);
        }
      }
    }
    while (at) {
      const gone = at;
      at = at.nextSibling;
      gone.remove();
    }
  }

  // Rows that changed place slide there (FLIP).
  function slide(change) {
    const before = new Map($$("li[data-k]").map((el) => [el.dataset.k, el.getBoundingClientRect().top]));
    change();
    if (calm.matches) return;
    for (const el of $$("li[data-k]")) {
      const old = before.get(el.dataset.k);
      const by = old === undefined ? 0 : old - el.getBoundingClientRect().top;
      if (Math.abs(by) > 1 && el.animate) el.animate([{ transform: `translateY(${by}px)` }, { transform: "none" }], { duration: 500, easing: EASE });
    }
  }

  function flash(el, name) {
    el.classList.remove(name);
    void el.getBoundingClientRect(); // restart the animation
    el.classList.add(name);
    el.addEventListener("animationend", () => el.classList.remove(name), { once: true });
  }

  // --- the gliding highlight behind the current tab ---------------------------
  function glide() {
    for (const box of $$("[data-glide]")) {
      const on = $("[aria-current]", box), pill = $(".glide", box);
      if (!on || !pill) continue;
      pill.style.width = `${on.offsetWidth}px`;
      pill.style.height = `${on.offsetHeight}px`;
      pill.style.transform = `translate(${on.offsetLeft}px,${on.offsetTop}px)`;
      // Placed without animating the first time, or it flies in from the corner.
      if (!pill.classList.contains("on")) requestAnimationFrame(() => pill.classList.add("on"));
    }
  }

  // --- search: filters what's on the page as you type -------------------------
  function filter() {
    const input = $(".search input");
    if (!input) return;
    const needle = input.value.trim().toLowerCase();
    let shown = 0, total = 0;
    for (const row of $$("[data-s]")) {
      const hit = row.dataset.s.includes(needle);
      if (row.hidden === hit) {
        row.hidden = !hit;
        if (hit && !calm.matches) row.animate?.([{ opacity: 0, transform: "translateY(6px)", filter: "blur(6px)" }, { opacity: 1, transform: "none", filter: "none" }], { duration: 300, easing: EASE });
      }
      if (row.nodeName === "LI") { total++; shown += hit; }
    }
    const tally = $("[data-tally]");
    if (tally) tally.textContent = `${shown} of the last ${total}`;
    const none = $(".none");
    if (none) none.hidden = shown > 0 || total === 0;
  }

  // --- ages tick every second ------------------------------------------------
  function ages() {
    const now = Date.now() + skew;
    for (const el of $$("[data-at]")) {
      const s = Math.max(0, Math.round((now - el.dataset.at) / 1000));
      el.textContent = s < 60 ? `${s}s` : s < 3600 ? `${Math.floor(s / 60)}m ${s % 60}s`
        : s < 86400 ? `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m` : `${Math.floor(s / 86400)}d`;
    }
  }

  // --- fetching ----------------------------------------------------------------
  function schedule(ms = refresh * 1000) {
    clearTimeout(timer);
    if (live() && !doc.hidden) timer = setTimeout(update, ms);
  }

  async function update({ switching = false } = {}) {
    const mine = ++turn;
    clearTimeout(timer);
    body.classList.add("loading");
    let wait = refresh * 1000;
    try {
      // Without the search: rows are filtered here, so all of them are wanted.
      const url = new URL(location.href);
      url.searchParams.delete("q");
      const res = await fetch(url, { cache: "no-store" });
      if (res.status === 401) return location.reload();
      if (res.status === 429) wait = 30_000;
      if (!res.ok) throw new Error(res.status);
      const next = new DOMParser().parseFromString(await res.text(), "text/html");
      if (mine !== turn) return;
      skew = +next.body.dataset.now - Date.now();
      const apply = () => {
        slide(() => {
          for (const sel of ["aside", "main"]) morph($(sel), $(sel, next));
        });
        doc.title = next.title;
        const input = $(".search input");
        if (input && switching) input.value = params().get("q") || "";
        filter();
        ages();
        glide();
      };
      if (switching && doc.startViewTransition && !calm.matches) await doc.startViewTransition(apply).updateCallbackDone;
      else apply();
      body.classList.remove("offline");
      flash(body, "beat");
    } catch {
      if (mine === turn) body.classList.add("offline");
    } finally {
      if (mine === turn) {
        body.classList.remove("loading");
        schedule(wait);
      }
    }
  }

  function go(href, push = true) {
    if (push) history.pushState(null, "", href);
    // The highlight moves at once; the content follows when it arrives.
    const view = params().get("view") || "overview";
    for (const a of $$("nav a")) a.toggleAttribute("aria-current", a.dataset.view === view);
    for (const a of $$(".seg a")) a.toggleAttribute("aria-current", (a.dataset.live === "1") === live());
    glide();
    update({ switching: true });
  }

  doc.addEventListener("click", (e) => {
    const a = e.target.closest?.('a[href^="?"]');
    if (!a || e.button || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    e.preventDefault();
    if (a.matches(".spin")) flash(a, "spinning");
    go(a.getAttribute("href"));
  });
  doc.addEventListener("submit", (e) => e.preventDefault());
  doc.addEventListener("input", (e) => {
    if (!e.target.matches(".search input")) return;
    filter();
    clearTimeout(typing);
    typing = setTimeout(() => {
      const url = new URL(location.href);
      if (e.target.value) url.searchParams.set("q", e.target.value);
      else url.searchParams.delete("q");
      history.replaceState(null, "", url);
    }, 200);
  });
  doc.addEventListener("keydown", (e) => {
    const input = $(".search input");
    if (!input) return;
    if (e.key === "/" && doc.activeElement !== input) { e.preventDefault(); input.focus(); }
    else if (e.key === "Escape" && doc.activeElement === input) { input.value = ""; input.dispatchEvent(new Event("input", { bubbles: true })); input.blur(); }
  });
  // A light that follows the pointer across a card, and a readout for the chart.
  doc.addEventListener("pointermove", (e) => {
    const card = e.target.closest?.(".card");
    if (card) {
      const box = card.getBoundingClientRect();
      card.style.setProperty("--x", `${e.clientX - box.left}px`);
      card.style.setProperty("--y", `${e.clientY - box.top}px`);
    }
    const slot = e.target.closest?.(".chart g"), out = $("[data-readout]");
    if (out) out.textContent = slot ? slot.dataset.tip : "";
  }, { passive: true });
  addEventListener("popstate", () => go(location.search || "?", false));
  addEventListener("resize", glide);
  doc.addEventListener("visibilitychange", () => (doc.hidden ? clearTimeout(timer) : live() && update()));

  grow(doc);
  glide();
  ages();
  doc.fonts?.ready.then(glide);
  setInterval(ages, 1000);
  // Rows the server left out for ?q= have to come back before it can be edited.
  if (params().get("q")) update(); else { filter(); schedule(); }
}
