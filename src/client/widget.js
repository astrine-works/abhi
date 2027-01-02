// <abhi-widget> - drop-in proof-of-work captcha for forms.
//
//   <script src="/.abhi/widget.js" defer></script>
//   <form method="post">
//     <abhi-widget></abhi-widget>   <!-- adds <input type=hidden name="abhi-token"> -->
//   </form>
//
// Server side: `await guard.validate(form.get("abhi-token"), request, { ip })` -> { ok }.
// Without the request, a token solved by anyone, anywhere, is accepted.
// Attributes: prefix (default "/.abhi"), name (input name), auto (solve on load).
// Events: "abhi:solve" (detail.token), "abhi:expired", "abhi:error".
import { maskSignals } from "../shared/mask.js";
import { collectSignals, watchInput } from "./signals.js";
import { b64u, post, shutdown, solve, unb64u, warmup } from "./solver.js";

const CSS = `
:host{display:inline-block;font:14px/1.4 ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color-scheme:light dark;--bg:#fff;--fg:#18181b;--mut:#71717a;--bd:#e4e4e7;--trk:#e7e5e4;--err:#dc2626}
@media (prefers-color-scheme:dark){:host{--bg:#111113;--fg:#f4f4f5;--mut:#8a8a93;--bd:#27272a;--trk:#27272a;--err:#f87171}}
button{all:unset;--acc:var(--abhi-color,var(--abhi-brand,var(--fg)));--on:var(--abhi-on,var(--bg));box-sizing:border-box;display:flex;align-items:center;gap:10px;min-width:220px;padding:10px 14px 10px 11px;border:1px solid var(--bd);border-radius:12px;background:var(--bg);color:var(--fg);cursor:pointer;transition:border-color .2s,box-shadow .2s}
button:hover{border-color:var(--mut)}
button:focus-visible{box-shadow:0 0 0 3px color-mix(in srgb,var(--fg) 18%,transparent)}
button[disabled]{cursor:default}
svg{width:22px;height:22px;flex:none;overflow:visible}
circle,path{fill:none;stroke-width:3;stroke-linecap:round;stroke-linejoin:round}
.t{stroke:var(--trk);transition:fill .3s,stroke .3s}
.b{stroke:var(--acc);stroke-dasharray:113.1;stroke-dashoffset:113.1;transform:rotate(-90deg);transform-origin:24px 24px;transition:opacity .3s}
.k{stroke:var(--on);stroke-dasharray:24;stroke-dashoffset:24;transition:stroke-dashoffset .4s cubic-bezier(.65,0,.35,1) .12s}
.x{stroke:var(--err);stroke-dasharray:34;stroke-dashoffset:34;transition:stroke-dashoffset .4s cubic-bezier(.65,0,.35,1)}
[data-s=ok] .b{opacity:0}[data-s=ok] .t{fill:var(--acc);stroke:var(--acc)}
[data-s=ok] .k{stroke-dashoffset:0}
[data-s=err] .b{stroke:var(--err)}[data-s=err] .x{stroke-dashoffset:0}
.l{flex:1}.s{font-size:11px;color:var(--mut);letter-spacing:.03em}
`;

// Built node by node: a page that requires Trusted Types refuses `innerHTML`.
function el(tag, attrs, ...kids) {
  const node = /^(?:svg|circle|path)$/.test(tag) ? document.createElementNS("http://www.w3.org/2000/svg", tag) : document.createElement(tag);
  for (const name in attrs) node.setAttribute(name, attrs[name]);
  node.append(...kids);
  return node;
}

class AbhiWidget extends HTMLElement {
  connectedCallback() {
    // Back can bring the page out of the browser's cache still saying
    // "verified", with a token that has been used.
    addEventListener("pageshow", (this._onShow ??= (e) => {
      if (e.persisted && this._btn.dataset.s === "ok") this._expire();
    }));
    if (this._r) return;
    const root = (this._r = this.attachShadow({ mode: "closed" }));
    const ring = (cls) => el("circle", { class: cls, cx: 24, cy: 24, r: 18 });
    this._bar = ring("b");
    this._label = el("span", { class: "l" }, "i'm not a robot");
    this._btn = el("button", { type: "button", part: "button", "data-s": "idle", "aria-live": "polite" },
      el("svg", { viewBox: "0 0 48 48", "aria-hidden": "true" }, ring("t"), this._bar,
        el("path", { class: "k", d: "M16.8 24.6l4.7 4.7 9.7-10.4" }), el("path", { class: "x", d: "M18 18l12 12M30 18L18 30" })),
      this._label, el("span", { class: "s" }, "abhi"));
    root.append(el("style", null, CSS), this._btn);
    this._input = document.createElement("input");
    this._input.type = "hidden";
    this._input.name = this.getAttribute("name") || "abhi-token";
    this.appendChild(this._input);
    this._btn.addEventListener("click", () => this.run());
    if (this.hasAttribute("auto")) this.run();
  }

  disconnectedCallback() {
    removeEventListener("pageshow", this._onShow);
  }

  get token() { return this._input ? this._input.value : ""; }

  // The token is no more good.
  _expire() {
    this.reset();
    this.dispatchEvent(new CustomEvent("abhi:expired", { bubbles: true }));
    if (this.hasAttribute("auto")) this.run();
  }

  async run() {
    if (this._busy || this._btn.dataset.s === "ok") return;
    this._busy = true;
    const prefix = (this.getAttribute("prefix") || "/.abhi").replace(/\/+$/, "");
    const C = 2 * Math.PI * 18;
    const set = (f) => { this._bar.style.strokeDashoffset = String(C * (1 - f)); };
    this._btn.dataset.s = "work";
    this._btn.disabled = true;
    this._label.textContent = "verifying…";
    const input = watchInput();
    try {
      const v = __ABHI_VERSION__;
      const hi = warmup(prefix, v);
      let data = await post(`${prefix}/challenge`, {});
      if (!data.ok) throw new Error(data.r || "blocked");
      if (data.theme) {
        this._btn.style.setProperty("--abhi-brand", data.theme.color);
        this._btn.style.setProperty("--abhi-on", data.theme.on);
      }
      let ch = data.challenge, base = 0, span = 0.72, last = 0;
      for (let i = 0; i < 3; i++) {
        const [n, sig] = await Promise.all([
          solve(ch, (f) => { last = base + span * f; set(last); }),
          hi.then((w) => collectSignals(ch, w)),
        ]);
        sig.ev = input.count;
        const g = b64u(maskSignals(new TextEncoder().encode(JSON.stringify(sig)), unb64u(ch.s)));
        data = await post(`${prefix}/verify`, { t: ch.t, n, g });
        if (data.ok) break;
        if (!data.retry) throw new Error(data.r || "failed");
        ch = data.retry;
        base = last;
        span = 0.97 - last;
      }
      if (!data.ok) throw new Error("failed");
      set(1);
      this._input.value = data.token;
      this._btn.dataset.s = "ok";
      this._label.textContent = "verified";
      // The server drops the token after 5 minutes: don't keep showing "verified".
      this._expiry = setTimeout(() => this._expire(), 270_000);
      this.dispatchEvent(new CustomEvent("abhi:solve", { bubbles: true, detail: { token: data.token } }));
    } catch (err) {
      this._btn.dataset.s = "err";
      this._btn.disabled = false;
      this._label.textContent = "failed, try again";
      this.dispatchEvent(new CustomEvent("abhi:error", { bubbles: true, detail: { error: String(err && err.message) } }));
    } finally {
      input.stop();
      shutdown();
      this._busy = false;
    }
  }

  reset() {
    clearTimeout(this._expiry);
    this._input.value = "";
    this._btn.disabled = false;
    this._btn.dataset.s = "idle";
    this._label.textContent = "i'm not a robot";
    this._bar.style.strokeDashoffset = "";
  }
}

if (!customElements.get("abhi-widget")) customElements.define("abhi-widget", AbhiWidget);
