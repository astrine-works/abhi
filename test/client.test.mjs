// The browser code, run against just enough of a browser.
import assert from "node:assert/strict";
import test from "node:test";
import { shutdown, solve, warmup } from "../src/client/solver.js";
import { createScrypt, leadingZeroBits, powInput } from "../src/shared/pow.js";

const challenge = (over) => ({ s: Buffer.alloc(16, 1).toString("base64url"), t: "t", b: 8, c: 2, n: 16, r: 1, ...over });

function define(t, values) {
  for (const [name, value] of Object.entries(values)) {
    const before = Object.getOwnPropertyDescriptor(globalThis, name);
    Object.defineProperty(globalThis, name, { value, configurable: true, writable: true });
    t.after(() => (before ? Object.defineProperty(globalThis, name, before) : delete globalThis[name]));
  }
}

// A worker that says hello when told to, and finds nonce 7 for everything.
function fakeWorkers(accepts = () => true) {
  const all = [];
  class Worker {
    constructor(url) {
      if (!accepts(url)) throw new TypeError("This document requires 'TrustedScriptURL' assignment");
      all.push(this);
    }
    postMessage({ i }) {
      queueMicrotask(() => this.onmessage({ data: { t: "done", i, nonce: 7, a: 1 } }));
    }
    terminate() {}
  }
  return { Worker, hello: () => all.forEach((w) => w.onmessage({ data: { t: "hi" } })) };
}

test("workers that take seconds to load are still used", async (t) => {
  const { Worker, hello } = fakeWorkers();
  define(t, { Worker, navigator: { hardwareConcurrency: 2 } });
  t.after(shutdown);
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const ready = warmup("/.abhi", "v");
  t.mock.timers.tick(8000);
  hello();
  assert.deepEqual(await ready, { t: "hi" });
  assert.deepEqual(await solve(challenge(), () => {}), [7, 7]);
});

test("workers start on a page that requires Trusted Types", async (t) => {
  class TrustedScriptURL {
    constructor(url) { this.url = url; }
  }
  const { Worker, hello } = fakeWorkers((url) => url instanceof TrustedScriptURL);
  const trustedTypes = { createPolicy: (name, rules) => ({ createScriptURL: (u) => new TrustedScriptURL(rules.createScriptURL(u)) }) };
  define(t, { Worker, trustedTypes, navigator: { hardwareConcurrency: 2 } });
  t.after(shutdown);
  const ready = warmup("/.abhi", "v");
  hello();
  assert.deepEqual(await ready, { t: "hi" });
});

// Background tabs run timers once a second, or once a minute.
test("solving without workers needs no timers", { timeout: 20_000 }, async (t) => {
  let clock = 0;
  t.mock.method(performance, "now", () => (clock += 7)); // one attempt a slice
  t.mock.timers.enable({ apis: ["setTimeout"] }); // and none of them ever fires
  const ch = challenge();
  const nonces = await solve(ch, () => {});
  const seed = Buffer.from(ch.s, "base64url"), scrypt = createScrypt(ch.n, ch.r);
  nonces.forEach((n, i) => assert.ok(leadingZeroBits(scrypt(powInput(seed, i, n), seed)) >= ch.b));
});

// Refuses what a page requiring Trusted Types refuses.
class Node {
  constructor() {
    this.dataset = {};
    this.style = { setProperty() {} };
    this.value = "";
    this.events = [];
  }
  set innerHTML(_) { throw new TypeError("This document requires 'TrustedHTML' assignment"); }
  set srcdoc(_) { throw new TypeError("This document requires 'TrustedHTML' assignment"); }
  setAttribute(name, value) { if (name.startsWith("data-")) this.dataset[name.slice(5)] = String(value); }
  getAttribute() { return null; }
  hasAttribute() { return false; }
  addEventListener() {}
  append() {}
  appendChild() {}
  attachShadow() { return new Node(); }
  dispatchEvent(event) { this.events.push(event.type); }
  remove() {}
}

test("the widget works under Trusted Types, and forgets its token when Back restores the page", async (t) => {
  const page = new EventTarget();
  let Widget;
  const replies = [{ ok: true, challenge: challenge({ b: 0 }) }, { ok: true, token: "tok" }];
  define(t, {
    __ABHI_VERSION__: "v",
    HTMLElement: Node,
    customElements: { get: () => undefined, define: (_, element) => { Widget = element; } },
    document: { createElement: () => new Node(), createElementNS: () => new Node(), documentElement: new Node() },
    window: {},
    screen: {},
    Navigator: class {},
    navigator: { hardwareConcurrency: 2 },
    Worker: undefined,
    fetch: async () => Response.json(replies.shift()),
    addEventListener: page.addEventListener.bind(page),
    removeEventListener: page.removeEventListener.bind(page),
  });
  t.mock.method(console, "debug", () => {});
  await import("../src/client/widget.js");
  const widget = new Widget();
  t.after(() => widget.reset()); // else the expiry timer keeps us running
  widget.connectedCallback();
  await widget.run();
  assert.equal(widget.token, "tok");
  const restore = (persisted) => page.dispatchEvent(Object.assign(new Event("pageshow"), { persisted }));
  restore(false); // an ordinary load: nothing to forget
  assert.equal(widget.token, "tok");
  restore(true);
  assert.equal(widget.token, "");
  assert.equal(widget.events.at(-1), "abhi:expired");
});
