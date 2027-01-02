// Worker pool that solves all sub-puzzles of a challenge in parallel.
// Falls back to time-sliced solving on the main thread if workers are
// unavailable (CSP, old browser, privacy hardening).
import { leadingZeroBits, powInput } from "../shared/pow.js";
import { fastScrypt } from "./fast.js";

export function unb64u(s) {
  const b = atob(s.replace(/-/g, "+").replace(/_/g, "/"));
  const o = new Uint8Array(b.length);
  for (let i = 0; i < b.length; i++) o[i] = b.charCodeAt(i);
  return o;
}

export function b64u(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// POST to an abhi endpoint. A CDN in front may not get a POST through: Bunny
// with an http:// origin URL redirects it to the origin's own address, and pull
// zones can refuse it. It then goes as a GET, with the body in a header, to a
// path no cache has seen. A server under attack answers 503 and says when to
// come back: keep the solved puzzle and try again.
export async function post(url, body) {
  const json = JSON.stringify(body);
  let get = false;
  const send = () => (get
    ? fetch(`${url}/${Math.random().toString(36).slice(2)}`, { credentials: "same-origin", cache: "no-store", headers: { "x-abhi-body": json } })
    : fetch(url, { method: "POST", redirect: "manual", credentials: "same-origin", headers: { "content-type": "application/json" }, body: json }));
  let res = await send();
  if (res.type === "opaqueredirect" || ((res.status === 403 || res.status === 405) && !/json/.test(res.headers.get("content-type")))) {
    get = true;
    res = await send();
  }
  for (let i = 0; res.status === 503 && i < 10; i++) {
    const wait = (+res.headers.get("retry-after") || 1) * 1000;
    await new Promise((r) => setTimeout(r, wait + Math.random() * 500));
    res = await send();
  }
  try { return await res.json(); } catch { return {}; }
}

let pool = null;
let hello = null;
let policy;

// A page that requires Trusted Types takes no plain string as a worker's URL.
// Throws where the page doesn't allow our policy's name: then no workers.
function scriptURL(url) {
  if (!globalThis.trustedTypes) return url;
  policy ??= trustedTypes.createPolicy("abhi", { createScriptURL: (u) => u });
  return policy.createScriptURL(url);
}

// Start workers early (before the challenge is even needed) so their
// startup overlaps with signal collection.
export function warmup(prefix, version) {
  if (pool) return hello;
  const size = Math.max(2, Math.min(8, (navigator.hardwareConcurrency | 0) || 4));
  pool = [];
  hello = new Promise((resolve) => {
    let done = false, timer = 0;
    const finish = (v) => { if (!done) { done = true; clearTimeout(timer); resolve(v); } };
    try {
      const url = scriptURL(`${prefix}/w.js?v=${version}`);
      for (let i = 0; i < size; i++) {
        const w = new Worker(url);
        w.onmessage = (e) => { if (e.data && e.data.t === "hi") finish(e.data); };
        w.onerror = () => finish(null);
        pool.push(w);
      }
      // A worker that can't load says so at once. Silence is a slow network.
      timer = setTimeout(finish, 15_000, null);
    } catch {
      pool = [];
      finish(null);
    }
  });
  return hello;
}

export function shutdown() {
  if (pool) for (const w of pool) w.terminate();
  pool = null;
  hello = null;
}

// Resolves to an array of nonces. onProgress(fraction 0..1, sub-puzzles solved).
export async function solve(ch, onProgress) {
  const seed = unb64u(ch.s);
  const E = 2 ** ch.b;
  const found = new Array(ch.c);
  const tries = new Float64Array(ch.c);
  let solved = 0;
  const report = () => {
    let p = solved;
    for (let i = 0; i < ch.c; i++) if (found[i] === undefined) p += 1 - Math.exp(-tries[i] / E);
    onProgress(Math.min(1, p / ch.c), solved);
  };

  const info = await hello;
  if (pool && pool.length && info) {
    return new Promise((resolve, reject) => {
      let next = 0;
      const give = (w) => {
        if (next >= ch.c) return;
        const i = next++;
        w.postMessage({ seed, i, b: ch.b, N: ch.n, r: ch.r });
      };
      for (const w of pool) {
        w.onmessage = (e) => {
          const m = e.data;
          if (m.t === "p") { tries[m.i] = m.a; report(); }
          else if (m.t === "done") {
            if (found[m.i] === undefined) { found[m.i] = m.nonce; solved++; }
            tries[m.i] = m.a;
            report();
            if (solved === ch.c) resolve(found);
            else give(w);
          }
        };
        w.onerror = (e) => reject(e);
        give(w);
      }
    });
  }

  // Main-thread fallback: ~12ms slices so the page stays responsive. Between
  // them a message, not a timer: background tabs run those once a second or less.
  const fn = fastScrypt(ch.n, ch.r);
  const rnd = new Uint32Array(1);
  const { port1, port2 } = new MessageChannel();
  const pause = () => new Promise((r) => { port1.onmessage = r; port2.postMessage(0); });
  for (let i = 0; i < ch.c; i++) {
    crypto.getRandomValues(rnd);
    let nonce = rnd[0], a = 0;
    for (;;) {
      const t = performance.now();
      let hit = false;
      while (performance.now() - t < 12) {
        a++;
        if (leadingZeroBits(fn(powInput(seed, i, nonce), seed)) >= ch.b) { hit = true; break; }
        nonce = (nonce + 1) >>> 0;
      }
      tries[i] = a;
      if (hit) { found[i] = nonce; solved++; report(); break; }
      report();
      await pause();
    }
  }
  port1.close();
  return found;
}
