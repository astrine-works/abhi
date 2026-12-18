// abhi solver worker. Receives one sub-puzzle at a time, grinds nonces and
// reports progress. Also reports its own navigator, which (unlike the page's)
// isn't touched by in-page UA spoofing scripts.
import { leadingZeroBits, powInput } from "../shared/pow.js";
import { fastScrypt } from "./fast.js";

let fn = null;
let fnKey = "";

// The worker's own view of the GPU. Automation init-scripts don't run in
// workers, so a GPU faked in the page shows up as a mismatch here.
let gl = null;
try {
  const g = new OffscreenCanvas(1, 1).getContext("webgl");
  if (g) {
    const e = g.getExtension("WEBGL_debug_renderer_info");
    gl = (e ? [g.getParameter(e.UNMASKED_VENDOR_WEBGL), g.getParameter(e.UNMASKED_RENDERER_WEBGL)]
      : [g.getParameter(g.VENDOR), g.getParameter(g.RENDERER)]).map((x) => String(x).slice(0, 120));
  }
} catch {}

self.postMessage({
  t: "hi",
  gl,
  ua: navigator.userAgent,
  pl: navigator.platform,
  hc: navigator.hardwareConcurrency | 0,
  lang: Array.from(navigator.languages || []).join(","),
});

self.onmessage = (e) => {
  const { seed, i, b, N, r } = e.data;
  const k = `${N}:${r}`;
  if (k !== fnKey) {
    fn = fastScrypt(N, r);
    fnKey = k;
  }
  const rnd = new Uint32Array(1);
  crypto.getRandomValues(rnd);
  let nonce = rnd[0];
  let a = 0;
  for (;;) {
    a++;
    if (leadingZeroBits(fn(powInput(seed, i, nonce), seed)) >= b) {
      self.postMessage({ t: "done", i, nonce, a });
      return;
    }
    nonce = (nonce + 1) >>> 0;
    if ((a & 7) === 0) self.postMessage({ t: "p", i, a });
  }
};
