// Pick the fastest working scrypt: WASM (on par with native OpenSSL), else JS.
// The WASM path is checked against the JS one on a fixed input first, so a
// broken or hostile WebAssembly engine can only make us slower, never wrong.
import { createScrypt, powInput } from "../shared/pow.js";
import { createScryptWasm } from "../shared/wasm.js";

export function fastScrypt(N, r) {
  const js = createScrypt(N, r);
  try {
    const wasm = createScryptWasm(N, r);
    const seed = new Uint8Array(16).fill(7);
    const p = powInput(seed, 3, 0x9e3779b9);
    const a = wasm(p, seed), b = js(p, seed);
    for (let i = 0; i < 32; i++) if (a[i] !== b[i]) return js;
    return wasm;
  } catch {
    return js;
  }
}
