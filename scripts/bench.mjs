// How much faster is an attacker's native solver than a real browser?
// Compares abhi's scrypt PoW with a CAP-style SHA-256 PoW, on this CPU.
//   node scripts/bench.mjs
import crypto from "node:crypto";
import { createScrypt, powInput, sha256 } from "../src/shared/pow.js";
import { createScryptWasm } from "../src/shared/wasm.js";

const rate = (f, ms = 1500) => {
  for (let i = 0; i < 200; i++) f(i);
  let n = 0;
  const t = performance.now();
  while (performance.now() - t < ms) for (let k = 0; k < 64; k++) f(n++);
  return n / ((performance.now() - t) / 1000);
};
const seed = crypto.randomBytes(16);

// abhi: scrypt N=1024 r=1 (128KB per attempt)
const js = createScrypt(1024, 1), wasm = createScryptWasm(1024, 1);
const aJS = rate((i) => js(powInput(seed, 0, i), seed));
const aWasm = rate((i) => wasm(powInput(seed, 0, i), seed));
const aNative = rate((i) => crypto.scryptSync(powInput(seed, 0, i), seed, 32, { N: 1024, r: 1, p: 1 }));

// CAP-style: SHA-256(salt + nonce) with a hex-prefix target.
const enc = new TextEncoder();
const sJS = rate((i) => sha256(enc.encode(`${seed.toString("hex")}${i}`)), 1000);

const f = (x) => (x >= 1e6 ? `${(x / 1e6).toFixed(2)}M` : x >= 1e3 ? `${(x / 1e3).toFixed(1)}k` : x.toFixed(0)).padStart(8);
console.log(`single core, attempts/second`);
console.log(`abhi scrypt   browser-js ${f(aJS)}  browser-wasm ${f(aWasm)}  native ${f(aNative)}   native edge: ${(aNative / aWasm).toFixed(2)}x`);
console.log(`sha-256 PoW   browser-js ${f(sJS)}   (a scalar native Rust loop measured 5.24M/s on the same CPU: ~6x)`);
console.log(`(Node's per-call hashing overhead makes it useless as a native SHA-256 baseline, hence the Rust figure.`);
console.log(` GPUs widen the SHA-256 gap by orders of magnitude; scrypt's 128KB per attempt caps parallel lanes on one.)`);
