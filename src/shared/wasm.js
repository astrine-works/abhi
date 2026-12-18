// scrypt ROMix in WebAssembly, assembled at runtime by a ~100 line emitter,
// so there is no toolchain, no binary blob and nothing to keep in sync.
// The module is specialised for one (N, r): Salsa20/8 is fully unrolled
// over 16 locals (WASM has a native i32.rotl), and BlockMix moves data with
// memory.copy and 64-bit XORs. The SHA-256 / PBKDF2 halves stay in JS: they
// are ~1% of the work.
import { scryptFinish, scryptPrep } from "./pow.js";

const uleb = (n) => { const o = []; do { let b = n & 0x7f; n >>>= 7; if (n) b |= 0x80; o.push(b); } while (n); return o; };
const sleb = (n) => { const o = []; for (;;) { const b = n & 0x7f; n >>= 7; if ((n === 0 && !(b & 0x40)) || (n === -1 && b & 0x40)) { o.push(b); return o; } o.push(b | 0x80); } };
const section = (id, body) => [id, ...uleb(body.length), ...body];
const name = (s) => [...uleb(s.length), ...Array.from(s, (c) => c.charCodeAt(0))];
const fnBody = (locals, code) => { const b = [...locals, ...code, 0x0b]; return [...uleb(b.length), ...b]; };

const C = (v) => [0x41, ...sleb(v | 0)];
const LG = (i) => [0x20, i], LS = (i) => [0x21, i], LT = (i) => [0x22, i];
const L32 = (o) => [0x28, 2, ...uleb(o)], S32 = (o) => [0x36, 2, ...uleb(o)];
const L64 = (o) => [0x29, 3, ...uleb(o)], S64 = (o) => [0x37, 3, ...uleb(o)];
const ADD = 0x6a, XOR = 0x73, AND = 0x71, ROTL = 0x77, MUL = 0x6c, LTU = 0x49, XOR64 = 0x85;
const COPY = [0xfc, 0x0a, 0, 0], CALL = (f) => [0x10, f], LOOP = [0x03, 0x40], END = 0x0b, BRIF = (d) => [0x0d, d];

// Salsa20/8 quarter-round steps: x[a] ^= rotl(x[b] + x[c], k)
const ROUND = [
  [4, 0, 12, 7], [8, 4, 0, 9], [12, 8, 4, 13], [0, 12, 8, 18],
  [9, 5, 1, 7], [13, 9, 5, 9], [1, 13, 9, 13], [5, 1, 13, 18],
  [14, 10, 6, 7], [2, 14, 10, 9], [6, 2, 14, 13], [10, 6, 2, 18],
  [3, 15, 11, 7], [7, 3, 15, 9], [11, 7, 3, 13], [15, 11, 7, 18],
  [1, 0, 3, 7], [2, 1, 0, 9], [3, 2, 1, 13], [0, 3, 2, 18],
  [6, 5, 4, 7], [7, 6, 5, 9], [4, 7, 6, 13], [5, 4, 7, 18],
  [11, 10, 9, 7], [8, 11, 10, 9], [9, 8, 11, 13], [10, 9, 8, 18],
  [12, 15, 14, 7], [13, 12, 15, 9], [14, 13, 12, 13], [15, 14, 13, 18],
];

export function buildRomixModule(N, r) {
  const L = 128 * r;          // bytes per scrypt block
  const Y = L, T = 2 * L, V = 2 * L + 64;
  const pages = Math.ceil((V + L * N) / 65536);

  // f0: salsa20/8 in place on the 64 bytes at T
  const salsa = [];
  for (let i = 0; i < 16; i++) salsa.push(...C(0), ...L32(T + 4 * i), ...LS(i));
  for (let d = 0; d < 4; d++) for (const [a, b, c, k] of ROUND) salsa.push(...LG(b), ...LG(c), ADD, ...C(k), ROTL, ...LG(a), XOR, ...LS(a));
  for (let i = 0; i < 16; i++) salsa.push(...C(0), ...C(0), ...L32(T + 4 * i), ...LG(i), ADD, ...S32(T + 4 * i));

  // f1: BlockMix on the block at 0, scratch Y
  const copy = (dst, src, n) => [...C(dst), ...C(src), ...C(n), ...COPY];
  const xorInto = (dst, src, n) => { const o = []; for (let k = 0; k < n; k += 8) o.push(...C(0), ...C(0), ...L64(dst + k), ...C(0), ...L64(src + k), XOR64, ...S64(dst + k)); return o; };
  const bm = [...copy(T, (2 * r - 1) * 64, 64)];
  for (let i = 0; i < 2 * r; i++) bm.push(...xorInto(T, i * 64, 64), ...CALL(0), ...copy(Y + i * 64, T, 64));
  for (let i = 0; i < r; i++) bm.push(...copy(i * 64, Y + 2 * i * 64, 64), ...copy((r + i) * 64, Y + (2 * i + 1) * 64, 64));

  // f2: ROMix. locals: 0 = i, 1 = address of V[j]
  const rx = [...C(0), ...LS(0), ...LOOP,
    ...LG(0), ...C(L), MUL, ...C(V), ADD, ...C(0), ...C(L), ...COPY,
    ...CALL(1),
    ...LG(0), ...C(1), ADD, ...LT(0), ...C(N), LTU, ...BRIF(0), END,
    ...C(0), ...LS(0), ...LOOP,
    ...C(0), ...L32((2 * r - 1) * 64), ...C(N - 1), AND, ...C(L), MUL, ...C(V), ADD, ...LS(1)];
  for (let k = 0; k < L; k += 8) rx.push(...C(0), ...C(0), ...L64(k), ...LG(1), ...L64(k), XOR64, ...S64(k));
  rx.push(...CALL(1), ...LG(0), ...C(1), ADD, ...LT(0), ...C(N), LTU, ...BRIF(0), END);

  return new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...section(1, [1, 0x60, 0, 0]),                       // type: () -> ()
    ...section(3, [3, 0, 0, 0]),                          // 3 functions of that type
    ...section(5, [1, 0x00, ...uleb(pages)]),             // memory
    ...section(7, [2, ...name("romix"), 0x00, 2, ...name("mem"), 0x02, 0]),
    ...section(10, [3, ...fnBody([1, 16, 0x7f], salsa), ...fnBody([0], bm), ...fnBody([1, 2, 0x7f], rx)]),
  ]);
}

// Same contract as createScrypt(): returns (pass, salt) -> 32 byte hash.
// Throws if WebAssembly (or bulk memory) is unavailable; callers fall back.
export function createScryptWasm(N, r) {
  const inst = new WebAssembly.Instance(new WebAssembly.Module(buildRomixModule(N, r)), {});
  const mem = new Uint8Array(inst.exports.mem.buffer);
  const romix = inst.exports.romix;
  const L = 128 * r;
  return function scrypt(pass, salt) {
    const { keyed, B } = scryptPrep(pass, salt, r);
    mem.set(B, 0);
    romix();
    B.set(mem.subarray(0, L));
    return scryptFinish(keyed, B);
  };
}
