// abhi proof-of-work core.
//
// The puzzle: find a 32-bit nonce such that
//   scrypt(P = seed || index || nonce_le32, S = seed, N, r, p = 1, dkLen = 32)
// starts with `bits` zero bits.
//
// scrypt is memory-hard (N * r * 128 bytes of RAM per attempt), which flattens
// the advantage GPUs / ASICs / native solver farms have over a real browser.
// This file has zero dependencies and is shared verbatim by the browser worker
// and the server (as a fallback when node:crypto's native scrypt is missing).
//
// It is written to be "concat friendly": no imports, only `export function`
// declarations, so the build can inline it into the worker bundle.

const K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);
const IV = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);
const SHA_W = new Uint32Array(64);

function shaCompress(H, buf, off) {
  const w = SHA_W;
  for (let i = 0; i < 16; i++) {
    const j = off + i * 4;
    w[i] = (buf[j] << 24) | (buf[j + 1] << 16) | (buf[j + 2] << 8) | buf[j + 3];
  }
  for (let i = 16; i < 64; i++) {
    const a = w[i - 15], b = w[i - 2];
    const s0 = ((a >>> 7) | (a << 25)) ^ ((a >>> 18) | (a << 14)) ^ (a >>> 3);
    const s1 = ((b >>> 17) | (b << 15)) ^ ((b >>> 19) | (b << 13)) ^ (b >>> 10);
    w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
  }
  let a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
  for (let i = 0; i < 64; i++) {
    const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
    const ch = (e & f) ^ (~e & g);
    const t1 = (h + S1 + ch + K[i] + w[i]) | 0;
    const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
    const maj = (a & b) ^ (a & c) ^ (b & c);
    const t2 = (S0 + maj) | 0;
    h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
  }
  H[0] = (H[0] + a) | 0; H[1] = (H[1] + b) | 0; H[2] = (H[2] + c) | 0; H[3] = (H[3] + d) | 0;
  H[4] = (H[4] + e) | 0; H[5] = (H[5] + f) | 0; H[6] = (H[6] + g) | 0; H[7] = (H[7] + h) | 0;
}

// Finish a SHA-256 whose state `st` has already absorbed `prefix` bytes
// (a multiple of 64), by absorbing `data` and padding. Returns 32 bytes.
function shaFinish(st, prefix, data, out, outOff) {
  const H = new Uint32Array(st);
  const len = data.length;
  const nb = (len + 9 + 63) >> 6;
  const buf = new Uint8Array(nb * 64);
  buf.set(data);
  buf[len] = 0x80;
  const bits = (prefix + len) * 8;
  const e = buf.length;
  buf[e - 4] = bits >>> 24; buf[e - 3] = bits >>> 16; buf[e - 2] = bits >>> 8; buf[e - 1] = bits;
  buf[e - 5] = Math.floor(bits / 0x100000000);
  for (let o = 0; o < buf.length; o += 64) shaCompress(H, buf, o);
  for (let i = 0; i < 8; i++) {
    const v = H[i];
    out[outOff + i * 4] = v >>> 24; out[outOff + i * 4 + 1] = v >>> 16;
    out[outOff + i * 4 + 2] = v >>> 8; out[outOff + i * 4 + 3] = v;
  }
  return out;
}

export function sha256(data) {
  return shaFinish(IV, 0, data, new Uint8Array(32), 0);
}

// HMAC-SHA256 keyed states (key must be <= 64 bytes, which ours always are).
function hmacKey(key) {
  const k = new Uint8Array(64);
  if (key.length > 64) k.set(sha256(key)); else k.set(key);
  const ip = new Uint8Array(64), op = new Uint8Array(64);
  for (let i = 0; i < 64; i++) { ip[i] = k[i] ^ 0x36; op[i] = k[i] ^ 0x5c; }
  const si = new Uint32Array(IV), so = new Uint32Array(IV);
  shaCompress(si, ip, 0);
  shaCompress(so, op, 0);
  return { si, so };
}

function hmac(keyed, data, out, outOff) {
  const inner = shaFinish(keyed.si, 64, data, new Uint8Array(32), 0);
  return shaFinish(keyed.so, 64, inner, out, outOff);
}

// PBKDF2-HMAC-SHA256 with c = 1 (all scrypt needs).
function pbkdf2once(keyed, salt, dkLen) {
  const out = new Uint8Array(Math.ceil(dkLen / 32) * 32);
  const msg = new Uint8Array(salt.length + 4);
  msg.set(salt);
  for (let i = 1, o = 0; o < dkLen; i++, o += 32) {
    const s = salt.length;
    msg[s] = i >>> 24; msg[s + 1] = i >>> 16; msg[s + 2] = i >>> 8; msg[s + 3] = i;
    hmac(keyed, msg, out, o);
  }
  return out.length === dkLen ? out : out.subarray(0, dkLen);
}

// Salsa20/8 core, in place on B[bo .. bo+16).
function salsa8(B, bo) {
  let x0 = B[bo], x1 = B[bo + 1], x2 = B[bo + 2], x3 = B[bo + 3],
    x4 = B[bo + 4], x5 = B[bo + 5], x6 = B[bo + 6], x7 = B[bo + 7],
    x8 = B[bo + 8], x9 = B[bo + 9], x10 = B[bo + 10], x11 = B[bo + 11],
    x12 = B[bo + 12], x13 = B[bo + 13], x14 = B[bo + 14], x15 = B[bo + 15], u;
  for (let i = 0; i < 8; i += 2) {
    u = (x0 + x12) | 0; x4 ^= (u << 7) | (u >>> 25);
    u = (x4 + x0) | 0; x8 ^= (u << 9) | (u >>> 23);
    u = (x8 + x4) | 0; x12 ^= (u << 13) | (u >>> 19);
    u = (x12 + x8) | 0; x0 ^= (u << 18) | (u >>> 14);
    u = (x5 + x1) | 0; x9 ^= (u << 7) | (u >>> 25);
    u = (x9 + x5) | 0; x13 ^= (u << 9) | (u >>> 23);
    u = (x13 + x9) | 0; x1 ^= (u << 13) | (u >>> 19);
    u = (x1 + x13) | 0; x5 ^= (u << 18) | (u >>> 14);
    u = (x10 + x6) | 0; x14 ^= (u << 7) | (u >>> 25);
    u = (x14 + x10) | 0; x2 ^= (u << 9) | (u >>> 23);
    u = (x2 + x14) | 0; x6 ^= (u << 13) | (u >>> 19);
    u = (x6 + x2) | 0; x10 ^= (u << 18) | (u >>> 14);
    u = (x15 + x11) | 0; x3 ^= (u << 7) | (u >>> 25);
    u = (x3 + x15) | 0; x7 ^= (u << 9) | (u >>> 23);
    u = (x7 + x3) | 0; x11 ^= (u << 13) | (u >>> 19);
    u = (x11 + x7) | 0; x15 ^= (u << 18) | (u >>> 14);
    u = (x0 + x3) | 0; x1 ^= (u << 7) | (u >>> 25);
    u = (x1 + x0) | 0; x2 ^= (u << 9) | (u >>> 23);
    u = (x2 + x1) | 0; x3 ^= (u << 13) | (u >>> 19);
    u = (x3 + x2) | 0; x0 ^= (u << 18) | (u >>> 14);
    u = (x5 + x4) | 0; x6 ^= (u << 7) | (u >>> 25);
    u = (x6 + x5) | 0; x7 ^= (u << 9) | (u >>> 23);
    u = (x7 + x6) | 0; x4 ^= (u << 13) | (u >>> 19);
    u = (x4 + x7) | 0; x5 ^= (u << 18) | (u >>> 14);
    u = (x10 + x9) | 0; x11 ^= (u << 7) | (u >>> 25);
    u = (x11 + x10) | 0; x8 ^= (u << 9) | (u >>> 23);
    u = (x8 + x11) | 0; x9 ^= (u << 13) | (u >>> 19);
    u = (x9 + x8) | 0; x10 ^= (u << 18) | (u >>> 14);
    u = (x15 + x14) | 0; x12 ^= (u << 7) | (u >>> 25);
    u = (x12 + x15) | 0; x13 ^= (u << 9) | (u >>> 23);
    u = (x13 + x12) | 0; x14 ^= (u << 13) | (u >>> 19);
    u = (x14 + x13) | 0; x15 ^= (u << 18) | (u >>> 14);
  }
  B[bo] += x0; B[bo + 1] += x1; B[bo + 2] += x2; B[bo + 3] += x3;
  B[bo + 4] += x4; B[bo + 5] += x5; B[bo + 6] += x6; B[bo + 7] += x7;
  B[bo + 8] += x8; B[bo + 9] += x9; B[bo + 10] += x10; B[bo + 11] += x11;
  B[bo + 12] += x12; B[bo + 13] += x13; B[bo + 14] += x14; B[bo + 15] += x15;
}

// scrypt BlockMix. XY holds B in [0, 32r) and uses [32r, 64r) as scratch Y.
function blockMix(XY, T, r) {
  const Yi = 32 * r;
  T.set(XY.subarray((2 * r - 1) * 16, 2 * r * 16));
  for (let i = 0; i < 2 * r; i++) {
    const o = i * 16;
    for (let k = 0; k < 16; k++) T[k] ^= XY[o + k];
    salsa8(T, 0);
    XY.set(T, Yi + o);
  }
  for (let i = 0; i < r; i++) {
    XY.copyWithin(i * 16, Yi + i * 32, Yi + i * 32 + 16);
    XY.copyWithin((i + r) * 16, Yi + i * 32 + 16, Yi + i * 32 + 32);
  }
}

// A reusable scrypt context: allocates the N*r*128 byte scratchpad once.
export function createScrypt(N, r) {
  if (!(N > 1) || (N & (N - 1)) !== 0) throw new Error("abhi: N must be a power of two > 1");
  const words = 32 * r;
  const V = new Uint32Array(words * N);
  const XY = new Uint32Array(words * 2);
  const T = new Uint32Array(16);
  const last = (2 * r - 1) * 16;
  const mask = N - 1;

  return function scrypt(pass, salt) {
    const keyed = hmacKey(pass);
    const B = pbkdf2once(keyed, salt, 128 * r);
    for (let i = 0; i < words; i++) {
      const j = i * 4;
      XY[i] = B[j] | (B[j + 1] << 8) | (B[j + 2] << 16) | (B[j + 3] << 24);
    }
    for (let i = 0; i < N; i++) {
      V.set(XY.subarray(0, words), i * words);
      blockMix(XY, T, r);
    }
    for (let i = 0; i < N; i++) {
      const o = (XY[last] & mask) * words;
      for (let k = 0; k < words; k++) XY[k] ^= V[o + k];
      blockMix(XY, T, r);
    }
    for (let i = 0; i < words; i++) {
      const v = XY[i], j = i * 4;
      B[j] = v; B[j + 1] = v >>> 8; B[j + 2] = v >>> 16; B[j + 3] = v >>> 24;
    }
    return pbkdf2once(keyed, B, 32);
  };
}

// The cheap SHA-256 halves of scrypt, shared with the WASM ROMix.
export function scryptPrep(pass, salt, r) {
  const keyed = hmacKey(pass);
  return { keyed, B: pbkdf2once(keyed, salt, 128 * r) };
}
export function scryptFinish(keyed, B) {
  return pbkdf2once(keyed, B, 32);
}

// Build the scrypt password for (seed, index, nonce).
export function powInput(seed, index, nonce) {
  const p = new Uint8Array(seed.length + 5);
  p.set(seed);
  const s = seed.length;
  p[s] = index & 0xff;
  p[s + 1] = nonce; p[s + 2] = nonce >>> 8; p[s + 3] = nonce >>> 16; p[s + 4] = nonce >>> 24;
  return p;
}

// Number of leading zero bits in a hash.
export function leadingZeroBits(h) {
  let n = 0;
  for (let i = 0; i < h.length; i++) {
    const b = h[i];
    if (b === 0) { n += 8; continue; }
    return n + Math.clz32(b) - 24;
  }
  return n;
}
