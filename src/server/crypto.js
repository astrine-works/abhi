// Runtime-agnostic crypto helpers: node:crypto where it exists (Node, Bun,
// Deno, Workers with nodejs_compat), else WebCrypto and our own scrypt.
// WebCrypto is a trip through a thread pool per call: 5-8x slower than
// node:crypto on inputs this small, and every flooded request pays it.
import { createScrypt } from "../shared/pow.js";
import { createScryptWasm } from "../shared/wasm.js";

const te = new TextEncoder();
const td = new TextDecoder();

export const utf8 = (s) => te.encode(s);
export const fromUtf8 = (b) => td.decode(b);

export function b64u(bytes) {
  if (typeof bytes === "string") bytes = te.encode(bytes);
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function unb64u(str) {
  const s = atob(String(str).replace(/-/g, "+").replace(/_/g, "/"));
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

export function randomBytes(n) {
  const b = new Uint8Array(n);
  crypto.getRandomValues(b);
  return b;
}

export function randomInt(min, max) {
  const b = randomBytes(4);
  const v = ((b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]) >>> 0;
  return min + (v % (max - min + 1));
}

let native = null;
const loading = (async () => {
  try {
    const c = await import("node:crypto");
    if ([c.scrypt, c.createHmac, c.createHash].every((f) => typeof f === "function")) native = c;
  } catch {}
})();

/** A key for `hmac`, `seal` and `open`. */
export async function importHmacKey(secret) {
  await loading;
  const raw = typeof secret === "string" ? te.encode(secret) : secret;
  return native ? raw : crypto.subtle.importKey("raw", raw, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
}

export async function hmac(key, msg) {
  return new Uint8Array(native ? native.createHmac("sha256", key).update(msg).digest()
    : await crypto.subtle.sign("HMAC", key, te.encode(msg)));
}

export async function sha256(msg) {
  return new Uint8Array(native ? native.createHash("sha256").update(msg).digest()
    : await crypto.subtle.digest("SHA-256", te.encode(msg)));
}

export function constantTimeEqual(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}

// Sign / open compact "payload.signature" strings. `domain` separates
// challenges from tokens so one can never be replayed as the other.
export async function seal(key, domain, obj) {
  const body = b64u(JSON.stringify(obj));
  const sig = b64u((await hmac(key, `${domain}.${body}`)).subarray(0, 24));
  return `${body}.${sig}`;
}

export async function open(key, domain, str) {
  if (typeof str !== "string" || str.length > 4096) return null;
  const dot = str.indexOf(".");
  if (dot < 1) return null;
  const body = str.slice(0, dot), sig = str.slice(dot + 1);
  const expect = b64u((await hmac(key, `${domain}.${body}`)).subarray(0, 24));
  if (!constantTimeEqual(sig, expect)) return null;
  try {
    return JSON.parse(fromUtf8(unb64u(body)));
  } catch {
    return null;
  }
}

// scrypt for verification. The native one runs off the main thread, so people
// browsing don't wait while a crowd of newcomers gets verified.
const jsCache = new Map();

export async function scrypt(pass, salt, N, r) {
  await loading;
  if (native) {
    return new Promise((resolve, reject) => {
      native.scrypt(pass, salt, 32, { N, r, p: 1, maxmem: 256 * N * r + 1024 * 1024 },
        (err, out) => (err ? reject(err) : resolve(out)));
    });
  }
  const k = `${N}:${r}`;
  let fn = jsCache.get(k);
  if (!fn) {
    // WASM where the runtime allows compiling it (not Cloudflare Workers), else JS.
    try { fn = createScryptWasm(N, r); } catch { fn = createScrypt(N, r); }
    jsCache.set(k, fn);
  }
  return fn(pass, salt);
}
