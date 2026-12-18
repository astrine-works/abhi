// Runtime-agnostic crypto helpers (WebCrypto + optional native scrypt).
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

export async function importHmacKey(secret) {
  return crypto.subtle.importKey("raw", typeof secret === "string" ? te.encode(secret) : secret,
    { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
}

export async function hmac(key, msg) {
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, te.encode(msg)));
}

export async function sha256(msg) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", typeof msg === "string" ? te.encode(msg) : msg));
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

// scrypt for verification: native (node:crypto, also in Bun & Deno) when
// available, otherwise the shared pure-JS implementation.
let nativeScrypt;
let loading;
const jsCache = new Map();

export async function loadScrypt() {
  if (nativeScrypt !== undefined) return;
  if (!loading) {
    loading = (async () => {
      try {
        const c = await import("node:crypto");
        nativeScrypt = typeof c.scryptSync === "function" ? c.scryptSync : null;
      } catch {
        nativeScrypt = null;
      }
    })();
  }
  await loading;
}

export function scrypt(pass, salt, N, r) {
  if (nativeScrypt) {
    const out = nativeScrypt(pass, salt, 32, { N, r, p: 1, maxmem: 256 * N * r + 1024 * 1024 });
    return new Uint8Array(out.buffer, out.byteOffset, out.length);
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

export const hasNativeScrypt = () => !!nativeScrypt;
