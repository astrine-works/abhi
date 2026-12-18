// The environment report travels masked with a keystream derived from the
// challenge seed. It isn't secret (the client has the seed), it just stops
// trivial tampering by proxies and makes the payload opaque to casual reading.
import { sha256 } from "./pow.js";

export function maskSignals(bytes, seed) {
  const out = new Uint8Array(bytes.length);
  const blk = new Uint8Array(seed.length + 8 + 4);
  blk.set(seed);
  blk.set([0x61, 0x62, 0x68, 0x69, 0x2d, 0x73, 0x69, 0x67], seed.length); // "abhi-sig"
  for (let o = 0, ctr = 0; o < bytes.length; o += 32, ctr++) {
    const e = blk.length;
    blk[e - 4] = ctr >>> 24; blk[e - 3] = ctr >>> 16; blk[e - 2] = ctr >>> 8; blk[e - 1] = ctr;
    const ks = sha256(blk);
    for (let i = 0; i < 32 && o + i < bytes.length; i++) out[o + i] = bytes[o + i] ^ ks[i];
  }
  return out;
}
