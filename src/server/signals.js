import { maskSignals } from "../shared/mask.js";
import { fromUtf8, unb64u } from "./crypto.js";

export function decodeSignals(str, seed) {
  if (typeof str !== "string" || str.length > 24 * 1024) return null;
  try {
    return JSON.parse(fromUtf8(maskSignals(unb64u(str), seed)));
  } catch {
    return null;
  }
}
