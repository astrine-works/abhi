// How many requests each client may make in a minute, pass or no pass.
//
// Runs before everything else, so it's synchronous, in memory and per instance:
// a flood must not cost store traffic. All counts share one window, which makes
// forgetting them a single assignment instead of a sweep.
import { clientKey, networkKey } from "./ip.js";

const WINDOW_MS = 60_000;
const MAX_KEYS = 200_000;
// Anyone can get a /24 or /48 for free, holding 256 addresses or 65,536 /64s.
export const SITE_FACTOR = 8;

/** The /24 (IPv4) or /48 (IPv6) around a client, else null. */
export const siteOf = (ip, client) => (client.endsWith("/32") || client.endsWith("/64") ? networkKey(ip, "subnet") : null);

export function createClientLimit(limit) {
  const siteLimit = limit * SITE_FACTOR;
  let hits = new Map(), since = 0;

  const roll = () => {
    const now = Date.now();
    if (now - since >= WINDOW_MS) { hits = new Map(); since = now; }
    else if (hits.size >= MAX_KEYS) {
      // Whoever is cut off stays cut off: otherwise a flood of new addresses
      // would hand everyone, itself included, a fresh allowance.
      for (const [key, n] of hits) if (n <= limit) hits.delete(key);
      if (hits.size >= MAX_KEYS / 2) hits = new Map();
    }
  };

  return {
    /** Count `weight` requests. Returns 0 within the limit, 1 when this one crossed it, 2 beyond. */
    hit(ip, weight = 1) {
      roll();
      const client = clientKey(ip), site = siteOf(ip, client);
      const n = hits.get(client) || 0, m = (site && hits.get(site)) || 0;
      // Beyond the limit nothing is counted: one flooding client must not use
      // up its neighbours' share of the site, nor a full site our memory.
      if (n > limit || m > siteLimit) return 2;
      hits.set(client, n + weight);
      if (site) hits.set(site, m + weight);
      return n + weight > limit || m + weight > siteLimit ? 1 : 0;
    },
    /** Is this client over the limit? Doesn't count. */
    over(ip) {
      roll();
      const client = clientKey(ip), site = siteOf(ip, client);
      return (hits.get(client) || 0) > limit || (!!site && (hits.get(site) || 0) > siteLimit);
    },
  };
}
