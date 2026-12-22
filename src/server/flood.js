// How many requests each client may make in a minute, pass or no pass.
//
// Runs before everything else, so it's synchronous, in memory and per instance:
// a flood must not cost store traffic. All counts share one window, which makes
// forgetting them a single assignment instead of a sweep.
import { clientKey, networkKey } from "./ip.js";

const WINDOW_MS = 60_000;
const MAX_KEYS = 200_000;
// Anyone can get a /48 for free, and it holds 65,536 of the /64s we count by.
const SITE_FACTOR = 8;

export function createClientLimit(limit) {
  let hits = new Map(), since = 0;

  const roll = () => {
    const now = Date.now();
    if (now - since >= WINDOW_MS || hits.size >= MAX_KEYS) { hits = new Map(); since = now; }
  };
  const bump = (key, weight) => {
    const n = (hits.get(key) || 0) + weight;
    hits.set(key, n);
    return n;
  };
  const siteOf = (ip, client) => (client.endsWith("/64") ? networkKey(ip, "subnet") : null);

  return {
    /** Count `weight` requests. Returns 0 within the limit, 1 when this one crossed it, 2 beyond. */
    hit(ip, weight = 1) {
      roll();
      const client = clientKey(ip), site = siteOf(ip, client);
      const over = Math.max(bump(client, weight) - limit, site ? bump(site, weight) - limit * SITE_FACTOR : 0);
      return over <= 0 ? 0 : over <= weight ? 1 : 2;
    },
    /** Is this client over the limit? Doesn't count. */
    over(ip) {
      roll();
      const client = clientKey(ip), site = siteOf(ip, client);
      return (hits.get(client) || 0) > limit || (!!site && (hits.get(site) || 0) > limit * SITE_FACTOR);
    },
  };
}
