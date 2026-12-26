// Is this really Googlebot? Forward-confirmed reverse DNS: the address has to
// resolve to one of the engine's crawler names, and that name back to the
// address. Anyone can set the first half, only the engine controls the second.

import { isPrivateIP, networkKey, parseIP } from "./ip.js";

// Names of the crawlers only. An engine's whole domain is too much: rented
// Google Cloud servers are *.bc.googleusercontent.com, and google-proxy-*.google.com
// fetches whatever a user of Google Translate and the like asks for.
const CRAWLER_HOSTS = {
  googlebot: /\.googlebot\.com$|^rate-limited-proxy-[\d-]+\.google\.com$/,
  bingbot: /\.search\.msn\.com$/,
  applebot: /\.applebot\.apple\.com$/,
  yandex: /\.yandex\.(?:ru|net|com)$/,
  baidu: /\.baidu\.(?:com|jp)$/,
  yahoo: /\.crawl\.yahoo\.net$/,
  "misc-search": /\.(?:naver|sogou|mojeek|qwant)\.com$/,
};

// Anyone can claim to be a crawler, from any number of addresses, and make us
// look each one up. More than this at once have to come back later.
const MAX_LOOKUPS = 50;
// One network with slow reverse DNS must not keep real crawlers waiting.
const MAX_PER_NETWORK = 4;
const LOOKUP_MS = 4000;
const DAY = 86_400_000, HOUR = 3_600_000;

/** Returns `(ip, name) => true | false | null`. null: can't tell right now. */
export function createCrawlerCheck(store) {
  const pending = new Map(); // address -> its network
  const known = new Set(); // networks a crawler was confirmed in. Only the engines can add to it.
  const crowded = (net) => {
    let n = 0;
    for (const other of pending.values()) if (other === net) n++;
    return n >= MAX_PER_NETWORK || pending.size >= MAX_LOOKUPS;
  };
  return async (ip, name) => {
    const hosts = Object.hasOwn(CRAWLER_HOSTS, name) && CRAWLER_HOSTS[name];
    if (!hosts || !parseIP(ip) || isPrivateIP(ip)) return false;
    const key = `rdns:${ip}:${name}`;
    const cached = await store.get(key);
    if (cached !== undefined) return cached === 1;
    const net = networkKey(ip, "subnet");
    if (pending.has(ip) || (!known.has(net) && crowded(net))) return null;
    pending.set(ip, net);
    try {
      const ok = await withDeadline(lookup(parseIP(ip), hosts));
      if (ok) known.add(net);
      if (ok !== null) await store.set(key, ok ? 1 : 0, ok ? DAY : HOUR);
      return ok;
    } finally {
      pending.delete(ip);
    }
  };
}

async function lookup(ip, hosts) {
  let dns;
  try { dns = await import("node:dns/promises"); } catch { return false; }
  try {
    // Not dns.reverse(): Workers' version asks for the wrong name.
    const name = (await dns.resolvePtr(arpa(ip))).map((n) => n.toLowerCase().replace(/\.$/, "")).find((n) => hosts.test(n));
    if (!name) return false;
    const back = await (ip.v === 4 ? dns.resolve4(name) : dns.resolve6(name));
    return back.some((a) => { const p = parseIP(a); return !!p && p.v === ip.v && p.b.every((x, i) => x === ip.b[i]); });
  } catch (err) {
    // "No such name" is an answer. A timeout or a broken resolver isn't.
    return err.code === "ENOTFOUND" || err.code === "ENODATA" ? false : null;
  }
}

function arpa({ v, b }) {
  if (v === 4) return `${[...b].reverse().join(".")}.in-addr.arpa`;
  return `${[...b].reverse().map((x) => `${(x & 15).toString(16)}.${(x >> 4).toString(16)}`).join(".")}.ip6.arpa`;
}

function withDeadline(promise) {
  let timer;
  const late = new Promise((resolve) => { timer = setTimeout(resolve, LOOKUP_MS, null); });
  return Promise.race([promise, late]).finally(() => clearTimeout(timer));
}
