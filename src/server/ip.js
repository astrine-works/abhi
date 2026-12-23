// Tiny IPv4 / IPv6 parsing and CIDR matching. No dependencies.

// One request asks about the same address half a dozen times in a row.
// Callers must not modify the result.
let lastInput = null, lastParsed = null;

export function parseIP(input) {
  if (input !== lastInput) { lastParsed = parse(input); lastInput = input; }
  return lastParsed;
}

function parse(input) {
  if (!input || typeof input !== "string") return null;
  let s = input.trim();
  if (s.startsWith("[")) s = s.slice(1, s.indexOf("]"));
  const pct = s.indexOf("%");
  if (pct !== -1) s = s.slice(0, pct);
  if (s.includes(".") && !s.includes(":")) return parse4(s);
  if (s.includes(":")) {
    const v6 = parse6(s);
    if (!v6) return null;
    // IPv4-mapped IPv6 (::ffff:a.b.c.d) is treated as plain IPv4.
    let mapped = true;
    for (let i = 0; i < 10; i++) if (v6[i] !== 0) mapped = false;
    if (mapped && v6[10] === 0xff && v6[11] === 0xff) return { v: 4, b: v6.slice(12) };
    return { v: 6, b: v6 };
  }
  return null;
}

function parse4(s) {
  const parts = s.split(".");
  if (parts.length !== 4) return null;
  const b = new Uint8Array(4);
  for (let i = 0; i < 4; i++) {
    if (!/^\d{1,3}$/.test(parts[i])) return null;
    const n = +parts[i];
    if (n > 255) return null;
    b[i] = n;
  }
  return { v: 4, b };
}

function parse6(s) {
  let tail4 = null;
  const lastColon = s.lastIndexOf(":");
  if (s.indexOf(".", lastColon) !== -1) {
    const v4 = parse4(s.slice(lastColon + 1));
    if (!v4) return null;
    tail4 = v4.b;
    s = s.slice(0, lastColon) + ":0:0";
  }
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(":") : [];
  const rest = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const missing = 8 - head.length - rest.length;
  if (halves.length === 1 && missing !== 0) return null;
  if (missing < 0) return null;
  const groups = [...head, ...Array(halves.length === 2 ? missing : 0).fill("0"), ...rest];
  if (groups.length !== 8) return null;
  const b = new Uint8Array(16);
  for (let i = 0; i < 8; i++) {
    if (!/^[0-9a-f]{1,4}$/i.test(groups[i])) return null;
    const n = parseInt(groups[i], 16);
    b[i * 2] = n >> 8;
    b[i * 2 + 1] = n & 0xff;
  }
  if (tail4) b.set(tail4, 12);
  return b;
}

export function parseCIDR(cidr) {
  const [addr, len, extra] = String(cidr).split("/");
  const ip = parseIP(addr);
  // +"" is 0: a stray slash would turn one address into all of them.
  if (!ip || extra !== undefined || (len !== undefined && !/^\d{1,3}$/.test(len))) throw new Error(`abhi: bad CIDR "${cidr}"`);
  const max = ip.v === 4 ? 32 : 128;
  const bits = len === undefined ? max : +len;
  if (!(bits >= 0 && bits <= max)) throw new Error(`abhi: bad CIDR "${cidr}"`);
  return { v: ip.v, b: ip.b, bits };
}

function inRange(ip, range) {
  if (ip.v !== range.v) return false;
  const full = range.bits >> 3, rem = range.bits & 7;
  for (let i = 0; i < full; i++) if (ip.b[i] !== range.b[i]) return false;
  if (rem) {
    const m = (0xff << (8 - rem)) & 0xff;
    if ((ip.b[full] & m) !== (range.b[full] & m)) return false;
  }
  return true;
}

// A set of labelled CIDR ranges: match(ip) -> label | null.
export function createRangeSet(entries) {
  const list = [];
  for (const e of entries || []) {
    if (typeof e === "string") list.push({ ...parseCIDR(e), label: e });
    else list.push({ ...parseCIDR(e.cidr), label: e.label || e.cidr });
  }
  return {
    size: list.length,
    match(ip) {
      const p = typeof ip === "string" ? parseIP(ip) : ip;
      if (!p) return null;
      for (const r of list) if (inRange(p, r)) return r.label;
      return null;
    },
  };
}

// A stable string for "the network this client is on", used to bind tokens.
export function networkKey(ip, mode) {
  const p = parseIP(ip);
  if (!p) return "?";
  if (mode === "exact") return toString(p, p.v === 4 ? 32 : 128);
  return toString(p, p.v === 4 ? 24 : 48);
}

// Who to count rate limits and bans against. One IPv6 customer holds at least
// a /64, so keying on the full address would hand them 2^64 fresh limits.
export function clientKey(ip) {
  const p = parseIP(ip);
  return p ? toString(p, p.v === 4 ? 32 : 64) : ip;
}

function toString(p, bits) {
  const b = new Uint8Array(p.b);
  const full = bits >> 3;
  for (let i = full; i < b.length; i++) b[i] = 0;
  if (p.v === 4) return `${b.join(".")}/${bits}`;
  const g = [];
  for (let i = 0; i < 16; i += 2) g.push(((b[i] << 8) | b[i + 1]).toString(16));
  return `${g.join(":")}/${bits}`;
}

export function isPrivateIP(ip) {
  const p = typeof ip === "string" ? parseIP(ip) : ip;
  if (!p) return false;
  return PRIVATE.match(p) !== null;
}

const PRIVATE = createRangeSet([
  "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16",
  "100.64.0.0/10", "::1/128", "fc00::/7", "fe80::/10",
]);
