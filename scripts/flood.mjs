// DDoS-tests abhi without a CDN in front, on this machine only.
//   node scripts/flood.mjs [attack ...]        (Linux; needs unprivileged user namespaces)
//
// Everything runs inside a private network namespace whose only interface is
// its own loopback, so no packet can leave it. 198.18.0.0/15 (the range RFC
// 2544 reserves for benchmarks) is routed there, which gives the attackers
// real, distinct, bannable source addresses. The target gets one CPU core.
//
// While an attack runs, two probes measure what matters:
//   member   someone who already has a pass, one page every 50 ms
//   visitor  someone new, from a fresh address: page -> puzzle -> pass -> page
//
// ABHI_ROOT=/path/to/other/checkout compares another version.
// FIREWALL=1 also loads examples/server/abhi.nft, like a real server would.
import { spawn } from "node:child_process";
import { createServer, request } from "node:http";
import { connect } from "node:net";
import { readFileSync } from "node:fs";
import { cpus } from "node:os";
import { createHmac, scryptSync } from "node:crypto";
import { fileURLToPath } from "node:url";

const ROOT = process.env.ABHI_ROOT || fileURLToPath(new URL("..", import.meta.url));
const SELF = fileURLToPath(import.meta.url);
const SECS = +process.env.SECS || 12;
const HOST = "198.18.0.1", PORT = 8080;
const SECRET = "flood-test-secret-0123456789";
const WORKERS = Math.max(1, Math.min(6, cpus().length - 3));
const UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36";
const HEADERS = {
  host: `localhost:${PORT}`, "user-agent": UA, accept: "text/html,*/*;q=0.8", "accept-language": "en-US,en;q=0.9",
  "accept-encoding": "gzip, br", "sec-ch-ua": '"Google Chrome";v="150", "Chromium";v="150"', "sec-ch-ua-mobile": "?0",
  "sec-fetch-dest": "document", "sec-fetch-mode": "navigate", "sec-fetch-site": "none",
};
const API = {
  ...HEADERS, accept: "*/*", "content-type": "application/json", origin: `http://localhost:${PORT}`,
  "sec-fetch-dest": "empty", "sec-fetch-mode": "cors", "sec-fetch-site": "same-origin",
};
let received = 0;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const send = (msg) => process.send(msg);

// name -> what it does. `bits` stands in for a botnet's solving power.
const ATTACKS = {
  none: {},
  "one-ip": { note: "page flood from 1 address" },
  botnet: { note: "page flood, new address every 5 requests" },
  patient: { note: "4,200 bots that keep cookies and wait their turn like a browser, then leave the puzzle unsolved" },
  assets: { note: "downloads /.abhi/widget.js in a loop from 60 addresses" },
  garbage: { note: "real challenges, junk answers" },
  solvers: { note: "botnet that solves every puzzle", bits: 2 },
  farm: { note: "1 address collects passes, then floods the site with them", bits: 2 },
  slowloris: { note: "12,000 connections that never finish their headers" },
  uploads: { note: "12,000 connections that never finish sending an answer" },
  connects: { note: "60 addresses open and drop connections without asking for anything" },
};

// ------------------------------------------------------------------ client
function http(method, path, { from, headers = HEADERS, body, timeout = 5000 } = {}) {
  return new Promise((resolve) => {
    const req = request({ host: HOST, port: PORT, localAddress: from, method, path, agent: false, timeout,
      headers: body ? { ...headers, "content-length": Buffer.byteLength(body) } : headers }, (res) => {
      const chunks = [];
      res.on("data", (c) => { chunks.push(c); received += c.length; });
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString() }));
      res.on("error", () => resolve({ status: 0 }));
    });
    req.on("timeout", () => req.destroy());
    req.on("error", () => resolve({ status: 0 }));
    req.end(body);
  });
}

let tools;
const loadTools = async () => (tools ??= { ...(await import(`${ROOT}/src/shared/pow.js`)), ...(await import(`${ROOT}/src/shared/mask.js`)), ...(await import(`${ROOT}/src/server/probe.js`).catch(() => ({}))) });
const challengeIn = (html) => { const m = /id="abhi-d">(.*?)<\/script>/.exec(html || ""); return m && JSON.parse(m[1]); };

function answer(ch, honest) {
  const seed = new Uint8Array(Buffer.from(ch.s, "base64url"));
  const n = [];
  for (let i = 0; i < ch.c; i++) {
    let x = honest ? 0 : (Math.random() * 2 ** 32) >>> 0;
    while (honest && tools.leadingZeroBits(scryptSync(tools.powInput(seed, i, x), seed, 32, { N: ch.n, r: ch.r, p: 1 })) < ch.b) x++;
    n.push(x);
  }
  // Stands in for the browser. Only possible with the secret; 0.6.0 and older have no probe.
  const { id } = JSON.parse(Buffer.from(ch.t.split(".")[0], "base64url"));
  const box = honest && tools.createProbe?.(createHmac("sha256", SECRET).update(`probe.${id}`).digest()).boxes;
  const sig = {
    ua: UA, pl: "Win32", lang: ["en-US", "en"], tz: "Europe/Paris", hc: 8, wd: false, sc: true, uad: { b: ["Google Chrome/150"], m: false },
    scr: [1920, 1080, 1920, 1040, 1920, 1040, 1920, 960, 1, 24], plg: 5, gl: ["Google Inc. (NVIDIA)", "ANGLE (NVIDIA)"], auto: [], cdp: false,
    perm: false, tamp: [], nat: true, chr: true, all: true, box, lay: ch.lw + 2 * ch.lp + 2, eng: "blink", fr: false, hl: 2, wua: UA, ev: 3,
  };
  return JSON.stringify({ t: ch.t, n, g: Buffer.from(tools.maskSignals(Buffer.from(JSON.stringify(sig)), seed)).toString("base64url") });
}

// Behaves like a browser: keeps cookies, honours Retry-After.
async function enter(from, giveUpMs = 25_000) {
  const t0 = performance.now(), jar = {};
  const headers = (base) => (Object.keys(jar).length ? { ...base, cookie: Object.entries(jar).map(([k, v]) => `${k}=${v}`).join("; ") } : base);
  const keep = (res) => { for (const c of res.headers?.["set-cookie"] || []) { const [, k, v] = /^([^=]+)=([^;]*)/.exec(c); jar[k] = v; } return res; };
  while (performance.now() - t0 < giveUpMs) {
    const page = keep(await http("GET", "/", { from, headers: headers(HEADERS) }));
    if (page.status === 200) return { ms: performance.now() - t0, cookie: headers({}).cookie };
    const ch = challengeIn(page.body);
    if (ch) {
      const body = answer(ch, true);
      for (let i = 0; i < 5; i++) {
        const res = keep(await http("POST", "/.abhi/verify", { from, headers: headers(API), body }));
        if (res.status !== 503) break;
        await sleep(1000 * (res.headers["retry-after"] || 1));
      }
    } else await sleep(1000 * (page.headers?.["retry-after"] || 1));
  }
  return null;
}

// ------------------------------------------------------------------- roles
const roles = {
  async target() {
    const { abhi } = await import(`${ROOT}/src/server/index.js`);
    const guard = abhi({ secret: SECRET, shield: true, pow: { bits: [+process.env.BITS, +process.env.BITS, +process.env.BITS] } });
    const protect = guard.node();
    let served = 0, sockets = 0;
    const page = "x".repeat(20_000);
    const server = createServer((req, res) => protect(req, res, (err) => {
      if (err) { res.statusCode = 500; return res.end(); }
      served++;
      res.end(page);
    }));
    server.on("connection", (s) => { sockets++; s.on("close", () => sockets--); });
    if (!process.env.NO_HARDEN) {
      const mod = await import(`${ROOT}/src/server/node.js`).catch(() => null);
      mod?.harden(server, guard);
    }
    server.listen(PORT, HOST, 4096, () => send("ready"));
    let cpu = process.cpuUsage(), at = performance.now(), rss = 0, peak = 0;
    setInterval(() => {
      peak = Math.max(peak, sockets);
      try { rss = Math.max(rss, process.memoryUsage.rss()); } catch {} // out of file descriptors
    }, 200);
    process.on("message", (m) => {
      if (m === "reset") { cpu = process.cpuUsage(); at = performance.now(); served = rss = peak = 0; return; }
      const c = process.cpuUsage(cpu);
      send({ served, rss, peak, cpu: (c.user + c.system) / 1000 / (performance.now() - at) });
    });
  },

  async member() {
    await loadTools();
    const from = "198.18.1.1", pass = await enter(from);
    if (!pass) throw new Error("member could not get a pass before the attack");
    send("ready");
    await new Promise((r) => process.once("message", r));
    const ms = [], jobs = [];
    let failed = 0;
    for (const end = Date.now() + SECS * 1000; Date.now() < end; await sleep(50)) {
      const t = performance.now();
      jobs.push(http("GET", "/", { from, headers: { ...HEADERS, cookie: pass.cookie }, timeout: 3000 })
        .then((r) => { if (r.status === 200) ms.push(performance.now() - t); else failed++; }));
    }
    await Promise.all(jobs);
    ms.sort((a, b) => a - b);
    send({ ok: ms.length / (ms.length + failed), p50: ms[ms.length >> 1], p99: ms[Math.floor(ms.length * 0.99)] });
  },

  async visitor() {
    await loadTools();
    send("ready");
    await new Promise((r) => process.once("message", r));
    await sleep(2000); // arrive once the attack is in full swing
    const jobs = [];
    for (let i = 0; i < 20; i++, await sleep(250)) jobs.push(enter(`198.18.2.${i + 1}`, (SECS - 3) * 1000 - i * 250));
    const got = (await Promise.all(jobs)).filter(Boolean).map((x) => x.ms).sort((a, b) => a - b);
    send({ ok: got.length / 20, p50: got[got.length >> 1] });
  },

  async attacker(kind, index) {
    await loadTools();
    const end = () => Date.now() > stopAt;
    let stopAt = 0, sent = 0, ip = 0;
    // 198.19.0.0/16, a disjoint slice for each worker.
    const next = () => { ip = (ip + 1) % 10_000; const n = index * 10_000 + ip; return `198.19.${n >> 8}.${n & 255}`; };
    const raw = (path, extra = {}) => `GET ${path} HTTP/1.1\r\n${Object.entries({ ...HEADERS, ...extra }).map(([k, v]) => `${k}: ${v}`).join("\r\n")}\r\n\r\n`;

    // One keep-alive connection: send, wait for the answer, repeat.
    const hammer = (from, req, times) => new Promise((resolve) => {
      const s = connect({ host: HOST, port: PORT, localAddress: from });
      let left = times;
      const go = () => { if (left-- <= 0 || end()) return s.destroy(); sent++; s.write(req); };
      let need = -1, buf = "";
      s.on("connect", go);
      s.on("data", (d) => {
        received += d.length;
        if (need < 0) {
          buf += d.toString("latin1");
          const h = buf.indexOf("\r\n\r\n");
          if (h < 0) return;
          const m = /content-length: (\d+)/i.exec(buf);
          need = m ? +m[1] - (buf.length - h - 4) : buf.endsWith("0\r\n\r\n") ? 0 : 1e9;
          if (need === 1e9) { need = -1; return; }
          buf = "";
        } else need -= d.length;
        if (need <= 0) { need = -1; go(); }
      });
      s.on("error", () => {});
      s.on("close", resolve);
      s.setTimeout(5000, () => s.destroy());
    });
    const swarm = (n, job) => Promise.all(Array.from({ length: n }, async () => { while (!end()) { await job(); await sleep(0); } }));

    let farmed = [];
    if (kind === "farm") for (let i = 0; i < 4; i++) { const p = await enter("198.19.255.1"); if (p) farmed.push(p.cookie); }
    send("ready");
    await new Promise((r) => process.once("message", r));
    stopAt = Date.now() + SECS * 1000;

    if (kind === "one-ip") await swarm(60, () => hammer("198.19.255.1", raw("/"), 1e9));
    if (kind === "botnet") await swarm(100, () => hammer(next(), raw("/"), 5));
    if (kind === "patient") {
      await swarm(700, async () => {
        const from = next();
        await sleep(Math.random() * 1000);
        const page = await http("GET", "/", { from });
        sent++;
        if (page.status !== 503) return;
        await sleep(1000 * page.headers["retry-after"]);
        await http("GET", "/", { from, headers: { ...HEADERS, cookie: page.headers["set-cookie"][0].split(";")[0] } });
        sent++;
      });
    }
    if (kind === "assets") await swarm(60, () => hammer(`198.19.254.${1 + (ip++ % 60)}`, raw("/.abhi/widget.js"), 1e9));
    if (kind === "farm") await swarm(60, () => hammer("198.19.255.1", raw("/", { cookie: farmed[ip++ % farmed.length] || "none" }), 1e9));
    if (kind === "garbage" || kind === "solvers") {
      await swarm(kind === "garbage" ? 100 : 8, async () => {
        const from = next();
        const page = await http("GET", "/", { from });
        sent++;
        const ch = challengeIn(page.body);
        if (!ch) return;
        await http("POST", "/.abhi/verify", { from, headers: API, body: answer(ch, kind === "solvers") });
        sent++;
      });
    }
    if (kind === "connects") {
      await swarm(100, () => new Promise((resolve) => {
        const s = connect({ host: HOST, port: PORT, localAddress: `198.19.253.${1 + (ip++ % 60)}` });
        sent++;
        s.on("connect", () => s.resetAndDestroy());
        s.on("error", () => {});
        s.on("close", resolve);
        s.setTimeout(1000, () => s.destroy());
      }));
    }
    if (kind === "slowloris" || kind === "uploads") {
      const start = kind === "slowloris" ? `GET / HTTP/1.1\r\nhost: localhost\r\nx-a: `
        : `POST /.abhi/verify HTTP/1.1\r\n${Object.entries(API).map(([k, v]) => `${k}: ${v}`).join("\r\n")}\r\ncontent-length: 5000\r\n\r\n`;
      const open = () => {
        if (end()) return;
        const s = connect({ host: HOST, port: PORT, localAddress: next() });
        sent++;
        s.on("connect", () => s.write(start));
        const drip = setInterval(() => s.write("b"), 1000);
        s.on("error", () => {});
        s.on("close", () => { clearInterval(drip); setTimeout(open, 100); });
      };
      for (let i = 0; i < 12_000 / WORKERS; i++) { open(); if (i % 100 === 0) await sleep(5); }
      while (!end()) await sleep(100);
    }
    send({ sent, bytes: received });
  },
};

// ------------------------------------------------------------ orchestration
function role(core, name, args = [], env = {}) {
  // The target gets 10,000 file descriptors, like a typical server, so running out is reachable.
  const p = spawn("sh", ["-c", `${name === "target" ? "ulimit -n 10000; " : ""}exec taskset -c "$@"`, "sh", String(core), process.execPath, SELF, "--role", name, ...args],
    { stdio: ["ignore", "inherit", "inherit", "ipc"], env: { ...process.env, ...env } });
  const inbox = [], waiting = [];
  p.on("message", (m) => (waiting.length ? waiting.shift()(m) : inbox.push(m)));
  p.next = () => (inbox.length ? Promise.resolve(inbox.shift()) : new Promise((r) => waiting.push(r)));
  return p;
}

async function run(kind) {
  const target = role(0, "target", [], { BITS: String(ATTACKS[kind].bits ?? 4) });
  await target.next();
  const crew = [role(1, "member"), role(2, "visitor")];
  if (kind !== "none") for (let i = 0; i < WORKERS; i++) crew.push(role(3 + i, "attacker", [kind, String(i)]));
  for (const p of crew) await p.next();
  target.send("reset");
  for (const p of crew) p.send("go");
  await sleep(SECS * 1000 - 200);
  target.send("report");
  const t = await target.next();
  const [member, visitor, ...attackers] = await Promise.all(crew.map((p) => p.next()));
  // Gone for good before the next run, which needs the port.
  for (const p of crew) p.kill("SIGKILL");
  await new Promise((r) => { target.once("exit", r); target.kill("SIGKILL"); });
  const sent = attackers.reduce((n, a) => n + a.sent, 0), bytes = attackers.reduce((n, a) => n + a.bytes, 0);
  const pct = (x) => `${Math.round(x * 100)}%`, ms = (x) => (x === undefined ? "-" : `${Math.round(x)}ms`);
  console.log([kind.padEnd(10), `${Math.round(sent / SECS)}/s`.padStart(9), pct(member.ok).padStart(7), ms(member.p50).padStart(8), ms(member.p99).padStart(8),
    pct(visitor.ok).padStart(8), ms(visitor.p50).padStart(8), pct(t.cpu).padStart(6), `${Math.round(t.rss / 1e6)}MB`.padStart(7),
    String(t.peak).padStart(7), `${Math.round(t.served / SECS)}/s`.padStart(8), `${(bytes / SECS / 125_000).toFixed(0)}Mbit`.padStart(9)].join(" "));
}

const [flag, name, ...rest] = process.argv.slice(2);
if (flag === "--role") await roles[name](rest[0], +rest[1]);
else if (!process.env.ABHI_NETNS) {
  const p = spawn("unshare", ["-Urn", "sh", "-c",
    `ip link set lo up && ip route add local 198.18.0.0/15 dev lo && ${process.env.FIREWALL
      // Same rules, on the test's port.
      ? `sed 's/{ 80, 443 }/${PORT}/' "${ROOT}/examples/server/abhi.nft" | nft -f - && ` : ""}exec "$0" "$@"`, process.execPath, SELF, ...process.argv.slice(2)],
  { stdio: "inherit", env: { ...process.env, ABHI_NETNS: "1" } });
  p.on("exit", (code) => process.exit(code ?? 1));
} else {
  const lo = readFileSync("/proc/net/dev", "utf8").trim().split("\n").slice(2).map((l) => l.split(":")[0].trim());
  if (lo.join() !== "lo") throw new Error("refusing to run outside an isolated network namespace");
  const kinds = [flag, name, ...rest].filter(Boolean);
  for (const k of kinds) if (!Object.hasOwn(ATTACKS, k)) throw new Error(`unknown attack "${k}": ${Object.keys(ATTACKS).join(", ")}`);
  console.log(`target: 1 core, ${WORKERS} attacker processes, ${SECS}s each\n`);
  console.log("attack       attack rq member%  mem p50  mem p99 visitor%  vis p50    cpu     rss sockets   served    egress");
  for (const k of kinds.length ? kinds : Object.keys(ATTACKS)) await run(k);
}
