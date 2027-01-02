// Connection-level protection for a Node server that faces the internet
// directly, with no CDN in front. Middleware only sees finished requests; this
// deals with clients that never finish one, or open connections by the thousand.
//
//   import { harden } from "@astrine-works/abhi/node";
//
//   harden(app.listen(3000), guard);                  // Express
//   harden(createServer(handler), guard).listen(80);  // node:http, node:https, node:http2
//
// Behind a proxy every connection comes from the proxy, so only the header
// timeout applies there: connection limits are the proxy's job.

import { SITE_FACTOR, siteOf } from "./flood.js";
import { clientKey, isPrivateIP } from "./ip.js";
import { PROTECTION_PRESETS } from "./protection.js";

const DEFAULTS = {
  maxConnections: 5000, // in total. Keep it below the process's open file limit.
  perClient: 200,       // per IPv4 address or IPv6 /64. Offices and schools share one.
  headersMs: 10_000,    // to send a complete request header
  stalledMs: 60_000,    // a response the client has stopped reading
};

const GRACE_MS = 1000; // for a new connection to ask for something, even when we're full
const STUCK_MS = 5000; // without reading, before a connection may have to make room
const MAX_LOOK = 32;
const H2_OPEN = 2;     // http2.constants.NGHTTP2_STREAM_STATE_OPEN
const PROGRESS = 16 * 1024; // sent within `stalledMs`, by a client that still reads

export function harden(server, guard, options = {}) {
  const preset = PROTECTION_PRESETS[guard.config.protection] ?? PROTECTION_PRESETS.balanced;
  const opt = { ...DEFAULTS, ...preset.harden, ...options };
  for (const k of Object.keys(DEFAULTS)) if (!(opt[k] >= 1)) throw new Error(`abhi: harden ${k} must be a number >= 1`);

  server.headersTimeout = opt.headersMs;
  if (guard.config.trustProxy) return server;

  const conns = new Set();
  const waiting = new Set();     // connections with no request in progress, longest wait first
  const uploads = new Set();     // connections that may still be sending a request body, oldest first
  const stuck = new Set();       // connections that haven't read any of our response in a while
  const open = new Map();        // client, or IPv4 /24 or IPv6 /48 -> connections
  const bySocket = new WeakMap();
  const handshakes = new Map();  // "ip:port" -> connection, until the TLS socket or HTTP/2 session exists

  const peer = (socket) => `${socket.remoteAddress}:${socket.remotePort}`;

  function wait(conn, ms) {
    conn.since = Date.now();
    conn.deadline = conn.since + ms;
    waiting.add(conn);
  }
  function begin(conn) {
    conn.active++;
    waiting.delete(conn);
  }
  function finish(conn) {
    if (--conn.active) return;
    uploads.delete(conn);
    if (conns.has(conn)) wait(conn, (server.keepAliveTimeout ?? 5000) + opt.headersMs);
  }

  function count(key, by) {
    if (!key) return;
    const n = (open.get(key) || 0) + by;
    if (n) open.set(key, n); else open.delete(key);
  }

  // Bookkeeping happens here and not on "close", which comes too late to make
  // room for the connection being accepted right now.
  function forget(conn) {
    if (!conns.delete(conn)) return;
    waiting.delete(conn);
    uploads.delete(conn);
    stuck.delete(conn);
    if (handshakes.get(conn.peer) === conn) handshakes.delete(conn.peer);
    count(conn.client, -1);
    count(conn.site, -1);
  }

  // A reset, not a polite close: it leaves nothing behind in the kernel.
  function drop(socket) {
    if (socket.resetAndDestroy) socket.resetAndDestroy(); else socket.destroy();
  }
  function kill(conn) {
    forget(conn);
    drop(conn.socket);
  }

  // Is all this connection does sending us something? In HTTP/2 an open stream
  // is one the client hasn't finished its side of.
  function uploading(conn) {
    if (!conn.streams) return !conn.req.complete;
    let n = 0;
    for (const stream of conn.streams) {
      if (++n > MAX_LOOK) break; // that many unfinished ones: no need to see the rest
      if (stream.state.state !== H2_OPEN) return false;
    }
    return true;
  }

  // Who has to go when we're full. Whoever has waited longest without asking
  // for anything, else the oldest upload still under way, else someone who has
  // stopped reading: none of it costs a client anything to hold. Someone who
  // only just got here goes last.
  function dispensable() {
    const [idle] = waiting;
    if (idle && Date.now() - idle.since >= GRACE_MS) return idle;
    // Runs for every connection of a flood, so it can't look at all of them.
    let n = 0;
    for (const conn of uploads) {
      if (uploading(conn)) return conn;
      uploads.delete(conn);
      if (conn.streams) uploads.add(conn); // back in line: its other requests may finish first
      if (++n >= MAX_LOOK) break;
    }
    const [reader] = stuck;
    return reader ?? idle;
  }

  server.on("connection", (socket) => {
    const ip = socket.remoteAddress;
    if (!ip) return socket.destroy(); // already gone
    const client = clientKey(ip), site = siteOf(ip, client);
    if (guard.connecting(ip)) return drop(socket);
    const crowded = (open.get(client) || 0) >= opt.perClient || (site && (open.get(site) || 0) >= opt.perClient * SITE_FACTOR);
    if (crowded && !isPrivateIP(ip)) return drop(socket);
    if (conns.size >= opt.maxConnections) {
      const conn = dispensable();
      if (!conn) return drop(socket);
      kill(conn);
    }
    const conn = { socket, out: socket, client, site, peer: peer(socket), active: 0, req: null, streams: null, since: 0, deadline: 0, unsent: 0, sent: 0, replies: 0, stalled: 0 };
    conns.add(conn);
    count(client, 1);
    count(site, 1);
    bySocket.set(socket, conn);
    handshakes.set(conn.peer, conn);
    wait(conn, opt.headersMs);
    socket.on("close", () => forget(conn));
  });

  // node:https hands requests a TLS socket wrapped around the one we know.
  // Unsent data piles up in that one, too.
  server.on("secureConnection", (tls) => {
    const conn = handshakes.get(peer(tls));
    if (conn) { conn.out = tls; bySocket.set(tls, conn); }
  });

  // HTTP/2 has many requests in one connection, and hides its socket from them.
  // Without TLS the session is there before we've seen the connection.
  server.on("session", (session) => {
    const from = peer(session.socket);
    let conn;
    // We answer these by ourselves: no sign that the client reads anything.
    const answered = (bytes) => () => {
      conn ??= handshakes.get(from);
      if (conn) conn.replies += bytes;
    };
    session.on("ping", answered(17));
    session.on("remoteSettings", answered(9));
    session.on("stream", (stream, headers) => {
      conn ??= handshakes.get(from);
      if (!conn) return;
      begin(conn);
      // CONNECT opens a WebSocket or a tunnel, which has no end to wait for.
      if (!stream.endAfterHeaders && headers[":method"] !== "CONNECT") uploads.add(conn);
      (conn.streams ??= new Set()).add(stream);
      stream.once("close", () => { conn.streams.delete(stream); finish(conn); });
    });
  });

  server.prependListener("request", (req, res) => {
    const conn = bySocket.get(req.socket);
    if (!conn) return;
    begin(conn);
    if (req.headers["content-length"] || req.headers["transfer-encoding"]) { conn.req = req; uploads.add(conn); }
    res.once("close", () => finish(conn));
  });

  // WebSockets and tunnels stay open for as long as they like. Merely listening
  // for these events changes what Node does with them, so follow the app's lead.
  const release = (req) => {
    const conn = bySocket.get(req.socket);
    if (conn) begin(conn);
  };
  for (const event of ["upgrade", "connect"]) {
    if (server.listenerCount(event)) server.prependListener(event, release);
    else {
      const follow = (added) => {
        if (added !== event) return;
        server.off("newListener", follow);
        server.on(event, release);
      };
      server.on("newListener", follow);
    }
  }

  const sweep = setInterval(() => {
    const now = Date.now();
    for (const conn of waiting) if (conn.deadline <= now) kill(conn);
    for (const conn of conns) {
      let unsent = conn.out.writableLength;
      if (conn.streams) for (const stream of conn.streams) unsent += stream.writableLength;
      // One big write keeps its length until all of it is out, so also look at
      // what the kernel has taken. Node has no public way to ask.
      const handle = conn.socket._handle;
      const sent = handle ? handle.bytesWritten - handle.writeQueueSize - conn.replies : 0;
      const moved = sent - conn.sent >= PROGRESS;
      if (!unsent || moved || unsent !== conn.unsent) { conn.unsent = unsent; conn.sent = sent; conn.stalled = now; stuck.delete(conn); }
      else if (now - conn.stalled >= opt.stalledMs) kill(conn);
      else if (now - conn.stalled >= STUCK_MS) stuck.add(conn);
    }
  }, 1000);
  sweep.unref();
  server.on("close", () => clearInterval(sweep));
  return server;
}
