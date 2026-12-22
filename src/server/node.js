// Connection-level protection for a Node server that faces the internet
// directly, with no CDN in front. Middleware only sees finished requests; this
// deals with clients that never finish one, or open connections by the thousand.
//
//   import { harden } from "@astrine-works/abhi/node";
//
//   harden(app.listen(3000), guard);                  // Express
//   harden(createServer(handler), guard).listen(80);  // node:http, node:https
//
// Behind a proxy every connection comes from the proxy, so only the header
// timeout applies there: connection limits are the proxy's job.

import { clientKey, isPrivateIP } from "./ip.js";

const DEFAULTS = {
  maxConnections: 5000, // in total. Keep it below the process's open file limit.
  perClient: 200,       // per IPv4 address or IPv6 /64. Offices and schools share one.
  headersMs: 10_000,    // to send a complete request header
  stalledMs: 60_000,    // a response the client has stopped reading
};

export function harden(server, guard, options = {}) {
  const opt = { ...DEFAULTS, ...options };
  for (const k of Object.keys(DEFAULTS)) if (!(opt[k] >= 1)) throw new Error(`abhi: harden ${k} must be a number >= 1`);

  server.headersTimeout = opt.headersMs;
  if (guard.config.trustProxy) return server;

  const conns = new Set();
  const waiting = new Set();     // connections with no request in progress, longest wait first
  const perClient = new Map();
  const bySocket = new WeakMap();
  const handshakes = new Map();  // TLS: "ip:port" -> connection, until the secure socket exists

  const peer = (socket) => `${socket.remoteAddress}:${socket.remotePort}`;

  function wait(conn, ms) {
    conn.deadline = Date.now() + ms;
    waiting.add(conn);
  }

  // Bookkeeping happens here and not on "close", which comes too late to make
  // room for the connection being accepted right now.
  function forget(conn) {
    if (!conns.delete(conn)) return;
    waiting.delete(conn);
    if (handshakes.get(conn.peer) === conn) handshakes.delete(conn.peer);
    const n = perClient.get(conn.client) - 1;
    if (n) perClient.set(conn.client, n); else perClient.delete(conn.client);
  }

  // A reset, not a polite close: it leaves nothing behind in the kernel.
  function drop(socket) {
    if (socket.resetAndDestroy) socket.resetAndDestroy(); else socket.destroy();
  }
  function kill(conn) {
    forget(conn);
    drop(conn.socket);
  }

  server.on("connection", (socket) => {
    const ip = socket.remoteAddress;
    if (!ip) return socket.destroy(); // already gone
    const client = clientKey(ip);
    const n = perClient.get(client) || 0;
    if (guard.flooding(ip) || (n >= opt.perClient && !isPrivateIP(ip))) return drop(socket);
    if (conns.size >= opt.maxConnections) {
      // Full. Whoever has waited longest without asking for anything goes first:
      // a real browser sends its request within milliseconds.
      const [oldest] = waiting;
      if (!oldest) return drop(socket);
      kill(oldest);
    }
    const conn = { socket, client, peer: peer(socket), active: 0, deadline: 0, unsent: 0, stalled: 0 };
    conns.add(conn);
    perClient.set(client, n + 1);
    bySocket.set(socket, conn);
    handshakes.set(conn.peer, conn);
    wait(conn, opt.headersMs);
    socket.on("close", () => forget(conn));
  });

  // node:https hands requests a TLS socket wrapped around the one we know.
  server.on("secureConnection", (tls) => {
    const conn = handshakes.get(peer(tls));
    if (conn) bySocket.set(tls, conn);
  });

  server.prependListener("request", (req, res) => {
    const conn = bySocket.get(req.socket);
    if (!conn) return;
    conn.active++;
    waiting.delete(conn);
    res.once("close", () => {
      if (--conn.active === 0 && conns.has(conn)) wait(conn, server.keepAliveTimeout + opt.headersMs);
    });
  });

  // WebSockets and tunnels stay open for as long as they like. Merely listening
  // for these events changes what Node does with them, so follow the app's lead.
  const release = (req) => {
    const conn = bySocket.get(req.socket);
    if (conn) { conn.active++; waiting.delete(conn); }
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
      const unsent = conn.socket.writableLength;
      if (!unsent || unsent !== conn.unsent) { conn.unsent = unsent; conn.stalled = now; }
      else if (now - conn.stalled >= opt.stalledMs) kill(conn);
    }
  }, 1000);
  sweep.unref();
  server.on("close", () => clearInterval(sweep));
  return server;
}
