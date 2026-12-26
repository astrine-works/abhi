import { createServer } from "node:http";
import { abhi } from "@astrine-works/abhi";

// Set up abhi as a standalone auth gate.
// Caddy sends every request here first. If abhi says "pass", Caddy forwards
// the request to your app. If abhi says "check this visitor" or "block them",
// the visitor sees that instead.
const guard = abhi({
  secret: process.env.ABHI_SECRET,

  // The Caddyfile sends exactly one address: the visitor's. Leave this at 1
  // behind Cloudflare too, and set trusted_proxies in the Caddyfile instead.
  trustProxy: 1,

  // Turn on the shield — queues new visitors during attacks.
  shield: true,

  // Panel at /.abhi/panel, protected by a password.
  panel: { password: process.env.ABHI_PANEL_PASSWORD },

  // Log everything except normal passes and challenges (too noisy).
  log: (e) => {
    if (e.type !== "pass" && e.type !== "challenge") {
      console.log(
        e.type,
        e.ip || "-",
        e.path,
        (e.reasons || []).join(" "),
        e.score ?? ""
      );
    }
  },
});

// Create the middleware once — not inside the request handler.
const middleware = guard.node();

const server = createServer((req, res) => {
  // Fast path: reject clients already over their rate limit before the full
  // middleware runs. flooding() is synchronous and costs almost nothing.
  // Connection: close stops Caddy from reusing this connection for more
  // flood requests, which prevents connections from piling up.
  const ip = req.headers["x-forwarded-for"]?.split(",")[0]?.trim();
  if (ip && guard.flooding(ip)) {
    res.writeHead(429, { "retry-after": "60", connection: "close" });
    res.end();
    return;
  }

  // When Caddy sends an auth check, it sets X-Gate-Uri to the original path
  // and X-Gate-Method to the original method. Direct requests to /.abhi/*
  // (the panel, the verify endpoint, etc.) don't have these headers.
  const original = req.headers["x-gate-uri"];
  if (original) {
    req.url = original;
    req.method = req.headers["x-gate-method"];
  }

  middleware(req, res, (err) => {
    // If abhi called next(), the visitor passed.
    // Tell Caddy with 204 (no content) so it forwards to your app.
    // For direct requests without X-Gate-Uri, 404 — there's nothing here.
    res.writeHead(err ? 500 : original ? 204 : 404);
    res.end();
    if (err) console.error(err);
  });
});

// Cap open connections so a flood can't pile up thousands of them.
// When full, Node refuses new connections at the TCP level (almost free).
server.maxConnections = 4096;
// Kill connections that are slow to send headers or a request body.
server.headersTimeout = 5_000;
server.requestTimeout = 10_000;

server.listen(3200, "127.0.0.1");
