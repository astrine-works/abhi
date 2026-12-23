// Demo: a tiny site behind abhi.  node examples/node-server.mjs
import { randomBytes } from "node:crypto";
import { createServer } from "node:http";
import { fileURLToPath } from "node:url";
import { abhi } from "../src/server/index.js";
import { harden } from "../src/server/node.js";

const guard = abhi({
  // new secret per restart so you can watch the checking screen again
  secret: process.env.ABHI_SECRET || randomBytes(32).toString("hex"),
  // ABHI_BITS=13,13,13 makes the puzzle slow enough to watch the screen.
  pow: process.env.ABHI_BITS ? { bits: process.env.ABHI_BITS.split(",").map(Number) } : undefined,
  // A folder with index.html (+ any css/images). Set ABHI_BLOCKED=builtin to see the default page.
  // ABHI_PANEL_PASSWORD (12+ chars) turns on http://localhost:8787/.abhi/panel
  panel: process.env.ABHI_PANEL_PASSWORD && { password: process.env.ABHI_PANEL_PASSWORD },
  detectFilters: true,
  blocked: process.env.ABHI_BLOCKED === "builtin" ? undefined : fileURLToPath(new URL("./blocked", import.meta.url)),
  log: (e) => console.log(`[abhi] ${e.type.padEnd(9)} ${e.ip || "-"} ${e.path} ${(e.reasons || []).join(" ")}${e.score !== undefined ? ` score=${e.score}` : ""}${e.ms ? ` ${e.ms}ms` : ""}`),
});
await guard.preload();

const protect = guard.node();
harden(createServer((req, res) => {
  protect(req, res, (err) => {
    // Fail closed: never serve the page when the guard itself errored.
    if (err) {
      console.error(err);
      res.writeHead(500);
      return res.end();
    }
    if (req.url === "/form" && req.method === "POST") {
      let body = "";
      req.on("data", (c) => { if ((body += c).length > 65536) req.destroy(); }); // never buffer without a limit
      req.on("end", async () => {
        const token = new URLSearchParams(body).get("abhi-token");
        const result = await guard.validate(token);
        res.writeHead(result.ok ? 200 : 403, { "content-type": "text/plain" });
        res.end(result.ok ? "form accepted" : "captcha failed");
      });
      return;
    }
    res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    res.end(`<!doctype html><meta name="viewport" content="width=device-width,initial-scale=1">
<title>protected</title><style>body{font:15px/1.5 system-ui;max-width:560px;margin:80px auto;padding:0 20px}</style>
<h1>you're in</h1><p>this page is behind abhi.</p>
<form method="post" action="/form"><abhi-widget></abhi-widget><p><button>submit</button></p></form>
<script src="/.abhi/widget.js" defer></script>`);
  });
}), guard).listen(process.env.PORT || 8787, () => console.log(`abhi demo on http://localhost:${process.env.PORT || 8787}`));
