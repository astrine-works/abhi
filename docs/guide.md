# abhi guide

abhi keeps bots off your website.

A new visitor sees a "checking your browser" screen for about half a second. Their browser solves a small puzzle and shows that nothing is automating it. Then they get a pass, usually good for 6 hours, and browse normally. Scrapers, crawlers, headless browsers and web-filter bots get blocked.

This page gets you going. For details, see [configuration](configuration.md), [reference](reference.md) and [hosting](hosting.md).

- [Set it up](#set-it-up)
- [Check that it works](#check-that-it-works)
- [Search engines and link previews](#search-engines-and-link-previews)
- [Behind a proxy or CDN](#behind-a-proxy-or-cdn-read-this)
- [Flood (DDoS) protection](#flood-ddos-protection)
- [Protect a form](#protect-a-form)
- [Protect your API](#protect-your-api)
- [Change the blocked page](#change-the-blocked-page)
- [More than one server](#more-than-one-server)
- [Updating](#updating)
- [When something goes wrong](#when-something-goes-wrong)
- [What abhi can't do](#what-abhi-cant-do)

## Set it up

**1. Make a secret.** Any long random text works, at least 16 characters. This prints a good one:

```
openssl rand -base64 32
```

Save it as an environment variable called ABHI_SECRET. Keep it private: whoever has it can make their own passes.

**2. Install abhi** (Node 20 or newer, Bun or Deno):

```
npm install @astrine-works/abhi
```

**3. Add it to your server.** Pick yours:

[Express](#express) · [Fastify](#fastify) · [Plain Node](#plain-node) · [Hono](#hono) · [Bun](#bun) · [Deno](#deno) · [Cloudflare Workers](#cloudflare-workers) · [Something else](#something-else)

### Express

```js
import express from "express";
import { abhi } from "@astrine-works/abhi";
import { harden } from "@astrine-works/abhi/node";

const app = express();
const guard = abhi({ secret: process.env.ABHI_SECRET, shield: true });

app.use(guard.node()); // before your routes, static files and body parsers
app.get("/", (req, res) => res.send("your page"));

harden(app.listen(process.env.PORT || 3000), guard);
```

Order matters: whatever comes before **guard.node()** isn't protected.

### Fastify

```js
import Fastify from "fastify";
import { abhi } from "@astrine-works/abhi";
import { harden } from "@astrine-works/abhi/node";

const app = Fastify();
const guard = abhi({ secret: process.env.ABHI_SECRET, shield: true });
const protect = guard.node();

app.addHook("onRequest", (request, reply, done) => {
  protect(request.raw, reply.raw, done);
});
app.get("/", async () => "your page");

harden(app.server, guard);
await app.listen({ port: process.env.PORT || 3000, host: "0.0.0.0" });
```

### Plain Node

```js
import { createServer } from "node:http";
import { abhi } from "@astrine-works/abhi";
import { harden } from "@astrine-works/abhi/node";

const guard = abhi({ secret: process.env.ABHI_SECRET, shield: true });
const protect = guard.node();

const server = createServer((req, res) => {
  protect(req, res, (err) => {
    if (err) { // never serve the page when the check itself failed
      res.statusCode = 500;
      return res.end();
    }
    res.end("your page");
  });
});
harden(server, guard).listen(process.env.PORT || 3000);
```

### Hono

On Node:

```js
import { Hono } from "hono";
import { serve } from "@hono/node-server";
import { getConnInfo } from "@hono/node-server/conninfo";
import { abhi } from "@astrine-works/abhi";
import { harden } from "@astrine-works/abhi/node";

const app = new Hono();
const guard = abhi({ secret: process.env.ABHI_SECRET, shield: true });

app.use(async (c, next) => {
  const blocked = await guard.fetch(c.req.raw, { ip: getConnInfo(c).remote.address });
  if (blocked) return blocked;
  await next();
});
app.get("/", (c) => c.text("your page"));

harden(serve({ fetch: app.fetch, port: +(process.env.PORT || 3000) }), guard);
```

On Bun or Deno, import getConnInfo from "hono/bun" or "hono/deno", leave out **harden**, and replace the **serve** line with `export default app` on Bun or `Deno.serve(app.fetch)` on Deno.

### Bun

```js
import { abhi } from "@astrine-works/abhi";

const guard = abhi({ secret: process.env.ABHI_SECRET, shield: true });

Bun.serve({
  port: process.env.PORT || 3000,
  async fetch(request, server) {
    const blocked = await guard.fetch(request, { ip: server.requestIP(request)?.address });
    return blocked || new Response("your page");
  },
});
```

### Deno

```js
import { abhi } from "@astrine-works/abhi";

const guard = abhi({ secret: Deno.env.get("ABHI_SECRET"), shield: true });

Deno.serve({ port: +(Deno.env.get("PORT") || 3000) }, async (request, info) => {
  const blocked = await guard.fetch(request, { ip: info.remoteAddr.hostname });
  return blocked || new Response("your page");
});
```

### Cloudflare Workers

This puts abhi in front of a site you already have.

1. Copy the [examples/cloudflare](../examples/cloudflare) folder into a new project.
2. Install abhi there with the same command as above.
3. Open wrangler.jsonc and add your domain under "routes".
4. Run **npx wrangler secret put ABHI_SECRET** and paste your secret.
5. Run **npx wrangler deploy**.

The example already turns on flood protection and shares bans and limits across all of Cloudflare's servers.

### Something else

Any JavaScript server works if you can run code before it answers. There are two ways in:

- It gives you Node's **req** and **res**: call **guard.node()**, as in the plain Node example.
- It gives you a **Request**: ask **guard.fetch(request, { ip })** first. If it hands you a response, send that. If it hands you nothing, the visitor is fine and you serve your page.

Always pass the visitor's IP address. Without it, abhi can't rate limit or ban anyone.

### Only protect part of a site

```js
abhi({ secret, protect: (ctx) => /^\/members(\/|$)/i.test(ctx.url.pathname) });
```

Return true for what should be protected. This covers `/members` and everything below it. The `i` ignores case, because Express and some other routers treat `/Members` the same as `/members`. Mount abhi for the whole site and choose here. If you'd rather mount it under one path, read about [prefix](configuration.md#prefix) first.

## Check that it works

1. Open your site in a normal browser. You should see the checking screen, then your page.
2. Ask for the same page with a program. You should get "403", not your page:

```
curl -i https://example.com/
```

3. Try it on a phone, and over mobile data.
4. Look at the address abhi sees. It should be your own, not your proxy's:

```js
abhi({ secret, log: (event) => console.log(event.type, event.ip, event.reasons) });
```

## Search engines and link previews

Google, Bing and other search engines get in without the checking screen, so people can find your site. abhi checks that Google really is Google, so bots can't get in by using its name.

**Is your site private?** Then keep them out, or your pages can show up in search results:

```js
abhi({ secret, allowSearchEngines: false });
```

Links to your site won't show a preview in Discord, Slack, WhatsApp and so on. To allow that:

```js
abhi({ secret, bots: { preview: "allow" } });
```

Those can't be checked. Anyone who claims to be a preview bot gets in, so only do this if your pages may be seen by everyone.

[All bot categories](configuration.md#bots)

## Behind a proxy or CDN (read this)

If Nginx, Caddy, a load balancer or a CDN sits in front of your server, abhi sees the proxy's address for every visitor. They all end up sharing one rate limit, and real people get turned away.

Tell abhi how many proxies are in front of it:

```js
abhi({ secret, trustProxy: 1 });
```

Use **"cloudflare"** instead of a number if Cloudflare is the only thing in front. The Workers example already does this.

Only turn this on if visitors can't reach your server directly. Otherwise they can fake their address.

[Ready-made Nginx and Caddy setups](hosting.md#behind-a-proxy-or-cdn)

## Flood (DDoS) protection

These are always on, with the limits for `protection: "balanced"`:

| What | Limit |
| --- | --- |
| New browser checks per visitor | 40 a minute |
| Answers submitted per visitor | 30 a minute |
| Requests from one pass | 1200 a minute |
| Requests from one address, all passes together | 6000 a minute |

An office or school often shares one address. **Many students behind one school network?** Set `protection: "relaxed"`: it raises these and the other limits, makes the puzzle a little easier and raises the flood thresholds. A **small portfolio** can use `protection: "strict"` for tighter limits, a harder puzzle and a lower flood threshold. [Protection levels](configuration.md#protection) shows every number. If real visitors still hit individual limits, [raise them](hosting.md#tuning-the-limits).

**shield: true** adds two more defences. Neither one touches people who already have a pass.

- **Attack mode.** When more than 600 new visitors arrive in a minute, from at least 100 addresses, the puzzle gets 4 times harder and new passes only last 15 minutes. It switches off by itself once things have been calm for 5 minutes.
- **Waiting line.** Past 100 new visitors in a single second, the extras get a tiny "busy" page that retries on its own after a few seconds. Browsers that waited get in through a separate, wider line, so a flood can't keep them out by being faster.

These count per server, and a popular site may need them higher:

```js
abhi({ secret, shield: { attackAt: 3000, maxNewPerSecond: 500 } });
```

A harder puzzle also means a longer wait for real visitors on old phones. [All shield settings](configuration.md#shield)

**harden** closes connections that are slow, unused or too many. Use it when visitors connect straight to your Node server.

A big enough flood clogs your internet connection before abhi ever sees it. For that you need a CDN, or a host that filters attacks. Cloudflare includes it on the free plan.

### Hosting without Cloudflare

You can. In short:

1. Pick a host with DDoS filtering.
2. Use **shield: true** and **harden**, or put Nginx or Caddy in front.
3. Load abhi's firewall rules.
4. Close every port you don't need.

[Hosting](hosting.md) goes through each step, what to do during an attack, and how to test your setup.

## Protect a form

Use this for sign-ups, comments and contact forms. It adds an "i'm not a robot" button.

On your page:

```html
<script src="/.abhi/widget.js" defer></script>
<form method="post" action="/signup">
  <abhi-widget></abhi-widget>
  <button>Sign up</button>
</form>
```

On your server, check it before doing anything with the form:

```js
app.post("/signup", express.urlencoded({ extended: false }), async (req, res) => {
  const { ok } = await guard.validate(req.body["abhi-token"], req);
  if (!ok) return res.status(403).send("please tick the box");
  res.send("welcome");
});
```

Each tick works once and expires after 5 minutes. Pass **req** as well, as above: the tick then only counts from the browser and network it was made in, so nobody can have them solved somewhere else. If your page sends the form with a script, call **reset()** on the widget afterwards. [More about the widget](reference.md#the-form-widget)

This also works on pages without the checking screen. Keep **app.use(guard.node())**, because it serves the button's script, and exempt the pages with **protect**.

## Protect your API

People without a pass are already refused. To also limit how often one visitor can call something:

```js
app.post("/api/comment", guard.api({ limit: 10 }).node(), postComment);
```

That allows 10 calls a minute from each visitor, and refuses requests sent from other websites.

For sensitive actions, add **captcha: true**. Each call then needs a fresh tick from the button above, sent in a request header named x-abhi-token.

Routes with the same settings share one limit. Give them a **name** to count them separately. [All api settings](reference.md#guardapioptions)

When someone's pass runs out, your page's requests start failing. Reload the page so they get a new one:

```js
if (response.headers.get("x-abhi") === "challenge") location.reload();
```

A form that's sent after the pass ran out fails as well, and what was typed is lost. For long forms, save a draft in the browser.

### API on another domain

A pass only works on the exact host that gave it. If your page is on www.example.com and your API on api.example.com, the API never sees the pass, and requests to it fail. Serve the API from the same host (www.example.com/api), or exempt it with **protect** and secure it another way.

### WebSockets

These skip normal middleware, so check them yourself:

```js
import { WebSocketServer } from "ws";

const sockets = new WebSocketServer({ noServer: true });

const origins = ["https://example.com"]; // your site, as in the address bar

server.on("upgrade", async (req, socket, head) => {
  socket.on("error", () => {}); // without this, a connection that breaks here ends the process
  const ok = origins.includes(req.headers.origin) && (await guard.isVerified(req).catch(() => false));
  if (!ok) return socket.destroy();
  sockets.handleUpgrade(req, socket, head, (ws) => ws.send("hello"));
});
```

### Webhooks and apps

Payment notifications, other servers and phone apps aren't browsers, so they can't pass the check. Leave their paths unprotected and verify them some other way:

```js
abhi({ secret, protect: (ctx) => !ctx.url.pathname.startsWith("/webhooks/") });
```

The same goes for uptime monitors and health checks. Allowing their address isn't enough, because abhi also blocks them by name.

## Change the blocked page

Put an index.html, with any css and images it needs, in a folder:

```js
abhi({ secret, blocked: "./blocked" });
```

Or just change the words:

```js
abhi({ secret, blocked: { heading: "nope", message: "this page is for people" } });
```

[Redirects, placeholders and more](configuration.md#blocked)

## More than one server

abhi remembers bans, limits and used puzzles in memory. With several servers, or several copies on one server, each one only knows its own, so they need to share.

- **Cloudflare Workers:** the example already does it.
- **Anything else:** use Redis or Valkey, and give every server the same secret.

[How to set it up](hosting.md#more-than-one-process-or-server)

## Updating

Run the install command again, then check what changed since your version.

From 0.4:

- **Node 20 or newer.** Node 18 never worked: every check failed.
- **Settings are checked at startup.** A misspelled name or action under `bots`, `networks`, `ranges`, `thresholds` or `rateLimit`, a text value for `trustProxy`, or a bad range now throws where it used to be ignored.
- A bot you `"allow"` by user agent can still read pages, but no longer skips `guard.api()`.
- A list in `ranges.block` now wins over a bot you allow.
- `protect` no longer exempts a path spelled with `//`, needless escapes or a hidden `..` unless its plain spelling is exempt too.
- Bans for strikes and the trap link no longer cut off visitors who already hold a pass at the same address. Bans set by hand still do.
- New: the [panel](configuration.md#panel).
- Fixed: visitors at 150% or 175% display scaling, or using an iPad's desktop view, were blocked.

From 0.3:

- **Search engines are now let in by default.** If your site is private, set **allowSearchEngines: false**.
- If you had already turned allowSearchEngines on: servers rented from Google could pass as Googlebot, and on Cloudflare Workers the real Googlebot was blocked. Both are fixed.
- One address is now limited to 6000 requests a minute. See [clientLimit](configuration.md#clientlimit).
- If visitors connect straight to your Node server, add [harden](configuration.md#harden).
- With the shield on, visitors over the limit now wait in line for 2 to 5 seconds, and get a second cookie (abhi_pass_wait) while they do. Mention it if your privacy policy lists cookies.
- With the shield on, a flood of blocked bots gets a one-line answer instead of your custom blocked page.
- Fixed: pages with a #section in their address got stuck after the check, and the form button didn't work again after reset().

From 0.1:

- **trustProxy: true** now means exactly one proxy. If you have two (say a CDN and Nginx), use 2.
- One pass is now limited to 1200 requests a minute. See [passLimit](configuration.md#passlimit).
- If you wrote your own Node server around abhi, stop the request when the middleware passes you an error. Serving the page anyway lets people skip the check.

## When something goes wrong

Start with the log. It says why:

```js
abhi({ secret, log: (event) => console.log(event.type, event.ip, event.reasons) });
```

[What the reasons mean](reference.md#reasons-and-scores)

| Problem | Fix |
| --- | --- |
| Lots of real people see "too many attempts" or "rate-limited" | You're behind a proxy. Set trustProxy. |
| "Couldn't verify your browser" for everyone, and the log says binding | Their address changes between requests. Check trustProxy. |
| "Couldn't verify your browser" for everyone, and the log says nothing | The proxy changes the Host header. It has to be the one in the address bar. |
| The log says bad-challenge | Your servers have different secrets, or the secret just changed. |
| The checking screen never finishes | Something answers /.abhi/ before abhi does. Put abhi first. |
| "Cookies seem to be blocked" | The visitor needs to allow cookies for your site. |
| Everyone gets re-checked after a restart | Set a secret. Without one, abhi makes a new one every start. |
| Your site vanished from Google | Look for rdns:failed in the log. If the address next to it is your proxy's, set trustProxy. Also check that allowSearchEngines isn't off. |
| Your private site shows up on Google | Set allowSearchEngines to false. Then ask Google to remove the pages. |
| A payment webhook or uptime monitor stopped working | Leave its path unprotected. |
| Requests from another domain fail | See [API on another domain](#api-on-another-domain). |
| "Busy right now" on a normal day | Raise shield.maxNewPerSecond. |
| One person is always blocked | Ask for the code at the bottom of the page, and find it in your log. Privacy extensions that fake the browser's details are a common cause. |
| You're blocked while testing with a script | That's the point. Test in a normal browser. |
| You see the harder puzzle with DevTools open | Close them. They look like automation. |

## What abhi can't do

- A determined person who studies abhi can fake a passing browser. They still have to solve every puzzle and stay under the limits.
- It can't stop a flood that is bigger than your server's internet connection, or one from a botnet large enough to look like a real crowd. Nothing makes a website unbreakable.
- It can't stop filtering software installed on a visitor's own device.
- It needs JavaScript and cookies. Visitors without them can't get in.
- It isn't a login. A pass says "this is a browser", not who it belongs to.
