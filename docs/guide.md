# abhi guide

abhi keeps bots off your website.

A new visitor sees a "checking your browser" screen for about half a second. Their browser solves a small puzzle and shows that nothing is automating it. Then they get a pass, usually good for 6 hours, and browse normally. Scrapers, crawlers, headless browsers and web-filter bots get blocked.

- [Set it up](#set-it-up)
- [Behind a proxy or CDN](#behind-a-proxy-or-cdn-read-this)
- [Flood (DDoS) protection](#flood-ddos-protection)
- [Protect a form](#protect-a-form)
- [Protect your API](#protect-your-api)
- [More than one server](#more-than-one-server)
- [Updating from 0.1](#updating-from-01)
- [When something goes wrong](#when-something-goes-wrong)
- [What abhi can't do](#what-abhi-cant-do)

## Set it up

First, make a secret: any long random text, at least 16 characters. Keep it private and save it as an environment variable called ABHI_SECRET.

Then pick where your site runs.

### Node with Express

Install it:

```
npm install @astrine-works/abhi
```

Add it above your own routes:

```js
import express from "express";
import { abhi } from "@astrine-works/abhi";

const app = express();
const guard = abhi({ secret: process.env.ABHI_SECRET, shield: true });
app.use(guard.node());
```

That's it. Every page is now protected.

### Bun, Deno or Hono

Ask abhi about each request first. If it hands you a response, send that. If it hands you nothing, the visitor is fine and you serve your page.

```js
const guard = abhi({ secret: process.env.ABHI_SECRET, shield: true });

Bun.serve({
  async fetch(request, server) {
    const blocked = await guard.fetch(request, { ip: server.requestIP(request)?.address });
    return blocked || new Response("your page");
  },
});
```

Always pass the visitor's IP address. Without it, abhi can't rate limit or ban anyone.

### Cloudflare Workers

This puts abhi in front of a site you already have.

1. Copy the [examples/cloudflare](../examples/cloudflare) folder into a new project.
2. Install abhi there with the same command as above.
3. Open wrangler.jsonc and add your domain under "routes".
4. Run **npx wrangler secret put ABHI_SECRET** and paste your secret.
5. Run **npx wrangler deploy**.

The example already turns on flood protection and shares bans and limits across all of Cloudflare's servers.

## Behind a proxy or CDN (read this)

If Nginx, Caddy, a load balancer or a CDN sits in front of your server, abhi sees the proxy's address for every visitor. They all end up sharing one rate limit, and real people get turned away.

Tell abhi how many proxies are in front of it:

```js
abhi({ secret, trustProxy: 1 });
```

Use **"cloudflare"** instead of a number if Cloudflare is the only thing in front. The Workers example already does this.

Only turn this on if visitors can't reach your server directly. Otherwise they can fake their address.

## Flood (DDoS) protection

### Always on

| What | Limit |
| --- | --- |
| New browser checks per visitor | 40 a minute |
| Answers submitted per visitor | 30 a minute |
| Requests from one pass | 1200 a minute |

If your pages load a lot of files and real visitors hit the last limit, raise it with **passLimit**.

### The shield

Add **shield: true** to get two more defences. Neither one touches people who already have a pass.

- **Attack mode.** When more than 600 new visitors arrive in a minute, the puzzle gets 4 times harder and new passes only last 15 minutes. It switches off by itself once things have been calm for 5 minutes.
- **Overflow.** Past 100 new visitors in a single second, the extras get a tiny "busy" page that retries on its own.

These numbers count per server. A popular site may need them higher:

```js
abhi({ secret, shield: { attackAt: 3000, maxNewPerSecond: 500 } });
```

| Setting | Normal value | Meaning |
| --- | --- | --- |
| attackAt | 600 | New visitors per minute that start attack mode |
| attackMs | 300000 | How long attack mode lasts, in milliseconds |
| extraBits | 2 | How much harder the puzzle gets. Each step doubles the work. |
| attackPassTTL | 900 | How long a pass lasts during an attack, in seconds |
| maxNewPerSecond | 100 | New visitors per second before the busy page |

A harder puzzle also means a longer wait for real visitors on old phones.

### In front of abhi

A big enough flood clogs your internet connection before abhi ever sees it. Put a CDN or your host's DDoS protection in front. Cloudflare includes it on the free plan.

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
const { ok } = await guard.validate(req.body["abhi-token"]);
if (!ok) return res.status(403).send("please tick the box");
```

Each tick works once and expires after 5 minutes. (Express needs express.urlencoded() turned on to read form fields.)

## Protect your API

People without a pass are already refused. To also limit how often one visitor can call something:

```js
app.post("/api/comment", guard.api({ limit: 10 }).node(), postComment);
```

That allows 10 calls a minute from each visitor, and refuses requests sent from other websites.

For sensitive actions, add **captcha: true**. Each call then needs a fresh tick from the button above, sent in a request header named x-abhi-token.

Routes with the same settings share one limit. Give them a **name** to count them separately.

When someone's pass runs out, your page's requests start failing. Reload the page so they get a new one:

```js
if (response.headers.get("x-abhi") === "challenge") location.reload();
```

### Webhooks and apps

Payment notifications, other servers and phone apps aren't browsers, so they can't pass the check. Leave their paths unprotected and verify them some other way:

```js
abhi({ secret, protect: (ctx) => !ctx.url.pathname.startsWith("/webhooks/") });
```

## More than one server

abhi remembers bans, limits and used puzzles in memory. With several servers, each one only knows its own, so they need to share.

- **Cloudflare Workers:** the example already does it.
- **Anything else:** use Redis or Valkey, and give every server the same secret.

```js
import { redisStore } from "@astrine-works/abhi/redis";

const store = redisStore((...args) => client.sendCommand(args)); // node-redis
abhi({ secret, store });
```

With ioredis, send commands with client.call(...args) instead.

## Updating from 0.1

Run the install command again, then check these:

- **trustProxy: true** now means exactly one proxy. If you have two (say a CDN and Nginx), use 2.
- One pass is now limited to 1200 requests a minute. See **passLimit** above.
- If you wrote your own Node server around abhi, stop the request when the middleware passes you an error. Serving the page anyway lets people skip the check.

## When something goes wrong

| Problem | Fix |
| --- | --- |
| Lots of real people see "too many attempts" or "rate-limited" | You're behind a proxy. Set trustProxy. |
| "Cookies seem to be blocked" | The visitor needs to allow cookies for your site. |
| Everyone gets re-checked after a restart | Set a secret. Without one, abhi makes a new one every start. |
| A payment webhook stopped working | Leave its path unprotected (see above). |
| You're blocked while testing with a script | That's the point. Test in a normal browser. |

Want to know why someone was blocked? Add a log function and read the reasons:

```js
abhi({ secret, log: (event) => console.log(event.type, event.ip, event.reasons) });
```

## What abhi can't do

- A determined person who studies abhi can fake a passing browser. They still have to solve every puzzle and stay under the limits.
- It can't stop a network-sized flood by itself.
- It can't stop filtering software installed on a visitor's own device.

Every setting is listed in the [README](../README.md).
