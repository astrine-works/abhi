# abhi

**Memory-hard proof-of-work bot protection.** abhi puts an invisible "checking your browser" screen in front of your site, and ships a one-click captcha for your forms. Crawlers, web-filter classifiers, headless browsers and scrapers get stopped. Real visitors wait about half a second.

![abhi's checking screen: a thin progress ring next to the site name, then a filled check and "verified"](docs/checking.png)

- **No content without a real browser.** Unverified requests get a tiny `noindex` page with nothing to scrape or categorize.
- **Proof of work that browsers solve at native speed.** scrypt in a WASM module that abhi assembles at runtime. Native solvers get no speed edge.
- **Sees through automation.** Puppeteer, Playwright, Selenium, jsdom and the puppeteer-extra stealth plugin get caught by in-page checks.
- **Knows the filters.** Securly, Deledao, GoGuardian, Lightspeed, Cisco, Zscaler, Fortiguard, iboss and dozens more are blocked on sight.
- **Zero dependencies.** One import works on Node, Express, Bun, Deno, Cloudflare Workers and Hono.

## Quick start

```bash
npm install github:x8rr/abhi
```

```js
import express from "express";
import { abhi } from "abhi";

const app = express();
const guard = abhi({ secret: process.env.ABHI_SECRET }); // >= 16 chars, same on every instance

app.use(guard.node());
app.get("/", (req, res) => res.send("only humans see this"));
app.listen(3000);
```

That's it. Every page is now behind the checking screen. A visitor who passes gets a signed cookie and isn't checked again for 6 hours.

**Web-standard runtimes** (Bun, Deno, Cloudflare Workers, Hono: anything with `Request` / `Response`):

```js
export default {
  async fetch(request, env, ctx) {
    const blocked = await guard.fetch(request, { ip: request.headers.get("cf-connecting-ip") });
    if (blocked) return blocked;           // the checking screen, a block, or an abhi endpoint
    return new Response("only humans see this");
  },
};
```

**Form captcha** (for sign-ups, comments, contact forms):

```html
<script src="/.abhi/widget.js" defer></script>
<form method="post" action="/signup">
  <abhi-widget></abhi-widget>   <!-- adds a hidden "abhi-token" input -->
  <button>sign up</button>
</form>
```

```js
const { ok } = await guard.validate(req.body["abhi-token"]); // tokens are single use
```

## Protecting API endpoints

The global middleware already answers unverified API calls with a JSON `401` (`abhi_required`). `guard.api()` adds limits to a single route:

```js
app.post("/api/save", guard.api({ limit: 30 }).node(), handler);                 // 30 calls a minute
app.post("/api/signup", guard.api({ limit: 5, captcha: true }).node(), handler); // one captcha per call
```

```js
// Web-standard runtimes
const refused = await saveLimit.fetch(request, { ip }); // saveLimit = guard.api({ limit: 30 })
if (refused) return refused;
```

Each route refuses known bots and banned clients, rate limits per IP (per /64 on IPv6), refuses cross-origin writes, and needs the pass cookie. With `captcha: true` it needs a widget token in the `x-abhi-token` header in place of the cookie:

```js
const widget = document.querySelector("abhi-widget");
await fetch("/api/signup", { method: "POST", headers: { "x-abhi-token": widget.token }, body });
widget.reset(); // tokens are single use
```

On the page, reload when a pass has expired, so the checking screen can renew it:

```js
if (res.headers.get("x-abhi") === "challenge") location.reload();
```

Options: `limit` (60), `windowMs` (60000), `captcha` (false), `name` (rate-limit key; set it if instances sharing a store register routes in a different order).

Webhooks and server-to-server or mobile clients can't run the checking screen. Exclude those paths with `protect` and authenticate them yourself. WebSocket upgrades don't pass through middleware, so check them with `guard.isVerified()`.

## How it stops bots

Seven layers, cheapest first. A request has to clear all of them.

1. **Known bots by user agent.** Web filters and URL classifiers, security scanners, AI crawlers, SEO bots, link previewers, HTTP libraries and headless frameworks get blocked before any challenge. Phone models like "Cubot" and in-app browsers are deliberately not matched.
2. **Networks.** Built-in egress ranges for filter and security vendors (Cisco, Zscaler, Palo Alto, Censys) get a harder puzzle by default, or a block if you set it. Add your own datacenter, block and allow lists.
3. **Header consistency.** Browsers are very regular about `Accept-Language`, `Sec-Fetch-*` and client hints, and their versions agree. A Chrome UA from a scraper usually gets these wrong. One example: headless Chrome with a spoofed UA sends client hints that disagree with the UA.
4. **No content without JS.** The checking page carries no site content. Anything that doesn't execute JavaScript stops here.
5. **Environment checks inside the page:**
   - DevTools-protocol detection (Puppeteer, Playwright and Selenium 4 all enable it)
   - `navigator.webdriver` and automation globals (chromedriver `cdc_`, Playwright, Phantom, …)
   - `document.all` and real-layout probes, which DOM emulators like jsdom and happy-dom can't pass
   - the JS engine's own error messages vs. the browser the UA claims to be
   - **clean-realm reads**: a fresh iframe's native getters, called on the page's own `navigator` and WebGL objects, see through JS-level spoofing, including a patched `toString`
   - the worker's own view of the GPU and `navigator`, since automation init-scripts don't reach workers
   - no pointer device, software GPU, headless screen defaults
6. **Proof of work.** `scrypt(N=1024, r=1)` costs 128KB of memory per attempt, split into 16 sub-puzzles so solve time stays predictable. Memory-hard work also shrinks the edge GPUs have. Difficulty adapts to risk: clean browsers get the easy tier, and suspicious ones get stepped up to a harder puzzle instead of a false block.
7. **Aftercare.** Tokens are signed, stateless, and bound to the network (/24 or /48) and the UA. Challenges are single use with replay protection. Rate limits, strike-based bans and an invisible `nofollow` honeypot link (which bans link-following crawlers) round it out.

## Measured

All runs on one machine (16-core x86, Chrome 150). Bot runs used the real tools named. PoW numbers come from `node scripts/bench.mjs`.

**vs. CAP** (`@cap.js/server` 4.0.5, defaults), with the same bot for both: a plain Node script, no browser, solving the PoW natively.

| | result |
|---|---|
| CAP | **token issued**: 50 × 4-hex SHA-256 solved in 2.7s on one core, and `validateToken` succeeds. CAP's server only checks the hashes. |
| abhi | **blocked**: the scrypt PoW was solved natively in 1.6s, but the request was rejected because it never ran the page. |

**Attacker's speed edge over a real browser, per core:**

| | edge |
|---|---|
| SHA-256 PoW (CAP-style): native Rust loop vs. browser JS | ~6x (5.24M/s vs. 0.87M/s), more with SIMD or GPUs |
| abhi scrypt: native OpenSSL vs. browser WASM | **~1.0x** (4.7k/s vs. 4.7k/s) |

**Clients:**

| client | result |
|---|---|
| curl, python-requests, Go | blocked by UA, never challenged |
| Securly, Deledao, Cisco, GoGuardian UAs | blocked by UA |
| fake Chrome UA over plain HTTP | gets the empty checking page, no content |
| headless Chrome + spoofed UA | caught before the challenge (client hints disagree with the UA) |
| headless Chrome over CDP, Puppeteer-style | blocked, score 110 |
| puppeteer-extra-plugin-stealth 2.11.2, headless | blocked, score 245 |
| puppeteer-extra-plugin-stealth 2.11.2, headful on a real desktop with a GPU | blocked, score 150: the stealth patches show up as page vs. worker mismatches |
| real desktop Chrome, no automation | **passes**: score 0, 553ms, no step-up |

## Custom blocked screen

Put an `index.html`, plus any css, images or fonts, in a folder:

```js
abhi({ secret, blocked: "./blocked" });
```

- Files in the folder are served at `/.abhi/blocked/…`, and the page gets a `<base href>`, so `<link href="style.css">` just works.
- Placeholders: `{{reason}}`, `{{id}}`, `{{code}}`, `{{host}}`, `{{path}}`, `{{asset}}`, `{{time}}`.
- `{{reason}}` is deliberately coarse. The exact failed check goes to your `log`, never to the bot.

There's a working example in [`examples/blocked/`](examples/blocked/index.html). Other forms:

```js
blocked: { file: "./blocked.html" }            // a single file
blocked: { html: "<h1>nope</h1>" }             // inline (Workers have no filesystem)
blocked: { redirect: true }                    // 303 to /.abhi/blocked
blocked: { redirect: "/denied" }               // 303 to your own route (auto-exempted)
blocked: { redirect: "https://example.com" }   // anywhere
blocked: { heading: "go away", message: "…" }  // reword the built-in page
blocked: { handler: (ctx, { id, reason, code }) => new Response("…", { status: 403 }) }
```

`status` (default 403), `csp` and `reload: true` (re-read the folder on every request, for development) also work. Call `await guard.preload()` at boot so a bad path fails early. Browsers that fail the in-page checks get sent to the same screen.

## Options

| option | default | |
|---|---|---|
| `secret` | random (warns) | HMAC key for challenges and tokens |
| `prefix` | `/.abhi` | endpoint path |
| `tokenTTL` | `21600` | seconds a pass lasts (shorter for risky clients) |
| `bind` | `"subnet"` | bind tokens to the `"subnet"`, the `"exact"` IP, or `"none"` |
| `pow` | `{ N: 1024, r: 1, count: 16, bits: [8, 10, 11] }` | scrypt cost, sub-puzzles, zero bits per risk tier |
| `thresholds` | `{ stepUp: 30, block: 70 }` | risk score cut-offs |
| `bots` | all `"block"` | per category: `"block"`, `"allow"`, `"verify"` (rDNS) or `"challenge"` |
| `allowSearchEngines` | `false` | let Googlebot, Bingbot etc. through after forward-confirmed reverse DNS |
| `ranges` | built-in filter ranges | `{ filter, datacenter, block, allow }` CIDR lists |
| `networks` | `{ filter: "risky", datacenter: "risky" }` | action per range group |
| `trustProxy` | `false` | `true` (one proxy), a hop count, or `"cloudflare"`. The client IP is counted from the right of `X-Forwarded-For`. Only set it if clients can't reach your server directly. |
| `protect` | all | `(ctx) => boolean`: which requests to guard |
| `store` | in-memory | any `{ get, set, add, incr }`. Use Redis or a Durable Object when you run several instances (Cloudflare Workers always does). Not Workers KV: it has no atomic `add`, so solved challenges could be replayed. |
| `log` | none | `(event) => void` with `type`, `ip`, `reasons`, `score`, `id` |
| `blocked` | built-in | see above |
| `brand` | `true` | show the small "abhi · id" footer |

## Limits

- **abhi is not network-level DDoS protection.** A flood that fills your uplink or connection table never reaches your code. Put a CDN or your host's DDoS filtering in front.
- **The environment report is client-side.** A bot author who reverse-engineers abhi and forges a clean report can pass. So can someone driving a real, headed browser on residential IPs. Either way they pay full scrypt cost per identity, and per-IP strikes and rate limits cap their throughput.
- **Headful Chrome driven over CDP without stealth patches,** on a real desktop with a GPU, only trips the CDP probe. It gets the harder puzzle, not a block. The same goes for a real person with DevTools open.
- **Filter vendors don't publish their crawler UAs,** and many crawl with ordinary browser UAs. Against those, layers 3 to 6 do the work, not the UA list.
- **On-device filter extensions** read pages after the user is already in. Server-side protection can't stop that.
- **The filter-vendor IP ranges are best-effort.** Real users behind those vendors' proxies egress from them too, which is why the default is "harder", not "block".

## Project layout

```
src/server/   guard, risk scoring, bot database, tokens, pages, blocked screen
src/client/   checking-screen script, environment checks, worker pool, widget
src/shared/   scrypt (JS), the WASM ROMix emitter, signal masking
examples/     demo server and an example blocked folder
scripts/      build (bundles the client into src/server/assets.js) and bench
test/         node:test suite
```

## Develop

Rebundle the browser code into `src/server/assets.js` (needs [Bun](https://bun.sh)):

```bash
bun scripts/build.mjs
```

Run the tests:

```bash
npm test
```

Serve the demo at http://localhost:8787, with the example blocked folder:

```bash
npm run demo
```

Compare abhi's PoW with SHA-256 PoW on your machine:

```bash
node scripts/bench.mjs
```

## License

[MIT](LICENSE)
