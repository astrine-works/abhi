# abhi

**Memory-hard proof-of-work bot protection.** abhi puts an invisible "checking your browser" screen in front of your site, and ships a one-click captcha for your forms. It stops crawlers, web-filter classifiers, scrapers and headless browsers left at their defaults. A bot set up to look like a browser [gets through](#limits). Real visitors wait about half a second.

![abhi's checking screen: a thin progress ring next to the site name, then a filled check and "verified"](docs/checking.png)

| | |
|---|---|
| **[Guide](docs/guide.md)** | set it up on Express, Fastify, Node, Hono, Bun, Deno or Workers, in plain language |
| **[Configuration](docs/configuration.md)** | every option, its default, and when to change it |
| **[Reference](docs/reference.md)** | methods, the form widget, responses, log events, scores, stores, cookies |
| **[Hosting](docs/hosting.md)** | Nginx, Caddy, Cloudflare or none of them, firewall rules, what to do in an attack |

- **No content without a real browser.** Unverified requests get a tiny `noindex` page with nothing to scrape or categorize.
- **Search engines still find you.** Google, Bing and others are let in after a DNS check proves it's really them. [Turn it off](docs/configuration.md#allowsearchengines) for private sites.
- **Proof of work that browsers solve at native speed.** scrypt in a WASM module that abhi assembles at runtime. Native solvers get no speed edge.
- **Catches off-the-shelf automation.** Headless Puppeteer, Playwright and Selenium as they come, jsdom and the puppeteer-extra stealth plugin get caught. A headless browser configured to look ordinary [does not](#limits).
- **Stops rewriting web proxies.** Service-worker proxies such as dynamo have to drop your Content Security Policy, and the checking screen notices.
- **Knows the filters.** Securly, Deledao, GoGuardian, Lightspeed, Cisco, Zscaler, Fortiguard, iboss and dozens more are blocked on sight.
- **Holds up in a flood.** Per-client limits, a waiting line for new visitors, and connection-level protection for Node servers with no CDN in front.
- **Fits the crowd.** `protection: "relaxed"` gives schools and shared networks more room; `"strict"` tightens limits, puzzles and flood thresholds for a small portfolio.
- **A panel.** See what's being refused and why at `/.abhi/panel`.
- **Zero dependencies.** One import works on Node, Express, Fastify, Bun, Deno, Cloudflare Workers and Hono.

## Quick start

```bash
npm install @astrine-works/abhi
```

```js
import express from "express";
import { abhi } from "@astrine-works/abhi";

const app = express();
const guard = abhi({
  secret: process.env.ABHI_SECRET, // >= 16 chars, same on every instance
  shield: true,                    // flood protection
});

app.use(guard.node());
app.get("/", (req, res) => res.send("only humans see this"));
app.listen(3000);
```

That's it. Every page is now behind the checking screen. A visitor who passes gets a signed cookie and isn't checked again for 6 hours.

Before you go live:

- **Private site?** Set `allowSearchEngines: false`. Real search engines are let in by default.
- **Behind a proxy or CDN?** Set [`trustProxy`](docs/configuration.md#trustproxy), or all your visitors share one rate limit.
- **Visitors connect straight to Node?** Add [`harden`](docs/configuration.md#harden) and the [firewall rules](docs/hosting.md#firewall-rules).
- **Webhooks, apps or uptime monitors?** Exempt them with [`protect`](docs/configuration.md#protect).
- **Many students behind one school network?** Start with [`protection: "relaxed"`](docs/configuration.md#protection).
- **More than one process?** Share a [`store`](docs/configuration.md#store).

**Web-standard servers** (Bun, Deno, Hono: anything with `Request` / `Response`):

```js
Bun.serve({
  async fetch(request, server) {
    const blocked = await guard.fetch(request, { ip: server.requestIP(request)?.address });
    if (blocked) return blocked;           // the checking screen, a block, or an abhi endpoint
    return new Response("only humans see this");
  },
});
```

On Cloudflare Workers, use [`examples/cloudflare`](examples/cloudflare), which shares state through a Durable Object. The [guide](docs/guide.md#set-it-up) has the rest.

**Form captcha** (for sign-ups, comments, contact forms):

```html
<script src="/.abhi/widget.js" defer></script>
<form method="post" action="/signup">
  <abhi-widget></abhi-widget>   <!-- adds a hidden "abhi-token" input -->
  <button>sign up</button>
</form>
```

```js
const { ok } = await guard.validate(req.body["abhi-token"], req); // tokens are single use
```

**API routes** already refuse visitors without a pass. This adds a limit per visitor:

```js
app.post("/api/comment", guard.api({ limit: 10 }).node(), postComment);
```

**Panel** (read-only, password protected, [details](docs/configuration.md#panel)):

```js
abhi({ secret, panel: { password: process.env.ABHI_PANEL_PASSWORD } });
```

## How it stops bots

Seven layers, cheapest first. A request has to clear all of them.

1. **Known bots by user agent.** Web filters and URL classifiers, security scanners, AI crawlers, SEO bots, link previewers, HTTP libraries and headless frameworks get blocked before any challenge. Phone models like "Cubot" and in-app browsers are deliberately not matched.
2. **Networks.** Built-in egress ranges for filter and security vendors (Cisco, Zscaler, Palo Alto, Censys) get a harder puzzle by default, or a block if you set it. Add your own datacenter, block and allow lists.
3. **Header consistency.** Browsers are very regular about `Accept-Language`, `Sec-Fetch-*` and client hints, and their versions agree. A Chrome UA from a scraper usually gets these wrong.
4. **No content without JS.** The checking page carries no site content. Anything that doesn't execute JavaScript stops here.
5. **Environment checks inside the page:**
   - DevTools-protocol detection (Puppeteer, Playwright and Selenium 4 all enable it)
   - `navigator.webdriver` and automation globals (chromedriver `cdc_`, Playwright, Phantom, …)
   - `document.all` and real-layout probes, which DOM emulators like jsdom and happy-dom can't pass
   - the JS engine's own error messages vs. the browser the UA claims to be
   - **clean-realm reads**: a fresh iframe's native getters, called on the page's own `navigator` and WebGL objects, see through JS-level spoofing, including a patched `toString`
   - the worker's own view of the GPU and `navigator`, since automation init-scripts don't reach workers
   - no pointer device, software GPU, headless screen defaults
   - a frame with its own Content Security Policy, which a rewriting web proxy has to disarm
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
| headless Chrome + spoofed UA | gets the checking page, then blocked by the in-page checks, score 83 |
| headless Chrome over CDP, Puppeteer-style | blocked, score 110 |
| puppeteer-extra-plugin-stealth 2.11.2 headless | blocked, score 245 |
| puppeteer-extra-plugin-stealth 2.11.2, headful on a real desktop with a GPU | blocked, score 150: the stealth patches show up as page vs. worker mismatches |
| headless Chrome 150 with launch flags only, no script patches ([below](#limits)) | **passes**: score 0 with a GPU; without one, score 30 and one harder puzzle |
| real desktop Chrome, no automation | **passes**: score 0, 553ms, no step-up |

**Floods, with nothing in front.** Node on one core with `shield: true`, attacked by 6 other cores from real, separate addresses. *Members* already have a pass, *visitors* are new and have to solve the puzzle. The numbers are how many got their page. Runs last 12 seconds, or 30 (†) and 25 (‡). Reproduce with [`npm run flood`](docs/hosting.md#test-it-yourself) (Linux).

| attack | rate | 0.3.0 members | 0.3.0 visitors | 0.5.0 members | 0.5.0 visitors |
|---|---|---|---|---|---|
| one address, page flood | 11k → 29k/s | 25% | 0% | 100% | 100% |
| botnet, page flood † | 9k/s | 100% | 0% | 100% | 100% |
| botnet that waits in line like a browser ‡ | 2.4k/s | not tested | not tested | 100% | 100% |
| botnet, junk answers † | 6k/s | 100% | 0% | 100% | 100% |
| 60 addresses downloading abhi's scripts | 8k → 19k/s | 24% | 0% | 100% | 100% |
| slowloris, 12,000 connections | | 28% | 25% | 100% | 100% |
| 12,000 uploads that never finish | 5.5k/s | not tested | not tested | 99% | 100% |

The last one is new: 0.4.0 served 16% of members and no visitors under it.

Members do feel a botnet flood: their median page went from 1ms to about 0.3s while it saturated the core.

## Limits

- **abhi is not network-level DDoS protection.** The rate limits, shield, `harden` and firewall rules handle floods that reach your server. A flood bigger than your uplink is decided before that, and no software on the server can change it. Use a host with DDoS filtering, or a CDN.
- **A big enough botnet still wins.** Request floods are bounded per address, so the attacker needs more addresses. Thousands of machines that each behave like a browser are, one by one, indistinguishable from a crowd.
- **The environment report is client-side.** Everything in it can be forged except the [layout probe](docs/reference.md#the-layout-probe), which has to be computed. That stops plain scripts and jsdom, not a bot author who reads the source: a purpose-built CSS engine of about a hundred lines passes. So does a real, headed browser driven by a program, with a few lines of code. Either way they pay full scrypt cost per identity, and per-IP strikes and rate limits cap their throughput.
- **A headless browser with the right launch flags passes.** Chrome 150 with an ordinary user agent, `navigator.webdriver` turned off, and a pointer and screen size declared on the command line gets in without any script patching, with or without a GPU. So does a script that asks a browser only for the [layout probe](docs/reference.md#the-layout-probe)'s boxes and makes up the rest. The checks catch tools as they come, not someone who configures them to get past.
- **Headful Chrome driven over CDP without stealth patches,** on a real desktop with a GPU, only trips the CDP probe. It gets the harder puzzle, not a block. The same goes for a real person with DevTools open.
- **Filter vendors don't publish their crawler UAs,** and many crawl with ordinary browser UAs. Against those, layers 3 to 6 do the work, not the UA list.
- **On-device filter extensions** read pages after the user is already in. Server-side protection can't stop that.
- **The filter-vendor IP ranges are best-effort.** Real users behind those vendors' proxies egress from them too, which is why the default is "harder", not "block".
- **abhi is not a replacement for Cloudflare or any other CDN.** It protects your origin from bots and small-to-medium floods. A flood routed through your CDN reaches your server as real traffic from the CDN's own addresses — no firewall or rate limit on your server can tell it apart. abhi degrades it (shield, shedding, rate limits), but the CDN does the TLS and HTTP work for the attacker. Use the CDN's own DDoS controls (Cloudflare's Under Attack Mode, rate limiting rules, WAF) to stop large floods at the edge.

## Project layout

```
src/server/   guard, risk scoring, bot database, tokens, pages, blocked screen, panel, shield, Node hardening, Redis and Cloudflare stores
src/client/   checking-screen script, environment checks, worker pool, widget
src/shared/   scrypt (JS), the WASM ROMix emitter, signal masking
docs/         guide, configuration, reference, hosting
examples/     demo server, firewall rules, Cloudflare Worker and an example blocked folder
scripts/      build (bundles the client into src/server/assets.js), bench and flood test
test/         node:test suite
```

## Develop

Rebundle the browser code into `src/server/assets.js` after changing `src/client`, `src/shared` or `src/server/probe.js` (needs [Bun](https://bun.sh)):

```bash
bun scripts/build.mjs
```

Run the tests:

```bash
npm test
```

After changing the layout probe, open this in every browser you can get (a wrong answer is a blocked visitor):

```bash
node scripts/probe.mjs
```

Attack it. Everything stays inside a private network namespace on your machine (Linux only, [more](docs/hosting.md#test-it-yourself)):

```bash
npm run flood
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
