# abhi

Memory-hard proof-of-work bot protection. One import gives you:

- **a gate**: an invisible "checking your browser" screen in front of your site
- **a captcha**: `<abhi-widget>` for forms, solved with one click

Crawlers that don't run JavaScript only ever see an empty checking page. Ones that do run JavaScript have to pass the environment checks *and* pay for scrypt work before they get any content.

## How it stops bots

Layered, cheapest checks first:

1. **Known bots by UA**: web filters and URL classifiers (Securly, Deledao, GoGuardian, Lightspeed, Cisco Umbrella/Talos/OpenDNS, Zscaler, Fortiguard, Palo Alto, iboss, Netsweeper, ContentKeeper, Smoothwall, Blocksi, Linewize…), security scanners, AI crawlers, SEO bots, link previewers, HTTP libraries, headless frameworks. Blocked before any challenge.
2. **Networks**: built-in egress ranges for filter and security vendors (Cisco, Zscaler, Palo Alto, Censys). By default these get a harder puzzle and stricter checks; set them to block if you want. You can add your own datacenter / block / allow lists.
3. **Header consistency**: browsers are very regular about `Accept-Language`, `Sec-Fetch-*`, client hints and version agreement. Scrapers that spoof a Chrome UA usually get these wrong. One example: headless Chrome with a spoofed UA sends client hints that disagree with the UA's version.
4. **No content without JS**: an unverified request gets a tiny page with no site content and `noindex`, so classifiers have nothing to categorize.
5. **Environment checks** inside the page:
   - DevTools-protocol detection (Puppeteer, Playwright, Selenium 4)
   - `navigator.webdriver` and automation globals (chromedriver `cdc_`, Playwright, Phantom…)
   - `document.all` and real-layout checks that DOM emulators like jsdom or happy-dom can't pass
   - JS engine fingerprint vs. claimed UA
   - main-thread vs. worker `navigator` mismatch (catches in-page UA spoofing)
   - **clean-realm reads**: a fresh iframe's native getters, called on the page's own `navigator` / WebGL objects, see through JS-level spoofing and stealth plugins (patched `toString` included)
   - the worker's own view of the GPU and `navigator` (automation init-scripts don't reach workers)
   - no pointer device, software GPU, headless screen defaults
6. **Proof of work**: `scrypt(N=1024, r=1)`, 128KB of memory per attempt, split into 16 sub-puzzles so solve time stays predictable. Browsers solve it with a WASM module that abhi assembles at runtime (no toolchain, no binary blob), and it runs **as fast as native OpenSSL scrypt**. Memory-hard work also shrinks the edge GPUs have. Difficulty adapts to risk: clean browsers get the easy tier, and suspicious ones get stepped up to a harder puzzle.
7. **Aftercare**: signed, stateless tokens bound to the network (/24 or /48) and the UA. Single-use challenges with replay protection, rate limits, strike-based bans, and an invisible `nofollow` honeypot link that bans link-following crawlers.

### Measured

All on one machine (16-core x86, Chrome 150). The PoW numbers come from `node scripts/bench.mjs`. The bot runs used the real tools named.

**Against CAP (`@cap.js/server` 4.0.5, default settings), same bot for both.** The bot is a plain Node script with no browser, which solves the PoW natively:

| | result |
|---|---|
| CAP | **token issued**: solved 50 × 4-hex SHA-256 in 2.7s on one core; `validateToken` → success. CAP's server only checks the hashes. |
| abhi | **blocked**: solved the scrypt PoW natively in 1.6s, rejected anyway because it never ran the page |

**Attacker's edge over a real browser, per core:**

| | edge |
|---|---|
| SHA-256 PoW (CAP-style), native Rust loop vs browser JS | ~6x (5.24M/s vs 0.87M/s), more with SIMD or GPUs |
| abhi scrypt, native OpenSSL vs browser WASM | ~1.0x (4.7k/s vs 4.7k/s) |

**Clients:**

| client | result |
|---|---|
| curl, python-requests, Go | blocked by UA, never challenged |
| Securly, Deledao, Cisco/Talos, GoGuardian UAs | blocked by UA |
| fake Chrome UA over plain HTTP | gets the empty checking page, no content |
| headless Chrome + spoofed UA | caught before the challenge (client hints disagree with the UA) |
| headless Chrome over CDP, Puppeteer-style | blocked, score 110 |
| **puppeteer-extra-plugin-stealth 2.11.2**, headless | blocked, score 245 |
| **puppeteer-extra-plugin-stealth 2.11.2**, headful on a real desktop with a GPU | blocked, score 150: stealth's patches show up as page vs worker mismatches |
| real desktop Chrome, no automation | passes, score 0, 553ms, no step-up |


## Use it

```js
import { abhi } from "abhi";

const guard = abhi({ secret: process.env.ABHI_SECRET }); // >= 16 chars, same on every instance
```

**Node / Express / Connect**

```js
app.use(guard.node());
```

**Bun / Deno / Cloudflare Workers / Hono** (anything with `Request`/`Response`)

```js
const res = await guard.fetch(request, { ip });   // a Response to send, or null
if (res) return res;
```

**Form captcha**

```html
<script src="/.abhi/widget.js" defer></script>
<form method="post">
  <abhi-widget></abhi-widget>   <!-- adds a hidden "abhi-token" input -->
  <button>send</button>
</form>
```

```js
const { ok } = await guard.validate(form.get("abhi-token")); // single use
```

## Custom blocked screen

Put an `index.html` (plus any css, images or fonts) in a folder:

```js
abhi({ secret, blocked: "./blocked" });
```

- Files in the folder are served at `/.abhi/blocked/…`, and the page gets a `<base href>`, so `<link href="style.css">` just works.
- Placeholders: `{{reason}}`, `{{id}}`, `{{code}}`, `{{host}}`, `{{path}}`, `{{asset}}`, `{{time}}`.
- `{{reason}}` is deliberately coarse. The exact failed check goes to your `log`, never to the bot.

Other forms:

```js
blocked: { file: "./blocked.html" }            // a single file
blocked: { html: "<h1>nope</h1>" }             // inline (Workers: no filesystem)
blocked: { redirect: true }                    // 303 to /.abhi/blocked
blocked: { redirect: "/denied" }               // 303 to your own route (auto-exempted)
blocked: { redirect: "https://example.com" }   // anywhere
blocked: { heading: "go away", message: "…" }  // reword the built-in page
blocked: { handler: (ctx, { id, reason, code }) => new Response("…", { status: 403 }) }
```

`status` (default 403), `csp` and `reload: true` (re-read the folder on every request, for dev) also work. Call `await guard.preload()` at boot to surface a bad path early. Browsers that fail the in-page checks get sent to the same screen.

## Options

| option | default | |
|---|---|---|
| `secret` | random (warns) | HMAC key for challenges and tokens |
| `prefix` | `/.abhi` | endpoint path |
| `tokenTTL` | `21600` | seconds a pass lasts (shorter for risky clients) |
| `bind` | `"subnet"` | bind tokens to `"subnet"`, `"exact"` IP or `"none"` |
| `pow` | `{ N: 1024, r: 1, count: 16, bits: [8, 10, 11] }` | scrypt cost, sub-puzzles, zero bits per risk tier |
| `thresholds` | `{ stepUp: 30, block: 70 }` | risk score cut-offs |
| `bots` | all `"block"` | per category: `"block"` / `"allow"` / `"verify"` (rDNS) / `"challenge"` |
| `allowSearchEngines` | `false` | let Googlebot, Bingbot etc. through after forward-confirmed reverse DNS |
| `ranges` | built-in filter ranges | `{ filter, datacenter, block, allow }` CIDR lists |
| `networks` | `{ filter: "risky", datacenter: "risky" }` | action per range group |
| `trustProxy` | `false` | `true`, a hop count, or `"cloudflare"` |
| `protect` | all | `(ctx) => boolean`: which requests to guard |
| `store` | in-memory | any `{ get, set, add, incr }`. Use Redis/KV when you run several instances |
| `log` | none | `(event) => void` with `type`, `ip`, `reasons`, `score`, `id` |
| `blocked` | built-in | see above |
| `brand` | `true` | show the small "abhi · id" footer |

## Honest limits

- Headful Chrome driven over CDP on a real desktop with a GPU, *without* stealth patches, only trips the CDP probe: it gets the harder puzzle, not a block. The same goes for a real browser with DevTools open.
- The environment report is client-side. A bot author who reverse-engineers abhi and forges a clean report from a non-browser can pass. They still pay full scrypt cost per identity, and per-IP strikes and rate limits cap their throughput. CAP has no report to forge at all.
- No client-side check is unbeatable. A determined attacker running a real, headed browser on residential IPs can pass, but they pay full CPU per identity, and per-IP rate limits and strikes cap their throughput.
- On-device filter **extensions** read pages after the user is already in. Server-side protection can't stop that.
- The filter-vendor IP ranges are best-effort. Real users behind those vendors' proxies egress from them too, which is why the default is "harder", not "block".

## Develop

```bash
bun scripts/build.mjs
```

```bash
npm test
```

```bash
npm run demo
```

```bash
node scripts/bench.mjs
```

`build` rebundles the browser code into `src/server/assets.js`. `demo` serves http://localhost:8787 with the example blocked folder.
