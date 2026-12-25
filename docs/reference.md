# Reference

What abhi exports, answers and logs. Options are in [configuration](configuration.md).

- [Imports](#imports)
- [The guard](#the-guard)
- [The context object](#the-context-object)
- [The form widget](#the-form-widget)
- [Responses](#responses)
- [Log events](#log-events)
- [Reasons and scores](#reasons-and-scores)
- [Filter detection](#filter-detection)
- [Stores](#stores)
- [Cookies and data](#cookies-and-data)

## Imports

| from | exports |
|---|---|
| `@astrine-works/abhi` | `abhi` (also the default export), `memoryStore`, `classifyUA`, `parseUA`, `UA_SIGNATURES`, `FILTER_NETWORKS`, `FILTER_EXTENSIONS`, `detectFilterExtensions`, `createFilterTracker` |
| `@astrine-works/abhi/node` | `harden` |
| `@astrine-works/abhi/redis` | `redisStore` |
| `@astrine-works/abhi/cloudflare` | `cloudflare`, `AbhiStore`, `durableStore` |
| `@astrine-works/abhi/filters` | the last three above, safe to bundle for the browser |
| `@astrine-works/abhi/pow` | the puzzle itself: `createScrypt`, `powInput`, `leadingZeroBits`, … |

`classifyUA(userAgent)` returns `{ cat, name }` for a known bot, else `null`. It's handy for testing a user agent against the [categories](configuration.md#bots).

abhi is plain JavaScript modules (ESM) for Node 20 and up, with no dependencies. TypeScript definitions are included.

## The guard

`abhi(options)` returns a guard.

### `guard.node()`

Middleware for Express, Connect and `node:http`: `(req, res, next)`. Calls `next()` if the request may pass. Otherwise it answers the request and never calls `next`.

If something breaks, such as an unreachable store, it calls `next(error)`. Express answers that with a 500. In your own server, **don't serve the page when you get an error**.

Put it before your routes, static files and anything else that answers requests.

### `guard.fetch(request, info)`

The same for servers built on `Request` and `Response`. Resolves to a `Response` to send, or `null` if the request may pass. Rejects if something breaks.

`info.ip` is the visitor's address. If your server is behind a proxy you've named in `trustProxy`, you can leave it out. Without any address, rate limits, bans and address binding are off, and abhi prints a warning.

### `guard.api(options)`

Extra rules for an API route. Returns an object with `.node()` and `.fetch(request, info)`, used like the ones above.

| option | default | meaning |
|---|---|---|
| `limit` | `60` | requests per client per window |
| `windowMs` | `60000` | the window |
| `captcha` | `false` | needs a fresh form token in the `x-abhi-token` header, in place of a pass |
| `name` | from the settings | routes with the same name share one limit. Without names, routes with the same settings do. |

```js
app.post("/api/comment", guard.api({ limit: 10 }).node(), postComment);
```

It refuses, in this order: banned clients (abhi's own [bans](configuration.md#strikes-and-banms) don't count against a valid pass), known bots (one you `"allow"` by user agent still needs a pass or token here), clients over the limit, writes from other sites (anything but GET, HEAD and OPTIONS), and clients without a pass or token.

It works with or without `guard.node()` in front. If you use both, a visitor also needs a normal pass, even with `captcha: true`. Exempt the path with [`protect`](configuration.md#protect) if the token alone should do.

### `guard.validate(token)`

Checks a token from the [form widget](#the-form-widget). Resolves to:

| result | meaning |
|---|---|
| `{ ok: true, score }` | valid, and now used up. `score` is how suspicious the visitor looked: 0 is clean. |
| `{ ok: false }` | missing, fake or older than 5 minutes |
| `{ ok: false, replay: true }` | already used |

`validate()` only sees the token, so it can't tell who sends it. Check it in the same request that does the work. `guard.api({ captcha: true })` sees the request too, and only takes a token from the network and browser that solved it ([`bind`](configuration.md#bind)).

### `guard.isVerified(request, info)`

Resolves to `true` if the request carries a valid pass and its client isn't banned, by hand. A ban for strikes or the trap link doesn't cancel a pass. Takes a `Request`, or Node's `req`. Counts nothing and answers nothing. Use it for WebSockets, which skip middleware ([recipe](guide.md#websockets)).

### Others

| | |
|---|---|
| `guard.preload()` | loads the custom blocked page now |
| `guard.filterStats()` | counts per web filter since this process started, or `null` without [`detectFilters`](configuration.md#detectfilters) |
| `guard.flooding(ip)` | is this address over `clientLimit`? Synchronous, and per process. |
| `guard.store` | the store in use |
| `guard.config` | the options after merging. Changing them later isn't supported. |
| `guard.connecting(ip)` | counts a new connection towards `clientLimit`. `true` means drop it. `harden` calls this for you. |
| `guard.handle(ctx)` | like `fetch`, for a context you built yourself. Skips `clientLimit`. |

## The context object

`protect` and `blocked.handler` get this:

| field | |
|---|---|
| `method` | `"GET"`, … |
| `url` | a `URL` |
| `headers` | a `Headers` |
| `ip` | the visitor's address, after `trustProxy` |
| `client` | what limits and bans are counted by: `"203.0.113.9/32"` |
| `https` | was it HTTPS, as far as we know? |
| `secure` | HTTPS or localhost |
| `navigation` | is this a page load, as opposed to a script's request? |

## The form widget

```html
<script src="/.abhi/widget.js" defer></script>
<form method="post" action="/signup">
  <abhi-widget></abhi-widget>
  <button>Sign up</button>
</form>
```

It adds a hidden `abhi-token` field to the form. On the server, pass its value to [`guard.validate()`](#guardvalidatetoken).

| attribute | default | |
|---|---|---|
| `auto` | off | solve on load instead of on click |
| `name` | `abhi-token` | name of the hidden field |
| `prefix` | `/.abhi` | has to match the [`prefix`](configuration.md#prefix) option |

| property or method | |
|---|---|
| `token` | the token, or `""` |
| `run()` | start solving, as if clicked |
| `reset()` | back to the start, for another go |

| event | |
|---|---|
| `abhi:solve` | done. The token is in `event.detail.token`. |
| `abhi:expired` | the token is about to run out (5 minutes), so the widget unticked itself. With `auto` it starts again. |
| `abhi:error` | didn't work. The reason is in `event.detail.error`. |

Both bubble, so you can listen on the form.

**Sending the form with a script?** Tokens work once, so call `reset()` after every attempt, including failed ones:

```js
const widget = form.querySelector("abhi-widget");
form.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!widget.token) return widget.run();
  await fetch("/signup", { method: "POST", body: new URLSearchParams(new FormData(form)) });
  widget.reset();
});
```

**Styling.** The button follows the visitor's light or dark mode. Style it from outside with `abhi-widget::part(button) { border-radius: 4px }`.

**Content Security Policy.** The page needs `script-src 'self'`, `connect-src 'self'`, `worker-src 'self'` and `style-src 'unsafe-inline'`. Without the last one it works but looks unstyled. Add `'wasm-unsafe-eval'` to `script-src` to keep it fast in browsers that can't use workers.

**Same site only.** The page and abhi have to be on the same host.

## Responses

What visitors and your own scripts can get back. Refusals carry `x-abhi: challenge` (needs a pass) or `x-abhi: blocked`, except where the table says otherwise.

| status | when | page load | anything else |
|---|---|---|---|
| `403` (`status`) | no pass yet | the checking page | |
| `401` | no pass yet | | `{ "error": "abhi_required" }` |
| `403` (`blocked.status`) | blocked | the blocked page | `403` with `{ "error": "abhi_blocked", "id" }` |
| `303` | blocked, with `blocked.redirect` | redirect | as above |
| `429` | over a limit (no `x-abhi`) | `{ "ok": false, "r": "rate-limited" }` | the same |
| `429` | over `clientLimit` on Node, without a pass (no `x-abhi`) | empty, and the connection closes | the same |
| `503` | in the waiting line, or a search engine we can't check right now (no `x-abhi`) | "Busy right now", reloads itself | `{ "ok": false, "r": "busy" }` |

`429` and `503` say when to come back in `retry-after`.

`guard.api()` answers with `{ "error": … }`:

| status | error |
|---|---|
| `401` | `abhi_required`, with `x-abhi: challenge` |
| `403` | `abhi_blocked`, `abhi_cross_origin` or `abhi_captcha_required` |
| `429` | `abhi_rate_limited` |

### abhi's own URLs

All under [`prefix`](configuration.md#prefix). Your app never sees them.

| URL | |
|---|---|
| `GET /c.js`, `/w.js`, `/widget.js` | scripts |
| `POST /challenge` | a puzzle for the widget |
| `POST /verify` | the answer to a puzzle |
| `GET /challenge/<random>`, `/verify/<random>` | the same two, with the body in `x-abhi-body`, for a CDN that doesn't deliver POSTs |
| `GET /blocked`, `/blocked/<file>` | the blocked page and its files |
| `GET /h/<id>` | the trap link |
| `GET /panel` | the [panel](configuration.md#panel), if turned on |

`/challenge` and `/verify` are for abhi's own scripts and can change in any version.

## Log events

[`log`](configuration.md#log) gets `{ type, ip, ua, path, reasons }`, plus the extras below.

| type | when | extras |
|---|---|---|
| `challenge` | someone without a pass. The reason is `non-navigation` if it wasn't a page load. | `score`, `tier` |
| `pass` | solved, pass or form token given | `score`, `tier`, `ms` (how long it took), `kind` (`gate` or `widget`) |
| `step-up` | sent a harder puzzle | `score`, `tier` |
| `fail` | an answer was refused | `id`, sometimes `score` |
| `block` | a request was refused. If a client reached `clientLimit` just by opening connections, `path` and `ua` are empty. | `id` if a blocked page was shown |
| `ban` | a client was banned, for `strikes` or `honeypot` | |
| `allow` | let in without a check (`bots`, `ranges.allow`, a verified search engine) | |
| `attack` | attack mode started | |

Not logged: requests with a valid pass, visitors in the waiting line, and limits hit on abhi's own URLs.

`id` is the number on the blocked page. If a visitor sends you theirs, look it up here.

`path` and `ua` are written by the client. Escape them if you show them in a web page.

## Reasons and scores

Findings are added up. 30 or more means one harder puzzle, 70 or more a block ([`thresholds`](configuration.md#thresholds)).

### From the request

| reason | points | |
|---|---|---|
| `ua:<category>:<name>` | – | a known bot, with its [category](configuration.md#bots) |
| `ua:challenge` | 40 | a known bot you've set to `"challenge"` |
| `net:<list>:<label>` | – | in one of your [`ranges`](configuration.md#ranges-and-networks) |
| `net:risky` | 45, or 30 for `datacenter` | that list is set to `"risky"` |
| `hdr:headless-brand` | blocks | Chrome says it's headless |
| `hdr:hints-on-non-chromium`, `hdr:hints-version-mismatch` | 30 | client hints don't fit the user agent |
| `hdr:no-accept-language`, `hdr:no-fetch-metadata`, `ua:unknown-engine` | 25 | something every browser sends is missing |
| `hdr:no-accept`, `hdr:no-client-hints`, `ua:ancient-chrome`, `ua:ancient-firefox`, `ua:compatible-token` | 20 | |
| `hdr:accept-any`, `hdr:no-compression`, `hdr:hints-mobile-mismatch` | 15 | |
| `hdr:proxy-or-crawler` | 10 | `Via`, `From` or `X-Crawler` header |
| `rdns:verified`, `rdns:failed`, `rdns:unavailable` | – | result of the search engine check. The last one means DNS didn't answer. |

### From the browser

| reason | points | |
|---|---|---|
| `sig:webdriver`, `sig:webdriver-hidden`, `sig:automation:…`, `sig:headless` | blocks | driven by a program |
| `sig:layout:<wrong>-of-<all>` | blocks | the [layout probe](#the-layout-probe): boxes that weren't where a browser puts them. Without numbers: no usable answer. |
| `sig:no-html-dda`, `sig:patched-natives` | blocks | not a real browser |
| `sig:csp-ignored` | blocks | the browser ran code a Content Security Policy forbids: a rewriting web proxy, or CSP switched off |
| `sig:missing`, `sig:malformed` | blocks | broken or made-up report |
| `sig:realm-mismatch:…`, `sig:gpu-spoofed`, `sig:ua-differs-from-http`, `sig:engine:…` | 50 | the browser lies about itself |
| `sig:worker-ua-differs` | 45 | |
| `sig:tampered:…`, `sig:worker-gpu-differs` | 40 | `tampered` counts 20 if only the language settings were patched |
| `sig:worker-platform-differs`, `sig:platform:…`, `sig:permission-inconsistency`, `sig:no-pointer-device` | 35 | |
| `sig:devtools-protocol` | 30 | a debugger is attached, or DevTools is open |
| `sig:software-gl` | 30 | no real graphics card: a server or virtual machine |
| `sig:uadata-on-non-chromium`, `sig:uadata-version-mismatch`, `sig:no-screen`, `sig:zero-outer-window`, `sig:no-languages` | 30 | |
| `sig:worker-cores-differ`, `sig:worker-lang-differs`, `sig:no-window-chrome` | 25 | |
| `sig:uadata-mobile-mismatch`, `sig:no-uadata`, `sig:mobile-without-touch` | 20 | |
| `sig:viewport-wider-than-screen`, `sig:default-800x600`, `sig:no-plugins` | 15 | |
| `sig:no-cores`, `sig:no-webgl` | 10 | |
| `sig:utc-timezone`, `sig:zero-rtt`, `sig:fresh-tab` | 8, 5, 3 | |
| `sig:human-input` | −10 | the mouse, keyboard or touchscreen was used |
| `pow:too-fast` | 25 | solved faster than a browser can |
| (each earlier strike) | 10 | |

The browser writes this report itself, so a program that knows what to say can make up all of it except `sig:layout`. The rest catches automated browsers that run abhi's script as it is.

The request is scored again when the answer arrives, and the higher of the two scores counts.

#### The layout probe

Each challenge holds about 20 nested boxes with random CSS: flexbox, grid, floats, wrapping, collapsing margins, vertical text, transforms. The page builds them out of sight, measures them and removes them again, all before the browser paints. The server knows where each one belongs and allows 5 pixels of rounding.

HTTP clients and jsdom can't answer. It isn't proof of a browser: a program with its own CSS engine for these rules passes, and so does an automated browser.

Checked in Chrome 87 and 150, Firefox 78 and 161, and WebKitGTK, at several zoom levels. Older browsers may be blocked. If a real visitor is, look for `sig:layout` in your [log](configuration.md#log).

### Everything else

| reason | |
|---|---|
| `rate-limit:client`, `rate-limit:pass`, `rate-limit:challenge`, `rate-limit:limiter` | which limit was hit |
| `api:…` | refused by `guard.api()` |
| `banned`, `strikes`, `honeypot` | |
| `bad-proof`, `pow:index-<n>` | wrong answer |
| `bad-challenge` | not one of our puzzles. Often a changed or different `secret`. |
| `binding` | the address or user agent changed during the check |
| `replay` | the answer was already used |
| `shield:attack-mode` | |

## Filter detection

[`detectFilters`](configuration.md#detectfilters) does all of this for you. These are for counting on your own pages.

In the browser, bundled into your script:

```js
import { detectFilterExtensions } from "@astrine-works/abhi/filters";

const found = await detectFilterExtensions(); // ["linewize_connect"]
```

It resolves to the slugs found, and to `[]` outside desktop Chromium. If your page has a Content Security Policy, it has to allow `connect-src chrome-extension:`. `timeoutMs` (default `1200`) limits each probe.

On the server:

```js
import { createFilterTracker } from "@astrine-works/abhi/filters";

const tracker = createFilterTracker();
tracker.record(visitorKey, found, { chromeOs: false });
tracker.summary();
```

| | |
|---|---|
| `record(key, slugs, { chromeOs })` | counts one browser. Returns `false` if `key` was counted before. Pass `null` as the key if you deduplicate yourself. Unknown slugs are ignored. |
| `summary()` | `totalScans`, `filteredUsers`, `unfilteredUsers`, `chromeOsUsers`, `catalogSize`, and `items`: every filter with `users`, `percent` and `detectable` |
| `reset()` | starts again from zero |

`createFilterTracker({ maxVisitors })` sets how many keys it remembers (100,000). The list it probes is `FILTER_EXTENSIONS`: `slug`, `name`, `vendor`, `id`, the `resources` it loads (empty if the filter can't be detected) and `verified`. What a browser reports can be forged, so treat the counts as estimates.

## Stores

### Memory

The default. `memoryStore({ maxKeys: 200_000, sweepMs: 30_000 })` changes how many entries it may hold and how often expired ones are cleared. When full, it forgets rate limits first, then used puzzles and strikes, and bans last.

### Redis

```js
import { redisStore } from "@astrine-works/abhi/redis";

const store = redisStore((...args) => client.sendCommand(args)); // node-redis
// const store = redisStore((...args) => client.call(...args));  // ioredis
abhi({ secret, store });
```

Works with Redis and Valkey. A second argument, `{ prefix: "mysite:" }`, changes the key prefix from `abhi:`. Do that if several sites share one Redis.

- **If Redis is down, requests fail.** abhi would rather show an error than let everyone in. The same goes for any shared store that takes more than 2 seconds to answer.
- Don't let Redis throw away abhi's keys when memory is full, or used puzzles work again. Set `maxmemory-policy` to `noeviction`.
- Keep it close to your server. A page load with a pass takes 2 commands, one after the other.

### Cloudflare

`cloudflare()` sets this up from the `ABHI_STORE` binding. State is spread over 16 Durable Objects. For another number, build the store yourself: `durableStore(env.ABHI_STORE, { shards: 64 })`. Changing it forgets current bans and limits.

### Writing your own store

Any object with these four async methods. Times are in milliseconds.

| method | |
|---|---|
| `get(key)` | the value, or `undefined` |
| `set(key, value, ttlMs)` | |
| `add(key, ttlMs)` | `true` if the key is new, `false` if it was there already |
| `incr(key, ttlMs)` | add one and return the new count. Starts at 1. `ttlMs` only counts from the first call. |

Values are numbers. `add` and `incr` **have to be atomic**: if two calls to `add` with the same key can both return `true`, one solved puzzle gives two passes.

### Removing a ban

```js
await guard.store.set("ban:203.0.113.9/32", 0, 1);
await guard.store.set("st:203.0.113.9/32", 0, 1); // its strikes, too
```

To ban someone by hand, set it to `1` for as long as you like, in milliseconds. That also stops people who have a pass. `2` is what abhi sets for strikes: it only stops people without one.

For IPv6, write the /64 out in full: `ban:2001:db8:1:2:0:0:0:0/64`.

## Cookies and data

For your privacy policy:

| what | where | how long |
|---|---|---|
| `abhi_pass` cookie | browser | up to `tokenTTL` (6 hours) |
| `abhi_pass_wait` cookie | browser, only during a flood | 1 minute |
| `abhi:l`, times of recent checks | browser session storage | until the tab closes |
| `abhi:f`, when filters were last counted (with `detectFilters`) | browser local storage | until cleared |
| address, with counters, strikes and bans | store | minutes, up to `banMs` |

The pass holds an expiry date, a tier, and short hashes of the network and user agent.

During a check, the browser reports its user agent, platform, languages, time zone, screen size, graphics card and similar details, and where it put the boxes of the [layout probe](#the-layout-probe). abhi scores that report and then drops it: it's only kept if your `log` keeps it, and the log only gets the reasons. Nothing goes to us or anyone else.

With [`detectFilters`](configuration.md#detectfilters) the report also lists the web filter extensions found. They're added to anonymous totals. With the [`panel`](configuration.md#panel), the last 50 refusals (address, path, user agent) are kept in memory.
