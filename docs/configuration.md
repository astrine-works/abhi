# Configuration

Every option of `abhi()`, `harden()` and `cloudflare()`. New to abhi? Start with the [guide](guide.md).

```js
import { abhi } from "@astrine-works/abhi";

const guard = abhi({
  secret: process.env.ABHI_SECRET, // the only one you really need
  shield: true,                    // recommended on any public site
});
```

Options that are objects (`pow`, `thresholds`, `scores`, `networks`, `rateLimit`, `bots`, `shield`) are merged with their defaults, so you only write what you change. [`protection`](#protection) picks the defaults for several of them; anything you set yourself wins. Numbers and lists abhi can't work with throw when the guard is created. Unknown option names are ignored, so check your spelling.

| option | default | in short |
|---|---|---|
| [`secret`](#secret) | random, with a warning | signs passes and puzzles |
| [`protection`](#protection) | `"balanced"` | how hard abhi guards the site |
| [`protect`](#protect) | everything | which requests to guard |
| [`trustProxy`](#trustproxy) | `false` | where the visitor's address comes from |
| [`store`](#store) | in memory | shared state for more than one process |
| [`log`](#log) | none | called for every decision |
| [`panel`](#panel) | off | a web page showing what abhi is doing |
| [`bots`](#bots) | `"block"`, except real search engines | what happens to known bots |
| [`allowSearchEngines`](#allowsearchengines) | `true` | let real search engines in |
| [`ranges`](#ranges-and-networks) | web-filter ranges | lists of networks |
| [`networks`](#ranges-and-networks) | see below | what happens to each list |
| [`tokenTTL`](#tokenttl) | `21600` (6 hours) | how long a pass lasts, in seconds |
| [`bind`](#bind) | `"subnet"` | what a pass is tied to |
| [`cookie`](#cookie) | `"abhi_pass"` | name of the pass cookie |
| [`prefix`](#prefix) | `"/.abhi"` | where abhi's own URLs live |
| [`pow`](#pow) | `{ N: 1024, r: 1, count: 16, bits: [8, 10, 11] }` | how hard the puzzle is |
| [`thresholds`](#thresholds) | `{ stepUp: 30, block: 70 }` | how suspicious is too suspicious |
| [`scores`](#scores) | see the [reference](reference.md#reasons-and-scores) | what each finding is worth |
| [`challengeTTL`](#challengettl) | `300` | time to solve a puzzle, in seconds |
| [`rateLimit`](#ratelimit) | `{ windowMs: 60000, challenges: 40, verifies: 30 }` | checks per client |
| [`passLimit`](#passlimit) | `1200` | requests a minute per pass |
| [`clientLimit`](#clientlimit) | `6000` | requests a minute per client |
| [`limiter`](#limiter) | none | your own limit, run first |
| [`strikes`](#strikes-and-banms) | `4` | failed checks before a ban |
| [`banMs`](#strikes-and-banms) | `3600000` (1 hour) | how long a ban lasts |
| [`shield`](#shield) | off | flood protection for the whole site |
| [`blocked`](#blocked) | built-in page | what blocked visitors see |
| [`status`](#status-title-and-brand) | `403` | HTTP status of the checking page |
| [`title`](#status-title-and-brand) | `"One moment…"` | its tab title |
| [`brand`](#status-title-and-brand) | `true` | the small "protected by abhi" link and id footer |
| [`branding`](#branding) | abhi's plain look | your logo, name and color, and the page style |

A **client** in this document is one IPv4 address, or one IPv6 /64 (the smallest block a single customer gets).

## Basics

### `secret`

The key that signs passes, puzzles and form tokens. At least 16 characters.

```bash
openssl rand -base64 32
```

- Without one, abhi makes up a random secret at every start and prints a warning. Everyone is re-checked after each restart, and several processes won't accept each other's passes.
- Use the same secret on every instance of one site, and a different one for each site.
- Changing it cancels every pass at once. That's also how you revoke them all.
- Anyone who has it can make their own passes. Keep it out of your code and your repository.

### `protection`

A preset that scales the limits, puzzle difficulty, score thresholds and connection defaults to the kind of visitors your site has.

| level | for |
|---|---|
| `"relaxed"` | schools, offices and other sites where many people share one address: looser limits, easier puzzle, longer passes, higher flood thresholds |
| `"balanced"` | the default: the values shown throughout this document |
| `"strict"` | portfolios and other small, quiet sites: tighter limits, harder puzzle, shorter passes, lower flood thresholds |

```js
abhi({ secret, shield: true, protection: "relaxed" }); // many students behind one school network
abhi({ secret, shield: true, protection: "strict" });  // a small portfolio
```

| option | `"relaxed"` | `"balanced"` | `"strict"` |
|---|---|---|---|
| `clientLimit` | `24000` | `6000` | `3000` |
| `passLimit` | `4800` | `1200` | `600` |
| `rateLimit.challenges` | `160` | `40` | `20` |
| `rateLimit.verifies` | `120` | `30` | `15` |
| `pow.bits` | `[7, 9, 10]` | `[8, 10, 11]` | `[9, 11, 12]` |
| `thresholds.stepUp` | `40` | `30` | `25` |
| `thresholds.block` | `85` | `70` | `60` |
| `tokenTTL` | `43200` (12 hours) | `21600` (6 hours) | `10800` (3 hours) |
| `strikes` | `8` | `4` | `3` |
| [`guard.api()`](reference.md#guardapioptions) default `limit` | `240` | `60` | `30` |
| [`harden()`](#harden) `perClient` | `1000` | `200` | `100` |
| [`harden()`](#harden) `maxConnections` | `10000` | `5000` | `2500` |
| `shield.attackAt` | `3000` | `600` | `300` |
| `shield.extraBits` | `2` | `2` | `3` |
| `shield.attackPassTTL` | `1800` | `900` | `600` |
| `shield.maxNewPerSecond` | `400` | `100` | `50` |
| `shield.maxUnsolved` | `120` | `30` | `15` |

Anything you set explicitly overrides the preset, including one field inside `pow`, `thresholds`, `rateLimit` or `shield`. `shield` options only apply when [`shield`](#shield) is on. `harden()` uses the level of the guard you pass it.

### `protect`

Decides which requests are guarded. Return `false` to let one through untouched.

```js
abhi({ secret, protect: (ctx) => !ctx.url.pathname.startsWith("/webhooks/") });
```

It gets the [context object](reference.md#the-context-object), may be async, and isn't asked about abhi's own URLs under `prefix`. Unprotected requests still count towards [`clientLimit`](#clientlimit).

- When you exempt, match with a trailing slash (`/webhooks/`). `startsWith("/web")` would also open `/web-admin`.
- When you list what to guard, include the path without the slash and ignore case, as Express and some other routers do: `/^\/admin(\/|$)/i.test(ctx.url.pathname)`.
- A path spelled with `//` or escapes (`/%61dmin`, `/admin%2Fx`) is guarded if its plain spelling would be. So is `//x/admin`, which some servers take for `/admin` on a host named `x`.
- To guard only part of a site, return `true` for that part: `(ctx) => /^\/admin(\/|$)/i.test(ctx.url.pathname)`.
- A path the URL parser had to clean up (`/webhooks/../admin`) is always guarded. So is one that hides `..` behind an encoded slash (`/webhooks/..%2Fadmin`).
- Never exempt by a header the client controls, such as `user-agent`.

### `trustProxy`

Where abhi reads the visitor's address. Getting this wrong is the most common setup mistake. [Hosting](hosting.md#behind-a-proxy-or-cdn) has full examples.

| value | use it when |
|---|---|
| `false` | visitors connect straight to your server |
| `true` or `1` | one proxy in front that sets `X-Forwarded-For` (Nginx, Caddy, a load balancer) |
| `2`, `3`, … | that many proxies in a row |
| `"cloudflare"` | Cloudflare is the only thing in front; reads `CF-Connecting-IP` |
| `"bunny"` | [bunny.net](hosting.md#behind-bunny-b-cdnnet) is in front; reads `X-Real-IP` (0.7.0 or newer) |

- The address is counted from the right of `X-Forwarded-For`, because only the entries your own proxies added are true.
- If `X-Forwarded-For` is missing, `X-Real-IP` is used, then the connection's own address.
- When set, an `https` in `X-Forwarded-Proto` is believed too, which is what puts `Secure` on the cookies.
- Only set it if visitors can't reach your server except through the proxy. Otherwise anyone can write their own address.
- With `guard.fetch(request, { ip })`, the `ip` you pass always wins.

abhi prints a warning if requests seem to arrive through a proxy and this isn't set.

### `store`

Where abhi remembers used puzzles, bans and counters. The default is this process's memory, which is right for a single process. For several processes or servers, use a shared one:

| store | for |
|---|---|
| built-in memory | one process |
| [`redisStore`](reference.md#redis) | several processes or servers (Redis or Valkey) |
| [Durable Object](reference.md#cloudflare) | Cloudflare Workers |
| [your own](reference.md#writing-your-own-store) | anything with an atomic "add if missing" |

Cloudflare Workers KV doesn't work: it has no atomic add, so one solved puzzle could be used many times.

### `log`

Called with every decision: blocked, challenged, passed and so on. The [reference](reference.md#log-events) lists all events and reasons.

```js
abhi({ secret, log: (event) => console.log(event.type, event.ip, event.path, event.reasons) });
```

Errors in it are swallowed, also if it's async. It runs once per refused request, so during a flood don't do anything slow in it. Clients that hit `clientLimit` are only logged once.

### `panel`

A live, read-only dashboard at `/.abhi/panel` with a traffic chart, challenges, passes, refusals and their most common reasons, the latest refused requests, and whether attack mode is on.

```js
abhi({ secret, panel: { password: process.env.ABHI_PANEL_PASSWORD } });
```

| option | default | meaning |
|---|---|---|
| `password` | required | at least 12 characters. The browser asks for it; any user name works. |
| `refresh` | `3` | seconds between updates while set to Live, `0` to update by hand only. The page updates in place; without JavaScript it reloads instead. |

- **HTTPS only** (plain HTTP works on localhost, but not through a proxy). Behind a proxy that ends TLS, set [`trustProxy`](#trustproxy).
- **Guessing is limited** to 120 tries a minute per client.
- **Counts are per process** and start again when it restarts. With several instances or on Cloudflare Workers each shows only its own share; use [`log`](#log) for totals.
- It shows visitors' addresses and user agents, like your logs do. Give the password only to people who may read those.

## Who gets in

### `bots`

What to do with programs that say who they are in their user agent.

| category | who |
|---|---|
| `filter` | school and company web filters (Securly, GoGuardian, Lightspeed, Cisco, Zscaler, …) |
| `scanner` | security scanners and link checkers (VirusTotal, Censys, Shodan, nmap, …) |
| `ai` | AI crawlers (GPTBot, ClaudeBot, CCBot, Bytespider, PerplexityBot, …) |
| `seo` | SEO crawlers (Ahrefs, Semrush, Majestic, …) |
| `search` | search engines (Google, Bing, Apple, Yandex, Baidu, DuckDuckGo, …) |
| `preview` | link previews in chats and social apps (Discord, Slack, WhatsApp, X, …) |
| `tool` | command-line tools and HTTP libraries (curl, python-requests, axios, …), or no user agent at all |
| `headless` | headless browsers and test tools (Puppeteer, Playwright, Selenium, Lighthouse, …) |
| `generic` | anything else that calls itself a bot, crawler, spider or uptime monitor |

| action | effect |
|---|---|
| `"block"` | the blocked page. The default for all of them except `search`. |
| `"challenge"` | the checking page, with 40 points of suspicion |
| `"allow"` | straight in, no check |
| `"verify"` | in only if DNS proves it. The default for `search`, and **only works for `search`**: any other category is blocked. |

```js
abhi({ secret, bots: { preview: "allow" } }); // links to your site get a preview again
```

`"allow"` believes the user agent, and anyone can send any user agent. Only allow a category if you'd be fine with strangers seeing those pages without a check. It doesn't open [`guard.api()`](reference.md#guardapioptions) routes.

### `allowSearchEngines`

On by default. Search engines skip the checking screen and see your pages, so your site can be found. Anyone can call themselves Googlebot, so abhi looks up the address in DNS first, and only the engine's own crawlers pass.

**Turn it off for private sites**, or your pages can end up in search results:

```js
abhi({ secret, allowSearchEngines: false });
```

It's short for `bots: { search: "verify" }` or `"block"`. If you set `bots.search` yourself, that wins.

- Verifiable: Google, Bing, Apple, Yandex, Baidu, Yahoo, Naver, Sogou, Mojeek and Qwant.
- DuckDuckGo's own crawler can't be verified this way and stays blocked. Most of its results come from Bing.
- Tools that fetch a page because a user asked, like Google Translate, don't count as crawlers and stay blocked.
- Needs the visitor's real address, so [`trustProxy`](#trustproxy) has to be right. On Workers it needs the `nodejs_compat` flag.
- Answers are cached: a day for yes, an hour for no. If DNS doesn't answer, or too many lookups are already running (50, or 4 for one network where no crawler was confirmed yet), the crawler gets a `503` and tries again later.

### `ranges` and `networks`

`ranges` holds lists of networks, and `networks` says what to do with each list.

```js
abhi({
  secret,
  ranges: {
    allow: ["198.51.100.7"],                                    // your office
    block: ["203.0.113.0/24", { cidr: "2001:db8::/32", label: "bad-host" }],
    datacenter: ["192.0.2.0/24"],                               // hosting companies
  },
  networks: { datacenter: "block" },
});
```

| list | starts with | default action |
|---|---|---|
| `allow` | empty | `"allow"` |
| `block` | empty | `"block"` |
| `filter` | Cisco, Zscaler, Palo Alto and Censys ranges | `"risky"` |
| `datacenter` | empty | `"risky"` |

- `"allow"` lets them in unchecked, `"block"` blocks them, `"risky"` gives them a harder puzzle (45 points of suspicion, 30 for `datacenter`).
- Entries are addresses or CIDR ranges, or `{ cidr, label }`. The label shows up in your log.
- The lists are checked in the order above, and the first match counts.
- A blocked list beats everything else, including [`bots`](#bots) set to `"allow"`.
- Setting `ranges.filter` replaces the built-in list. `filter: []` turns it off. To add to it, import `FILTER_NETWORKS` and spread it.
- Think twice before `networks: { filter: "block" }`: real people behind those companies' proxies use the same addresses.

**`allow` doesn't override `bots`.** User agents are checked first, so an uptime monitor on an allowed address is still blocked for calling itself a monitor. Use [`protect`](#protect) for that:

```js
const monitors = new Set(["198.51.100.7"]);
abhi({ secret, protect: (ctx) => !monitors.has(ctx.ip) });
```

## Passes

### `tokenTTL`

How long a pass lasts, in seconds. Visitors who needed the harder puzzle get a third or a quarter of it. During attack mode it's capped at `shield.attackPassTTL`.

Shorter means bots have to solve puzzles more often, and so do your visitors.

### `bind`

What a pass is tied to, so a copied cookie doesn't work elsewhere. It's always tied to the exact user agent too, so a browser update means one new check.

| value | pass works from |
|---|---|
| `"subnet"` | the same /24 (IPv4) or /48 (IPv6) |
| `"exact"` | the same address. Phones that switch networks are re-checked. |
| `"none"` | anywhere. A copied cookie works for anyone who copies the user agent. |

A pass from a desktop Chrome or Firefox also needs the `Accept-Language` and `Sec-Fetch-Mode` headers, if the browser that got it sent them. That stops a cookie pasted into an HTTP library, but not a script that copies all of the browser's headers from the same network.

### `cookie`

Name of the pass cookie. A second one, `<name>_wait`, holds a visitor's place in line during a flood. Change it if two guarded apps share a host name.

Both are `HttpOnly`, `SameSite=Lax`, `Path=/`, and `Secure` over HTTPS. If a CDN strips `Set-Cookie`, the checking page sets the pass itself, and that one can't be `HttpOnly`. If other people run sites on subdomains of yours, name it `"__Host-abhi_pass"` (HTTPS only), so that they can't set it. They have no `Domain`, so `www.example.com` and `api.example.com` each need their own pass.

### `prefix`

The path abhi serves its scripts and endpoints from. It has to start with `/`.

If you change it, change your widget too: `<script src="/_check/widget.js">` and `<abhi-widget prefix="/_check">`.

If you mount the guard under a path instead of at the root, put the prefix inside that path, or abhi's own URLs never reach it:

```js
app.use("/admin", abhi({ secret, prefix: "/admin/.abhi" }).node());
```

## The puzzle and the score

Every visitor gets a score. The request is scored first (headers and network), and that picks a difficulty tier. Then the page looks at the browser, and the two are added up. The [reference](reference.md#reasons-and-scores) lists what every finding is worth.

### `pow`

| field | default | meaning |
|---|---|---|
| `N` | `1024` | scrypt cost: a power of two, 16 or more |
| `r` | `1` | scrypt block size, 1 to 16 |
| `count` | `16` | sub-puzzles per check, 1 to 64 |
| `bits` | `[8, 10, 11]` | difficulty per tier, each 0 to 24 |

The tiers are: under 20 points, 20 to 39, and 40 or more.

- **Work for the visitor:** `count × 2^bits` attempts on average, so 4,096 / 16,384 / 32,768. One desktop core does about 4,800 a second, and the browser uses up to 8. Each extra bit doubles it.
- **Memory for the visitor:** `128 × N × r` bytes per core, so 128 KB.
- **Work for your server:** `count` attempts per answer, about 3 ms in total. It grows with `N`, `r` and `count`, but not with `bits`. Raise `bits` first.

Try it on an old phone before you ship a harder puzzle.

### `thresholds`

| field | default | at this score |
|---|---|---|
| `stepUp` | `30` | one harder puzzle before getting in |
| `block` | `70` | blocked |

Lower `block` to be stricter. Before you do, watch the scores of real visitors in your [log](#log): it's how you find out who you'd be locking out. Some findings, like `navigator.webdriver`, block at any score.

### `scores`

Changes what a finding is worth: a number of points, `"block"`, or `0` to ignore it. The names are the [reasons](reference.md#reasons-and-scores) from your log, without what comes after the second colon.

```js
abhi({
  secret,
  scores: {
    "sig:devtools-protocol": "block", // stricter: no attached debuggers
    "sig:layout": 0,                  // looser: if it ever stops real visitors
  },
});
```

- **`"sig:devtools-protocol": "block"`** stops Puppeteer and Playwright driving a normal, visible Chrome, which otherwise get in after one harder puzzle. It also stops people who have DevTools open, you included, and four tries are a [ban](#strikes-and-banms). Modified kits such as Patchright don't show up here at all.
- **`"sig:layout": 0`** lets in every script that makes up its report. Only use it while you find out what's wrong.
- `hdr:` findings are checked on every request, also from people with a pass. Give them points and not `"block"`: Chrome leaves some of those headers out for downloads and workers.
- `ua:` categories and `net:` lists are set with [`bots`](#bots) and [`networks`](#ranges-and-networks).

### `challengeTTL`

Seconds until a puzzle expires, at least 1. A visitor whose puzzle expired (a laptop that went to sleep, say) gets a new one automatically. An expired puzzle can be swapped once, within 10 minutes. After that the checking page reloads.

## Limits

All of these answer `429` when they're hit. [Hosting](hosting.md#tuning-the-limits) has advice on choosing numbers.

| option | counts | per | counted in |
|---|---|---|---|
| `limiter` | whatever you like | client | your code |
| `clientLimit` | every request | client | memory of each process |
| `rateLimit` | checks and answers | client | the store |
| `passLimit` | requests with a pass | pass | the store |
| [`guard.api()`](reference.md#guardapioptions) | requests to a route | client | the store |

IPv4 addresses are also counted by /24, and IPv6 addresses by /48, with 8 times the room (`clientLimit`) or 10 times (`rateLimit` and `api()`). Otherwise anyone with a /24 or /48 would have hundreds or 65,536 separate allowances.

### `rateLimit`

| field | default | meaning |
|---|---|---|
| `challenges` | `40` | puzzles one client can ask for per window |
| `verifies` | `30` | answers one client can send per window |
| `windowMs` | `60000` | the window |

abhi's own files (scripts and your blocked page) are limited to 10 times `challenges` a minute.

Raise these if hundreds of people share one address, as in a school, or use [`protection: "relaxed"`](#protection). Raising `challenges` also lets more of them through the [waiting line](#shield) at once.

### `passLimit`

Requests a minute with one pass, so a bot that solves one puzzle can't use it for everything. `false` turns it off. If a page loads a lot of files, count them: a hundred files per page is a dozen pages a minute.

### `clientLimit`

Requests a minute from one client, with any number of passes or none. Over it, requests without a pass get a bare `429` before abhi does any other work, and [`harden`](#harden) closes the connections. `false` turns it off.

- **A request abhi refuses counts 6 times.** Browsers rarely get refused and floods always do. A flood is cut off after about 1,000 requests.
- **People with a pass aren't cut off by someone else at their address.** Once an address is over, requests with a valid pass still go through: up to `passLimit` per pass, and `clientLimit` for all passes at that address together.
- With [`harden`](#harden), opening a connection counts as one request. An address that's over gets another quarter of `clientLimit` in connections, for people there who have a pass. If someone uses those up as well, only connections that are already open keep working until the minute is over.
- Private addresses (`10.x`, `192.168.x`, localhost, …) are exempt. If all your visitors seem to come from one, that's your proxy: set `trustProxy`.

### `limiter`

Your own check, run before the rest of the guard. Gets the client as a string (`"203.0.113.9/32"` or `"2001:db8:1:2:0:0:0:0/64"`) and may be async. Return `false` to answer `429`.

```js
abhi({ secret, limiter: (client) => !denied.has(client) });
```

On Cloudflare, the rate limiting binding is [plugged in here](#cloudflare) for you.

### `strikes` and `banMs`

A client that fails its check `strikes` times within `banMs` is banned for `banMs`. Automation, a clearly wrong answer to the puzzle or a score over `block` are strikes. An expired puzzle isn't. Each strike also adds 10 points to the client's next score.

Such a ban only stops visitors without a pass: they can't get one, or a form token, until it's over. People who already have a pass keep it, because many can share one address and any of them could collect strikes for all.

Following the invisible trap link on the checking page means a ban right away. Like a ban for strikes, it doesn't cancel a pass someone at the same address already holds. A ban you set by hand does.

Private addresses are never banned. To lift a ban early, see [removing a ban](reference.md#removing-a-ban).

### `shield`

Protection for when the whole site is being flooded. `true`, or an object to change the numbers. People who already have a pass never notice it.

```js
abhi({ secret, shield: { attackAt: 3000, maxNewPerSecond: 500 } });
```

| field | default | meaning |
|---|---|---|
| `attackAt` | `600` | new visitors in a minute that start attack mode. One IPv4 /24 or IPv6 /48 counts for at most a hundredth of it, so it takes at least 100 of them. |
| `attackMs` | `300000` | how long attack mode lasts after that |
| `extraBits` | `2` | how much harder the puzzle gets: each one doubles the work |
| `attackPassTTL` | `900` | longest a pass can last in attack mode, in seconds |
| `maxNewPerSecond` | `100` | new visitors in a second before the rest wait in line |
| `maxUnsolved` | `30` | during attack mode, checking pages one client can be sent in a minute without solving any. After that it gets an empty `429`. |

The table shows the defaults for `protection: "balanced"`; the other levels change `attackAt`, `extraBits`, `attackPassTTL`, `maxNewPerSecond` and `maxUnsolved` ([table](#protection)).

- **Empty answers.** Whatever the shield turns away is answered without a body, so a client that refuses to read can't make your server, or the proxy in front, hold on to it.
- **Waiting line.** Visitors over `maxNewPerSecond` get an empty answer whose `refresh` header reloads the page after 2 to 5 seconds, and a signed cookie that lets them in through a separate line with 10 times the room. A flood that ignores cookies can't push them out.
- **Blocked requests** over `maxNewPerSecond` get a one-line answer instead of your full blocked page.
- **Scripts without a pass** over `maxNewPerSecond` get their `401` without a look at the bans, so they cost a shared store nothing.
- Counts are per process. Whether attack mode is on is shared through the store.

## What visitors see

### `blocked`

The page for blocked visitors. The easiest way is a folder with an `index.html` and any css, images and fonts it needs:

```js
abhi({ secret, blocked: "./blocked" });
```

| form | effect |
|---|---|
| `"./blocked"` or `{ dir: "./blocked" }` | a folder |
| `{ file: "./blocked.html" }` | a single file |
| `{ html: "<h1>nope</h1>" }` | inline. Use this on Workers, which have no files. |
| `{ title, heading, message }` | the built-in page with your words |
| `{ redirect: true }` | redirect to `/.abhi/blocked`, which shows the page |
| `{ redirect: "/denied" }` | redirect to your own page, which abhi then leaves unprotected |
| `{ redirect: "https://example.com" }` | redirect anywhere |
| `{ handler: (ctx, { id, reason, code }) => new Response(…) }` | build the response yourself. Return nothing to fall back to the page. |

These can be added to any of them:

| field | default | meaning |
|---|---|---|
| `status` | `403` | HTTP status |
| `csp` | no framing, and forms only to your own site | `Content-Security-Policy` of your page |
| `reload` | `false` | read the files again on every request, for while you're designing |

Your HTML can use these placeholders, which are escaped for you:

| placeholder | value |
|---|---|
| `{{reason}}` | a short, deliberately vague explanation |
| `{{code}}` | `bot`, `ban`, `crawler`, `env` or `blocked` |
| `{{id}}` | matches the `id` in your log, so visitors can quote it to you |
| `{{host}}`, `{{path}}` | what they asked for |
| `{{time}}` | now, in ISO format |
| `{{asset}}` | the folder's URL. Relative links work without it. |

Details:

- Files are served from `/.abhi/blocked/`. Hidden files and unknown file types are skipped. The limits are 300 files, 25 MB and 5 levels of folders.
- Anyone can open those files, so don't put anything private in the folder.
- Call `await guard.preload()` at startup, so a problem with the folder shows up then and not at the first block. If it can't be loaded, abhi prints a warning and uses the built-in page.
- Requests that aren't page loads get JSON instead: `{ "error": "abhi_blocked", "id": "…" }`.

[`examples/blocked`](../examples/blocked) is a working one.

### `status`, `title` and `brand`

The checking page's HTTP status, its tab title, and whether the small "protected by abhi" link and id footer are shown (on the built-in blocked page too). Keep `status` an error code, so that caches and crawlers don't take the checking page for your content.

### `branding`

Puts your logo, name and color on the checking page and the built-in blocked page. The "protected by abhi" footer stays; [`brand`](#status-title-and-brand) controls that.

```js
abhi({
  secret,
  branding: {
    style: "segments",
    logo: "/logo.svg",
    name: "Example",
    color: "#1e90ff",
  },
});
```

| field | default | |
|---|---|---|
| `style` | `"ring"` | `"ring"`: a small spinner beside the text. `"segments"`: one arc per sub-puzzle around a shield, with a counter. `"glyphs"`: a dial showing the percentage, over a screen of flickering characters. |
| `logo` | none | replaces the shield of `segments`, and sits above `ring` and `glyphs` |
| `name` | the hostname | shown on the checking page |
| `color` | black or white, by the visitor's theme | a hex color. The [form widget](reference.md#the-form-widget) uses it too. |

`logo` is one of:

- **A path on your site** (`"/logo.svg"`). It has to end in an image extension. abhi lets everyone load that one path, so that visitors who haven't passed yet can see it.
- **An https URL.** The page's Content Security Policy allows that one origin. The host has to serve it to visitors without a pass, so don't point at a site abhi guards.
- **A `data:image/…` URI.** No extra request, but it is sent with every checking page: keep it small.

A [custom blocked page](#blocked) is yours already and ignores `branding`.

## `harden()`

```js
import { harden } from "@astrine-works/abhi/node";

harden(app.listen(3000), guard, { maxConnections: 10_000 });
```

For a Node server that visitors connect to directly. Middleware only sees complete requests. This handles clients that never complete one, or that open connections by the thousand. It takes a `node:http`, `node:https` or `node:http2` server and returns it. Call it once, before or after `listen()`.

| option | default | meaning |
|---|---|---|
| `maxConnections` | `5000` | open connections in total. When it's full, whoever has waited longest without asking for anything is dropped, then the oldest unfinished upload, then someone who stopped reading. |
| `perClient` | `200` | open connections per client, and 8 times that per IPv4 /24 or IPv6 /48. Private addresses are exempt. |
| `headersMs` | `10000` | time to send a complete request header |
| `stalledMs` | `60000` | how long a client may stop reading a response |

`perClient` and `maxConnections` default from the guard's [`protection`](#protection) level; the table shows `"balanced"`.

- It also refuses connections from clients over [`clientLimit`](#clientlimit), after a few extra.
- Keep `maxConnections` well under the process's open file limit (`ulimit -n`).
- Slow handlers, streaming responses that make progress, and WebSockets are left alone.
- With `trustProxy` set, only `headersMs` applies, because every connection is your proxy's.
- Bun and Deno have their own servers and can't use it. Put a proxy in front of those.

## `cloudflare()`

```js
import { cloudflare, AbhiStore } from "@astrine-works/abhi/cloudflare";

export { AbhiStore };
const abhiFor = cloudflare({ shield: true });
// in fetch(request, env):  const blocked = await abhiFor(env).fetch(request);
```

Takes every option of `abhi()`. These are filled in from your Worker's bindings, unless you set them:

| binding | fills in | |
|---|---|---|
| `ABHI_SECRET` | `secret` | required |
| `ABHI_STORE` | `store` | Durable Object namespace for `AbhiStore`. Without it, every isolate has its own memory. |
| `ABHI_LIMIT` | `limiter` | rate limiting binding. Optional. |

`trustProxy` is set to `"cloudflare"`. The Worker needs the `nodejs_compat` flag. [`examples/cloudflare`](../examples/cloudflare) has a complete `wrangler.jsonc`.
