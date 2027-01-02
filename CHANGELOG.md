# Changelog

## Unreleased

- The layout probe now includes transformed boxes, flex gaps and additional flex sizing/distribution cases, making a hand-written CSS imitation harder. It requires flex gap: Safari before 14.1 and iOS before 14.5 may be blocked.

## 0.9.0

- New `branding` option: your logo, name and accent color on the checking and built-in blocked pages, keeping the abhi footer. The form widget takes the color
- New page styles, `branding.style`: `"segments"` and `"glyphs"`. `"ring"`, the current look, stays the default
- **Security:** with Hono and other routers that read the raw URL on Bun or Deno, a path with `..` in it could reach guarded pages through a `protect` exemption or a `blocked.redirect` page
- **Security:** with `shield` on, a flood could now and then get a request through to your app with no check at all
- **Security:** in `abhi-mixed.nft`, one address flooding could lock out every direct visitor. **Copy the new file**
- **Security:** all three firewall files left UDP port 443 (HTTP/3) open, so `abhi-cloudflare.nft` could be bypassed. **Copy the new files**
- **Security:** the example in the docs for protecting part of a site left `/members` and `/Members` open while `/members/` was guarded. If you copied it, [update it](docs/configuration.md#protect)
- The widget no longer blocks, and bans, every visitor of pages that use Zone.js (Angular) or Sentry, or have a global or element id such as `Buffer`, `emit` or `spawn`
- Sites with `playwright` or `puppeteer` in their host name no longer block everyone
- Links opened in a background tab are no longer scored as having no window, and a slow worker script no longer leaves such a tab checking forever
- `harden()` no longer cuts off slow downloads that are still moving
- The Caddy gate no longer refuses visitors who have a pass while their address is flooding. Update `gate.mjs`
- The widget unticks itself after Back, works under Trusted Types, and text on the checking page wraps on narrow phones
- `sig:human-input` only lowers the score when there is no other finding about the browser
- `challengeTTL` values that can't work, such as `"5m"` or `0`, now throw
- The README now says that a headless browser configured to look ordinary gets through

## 0.8.1

- **Security:** `protect` exemptions could be used to reach guarded pages, if the app reads a path differently than abhi: `/members%2Fx` with a static file server, `/%40staff/x`, and `//x/members/` in servers that use `new URL(req.url, …)`. A path is now only exempt if every one of those readings is. If something you exempted is called with a double slash at the start (`//webhooks/…`), fix its URL
- **Security:** an expired puzzle could be swapped for new ones without end, past the shield's waiting line. It now works once, within 10 minutes, and waits in line
- **Security:** `guard.isVerified()` (WebSockets) ignored `ranges.block` and blocked bots for visitors who already had a pass
- **Security:** behind a proxy that adds to `X-Forwarded-Proto` instead of replacing it, a client could claim plain HTTP and skip two header checks
- **Security:** `passLimit: 0` and `rateLimit.windowMs: 0` meant no limit at all. Both now throw. Use `passLimit: false` to turn that one off
- With a shared store, a used puzzle can no longer be used again on a server whose clock runs up to a minute behind
- The checking page now counts checks that gave no answer: `sig:no-worker` (20 points) and `sig:csp-unknown` (15)

## 0.8.0

- New `protection` option: `"relaxed"`, `"balanced"` (default) or `"strict"` scales rate limits, puzzle difficulty, score thresholds, pass lifetime, strikes, `shield` defaults, `harden()` defaults and `guard.api()` default limits. Explicit options still override any preset value
- The checking and blocked pages now say "protected by abhi" and link to the project; `brand: false` removes it
- `/verify` now rejects bodies over 64 KiB, including GET-header and parsed Node bodies
- IPv4 rate and connection limits now aggregate by `/24`, as IPv6 does by `/48`, including `harden()`. Sites with many visitors sharing one network may want `protection: "relaxed"`
- Shield attack-mode is bounded to 100,000 clients per minute
- Potentially fixed an issue with iPad's attempting to access a website using abhi
- **Removed:** web-filter extension detection: the `detectFilters` option, `guard.filterStats()`, the `@astrine-works/abhi/filters` export, and `FILTER_EXTENSIONS`, `detectFilterExtensions` and `createFilterTracker`
- **Security:** `guard.validate(token, req)` only accepts a form token from the browser and network that solved it. Without the request, tokens solved elsewhere still work: **add `req` to your calls**
- **Security:** the WebSocket recipe in the guide could be crashed by one request with `Origin: null`. If you copied it, [update it](docs/guide.md#websockets)
- **Security:** the Caddy gate example turned off all limits when it was behind Cloudflare. Set `trustProxy: 1` in `gate.mjs`, and `trusted_proxies` in the [Caddyfile](examples/server/caddy-gate/Caddyfile). The hosting guide's `@page path /` example guarded the home page only
- **Security:** `trustProxy` set higher than the real number of proxies no longer makes every visitor look like the proxy, which turned off limits and bans
- A pass copied from a desktop browser into an HTTP library is refused
- Fake search engine crawlers with slow DNS can no longer keep the real ones out
- Other sites can no longer use up a visitor's checks (with prefetches) or `api()` limits (with cross-site writes)
- A cookie set by a sibling subdomain can no longer lock visitors out
- Panel password guesses are limited when the visitor's address is unknown, too
- Cloudflare: expired entries are cleared on quiet sites as well
- New option [`scores`](docs/configuration.md#scores) changes what each finding is worth, or makes it block
- The log says `sig:tampered-language` when only the language settings were patched
- Hosting guide: what caches in front of abhi let through, and how to test it

## 0.7.0

- **Security:** a script without a browser could get a pass by solving the puzzle and sending a made-up browser report. Every challenge, in the checking screen and the form widget, now also asks where a browser puts about 20 boxes with random CSS (`sig:layout`). This raises the effort, it isn't proof of a browser: see [the layout probe](docs/reference.md#the-layout-probe)
- The answer to a challenge is scored by its own request headers too, not only by those of the page load
- The checking page is about 10 KB instead of 4 KB, and takes the server about 0.3 ms instead of 0.1 ms to make
- Browsers older than about Chrome 87, Firefox 78 or Safari 14.1 may be blocked
- Rewriting web proxies such as dynamo are blocked (`sig:csp-ignored`): abhi checks that a Content Security Policy is still enforced
- Works behind bunny.net (`b-cdn.net`): answers go by GET when a POST doesn't get through, a rewritten `Host` no longer fails verification, and the pass cookie survives a CDN that strips `Set-Cookie`
- `trustProxy: "bunny"`
- A verify request the browser marks `Sec-Fetch-Site: same-origin` is accepted whatever its `Origin` says

## 0.6.0

- Browser prefetch/prerender requests now get the challenge page instead of a JSON error
- Caddy auth-gate example for protecting any app without changing its code (`examples/server/caddy-gate/`)
- Cloudflare-only firewall rules (`examples/server/abhi-cloudflare.nft`)
- Mixed firewall for servers with both CF-proxied and direct-access hostnames (`examples/server/abhi-mixed.nft`)
- Expanded hosting docs: Caddy gate setup, Cloudflare firewall, CDN flood guidance
- abhi does not replace Cloudflare — docs now make this clear
