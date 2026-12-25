# Changelog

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
