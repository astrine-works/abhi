# Changelog

## 0.6.0

- Browser prefetch/prerender requests now get the challenge page instead of a JSON error
- Caddy auth-gate example for protecting any app without changing its code (`examples/server/caddy-gate/`)
- Cloudflare-only firewall rules (`examples/server/abhi-cloudflare.nft`)
- Mixed firewall for servers with both CF-proxied and direct-access hostnames (`examples/server/abhi-mixed.nft`)
- Expanded hosting docs: Caddy gate setup, Cloudflare firewall, CDN flood guidance
- abhi does not replace Cloudflare — docs now make this clear
