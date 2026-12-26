# Caddy auth-gate

Use abhi as a standalone auth gate in front of any app that Caddy serves. Your app doesn't need to know about abhi at all.

## What this does

abhi runs as its own Node server on port 3200. Caddy checks every request against it before forwarding to your app:

1. A visitor requests `example.com/page`.
2. Caddy sends `GET /check` to the gate with headers `X-Gate-Uri: /page` and `X-Gate-Method: GET`.
3. If the gate returns **204**, the visitor passed. Caddy forwards the original request to your app.
4. If the gate returns anything else — a challenge page, a block page, a rate-limit page — Caddy sends that response to the visitor.

Your app only sees requests from visitors who passed.

## When to use this

- Caddy already serves your site and you don't want to change your app code.
- You have several apps behind Caddy and want one gate for all of them.
- Your app isn't Node (Python, Go, PHP, static files, etc.).

If your app is Node and you'd rather add abhi as middleware, see the [hosting guide](../../../docs/hosting.md).

## Files

| file | what it is |
|---|---|
| [`gate.mjs`](gate.mjs) | The gate server. Runs abhi and listens on 127.0.0.1:3200. |
| [`Caddyfile`](Caddyfile) | Caddy config with the gate snippets and an example site. |

## Set it up

### 1. Create the gate

Copy `gate.mjs` to your server. Install abhi:

```bash
npm install @astrine-works/abhi
```

### 2. Create the secrets file

Put your secrets in `/etc/abhi-gate.env`:

```
ABHI_SECRET=your-secret-here
ABHI_PANEL_PASSWORD=your-panel-password
```

Make it readable only by root:

```bash
sudo chmod 600 /etc/abhi-gate.env
```

### 3. Create a systemd service

Save this as `/etc/systemd/system/abhi-gate.service`:

```ini
[Unit]
Description=abhi auth gate
After=network-online.target
Wants=network-online.target

[Service]
User=www-data
WorkingDirectory=/srv/abhi-gate
EnvironmentFile=/etc/abhi-gate.env
ExecStart=/usr/bin/env node gate.mjs
Restart=always
LimitNOFILE=65536
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
```

Start it:

```bash
sudo systemctl enable --now abhi-gate
```

### 4. Add the snippets to your Caddyfile

Copy the `(abhi_gate)` and `(abhi_endpoints)` snippets from the [Caddyfile](Caddyfile) into your own. Then use them in each site block:

```caddy
example.com {
	route {
		import abhi_endpoints
		import abhi_gate *
		reverse_proxy 127.0.0.1:3000
	}
}
```

Keep the `route` block. Caddy runs what's inside it in the order you wrote it, so the gate always comes before your app.

Reload Caddy:

```bash
sudo systemctl reload caddy
```

### 5. Check it works

Open your site. You should see a brief check page, then your app. Open `example.com/.abhi/panel` and enter your panel password to see abhi's dashboard.

## The `/.abhi/*` endpoints

The gate's own endpoints — the panel, the verify endpoint, challenge assets — need to reach the gate directly, without the `X-Gate-Uri` header. That's what the `(abhi_endpoints)` snippet does. Without it, those endpoints would be treated as auth checks and wouldn't work.

## Behind Cloudflare

If Cloudflare is in front of Caddy:

1. Uncomment `trusted_proxies` and `client_ip_headers` in the Caddyfile, so Caddy passes on the visitor's address and not Cloudflare's.
2. Leave `trustProxy: 1` in `gate.mjs`. The Caddyfile sends the gate exactly one address, however many proxies are in front.
3. Restrict ports 80 and 443 to Cloudflare's IP addresses so attackers can't bypass it. See [`abhi-cloudflare.nft`](../abhi-cloudflare.nft) for ready-made firewall rules.

## Flood resilience

The gate is a single Node process. During a large flood through a CDN, thousands of connections can pile up on port 3200 faster than one core can drain them. When the listen queue is full, Caddy can't connect and returns 502 to everyone.

Three things in `gate.mjs` prevent this:

1. **`guard.flooding(ip)` early-out.** Before the full middleware runs, flooding clients get a bare `429` with `Connection: close`. This is synchronous and nearly free, so the gate can reject tens of thousands of flood requests per second.
2. **`server.maxConnections = 4096`.** When the cap is reached, Node refuses new TCP connections at the kernel level. This is essentially free and prevents unbounded pile-up.
3. **`server.headersTimeout` and `server.requestTimeout`.** Stalled connections are killed instead of holding a slot forever.

If a flood is large enough to still saturate the gate, the fix is at the CDN: Cloudflare's Under Attack Mode, rate limiting rules, or WAF rules shed the traffic before it reaches your origin.

## ⚠️ Never use `unhealthy_request_count` on the gate

Caddy's `unhealthy_request_count` is a **global circuit breaker**. When in-flight requests to the gate exceed the threshold, Caddy marks it as unhealthy — and it does this for **every site block** that uses the gate, not just the one being flooded.

During a flood, this takes down every site on the server. The gate itself handles the load fine (we've seen it run at 73% CPU under 15K requests per second without trouble). The problem is Caddy giving up on it.

Don't use `unhealthy_request_count` on the gate's `reverse_proxy`. It's left out of the Caddyfile on purpose.
