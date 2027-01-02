# Hosting

How to put abhi on a real server, and keep it up when someone attacks it.

- [Pick a setup](#pick-a-setup)
- [Behind a proxy or CDN](#behind-a-proxy-or-cdn) (includes [Caddy auth gate](#caddy-as-an-auth-gate), [Behind Cloudflare](#behind-cloudflare) and [Behind Bunny](#behind-bunny-b-cdnnet))
- [Straight on the internet](#straight-on-the-internet)
- [Run it as a service](#run-it-as-a-service)
- [Firewall rules](#firewall-rules)
- [More than one process or server](#more-than-one-process-or-server)
- [What happens in a flood](#what-happens-in-a-flood)
- [Tuning the limits](#tuning-the-limits)
- [When you're under attack](#when-youre-under-attack)
- [Test it yourself](#test-it-yourself)
- [Checklist](#checklist)

## Pick a setup

| | big attacks | HTTPS | what to set |
|---|---|---|---|
| **Cloudflare Workers** | Cloudflare handles them | done for you | copy [`examples/cloudflare`](../examples/cloudflare) |
| **Cloudflare in front of your server** | Cloudflare handles them | done for you | `trustProxy: "cloudflare"` |
| **Bunny (`b-cdn.net`) in front of your server** | Bunny handles them | done for you | `trustProxy: "bunny"` |
| **Nginx or Caddy on your server** | up to your host | Caddy: automatic. Nginx: certbot. | `trustProxy: 1`, firewall rules |
| **Node on its own** | up to your host | you manage certificates | `harden()`, firewall rules |
| **Caddy auth gate** | up to your host + firewall | Caddy: automatic | `trustProxy: 1`, [auth gate setup](../examples/server/caddy-gate/) |

Whichever you choose, turn on `shield: true`.

**About big attacks.** Some attacks are simply more traffic than your server's connection can carry. Those are won or lost before your server sees them, so no software on it can help, abhi included. Without a CDN, your host's network has to do it. Before you pick a host, ask:

- Do you filter DDoS attacks? How big, and is it always on?
- What happens to my server during one? Some hosts take the server offline to protect the others.

## Behind a proxy or CDN

To your server, every visitor seems to come from the proxy. If abhi isn't told, they all share one rate limit, and real people get turned away. [`trustProxy`](configuration.md#trustproxy) fixes that.

**It's only safe if there's no way around the proxy.** Someone who reaches your server directly can claim any address. With a proxy on the same machine, listen on `127.0.0.1` only:

```js
app.listen(3000, "127.0.0.1");
```

### Nginx

```js
abhi({ secret, shield: true, trustProxy: 1 });
```

Slow and greedy clients are Nginx's job here, so this sets limits for them too. Save it as `/etc/nginx/conf.d/mysite.conf` and change the name and certificate paths:

```nginx
limit_conn_zone $binary_remote_addr zone=abhi_conn:10m;
limit_req_zone  $binary_remote_addr zone=abhi_req:10m rate=50r/s;

map $http_upgrade $connection_upgrade { default upgrade; "" close; }

server {
    listen 443 ssl;
    http2 on;
    server_name example.com;
    ssl_certificate     /etc/letsencrypt/live/example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;

    # Slow clients
    client_header_timeout 10s;
    client_body_timeout   10s;
    send_timeout          30s;

    # Greedy clients
    limit_conn abhi_conn 200;
    limit_req  zone=abhi_req burst=200 nodelay;
    limit_conn_status 429;
    limit_req_status  429;

    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_http_version 1.1;
        proxy_set_header Host              $host;
        proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Upgrade           $http_upgrade;
        proxy_set_header Connection        $connection_upgrade;
    }
}
```

`Host` has to be the name in the visitor's address bar. If it isn't, abhi takes their answers for requests from another site and refuses them. On a port other than 443 or 80, use `$http_host`.

If Nginx serves files itself (`root`, `alias`), those skip abhi. Send everything you want guarded to your app.

### Caddy

```js
abhi({ secret, shield: true, trustProxy: 1 });
```

```caddy
{
	servers {
		timeouts {
			read_header 10s
			read_body 30s
			idle 1m
		}
	}
}

example.com {
	reverse_proxy 127.0.0.1:3000
}
```

Caddy sends the right headers and gets a certificate by itself. It has no built-in limit per visitor, so the [firewall rules](#firewall-rules) matter more here. `read_body` also limits how long uploads can take: raise it if visitors send you large files.

### Caddy as an auth gate

If you already have sites running behind Caddy and don't want to add abhi to each app, you can run abhi as a separate server and have Caddy check every request against it. Caddy forwards the request to the gate; if the gate says "pass", Caddy sends it to your app. If the gate says "check this browser", Caddy sends that response to the visitor instead.

The full setup is in [`examples/server/caddy-gate/`](../examples/server/caddy-gate/). Here's the short version.

Run the gate on a local port (say 3200). In your Caddyfile, two snippets do the work:

```caddy
# Check each request against the gate. {args[0]} is a Caddy matcher (or *)
# that decides which requests are checked.
(abhi_gate) {
	reverse_proxy {args[0]} 127.0.0.1:3200 {
		method GET
		rewrite /check
		header_up X-Forwarded-For {client_ip}
		header_up X-Gate-Uri {http.request.orig_uri}
		header_up X-Gate-Method {http.request.orig_method}
		@ok status 204
		handle_response @ok {
			# 204 means "let them through". Caddy continues to the next handler.
		}
	}
}

# The gate's own endpoints: panel, verify, challenge assets.
# These reach the gate directly, without X-Gate-Uri.
(abhi_endpoints) {
	reverse_proxy /.abhi/* 127.0.0.1:3200 {
		header_up -X-Gate-Uri
		header_up X-Forwarded-For {client_ip}
	}
}
```

Then use them in each site block:

```caddy
example.com {
	route {
		import abhi_endpoints
		import abhi_gate *
		reverse_proxy 127.0.0.1:3000
	}
}
```

The gate sees `X-Gate-Uri` and knows it's a check. If the visitor has a valid pass, it returns 204 and Caddy continues to your app. If not, the gate's response (the checking screen, a block, or a rate-limit page) goes straight to the visitor.

To leave something out (webhooks, say), pass a [named matcher](https://caddyserver.com/docs/caddyfile/matchers) instead of `*`:

```caddy
@checked not path /webhooks/*
import abhi_gate @checked
```

Name what to leave out, not what to check: whatever the matcher misses goes to your app unchecked. `path /` matches the home page and nothing else.

Behind Cloudflare, uncomment `trusted_proxies` and `client_ip_headers` in the example's Caddyfile, and leave `trustProxy` at `1`.

> **⚠️ Never use `unhealthy_request_count` on the gate upstream.** Caddy's `unhealthy_request_count` is a global circuit breaker: once more requests are in-flight to the gate than the limit, Caddy marks the gate unhealthy for **every site on the server**, not just the one being flooded. In a real test, this took a server from handling 15,000 requests a second to 503 for everyone in five seconds. The gate handles load fine without it.


### Behind Cloudflare

```js
abhi({ secret, shield: true, trustProxy: "cloudflare" });
```

Then make sure only Cloudflare can reach your server. Either connect it with a [Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/), or set up firewall rules that accept only [Cloudflare's addresses](https://www.cloudflare.com/ips/) on ports 80 and 443, both TCP and UDP (HTTP/3, which Caddy serves by default, uses UDP). [`examples/server/abhi-cloudflare.nft`](../examples/server/abhi-cloudflare.nft) does this for Linux. Without these rules, attackers who know your server's IP go around Cloudflare entirely. In our test, a direct-IP flood took the server down in 5 seconds; with the firewall rules, the same flood was invisible.

Don't use [`examples/server/abhi.nft`](../examples/server/abhi.nft) (the per-IP rate-limit rules) behind Cloudflare. All connections come from Cloudflare's addresses, so the per-IP limits would treat every visitor as one client.

If some of your hostnames are behind Cloudflare and others face the internet directly, use [`examples/server/abhi-mixed.nft`](../examples/server/abhi-mixed.nft) instead. It lets Cloudflare traffic through freely and rate-limits everything else — per IP, and for new connections all addresses together — so a direct-IP flood can't take down the server while Cloudflare-proxied sites stay fast.

If Nginx is behind Cloudflare as well, use `trustProxy: 2`.

**What abhi handles vs. what Cloudflare handles.** abhi stops bots and small-to-medium floods at your origin. A flood big enough to saturate your uplink, or one routed through Cloudflare's edge, needs Cloudflare's own DDoS protection: [Under Attack Mode](https://developers.cloudflare.com/fundamentals/reference/under-attack-mode/), rate limiting rules, or the WAF.

If a flood comes through Cloudflare (L7 through CF's edges), your server is degraded but stays alive — abhi's shield engages attack mode, rate-limits challenges, and sheds load. We've tested this. To shed it earlier, turn on Cloudflare's rate limiting or Under Attack Mode so the flood is stopped at the edge before it reaches your origin.

### Behind Bunny (b-cdn.net)

A pull zone in front of your server, with abhi on the server (needs abhi 0.7.0 or newer):

```js
abhi({ secret, shield: true, trustProxy: "bunny" });
```

Set these in the pull zone:

| setting | value | why |
|---|---|---|
| Origin URL | `https://…` | With `http://` in front of a server that insists on HTTPS, every POST is redirected to your origin's own address. That breaks your site's forms and APIs. |
| Disable Cookies (strip response cookies) | off | Your logins need it, and so does `shield`'s waiting line. |
| Cache expiration | respect the origin's `Cache-Control` | Otherwise Bunny can hand one visitor's page to the next, including pages only verified visitors may see. |

If a POST doesn't get through, abhi's page sends a GET instead, and it sets its cookie itself in case `Set-Cookie` was stripped. That only covers the check: your site's own logins and forms still need the first two settings. Purge the pull zone after you upgrade abhi.

Bunny caches files for everyone. Anything it has cached is served without asking your server, and so without abhi. Keep what needs protecting uncached.

`trustProxy: "bunny"` believes `X-Real-IP`, so let only [Bunny's addresses](https://bunny.net/docs/cdn/ip-addresses.md) reach your server.

### Caches

A cache in front of abhi answers by itself. What it has stored goes to everyone, bots included, and abhi never hears of it. That's fine for logos and stylesheets. For everything you want guarded, have your app send `Cache-Control: private` or `no-store`, and don't add rules to your CDN that cache pages ("cache everything").

Then check from outside, without a pass. This has to print `403`, also after you've opened the page in a browser:

```bash
curl -s -o /dev/null -w '%{http_code}\n' -A 'Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0' https://example.com/
```

On Cloudflare Workers abhi runs before the cache, so this doesn't apply there.

### Other proxies

Count the proxies between the visitor and your app that add to `X-Forwarded-For`, and use that number. To check, log an event and compare `event.ip` with your own address:

```js
abhi({ secret, trustProxy: 1, log: (event) => console.log(event.ip, event.type) });
```

If you see the proxy's address, the number is too low. If the address changes when you send your own `X-Forwarded-For` header, it's too high.

## Straight on the internet

```js
import { abhi } from "@astrine-works/abhi";
import { harden } from "@astrine-works/abhi/node";

const guard = abhi({ secret: process.env.ABHI_SECRET, shield: true });
app.use(guard.node());
harden(app.listen(3000), guard);
```

Middleware only gets to see finished requests. [`harden`](configuration.md#harden) deals with the rest: clients that send their request one letter at a time, open connections and never use them, or stop reading halfway.

For HTTPS, pass it your `node:https` server. Certificates and their renewal are then up to you. If you'd rather not deal with that, put Caddy in front.

Bun and Deno don't use Node's server, so `harden` can't help them. Put Nginx or Caddy in front.

## Run it as a service

On most Linux servers, systemd keeps your site running. Put your secret in `/etc/mysite.env`:

```
ABHI_SECRET=paste-your-secret-here
```

Make it readable only by root (`sudo chmod 600 /etc/mysite.env`). Then create `/etc/systemd/system/mysite.service`:

```ini
[Unit]
Description=My site
After=network-online.target
Wants=network-online.target

[Service]
User=www-data
WorkingDirectory=/srv/mysite
EnvironmentFile=/etc/mysite.env
ExecStart=/usr/bin/env node server.js
Restart=always
LimitNOFILE=65536
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
```

Start it with `sudo systemctl enable --now mysite`, and read its log with `journalctl -u mysite -f`.

`LimitNOFILE` is how many files and connections it may have open. It has to be well above `maxConnections`.

A normal user like `www-data` can't use ports below 1024. Listen on a higher port behind a proxy, or add `AmbientCapabilities=CAP_NET_BIND_SERVICE`.

## Firewall rules

[`examples/server/abhi.nft`](../examples/server/abhi.nft) makes Linux itself drop connection floods, before your server spends anything on them. In our test, a flood from one address took 88% of a core without the rules and 4% with them.

Copy the file to your server, then:

```bash
sudo nft -f abhi.nft               # load, or reload after a change
sudo nft list table inet abhi      # look at it
sudo nft delete table inet abhi    # remove it
```

For each address, on ports 80 and 443 only, TCP and UDP (HTTP/3):

| | limit |
|---|---|
| new connections | 50 a second, with bursts of 200 |
| open connections | 200 |

- They live in their own table, next to whatever firewall you already have (`ufw`, `firewalld`, Docker).
- They're gone after a restart. To keep them, include the file from your nftables configuration (often `/etc/nftables.conf`): `include "/etc/abhi.nft"`.
- Don't use them behind a CDN or a load balancer. A proxy on the same server is fine.

Close every other port you don't need. If your site used to be behind a CDN, get a new IP address: attackers remember the old one.

## More than one process or server

Each process has its own memory, so without a shared store:

- a solved puzzle works once **per process**, not once,
- bans and limits only apply where they happened.

That includes several processes on one machine: Node's `cluster`, PM2's cluster mode, or several containers.

Give them all the same `secret` and a shared store:

```js
import { createClient } from "redis";
import { abhi } from "@astrine-works/abhi";
import { redisStore } from "@astrine-works/abhi/redis";

const client = createClient({ url: process.env.REDIS_URL });
client.on("error", (err) => console.error("redis:", err.message));
await client.connect();

const guard = abhi({
  secret: process.env.ABHI_SECRET,
  store: redisStore((...args) => client.sendCommand(args)),
  shield: true,
});
```

The [reference](reference.md#redis) covers ioredis and how to set up Redis for this.

`clientLimit`, `harden` and most of `shield` still count per process, on purpose: a flood shouldn't become a flood of Redis commands. With 4 processes behind a load balancer, a client can make up to 4 times `clientLimit`, so divide it if that matters.

## What happens in a flood

From the outside in. Each layer is cheaper than the one after it.

1. **Your host or CDN** absorbs what's bigger than your connection.
2. **The firewall rules** drop addresses that open too many connections.
3. **`harden`** closes connections that are slow, idle, too many, or from a client that's over its limit. When every slot is taken, unfinished requests make room for new ones.
4. **`clientLimit`** cuts off a client that sends too much. Being refused counts 6 times. People at the same address who have a pass can go on, within a limit of their own.
5. **Rate limits and bans** cap how many checks each client gets.
6. **`shield`** makes new visitors queue, and the puzzle harder. Those it turns away cost a shared store nothing.
7. **The puzzle** makes every new pass cost real computing time.

A flood that comes through your CDN reaches your server as real HTTP requests from the CDN's own addresses. The firewall can't help, because the addresses are the CDN's. `shield` and `clientLimit` slow it down, but the CDN is doing the TLS work for the attacker. This is where the CDN's own DDoS protection matters.

8. **`passLimit`** caps what a pass is good for.

People who already have a pass skip 5 to 7. Only a [trap-link or hand-set ban](configuration.md#strikes-and-banms) stops them.

A flood that ignores cookies gets stuck at step 6 while browsers move up in line. To get further, an attacker needs a lot of machines that each act like a real browser. With enough of those, any site goes down. No product changes that, only how many it takes.

## Tuning the limits

The `"balanced"` defaults suit a small or medium site on one process. For a school or another site with many visitors behind one address, try [`protection: "relaxed"`](configuration.md#protection) first; for a small quiet site, `"strict"`. Then tune individual numbers:

| what you see | change |
|---|---|
| real visitors get `rate-limit:pass` | raise `passLimit`. Your pages load many files. |
| real visitors get `rate-limit:client` | raise `clientLimit`, and `harden`'s `perClient`. Many people share an address. |
| real visitors get `rate-limit:challenge` | raise `rateLimit.challenges` and `rateLimit.verifies`, for the same reason |
| `attack` events on a normal day | raise `shield.attackAt` above your busiest minute |
| "Busy right now" on a normal day | raise `shield.maxNewPerSecond` above your busiest second |
| the server struggles before the shield reacts | lower `shield.maxNewPerSecond` |

If **everyone** gets rate-limited at once, it's not the numbers. It's `trustProxy`.

A rough guide for `maxNewPerSecond`: checking one answer takes about 3 ms of processor time, so 100 a second keeps a third of a core busy.

## When you're under attack

1. **Look at the log.** The [reasons](reference.md#reasons-and-scores) say what's being stopped, and where.
2. **Is your server idle, but unreachable?** The attack is bigger than your connection. Contact your host, or move behind a CDN now.
3. **Is it from a few networks?** Add them to `ranges.block`.
4. **Is it from hosting companies?** Put their ranges in `ranges.datacenter` and set `networks: { datacenter: "block" }`. Few real visitors browse from a server.
5. **Are bots getting passes?** Look at `pass` events. Raise `pow.bits` by one or two, lower `thresholds.block`, shorten `tokenTTL`. Then change `secret` to cancel the passes they have.
6. **Is one page expensive, like search?** Give it its own limit with [`guard.api()`](reference.md#guardapioptions).
7. **Is the flood bypassing your CDN?** Check whether the source addresses in `ss` or your firewall logs are your CDN's or strangers'. If they're strangers, your server's real IP is known. Set up firewall rules to allow only your CDN ([example for Cloudflare](../examples/server/abhi-cloudflare.nft)), and get a new IP if you can.

Changes to options need a restart. Without a shared store, a restart also forgets bans.

A counter is easier to read than a log during a flood:

```js
const counts = {};
const guard = abhi({
  secret, shield: true,
  log: (e) => { const k = `${e.type} ${e.reasons[0] ?? ""}`; counts[k] = (counts[k] || 0) + 1; },
});
setInterval(() => { console.log(counts); for (const k in counts) delete counts[k]; }, 10_000);
```

## Test it yourself

`npm run flood` attacks a copy of abhi on your own computer. It needs a copy of [abhi's repository](https://github.com/astrine-works/abhi), Linux, and at least 4 processor cores. Everything runs in a private network that can't reach anything else.

```bash
npm run flood                     # all attacks, about 2 minutes
npm run flood -- botnet slowloris # only these
SECS=30 npm run flood -- botnet   # longer
FIREWALL=1 npm run flood          # with the firewall rules
```

| attack | what it does |
|---|---|
| `none` | nothing, for comparison |
| `one-ip` | asks for pages as fast as it can from one address |
| `botnet` | the same from thousands of addresses |
| `patient` | a botnet that waits in line like a browser |
| `assets` | downloads abhi's own scripts in a loop |
| `garbage` | asks for real puzzles, sends junk answers |
| `solvers` | a botnet that solves every puzzle |
| `farm` | collects passes from one address, then floods with them |
| `slowloris` | 12,000 connections that never finish their request |
| `uploads` | 12,000 connections that never finish sending an answer |
| `connects` | opens and drops connections |

`member%` and `visitor%` are what counts: how many people with a pass, and how many new ones, got their page during the attack. New visitors in line need about 5 seconds, so use 30-second runs for a fair `visitor%`.

**Attacking a real server**, even your own, goes through networks that belong to others. Get your host's written permission first. Many forbid it, and it can get your server shut down.

## Checklist

- [ ] `ABHI_SECRET` is set, long, random, and not in your repository
- [ ] `shield: true`
- [ ] `trustProxy` matches your setup, and `event.ip` in the log is your real address
- [ ] your app can't be reached except through the proxy or CDN, if there is one
- [ ] the proxy or CDN doesn't cache what you want guarded ([test](#caches))
- [ ] `harden()`, if there isn't one
- [ ] firewall rules loaded, and still there after a restart (not behind a CDN)
- [ ] same `secret` and a shared store, if there's more than one process
- [ ] webhooks and other programs exempted with `protect`
- [ ] `allowSearchEngines: false`, if the site is private
- [ ] you've been through the check yourself, on a phone too
