# Niqob: domain proxy panel (Caddy)

> **⚠️ Install the panel on a SEPARATE server, NOT on the (origin) server that hosts your sites.**
> Caddy takes ports 80 and 443 and would conflict with the site's web server.
> On the same server the origin IP is not hidden either.

A small reverse proxy panel: add domains, automatic SSL, monitoring, Telegram alerts, optional Anubis bot protection.
Interface: English (default), Uzbek, Russian.

> **Status: early testing.** Not yet verified on a production server. Try it on a test server first.

![Niqob panel](docs/panel.png)

*Sample data.*

## Server requirements

| | Minimum |
|---|---|
| OS | Ubuntu 24.04+ or Debian 12+ |
| CPU | 1 vCPU |
| RAM | 512 MB (1 GB with Anubis) |
| Disk | 5 GB |
| Network | public IPv4, ports 80 and 443 open |
| Access | root |

CPU, RAM and disk figures are estimates, not measured. All traffic passes through this server, so size bandwidth and monthly traffic for your sites.

## Install (clean Ubuntu/Debian VPS, ports 80 and 443 open)
1. As root, run:

```
apt update && apt install -y git && git clone https://github.com/okebrat/Niqob.git && cd Niqob && bash install.sh
```

2. Open `https://SERVER_IP:8443` (login `admin`).

## Panel access
`install.sh` publishes the panel at `https://SERVER_IP:8443` with a Let's Encrypt certificate for the IP address. It is valid for about 6 days and Caddy renews it automatically. No domain is needed. Later: `sudo bash public-panel.sh`.

- Ports 80 and 8443 must be reachable. Caddy is upgraded to the official release (2.10+).
- You sign in on the panel's own login page ("remember me" keeps you in for 30 days). The password must be at least 12 characters. After 5 failed logins an IP is blocked for 15 minutes.
- If the server IP changes, run `public-panel.sh` again.
- Prefer a private panel? Answer `n` and use `ssh -L 8088:127.0.0.1:8088 root@SERVER_IP`, then http://localhost:8088

## Add a domain
1. Point the domain's DNS A record to the **panel server** IP.
2. Enter the domain, origin IP, port and SSL in the panel.

Ports 443/8443 connect to the origin over HTTPS, all others over HTTP.

## Statistics
Each domain shows today's requests, and `Statistics` gives the last 7 days: requests, traffic sent, unique IPs, 4xx/5xx errors (in the server's time zone).
Caddy writes access logs to `/var/log/caddy/niqob/` (rotated, about 60 MB per domain at most); the panel keeps only totals and hashed IPs for the current day. Deleting a domain deletes its logs.

## Cloudflare
If the domain is proxied by Cloudflare (orange cloud), tick "Behind Cloudflare" (the panel also detects it and asks), or press `CF` on the domain row.
Then `X-Real-IP` and `X-Forwarded-For` carry the real visitor IP, trusted only for requests coming from official Cloudflare ranges (refreshed daily).
Turn **SSL on** for the domain in the panel (or upload your own certificate, e.g. a Cloudflare Origin certificate), then in Cloudflare set SSL/TLS mode to **Full (strict)**; "Flexible" causes a redirect loop. Your site must read `X-Real-IP` to use it.

## Hide the origin IP
- On the origin, allow the web port only from the panel server IP (firewall).
- Remove other DNS records that still show the old IP (mail, ftp, etc.).

This is not DDoS protection or a CDN cache.

## Language
Choose it in the panel; the browser remembers it. Telegram message language: `PANEL_LANG=en|uz|ru` in `/etc/domain-panel.env`.

## Change the password
Edit `PANEL_PASSWORD` in `/etc/domain-panel.env`, then `sudo systemctl restart domain-panel`.

## SSL
Caddy obtains and renews certificates itself. If one is not issued, the panel shows no error: check `journalctl -u caddy`.

**Own certificate:** upload the full chain and an unencrypted key when adding a domain, or with the 📄 button. Renew it manually.

## Monitoring
Per domain: on/off and interval from 10 seconds to 1 hour (default 30 seconds).

## Telegram alerts
1. Create a bot with @BotFather and send it /start.
2. Add `TG_TOKEN=...` and `TG_CHAT=...` to `/etc/domain-panel.env`. Never share or commit the token.
3. `sudo systemctl restart domain-panel`, then press "Telegram test".

You get alerts when a monitored site fails twice in a row and when it recovers, and daily when your own certificate has under 14 days left.
If the server is behind NAT, add `SERVER_IP=...` for the DNS check.

## Anubis (bot protection)
Answer `y` to the Anubis question in `install.sh`: it downloads the latest release from the official GitHub repo and checks its SHA-256.
Manual way: download the `.deb` from https://github.com/TecharoHQ/anubis/releases and run `sudo bash install-anubis.sh ./anubis_..._amd64.deb`.
Then turn on WAF for a domain (SSL must be on). If Anubis is missing, the panel asks and installs it for you.

This is **not** a full WAF: it does not stop SQL injection or XSS. After enabling it, check APIs, webhooks and mobile apps.

The installer adds rules (refresh: `sudo domain-panel-bots`):
- Blocked: AI training crawlers (GPTBot, ClaudeBot, CCBot, Bytespider and others).
- Allowed after an IP check: Google, PageSpeed, Bing, OpenAI search.
- Allowed by name only (can be spoofed): Yandex, DuckDuckGo, Apple, Claude search, Perplexity, social previews.

Behind Cloudflare, enable Cloudflare mode, otherwise the bot IP checks see Cloudflare addresses.

## Update
`cd ~/Niqob && git pull && bash update.sh`

There is no automatic migration from the earlier Nginx version: install on a clean server and add the domains again.

## License
MIT
