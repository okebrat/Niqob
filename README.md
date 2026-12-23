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

2. On your computer: `ssh -L 8088:127.0.0.1:8088 root@SERVER_IP`, then open http://localhost:8088 (login `admin`).

The panel listens only on 127.0.0.1. Do not expose it to the internet.

## Add a domain
1. Point the domain's DNS A record to the **panel server** IP.
2. Enter the domain, origin IP, port and SSL in the panel.

Ports 443/8443 connect to the origin over HTTPS, all others over HTTP.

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

If another proxy (e.g. Cloudflare) sits in front of the panel, IP checks fail until the real client IP is configured.

## Update
`git pull && sudo cp app.py index.html get-anubis.py install-anubis.sh update-bots.py /opt/domain-panel/ && sudo systemctl restart domain-panel`

There is no automatic migration from the earlier Nginx version: install on a clean server and add the domains again.

## License
MIT
