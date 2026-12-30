<p align="center"><img src="docs/logo.svg" width="128" alt="Niqob logo"></p>

# Niqob: domain proxy panel (Caddy)

> **⚠️ Install the panel on a SEPARATE server, NOT on the (origin) server that hosts your sites.**
> Caddy takes ports 80 and 443 and would conflict with the site's web server.
> On the same server the origin IP is not hidden either.

A small reverse proxy panel: add domains, automatic SSL, monitoring, Telegram alerts, optional Anubis bot protection.
Interface: English (default), Uzbek, Russian, Kazakh, Ukrainian, Belarusian.

![Niqob on a laptop, tablet and phone](docs/devices.jpg)

*Sample data.*

<details>
<summary>Full desktop view</summary>

![Niqob panel](docs/panel.png)

</details>

## Server requirements

| | Minimum |
|---|---|
| OS | Ubuntu 24.04+ or Debian 12+ |
| CPU | 1 vCPU |
| RAM | 512 MB (1 GB with Anubis) |
| Disk | 5 GB |
| Network | public IPv4, ports 80, 443 and 8443 open (8443 is the panel); 443/UDP too for HTTP/3 |
| Access | root |

CPU, RAM and disk figures are estimates, not measured. All traffic passes through this server, so size bandwidth and monthly traffic for your sites.

**HTTP/3** uses UDP port 443. Without it sites still work over HTTP/2 and HTTP/1.1. If the firewall is on: `ufw allow 443/udp`. Check a domain from outside at https://http3check.net. HTTP/3 can be turned off per domain (see [Manage a domain](#manage-a-domain)).

## Install (clean Ubuntu/Debian VPS, ports 80, 443 and 8443 open)
1. As root, run:

   ```
   apt update && apt install -y git && git clone https://github.com/okebrat/Niqob.git && cd Niqob && bash install.sh
   ```

   During installation you are asked to make up a **panel password**: at least 12 characters, letters and digits only. Nothing is shown while you type, that is normal. Remember it.
   Every other question can be skipped with Enter: no SSL email, English Telegram messages, no Anubis, panel open at port 8443, detected server IP.

2. Open `https://SERVER_IP:8443` (login `admin`, the password you chose). Forgot it? See [Change the password](#change-the-password).

## Panel access
`install.sh` publishes the panel at `https://SERVER_IP:8443` with a Let's Encrypt certificate for the IP address. It is valid for about 6 days and Caddy renews it automatically. No domain is needed. Later: `sudo bash public-panel.sh`.

- Ports 80 and 8443 must be reachable. Caddy is upgraded to the official release (2.10+).
- You sign in on the panel's own login page ("remember me" keeps you in for 30 days). The password is at least 12 characters (letters and digits). After 5 failed logins an IP is blocked for 15 minutes.
- If the server IP changes, run `public-panel.sh` again.
- **Optional private panel**: answer `n` during install. The panel is then not reachable from the internet. If you have a browser **on the server itself** (home server, desktop), just open http://localhost:8088. From **your own computer** use SSH: run `ssh -L 8088:127.0.0.1:8088 root@SERVER_IP`, keep it open and go to http://localhost:8088. To open it publicly later: `sudo bash public-panel.sh`.

## Add a domain
1. Point the domain's DNS A record to the **panel server** IP.
2. Enter the domain, origin IP, port and SSL in the panel.

Only these two steps are required (plus deleting an AAAA record, if the domain has one). Real visitor IP settings on the origin are recommended; UFW and your own certificate are optional.

The **Guide** button in the panel shows these steps with ready-to-copy real visitor IP settings for Nginx, Apache and Caddy, and UFW rules that close the origin to everyone but the panel.

For Nginx (also with Apache behind it) it is one command, run as root on the server where the sites are:
```bash
curl -fsSL https://raw.githubusercontent.com/okebrat/Niqob/main/real-ip.sh | bash -s PANEL_IP
```
[real-ip.sh](real-ip.sh) finds the right folder itself (plain Nginx, FASTPANEL, ISPmanager, aaPanel) and adds one file with one line for all sites; sites that do not go through the panel are not affected. It works next to existing real IP settings (FASTPANEL has its own for Cloudflare) and never edits them. If the config already has an error, or real IP is set up in a way that does not fit, it stops and says what to do. If Nginx does not accept the file, it is taken back.

Pick **HTTP · 80** or **HTTPS · 443**; choose **Other** to type a different port. Ports 443/8443 connect to the origin over HTTPS (its certificate is not verified), all others over HTTP. Uploads are limited to 100 MB per request.

While you type the domain, the panel shows whether its DNS points to this server or to Cloudflare, and warns about an AAAA record that points elsewhere (Let's Encrypt and IPv6 visitors would go there). Under `www redirect` choose the main address: **www → domain** or **domain → www** (use the second if your site lives on www). Add the domain without `www`; both names need a DNS record. It can be changed later on the domain row.

## Manage a domain
- **Pause / Resume:** visitors get error 503 while paused. Nothing is deleted.
- **IP / port:** change the origin when the site moves to another server. Statistics and certificate are kept.
- **Reapply settings:** writes the domain's Caddy config again and reloads Caddy. If the domain has no certificate yet, Caddy tries again at once.
- **SSL, Cloudflare, WAF:** switch each on or off per domain. WAF needs SSL.
- **www redirect:** off, `www → domain` or `domain → www`.
- **Domain redirect:** sends everyone who opens this domain to a new one and keeps the page address: `old.com/page?x=1` → `new.com/page?x=1` (301). The panel first checks that the new domain opens and does not send visitors back to the old one. The site settings are kept, so it can be turned off at any time; browsers remember the redirect for up to an hour. While it is on, WAF and monitoring do nothing. The www name goes to the new domain too: if its DNS also points to this server, the panel turns `www redirect` on by itself (within 5 minutes). A domain that has no site can be added right away as a redirect: turn on `Redirect to another domain` in the form, no origin IP is needed.
- **HTTP/3:** on by default, needs SSL. Turn it off if providers limit HTTP/3 (UDP) and the site opens slowly or not at all. The panel then answers `Alt-Svc: clear`: browsers stop using HTTP/3, forget that it was offered, and the site works over HTTP/2. The server itself still accepts HTTP/3, so a direct test may show it. For a domain behind Cloudflare turn HTTP/3 off in Cloudflare.
- **Delete:** removes the config, statistics, logs and uploaded certificate. **First point the DNS A record back to the site server**, otherwise the site stops opening.

## Move a site to a new domain
1. Add the new domain to the site on its server (as an alias or a second name), then to the panel with the same origin IP, and point its DNS A record to the panel.
2. Change the main address to the new domain in the site's own settings (CMS). Otherwise the site sends visitors back to the old domain.
3. When the new domain opens, press `Domain redirect` on the old domain's row and enter the new one. Keep the old domain and its DNS record.

## Server load
A row at the top of the panel shows the panel server's CPU, RAM, disk and network speed (red from 90%). It is read from `/proc` only while the panel is open; no history is kept and nothing extra is installed.

## Statistics
Each domain shows today's requests, and `Statistics` gives the last 7 days: requests, traffic sent, unique IPs, 4xx/5xx errors (in the server's time zone).
Statistics can be switched off per domain (the switch next to today's requests): nothing is counted or logged, and the collected data of that domain is deleted.
Caddy writes access logs to `/var/log/caddy/niqob/` (rotated, about 60 MB per domain at most); the panel keeps only totals and hashed IPs for the current day. Deleting a domain deletes its logs.

## Cloudflare
If the domain is proxied by Cloudflare (orange cloud), turn on `Behind Cloudflare` in the form (the panel also detects it and asks), or press `Cloudflare` on the domain row.
Then `X-Real-IP` and `X-Forwarded-For` carry the real visitor IP, trusted only for requests coming from official Cloudflare ranges (refreshed daily).
Turn **SSL on** for the domain in the panel (or upload your own certificate, e.g. a Cloudflare Origin certificate), then in Cloudflare set SSL/TLS mode to **Full (strict)**; "Flexible" causes a redirect loop. Your site must read `X-Real-IP` to use it.

A domain redirected to another domain works behind Cloudflare too, with the same SSL settings. Its `Cloudflare` button is off because such requests never reach your site, so there is no visitor IP to pass on.

## Hide the origin IP
- On the origin, allow the web port only from the panel server IP (firewall).
  **Careful:** this also cuts off every other site on that server that does not go through the panel. With UFW, enabling it closes all other ports too, so allow SSH and anything else you need first. If the origin hosts such sites, skip the UFW rules.
- Remove other DNS records that still show the old IP (mail, ftp, etc.).

This is not DDoS protection or a CDN cache.

## Language and theme
Choose it in the panel; the browser remembers it. Telegram messages use the language last chosen in the panel (before that, `PANEL_LANG=en|uz|ru|kk|uk|be` from `/etc/niqob.env`).

The sun/moon button at the top switches between the dark (default) and the light theme. Each browser remembers its own choice.

## Change the password
Edit `PANEL_PASSWORD` in `/etc/niqob.env`, then `sudo systemctl restart niqob`.

## SSL
The domain list shows how many days the certificate has left (yellow under 14 days), or that there is no valid certificate yet. It is read from the certificate the panel server is serving, checked hourly.

Caddy obtains and renews certificates itself. If one is not issued, the list only says there is no certificate yet; the reason is in `journalctl -u caddy`.

If the DNS is pointed late, nothing needs to be done: the panel looks at the DNS every 2 minutes and makes Caddy try again as soon as the domain points to this server. `Reapply settings` on the domain row does the same by hand.

**Own certificate:** when adding a domain, or later with the `Certificate` button, give the certificate, the CA chain (optional if the certificate file is already a full chain) and an unencrypted private key. Choose files or paste the PEM text; pasted text wins. Renew it manually: upload the new one the same way, it is used at once. You can switch back to automatic SSL at any time.

## Monitoring
Per domain: on/off and interval from 10 seconds to 1 hour (default 30 seconds). The panel asks the origin directly, not through the proxy.

A site can answer `200` and still be broken. So monitoring also looks at the home page and reports a blank page, a known error shown instead of the site (`MySQL error`, `Fatal error:`, `Error establishing a database connection` and others) or the server's default page (`Welcome to nginx`). There is nothing to set up. Errors are looked for only on very short pages, so an article about a "fatal error" causes no alarm. An error the panel does not know stays unnoticed. Reading stops as soon as the page turns out to be a normal one, so little traffic is used.

## Telegram alerts
1. Create a bot with @BotFather and send it /start.
2. In the panel press `Telegram`, paste the token and press `Connect`. The chat ID is detected automatically; enter it yourself only to send to a group or channel.

The token is stored on the server in `/opt/niqob/telegram.json` (root only) and is never sent back to the browser. `TG_TOKEN` and `TG_CHAT` in `/etc/niqob.env` also work; settings saved in the panel take priority. Never share or commit the token.

You get a message:
- when a monitored site fails twice in a row (no answer, error 5xx, or an error or blank page instead of the site), and when it recovers;
- daily, when your own certificate has under 14 days left;
- daily, when an automatic certificate is not renewed in time (15 days left for a 90-day certificate), or when the domain points to this server but has had no valid certificate for an hour.

The DNS check uses the public IP entered in `public-panel.sh`. For a private panel behind NAT add `SERVER_IP=...` to `/etc/niqob.env`.

## Anubis (bot protection)
Answer `y` to the Anubis question in `install.sh`: it downloads the latest release from the official GitHub repo and checks its SHA-256.
Manual way: download the `.deb` from https://github.com/TecharoHQ/anubis/releases and run `sudo bash install-anubis.sh ./anubis_..._amd64.deb`.
Then turn on WAF for a domain (SSL must be on). If Anubis is missing, the panel asks and installs it for you.

This is **not** a full WAF: it does not stop SQL injection or XSS. After enabling it, check APIs, webhooks and mobile apps.

The installer adds rules (refresh: `sudo niqob-bots`):
- check-host.net gets the Anubis page, not the site (it may still show `200`).
- Not checked: CSS, JS, images, fonts (and the DataLife Engine script `/engine/classes/min/index.php`), so pages never load unstyled.
- Blocked: AI training crawlers (GPTBot, ClaudeBot, CCBot, Bytespider and others; the `WAF` window lists every bot by name).
- Allowed after an IP check: Google, PageSpeed, Bing, Yandex, DuckDuckGo, Apple and AI search (ChatGPT, Claude, Perplexity). For Google, Bing, Yandex and Apple an address that is not in the list is also checked by DNS. A program that only calls itself one of these bots gets the Anubis page.
- Optional, off by default: Google ads bots (AdSense, Google Ads) and Baidu. When on, they pass after an IP or DNS check. When off, they are checked like any visitor.
- Allowed by name only (can be faked): link previews (Telegram, WhatsApp, Facebook, X, LinkedIn, VK, Odnoklassniki, Discord, Slack, Viber). The `WAF` window marks such bots. DuckDuckGo, Claude and Perplexity are marked too while their IP list cannot be downloaded.
- Not checked: programs that call themselves neither a browser nor one of these bots, for example `curl` or `python-requests` (the switch `Block scripts and scrapers` below refuses them).

![WAF window: bots, allowed and blocked](docs/waf.png)

*Sample data.*

**Your own rules:** the `WAF` button above the domain list. Every bot above has a switch: on = passes without the check, off = blocked (the optional ones and check-host: off = checked like any visitor). On the second tab, `Your rules`, you can let something of your own through (`Allow`), for example a payment system, a mobile app or an API:
- **IP** address or range: the most reliable way;
- **Page**: `/api/` lets through every page that begins with this address;
- **Bot name**: a part of the User-Agent. It is easy to fake, so prefer the IP.

**Block server and hosting networks** (the first switch in the same window, off by default): bots and browsers that run on rented servers get the Anubis refusal page, even if they look like an ordinary Chrome. This covers about 7,000 hosting companies and clouds (AWS, Google Cloud, Azure, Hetzner, OVH, DigitalOcean, Timeweb, Selectel and others).
- Still allowed: the search bots and link previews that are on, everything in `Your rules` → `Allow`, and the servers where your sites are (their cron jobs open the site by its address).
- Not in the list, because people use them: internet providers, Cloudflare WARP, Apple Private Relay, Opera Mini.
- Many VPNs run on hosting, so part of the visitors with a VPN is blocked too. Bots on home or mobile addresses are not stopped.
- Payment systems, uptime monitors and other services that call your site from their servers must be added to `Your rules` → `Allow`.

**Block scripts and scrapers** (the second switch, off by default): Anubis checks only visitors that call themselves a browser, so curl, Python, download programs and scripts pass freely. With this switch they are refused from any address. Search bots, link previews, video and audio files and the site servers still pass. If you use AdSense or Google Ads, turn on the Google ads bots too. RSS readers, mobile apps, payment systems and monitors need a permission.

**Block visits through a VPN** (the third switch, off by default): refuses known VPN services, Cloudflare WARP, Apple Private Relay and Opera VPN. Real people use them too, on an iPhone sometimes without knowing it, so turn it on only if you need it. No list knows every VPN: small ones and those with home addresses still pass.

**Your own bans:** `Your rules` → `Block`: an IP address, a network (`203.0.113.0/24`) or a bot name (`SemrushBot`). A permission is stronger than a ban of a wider network.

No list stops everything: a bot that runs a real browser on a home or mobile address looks like a person.

The lists are the files `hosting.txt` and `vpn.txt`. GitHub rebuilds them from open data every month (`tools/hosting-list.py`), and while the switch is on the server downloads its list once a week. A damaged or strange list is not accepted, the present one stays.

The rules apply to every domain with WAF on. They are stored in `/opt/niqob/waf.json`, survive updates and go into the backup. Saving restarts Anubis: sites with WAF may return error 502 for a few seconds. If Anubis does not start with the new rules, the old ones are put back.

Behind Cloudflare, enable Cloudflare mode. Without it every visitor has a Cloudflare address, so bots are recognised by name only.

## Update
`cd ~/Niqob && git pull && bash update.sh`

At the bottom of the panel, `Check for updates` compares the installed version with GitHub. If there is a newer one, you see what has changed in the panel language, and the `Update panel` button pulls it and runs `update.sh`; nothing is updated until you press it. The progress is shown in percent. The sites keep working meanwhile; only domains with WAF may return error 502 for a few seconds, and only if the bot rules have changed. If the new version does not start, the previous one is put back automatically. On an installation made before this button existed, run the command above once. If an update fails, see `/opt/niqob/update.log` and run the command over SSH.

The version is shown at the bottom of the panel. `1.0.1` is a fix, `1.1.0` adds features, `2.0.0` is a big change. A documentation-only change keeps the number, so the panel does not offer it.

There is no automatic migration from the earlier Nginx version: install on a clean server and add the domains again.

## Move to another server / backup
**In the panel** (`Backup` at the bottom):
1. In the old panel press `Download`. The file holds the domains with their settings, your own certificates with private keys, the Telegram settings and your WAF rules. It is encrypted (AES-256) with the panel password. Statistics and the password itself are not included.
2. On the new, clean server install the panel with any password (see Install; answer `y` to Anubis if you used WAF).
3. In the new panel open `Backup`, choose the file, type the password of the **old** panel and press `Restore`. In the same panel where the file was made, leave the password empty.
4. On every site server run the real IP command from the **Guide** of the new panel, and the UFW commands if you closed the server to everyone but the panel: otherwise the sites do not open.
5. Point the DNS A records to the new server. After restoring, the panel lists the names whose DNS does not point to it yet. Keep the old server running until the sites open through the new one.

Domains that are already in the panel are not touched, so the same file also brings back a domain deleted by mistake. If Anubis is not installed, domains are added with WAF off. Automatic certificates are issued again after the DNS switch, usually within minutes; until then HTTPS on the new server fails.

The password of the new panel can be different: the old one is typed only once, when restoring, and changes nothing. Without the password the old panel had when the file was made, the file cannot be opened.

**Over SSH** (this archive is **not** encrypted and also holds the panel password). On the **old** server:

```
cd ~/Niqob && git pull && sudo bash migrate.sh export
scp niqob-backup.tar.gz root@NEW_SERVER_IP:
```

On the **new**, clean server install the panel (see Install; answer `y` to Anubis if you used WAF), then:

```
cd ~/Niqob && sudo bash migrate.sh import ~/niqob-backup.tar.gz
```

On every site server run the real IP command from the **Guide** of the new panel (and the UFW commands, if you used them). Then point the DNS A records to the new server. Keep the old server running until the sites open through the new one.

Moved: domains and their settings, own certificates, panel password, Telegram and language. Not moved: statistics. Automatic certificates are issued again after the DNS switch, usually within minutes. The archive holds passwords and private keys: keep it private. It also serves as a backup.

After the move, delete the archive on **both** servers:

```
rm -f ~/niqob-backup.tar.gz ~/Niqob/niqob-backup.tar.gz
```

## Uninstall
**First point every domain's DNS back to its site server**: this stops the proxy.

```
sudo systemctl disable --now niqob
sudo systemctl disable --now anubis@panel    # only if Anubis was installed
sudo rm -rf /etc/systemd/system/niqob.service /opt/niqob /etc/niqob.env /etc/caddy/panel /etc/caddy/panel-certs /var/log/caddy/niqob /etc/cron.weekly/niqob-bots /usr/local/sbin/niqob-bots
sudo cp /etc/caddy/Caddyfile.orig /etc/caddy/Caddyfile
sudo systemctl daemon-reload && sudo systemctl restart caddy
```

Caddy and Anubis stay installed; remove them with `apt remove` if you don't need them.

## License
MIT

Author: [okebrat](https://github.com/okebrat)
