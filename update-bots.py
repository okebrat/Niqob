#!/usr/bin/env python3
"""Builds Anubis rules that allow search, PageSpeed and AI-search bots.
sudo python3 update-bots.py"""
import ipaddress, json, os, re, subprocess, sys, time, urllib.request
from pathlib import Path

POLICY = Path(os.getenv("POLICY_PATH", "/etc/anubis/panel-policy.yaml"))
ENV = Path(os.getenv("ANUBIS_ENV", "/etc/anubis/panel.env"))
CHOICE = Path(os.getenv("RULES_PATH", "/opt/niqob/waf.json"))     # written by the panel ("WAF" button)
DOMAINS = Path(os.getenv("DOMAINS_PATH", "/opt/niqob/domains.json"))
# Networks of hosting companies and of VPN services: made by tools/hosting-list.py, rebuilt every month on GitHub
LISTS = {k: (Path(os.getenv(f"{k.upper()}_PATH", f"/opt/niqob/{k}.txt")),
             os.getenv(f"{k.upper()}_URL", f"https://api.github.com/repos/okebrat/Niqob/contents/{k}.txt")) for k in ("hosting", "vpn")}
G = "https://developers.google.com/static/crawling/ipranges/common-crawlers.json"

# name, User-Agent, official IP lists
VERIFIED = [
    ("google", r"Googlebot|Google-InspectionTool|GoogleOther|Storebot-Google|Google-Site-Verification", [G]),
    ("pagespeed", r"Chrome-Lighthouse|PageSpeed", ["https://www.gstatic.com/ipranges/goog.json"]),
    ("bing", r"bingbot", ["https://www.bing.com/toolbox/bingbot.json"]),
    ("oai-search", r"OAI-SearchBot", ["https://openai.com/searchbot.json"]),
    ("chatgpt-user", r"ChatGPT-User", ["https://openai.com/chatgpt-user.json"]),
    ("yandex", r"Yandex(Bot|Images|MobileBot|Accessibility)|yandex\.com/bots", []),
    ("duckduckgo", r"DuckDuckBot|DuckAssistBot", ["https://duckduckgo.com/duckduckbot.json", "https://duckduckgo.com/duckassistbot.json"]),
    ("apple", r"Applebot", ["https://search.developer.apple.com/applebot.json"]),
    ("claude", r"Claude-User|Claude-SearchBot", ["https://claude.com/crawling/bots.json"]),
    ("perplexity", r"PerplexityBot|Perplexity-User", ["https://www.perplexity.com/perplexitybot.json", "https://www.perplexity.com/perplexity-user.json"]),
]
# Off by default. While off there is no rule for them: they are checked like any visitor
OPTIONAL = [
    ("google-ads", r"AdsBot-Google|Mediapartners-Google", ["https://developers.google.com/static/crawling/ipranges/special-crawlers.json"]),
    ("baidu", r"Baiduspider", []),          # publishes no list, only the names of its addresses
]
# Without a list these are never let through; the others are recognised by name until their list can be downloaded
STRICT = {"google", "pagespeed", "bing", "oai-search", "chatgpt-user"}
# Yandex has no list of its robots, only of its networks: https://yandex.ru/ips. The rest is checked by DNS
YANDEX = """5.45.192.0/18 5.255.192.0/18 37.9.64.0/18 37.140.128.0/18 77.88.0.0/18 84.252.160.0/19 87.250.224.0/19 90.156.176.0/20
92.255.112.0/20 93.158.128.0/18 95.108.128.0/17 141.8.128.0/18 178.154.128.0/18 185.32.187.0/24 213.180.192.0/19 2a02:6b8::/29""".split()
NETWORKS = {"yandex": YANDEX}
# A bot with an address that is not in its list may still be real: its IP must have a name in this domain,
# and that name must lead back to the same IP
DNS = {"google": "(googlebot|google)[.]com", "google-ads": "google[.]com", "bing": "search[.]msn[.]com", "yandex": "yandex[.](ru|com|net)",
       "apple": "applebot[.]apple[.]com", "baidu": "baidu[.](com|jp)"}
# These rely on DNS (Apple's list is not complete). If DNS does not work on this server, the name is trusted,
# otherwise real robots would get the check page and could drop the site from search. The two domains are chosen by
# the request only to keep Anubis from remembering the first answer forever
DNS_DOWN = {"yandex": ("yandex.com", "yandex.ru"), "apple": ("apple.com", "icloud.com"), "baidu": ("baidu.com", "www.baidu.com")}
# Matched by name only (no IP check, can be spoofed)
BY_NAME = [("social-preview", r"facebookexternalhit|Twitterbot|LinkedInBot|WhatsApp|TelegramBot|vkShare|OdklBot|Discordbot|Slackbot|Slack-ImgProxy|^Viber")]
# A domain behind Cloudflare without the Cloudflare mode: every visitor has a Cloudflare address, so only the name is left
CLOUDFLARE = ["https://www.cloudflare.com/ips-v4", "https://www.cloudflare.com/ips-v6"]

# one switch in the panel for all of these
GROUP = {"google-special": "google", "oai-search": "ai-search", "chatgpt-user": "ai-search", "claude": "ai-search", "perplexity": "ai-search", "social-preview": "social"}

# AI training crawlers: blocked by default (AI search bots are not affected)
AI_TRAINING = (r"(?i)GPTBot|ClaudeBot|Claude-Web|anthropic-ai|CCBot|Bytespider|TikTokSpider|Amazonbot|meta-externalagent|meta-externalfetcher|FacebookBot"
               r"|cohere-|MistralAI-Training|DeepSeekBot|KimiBot|MoonshotBot|DoubaoBot|PanguBot|Diffbot|omgili|webzio|Timpibot|AI2Bot"
               r"|img2dataset|Cotoyogi|ICC-Crawler")

# CSS, JS, images and fonts are not challenged: without the Anubis cookie they would load
# as the challenge page and the site would show unstyled. Folders with a dot are not
# matched, so /index.php/x.css cannot be used to reach a script without the check.
STATIC = r"(?i)^(/[^/.]+)*/[^/]+\.(css|js|mjs|map|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|otf|eot)$"
# DataLife Engine serves its JS through this script
DLE_MIN = r"^/engine/classes/min/index\.php$"
# With "programs" blocked: players of phones and TVs fetch video without calling themselves a browser
# (a folder may be called film.mp4, but not index.php: that would open pages)
MEDIA = r"(?i)^(/[^/.]*(\.([^/.p][^/.]*|p([^/.h][^/.]*)?))*)*/[^/]+\.(m3u8|mpd|ts|m4s|mp4|m4v|mkv|webm|mov|avi|mp3|m4a|aac|ogg|flac|vtt|srt|ass|apk|pdf|torrent)$"
# and these robots of Google (feeds, webhooks, malware checks) have no "Mozilla" in their names
GOOGLE_MORE = ("google-special", r"APIs-Google|FeedFetcher-Google|Google-Safety",
               ["https://developers.google.com/static/crawling/ipranges/special-crawlers.json"])

def ranges(url):
    req = urllib.request.Request(url, headers={"User-Agent": "niqob/1.0"})
    with urllib.request.urlopen(req, timeout=10) as r:
        text = r.read(5_000_000).decode()
    nets = text.split() if url in CLOUDFLARE else [p.get("ipv4Prefix") or p["ipv6Prefix"] for p in json.loads(text)["prefixes"]]
    out = [str(ipaddress.ip_network(n)) for n in nets]
    if not out:
        raise ValueError("empty list")
    return sorted(out)      # stable order, so that unchanged lists compare equal

def choice():
    """Choice made in the panel: {"bots": {id: bool}, "allow": [{"type", "value"}], "deny": [...], "hosting": bool, "programs": bool, "vpn": bool}."""
    try:
        c = json.loads(CHOICE.read_text())
        return dict(c.get("bots") or {}), list(c.get("allow") or []), list(c.get("deny") or []), {k for k in ("hosting", "programs", "vpn") if c.get(k) is True}
    except FileNotFoundError:
        return {}, [], [], set()
    except (OSError, ValueError, TypeError, AttributeError) as e:
        print(f"{CHOICE}: {e}, default rules are used", file=sys.stderr)
        return {}, [], [], set()

def networks(text):
    nets = [ipaddress.ip_network(n) for n in text.splitlines() if n and n[0] != "#"]
    if len(nets) < 1000:
        raise ValueError("too short")
    return nets

def refresh(kind):
    """Once a week takes the fresh list, without waiting for a panel update. A damaged or strange one is not accepted."""
    path, url = LISTS[kind]
    try:
        if abs(time.time() - path.stat().st_mtime) < 6 * 86400:
            return
        have = networks(path.read_text())
    except (OSError, ValueError):
        have = None
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "niqob/1.0", "Accept": "application/vnd.github.raw+json"})
        with urllib.request.urlopen(req, timeout=10) as r:
            text = r.read(10_000_000).decode()
        nets = networks(text)
        size = lambda x: sum(n.num_addresses for n in x if n.version == 4)
        if any(n.prefixlen < (8 if n.version == 4 else 19) for n in nets) or size(nets) > 2 ** 30:
            raise ValueError("too wide")
        if have and not (0.5 < len(nets) / len(have) < 2 and 0.5 < size(nets) / size(have) < 2):
            raise ValueError("differs too much from the present one")
        tmp = path.with_suffix(".new")
        tmp.write_text(text)
        os.replace(tmp, path)
        print(f"{kind} networks:", len(nets), "ranges" if nets != have else "ranges, unchanged")
    except Exception as e:
        print(f"{url}: {e}, the present list stays", file=sys.stderr)

def listed(kind, old):
    """The rule that refuses all networks of the list."""
    path = LISTS[kind][0]
    try:
        nets = [str(n) for n in networks(path.read_text())]
    except (OSError, ValueError) as e:
        nets = old.get(f"deny-{kind}")
        print(f"{path}: {e}, " + ("the previous list stays" if nets else f"{kind} networks are NOT blocked"), file=sys.stderr)
    return [{"name": f"deny-{kind}", "remote_addresses": nets, "action": "DENY"}] if nets else []

def site_servers():
    """The site servers call their own sites (cron, imports), so they are let through."""
    own = set()
    try:
        for d in json.loads(DOMAINS.read_text()).values():
            try:
                own.add(str(ipaddress.ip_network(d.get("ip"))))
            except ValueError:
                pass        # a name instead of an address
    except (OSError, ValueError, AttributeError) as e:
        print(f"{DOMAINS}: {e}", file=sys.stderr)
    return [{"name": "site-servers", "remote_addresses": sorted(own), "action": "ALLOW"}] if own else []

def own(rows, action="ALLOW", name="own"):
    """Own permissions and bans. A path covers itself and everything below it; ".." never matches,
    so /api/../index.php cannot be used to reach the site without the check."""
    out, nets = [], []
    for i, a in enumerate(rows, 1):
        kind, value = a["type"], a["value"]
        if kind == "ip":
            nets.append(str(ipaddress.ip_network(value, strict=False)))
        elif kind == "path":
            out.append({"name": f"{name}-path-{i}", "path_regex": f"^{re.escape(value.rstrip('/'))}(/(\\.?[^.])*\\.?)?$", "action": action})
        elif kind == "agent":
            out.append({"name": f"{name}-agent-{i}", "user_agent_regex": f"(?i){re.escape(value)}", "action": action})
    return ([{"name": f"{name}-ip", "remote_addresses": nets, "action": action}] if nets else []) + out

def known():
    """IP lists that are in use now: a list that cannot be downloaded today stays as it was."""
    try:
        return {b["name"]: b["remote_addresses"] for b in json.loads(POLICY.read_text())["bots"] if b.get("remote_addresses")}
    except (OSError, ValueError, KeyError, TypeError):
        return {}

def build(fetch=ranges):
    on, allow, deny, block = choice()
    bots, failed, old = [{"import": "(data)/common/keep-internet-working.yaml"}] + own(allow) + own(deny, "DENY", "ban"), [], known()
    def rule(name, ua, **more):
        if on.get(GROUP.get(name, name), True):
            return {"name": f"allow-{name}", "user_agent_regex": ua, "action": "ALLOW", **more}
        return {"name": f"deny-{name}", "user_agent_regex": ua, "action": "DENY"}
    bots.append({"name": "allow-ai-training", "user_agent_regex": AI_TRAINING, "action": "ALLOW"} if on.get("ai-training") else
                {"name": "deny-ai-training", "user_agent_regex": AI_TRAINING, "action": "DENY"})
    bots.append({"name": "allow-static", "path_regex": STATIC, "action": "ALLOW"})
    bots.append({"name": "allow-dle-min", "path_regex": DLE_MIN, "action": "ALLOW"})
    checked, fakes = [], []
    for name, ua, urls in VERIFIED + [o for o in OPTIONAL if on.get(o[0]) is True] + ([GOOGLE_MORE] if "programs" in block else []):
        if not on.get(GROUP.get(name, name), True):
            bots.append(rule(name, ua))
            continue
        try:
            nets = sorted({n for u in urls for n in fetch(u)}) or NETWORKS.get(name, [])
        except Exception as e:
            nets = old.get(f"allow-{name}")
            if nets is None and name in STRICT:
                failed.append(f"{name} ({', '.join(urls)}): {e}")
                continue
            print(f"{name}: the IP list was not downloaded ({e}), " + ("the previous one stays" if nets else "recognised by name only for now"), file=sys.stderr)
        if nets is None:
            bots.append(rule(name, ua))
            continue
        checked.append(ua)
        if nets:
            bots.append(rule(name, ua, remote_addresses=nets))
        if name in DNS:
            bots.append({**rule(name, ua, expression=f'verifyFCrDNS(remoteAddress, "[.]{DNS[name]}$")'), "name": f"allow-{name}-dns"})
        if name in DNS_DOWN:
            bots.append({**rule(name, ua, expression='size(lookupHost(method == "GET" ? "%s" : "%s")) == 0' % DNS_DOWN[name]), "name": f"allow-{name}-dns-down"})
    if checked:
        # whoever only calls himself one of these bots gets the check
        fake = "|".join(checked)
        try:
            cf = sorted({n for u in CLOUDFLARE for n in fetch(u)})
        except Exception as e:
            cf = old.get("behind-cloudflare")
            print(f"cloudflare: the IP list was not downloaded ({e})", file=sys.stderr)
        if cf:
            bots.append({"name": "behind-cloudflare", "user_agent_regex": fake, "remote_addresses": cf, "action": "ALLOW"})
        fakes = [{"name": "fake-bots", "user_agent_regex": fake, "action": "CHALLENGE"}]
    social = [rule(n, ua) for n, ua in BY_NAME]
    checkhost = {"name": "check-host", "user_agent_regex": "CheckHost", "action": "ALLOW" if on.get("check-host") else "CHALLENGE"}
    if block:       # link previews also come from the cloud; a fake Googlebot from there is blocked, not only checked
        bots += social + [checkhost] + site_servers() + [r for k in LISTS if k in block for r in listed(k, old)] + fakes
    else:
        bots += fakes + social
    bots += [{"import": "(data)/bots/_deny-pathological.yaml"}] + ([] if block else [checkhost])
    bots += [{"name": "browsers", "user_agent_regex": "Mozilla|Opera", "action": "CHALLENGE"}]
    if "programs" in block:
        bots += [{"name": "allow-media", "path_regex": MEDIA, "action": "ALLOW"}, {"name": "deny-programs", "path_regex": "^/", "action": "DENY"}]
    return {"bots": bots}, failed

def main():
    for kind in LISTS:
        if kind in choice()[3]:
            refresh(kind)
    policy, failed = build()
    if failed:      # never apply partial rules that could block bots: keep the old ones
        sys.exit("Could not download IP lists, nothing changed:\n" + "\n".join(failed))
    old_policy = POLICY.read_text() if POLICY.exists() else None
    old_env = ENV.read_text()
    text = json.dumps(policy, indent=1)                    # JSON is valid YAML
    lines = [l for l in old_env.splitlines() if not l.startswith("POLICY_FNAME=")]
    env = "\n".join(lines + [f"POLICY_FNAME={POLICY}"]) + "\n"
    # a restart briefly breaks WAF sites (502), so skip it when nothing changed
    if (text, env) == (old_policy, old_env) and \
            not subprocess.run(["systemctl", "is-active", "--quiet", "anubis@panel"]).returncode:
        print("Bot rules unchanged")
        return
    POLICY.write_text(text)
    POLICY.chmod(0o644)
    ENV.write_text(env)
    subprocess.run(["systemctl", "restart", "anubis@panel"], check=False)
    time.sleep(3)
    if subprocess.run(["systemctl", "is-active", "--quiet", "anubis@panel"]).returncode:
        ENV.write_text(old_env)
        if old_policy is not None:
            POLICY.write_text(old_policy)
        subprocess.run(["systemctl", "restart", "anubis@panel"])
        sys.exit("Anubis failed to start with the new rules; old rules restored. Log: journalctl -u anubis@panel")
    print("Bot rules updated")

if __name__ == "__main__":
    main()
