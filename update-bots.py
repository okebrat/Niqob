#!/usr/bin/env python3
"""Builds Anubis rules that allow search, PageSpeed and AI-search bots.
sudo python3 update-bots.py"""
import ipaddress, json, os, re, subprocess, sys, time, urllib.request
from pathlib import Path

POLICY = Path(os.getenv("POLICY_PATH", "/etc/anubis/panel-policy.yaml"))
ENV = Path(os.getenv("ANUBIS_ENV", "/etc/anubis/panel.env"))
CHOICE = Path(os.getenv("RULES_PATH", "/opt/niqob/waf.json"))     # written by the panel ("WAF" button)
G = "https://developers.google.com/static/crawling/ipranges/common-crawlers.json"

# name, User-Agent, official IP list
VERIFIED = [
    ("google", r"Googlebot|Google-InspectionTool|GoogleOther|Storebot-Google", G),
    ("pagespeed", r"Chrome-Lighthouse|PageSpeed", "https://www.gstatic.com/ipranges/goog.json"),
    ("bing", r"bingbot", "https://www.bing.com/toolbox/bingbot.json"),
    ("oai-search", r"OAI-SearchBot", "https://openai.com/searchbot.json"),
    ("chatgpt-user", r"ChatGPT-User", "https://openai.com/chatgpt-user.json"),
]
# Matched by name only (no IP check, can be spoofed)
BY_NAME = [
    ("yandex", r"Yandex(Bot|Images|MobileBot|Accessibility)"),
    ("duckduckgo", r"DuckDuckBot|DuckAssistBot"),
    ("apple", r"Applebot"),
    ("claude", r"Claude-User|Claude-SearchBot"),
    ("perplexity", r"PerplexityBot|Perplexity-User"),
    ("social-preview", r"facebookexternalhit|Twitterbot|LinkedInBot|WhatsApp|TelegramBot"),
]

# one switch in the panel for all of these
GROUP = {"oai-search": "ai-search", "chatgpt-user": "ai-search", "claude": "ai-search", "perplexity": "ai-search", "social-preview": "social"}

# AI training crawlers: blocked by default (AI search bots are not affected)
AI_TRAINING = r"GPTBot|ClaudeBot|anthropic-ai|CCBot|Bytespider|Amazonbot|meta-externalagent|Meta-ExternalAgent"

# CSS, JS, images and fonts are not challenged: without the Anubis cookie they would load
# as the challenge page and the site would show unstyled. Folders with a dot are not
# matched, so /index.php/x.css cannot be used to reach a script without the check.
STATIC = r"(?i)^(/[^/.]+)*/[^/]+\.(css|js|mjs|map|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|otf|eot)$"
# DataLife Engine serves its JS through this script
DLE_MIN = r"^/engine/classes/min/index\.php$"

def ranges(url):
    req = urllib.request.Request(url, headers={"User-Agent": "niqob/1.0"})
    with urllib.request.urlopen(req, timeout=20) as r:
        data = json.load(r)
    out = [str(ipaddress.ip_network(p.get("ipv4Prefix") or p["ipv6Prefix"])) for p in data["prefixes"]]
    if not out:
        raise ValueError("empty list")
    return sorted(out)      # stable order, so that unchanged lists compare equal

def choice():
    """Switches and own permissions from the panel: {"bots": {id: bool}, "allow": [{"type", "value"}]}."""
    try:
        c = json.loads(CHOICE.read_text())
        return dict(c.get("bots") or {}), list(c.get("allow") or [])
    except FileNotFoundError:
        return {}, []
    except (OSError, ValueError, TypeError, AttributeError) as e:
        print(f"{CHOICE}: {e}, default rules are used", file=sys.stderr)
        return {}, []

def own(allow):
    """Own permissions. A path covers itself and everything below it; ".." never matches,
    so /api/../index.php cannot be used to reach the site without the check."""
    out, nets = [], []
    for i, a in enumerate(allow, 1):
        kind, value = a["type"], a["value"]
        if kind == "ip":
            nets.append(str(ipaddress.ip_network(value, strict=False)))
        elif kind == "path":
            out.append({"name": f"own-path-{i}", "path_regex": f"^{re.escape(value.rstrip('/'))}(/(\\.?[^.])*\\.?)?$", "action": "ALLOW"})
        elif kind == "agent":
            out.append({"name": f"own-agent-{i}", "user_agent_regex": f"(?i){re.escape(value)}", "action": "ALLOW"})
    return ([{"name": "own-ip", "remote_addresses": nets, "action": "ALLOW"}] if nets else []) + out

def known():
    """IP lists that are in use now: a list that cannot be downloaded today stays as it was."""
    try:
        return {b["name"]: b["remote_addresses"] for b in json.loads(POLICY.read_text())["bots"] if b.get("remote_addresses")}
    except (OSError, ValueError, KeyError, TypeError):
        return {}

def build(fetch=ranges):
    on, allow = choice()
    bots, failed, old = [{"import": "(data)/common/keep-internet-working.yaml"}] + own(allow), [], known()
    def rule(name, ua, **more):
        if on.get(GROUP.get(name, name), True):
            return {"name": f"allow-{name}", "user_agent_regex": ua, "action": "ALLOW", **more}
        return {"name": f"deny-{name}", "user_agent_regex": ua, "action": "DENY"}
    bots.append({"name": "allow-ai-training", "user_agent_regex": AI_TRAINING, "action": "ALLOW"} if on.get("ai-training") else
                {"name": "deny-ai-training", "user_agent_regex": AI_TRAINING, "action": "DENY"})
    bots.append({"name": "allow-static", "path_regex": STATIC, "action": "ALLOW"})
    bots.append({"name": "allow-dle-min", "path_regex": DLE_MIN, "action": "ALLOW"})
    for name, ua, url in VERIFIED:
        nets = None
        if on.get(GROUP.get(name, name), True):
            try:
                nets = fetch(url)
            except Exception as e:
                nets = old.get(f"allow-{name}")
                if nets is None:
                    failed.append(f"{name} ({url}): {e}")
                    continue
                print(f"{name}: the IP list was not downloaded ({e}), the previous one stays", file=sys.stderr)
        bots.append(rule(name, ua, remote_addresses=nets))
    bots += [rule(n, ua) for n, ua in BY_NAME]
    bots += [{"import": "(data)/bots/_deny-pathological.yaml"},
             {"name": "check-host", "user_agent_regex": "CheckHost", "action": "ALLOW" if on.get("check-host") else "CHALLENGE"},
             {"name": "browsers", "user_agent_regex": "Mozilla|Opera", "action": "CHALLENGE"}]
    return {"bots": bots}, failed

def main():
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
