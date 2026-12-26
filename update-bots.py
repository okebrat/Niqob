#!/usr/bin/env python3
"""Builds Anubis rules that allow search, PageSpeed and AI-search bots.
sudo python3 update-bots.py"""
import ipaddress, json, os, subprocess, sys, time, urllib.request
from pathlib import Path

POLICY = Path(os.getenv("POLICY_PATH", "/etc/anubis/panel-policy.yaml"))
ENV = Path(os.getenv("ANUBIS_ENV", "/etc/anubis/panel.env"))
G = "https://developers.google.com/static/crawling/ipranges/common-crawlers.json"

# name, User-Agent, official IP list
VERIFIED = [
    ("google", r"Googlebot|Google-InspectionTool|GoogleOther|Storebot-Google", G),
    ("pagespeed", r"Chrome-Lighthouse|PageSpeed", "https://www.gstatic.com/ipranges/goog.json"),
    ("bing", r"bingbot", "https://www.bing.com/toolbox/bingbot.json"),
    ("oai-search", r"OAI-SearchBot", "https://openai.com/searchbot.json"),
    ("chatgpt-user", r"ChatGPT-User", "https://openai.com/chatgpt-user.json"),
]
# Matched by name only (no IP check, can be spoofed). Remove what you don't need.
BY_NAME = [
    ("yandex", r"Yandex(Bot|Images|MobileBot|Accessibility)"),
    ("duckduckgo", r"DuckDuckBot|DuckAssistBot"),
    ("apple", r"Applebot"),
    ("claude", r"Claude-User|Claude-SearchBot"),
    ("perplexity", r"PerplexityBot|Perplexity-User"),
    ("social-preview", r"facebookexternalhit|Twitterbot|LinkedInBot|WhatsApp|TelegramBot"),
]

# AI training crawlers: blocked (AI search bots are not affected)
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

def build(fetch=ranges):
    bots, failed = [{"import": "(data)/common/keep-internet-working.yaml"}], []
    bots.append({"name": "deny-ai-training", "user_agent_regex": AI_TRAINING, "action": "DENY"})
    bots.append({"name": "allow-static", "path_regex": STATIC, "action": "ALLOW"})
    bots.append({"name": "allow-dle-min", "path_regex": DLE_MIN, "action": "ALLOW"})
    for name, ua, url in VERIFIED:
        try:
            bots.append({"name": f"allow-{name}", "user_agent_regex": ua, "action": "ALLOW", "remote_addresses": fetch(url)})
        except Exception as e:
            failed.append(f"{name} ({url}): {e}")
    bots += [{"name": f"allow-{n}", "user_agent_regex": ua, "action": "ALLOW"} for n, ua in BY_NAME]
    bots += [{"import": "(data)/bots/_deny-pathological.yaml"},
             {"name": "check-host", "user_agent_regex": "CheckHost", "action": "CHALLENGE"},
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
