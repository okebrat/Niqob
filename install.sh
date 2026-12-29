#!/bin/bash
# On a clean Ubuntu/Debian server: sudo bash install.sh
set -e
[ "$(id -u)" = 0 ] || { echo "Run with sudo"; exit 1; }
SRC="$(cd "$(dirname "$0")" && pwd)"
# supported: Ubuntu 24.04+ and Debian 12+ (older releases may have no Caddy package)
OS_ID="$(. "${OS_RELEASE:-/etc/os-release}"; echo "$ID")"
OS_VER="$(. "${OS_RELEASE:-/etc/os-release}"; echo "${VERSION_ID:-0}")"
case "$OS_ID" in ubuntu) MIN=24.04 ;; debian) MIN=12 ;; *) MIN="" ;; esac
if [ -z "$MIN" ] || ! dpkg --compare-versions "$OS_VER" ge "$MIN"; then
  echo "Unsupported system: $OS_ID $OS_VER. Use Ubuntu 24.04+ or Debian 12+."; exit 1
fi
# Use a separate server only: stop if another program holds 80/443
if ss -ltnp | grep -E ':(80|443) ' | grep -v '"caddy"'; then
  echo "Port 80/443 is busy. Install the panel on a clean separate server, not on your website server."; exit 1
fi
bash "$SRC/rename.sh"
apt-get update && apt-get install -y caddy python3 openssl
install -d -m 700 /opt/niqob
install -m 644 "$SRC"/{app.py,stats.py,index.html,login.html,get-anubis.py,install-anubis.sh,update-bots.py,hosting.txt,vpn.txt,changes.json,VERSION} /opt/niqob/
git -c safe.directory="$SRC" -C "$SRC" rev-parse HEAD > /opt/niqob/commit 2>/dev/null || rm -f /opt/niqob/commit
echo "$SRC" > /opt/niqob/src           # for the update button
git -c safe.directory="$SRC" -C "$SRC" log -1 --format=%cd --date=format:%d.%m.%Y > /opt/niqob/date 2>/dev/null || rm -f /opt/niqob/date
read -rsp "Panel password (at least 12 characters, letters and digits only): " PW; echo
[[ "$PW" =~ ^[A-Za-z0-9]{12,}$ ]] || { echo "Password does not meet the rules"; exit 1; }
read -rp "Email for SSL account (optional, press Enter to skip): " MAIL
read -rp "Telegram message language (en, uz, ru, kk, uk, be) [en]: " LANGX
[[ "$LANGX" =~ ^(uz|ru|kk|uk|be)$ ]] || LANGX=en
read -rp "Install Anubis bot protection (WAF)? (y/n) [n]: " WANT_ANUBIS
echo "Panel access:  y = https://SERVER_IP:8443 (opens in any browser)"
echo "               n = private: http://localhost:8088 on the server itself or through an SSH tunnel"
read -rp "Open the panel at https://SERVER_IP:8443 ? (y/n) [y]: " WANT_PUBLIC
(umask 077; printf 'PANEL_PASSWORD=%s\nPANEL_LANG=%s\n' "$PW" "$LANGX" > /etc/niqob.env)
install -d -m 755 /etc/caddy/panel
install -d -m 750 -g caddy /etc/caddy/panel-certs
[ -f /etc/caddy/Caddyfile.orig ] || cp /etc/caddy/Caddyfile /etc/caddy/Caddyfile.orig
{ [ -n "$MAIL" ] && printf '{\n\temail %s\n}\n' "$MAIL"; echo 'import /etc/caddy/panel/*.caddy'; } > /etc/caddy/Caddyfile
chmod 644 /etc/caddy/Caddyfile
cat > /etc/systemd/system/niqob.service <<UNIT
[Unit]
Description=Niqob proxy panel
After=network.target caddy.service
[Service]
EnvironmentFile=/etc/niqob.env
ExecStart=/usr/bin/python3 /opt/niqob/app.py
Restart=always
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now caddy
systemctl reload caddy
systemctl enable niqob
systemctl restart niqob
# optional Anubis: a failure here does not break the panel
if [[ "$WANT_ANUBIS" =~ ^[Yy]$ ]]; then
  TMP="$(mktemp -d)"; chmod 755 "$TMP"
  if DEB="$(python3 -I "$SRC/get-anubis.py" "$(dpkg --print-architecture)" "$TMP")" && bash "$SRC/install-anubis.sh" "$DEB"; then
    echo "Anubis installed. Turn on WAF per domain in the panel."
  else
    echo "Anubis was NOT fully installed (the panel works). See the Anubis section in README.md."
  fi
  rm -rf "$TMP"
fi

# panel over HTTPS on the server IP (otherwise: SSH tunnel only)
TUNNEL="On the server itself open http://localhost:8088, or on your computer: ssh -L 8088:127.0.0.1:8088 root@SERVER_IP  then open http://localhost:8088 (login: admin)"
if [[ ! "$WANT_PUBLIC" =~ ^[Nn]$ ]]; then
  bash "$SRC/public-panel.sh" || { echo "Public access was NOT set up. Run again: bash public-panel.sh"; echo "Until then: $TUNNEL"; }
else
  rm -f /etc/caddy/panel/00-admin.caddy; systemctl reload caddy
  echo "Done. $TUNNEL"
fi

echo "Update later: Check for updates at the bottom of the panel, or: cd $SRC && git pull && bash update.sh"
