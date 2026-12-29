#!/bin/bash
# Opens the panel at https://SERVER_IP:8443 with an auto-renewed Let's Encrypt IP certificate.
# sudo bash public-panel.sh
set -e
[ "$(id -u)" = 0 ] || { echo "Run with sudo"; exit 1; }
SRC="$(cd "$(dirname "$0")" && pwd)"
bash "$SRC/rename.sh"
ENVF=/etc/niqob.env
[ -f "$ENVF" ] || { echo "Install the panel first: bash install.sh"; exit 1; }

DETECTED="$(ip -4 route get 1.1.1.1 | grep -oP 'src \K[0-9.]+')"
read -rp "Public IP of this server [$DETECTED]: " IP
IP="${IP:-$DETECTED}"
python3 -I -c 'import ipaddress,sys; sys.exit(not ipaddress.IPv4Address(sys.argv[1]).is_global)' "$IP" \
  || { echo "Not a public IPv4 address: $IP"; exit 1; }

# the panel is now reachable from the internet: require a long password
CUR="$(sed -n 's/^PANEL_PASSWORD=//p' "$ENVF")"
if [ "${#CUR}" -lt 12 ]; then
  read -rsp "New panel password (at least 12 letters and digits): " PW; echo
  [[ "$PW" =~ ^[A-Za-z0-9]{12,}$ ]] || { echo "Password does not meet the rules"; exit 1; }
  sed -i "s/^PANEL_PASSWORD=.*/PANEL_PASSWORD=$PW/" "$ENVF"
fi

# IP certificates need Caddy 2.10+, so use the official Caddy repository
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y debian-keyring debian-archive-keyring apt-transport-https curl gnupg
curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | gpg --dearmor --yes -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' > /etc/apt/sources.list.d/caddy-stable.list
chmod o+r /usr/share/keyrings/caddy-stable-archive-keyring.gpg /etc/apt/sources.list.d/caddy-stable.list
apt-get update
apt-get install -y -o Dpkg::Options::=--force-confold caddy
dpkg --compare-versions "$(dpkg-query -W -f='${Version}' caddy)" ge 2.10 || { echo "Caddy 2.10+ was not installed"; exit 1; }

install -m 644 "$SRC"/{app.py,stats.py,index.html,login.html,get-anubis.py,install-anubis.sh,update-bots.py,hosting.txt,vpn.txt,changes.json,VERSION} /opt/niqob/
git -c safe.directory="$SRC" -C "$SRC" rev-parse HEAD > /opt/niqob/commit 2>/dev/null || rm -f /opt/niqob/commit
echo "$SRC" > /opt/niqob/src           # for the update button
git -c safe.directory="$SRC" -C "$SRC" log -1 --format=%cd --date=format:%d.%m.%Y > /opt/niqob/date 2>/dev/null || rm -f /opt/niqob/date

cp /etc/caddy/Caddyfile /etc/caddy/Caddyfile.bak
MAIL="$(awk '$1=="email"{print $2; exit}' /etc/caddy/Caddyfile)"
{
  echo '{'
  [ -z "$MAIL" ] || printf '\temail %s\n' "$MAIL"
  printf '\tdefault_sni %s\n}\n' "$IP"      # browsers send no server name for an IP
  echo 'import /etc/caddy/panel/*.caddy'
} > /etc/caddy/Caddyfile
cat > /etc/caddy/panel/00-admin.caddy <<CADDY
https://$IP:8443 {
	tls {
		issuer acme {
			profile shortlived
		}
	}
	reverse_proxy 127.0.0.1:8088 {
		header_up X-Real-IP {remote_host}
	}
}
CADDY
chmod 644 /etc/caddy/Caddyfile /etc/caddy/panel/00-admin.caddy
if ! caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile; then
  cp /etc/caddy/Caddyfile.bak /etc/caddy/Caddyfile; rm /etc/caddy/panel/00-admin.caddy
  echo "Caddy rejected the config, nothing was published"; exit 1
fi
systemctl restart caddy niqob
if command -v ufw >/dev/null && ufw status | grep -q '^Status: active'; then
  echo "Firewall is on: allow the panel with 'ufw allow 8443/tcp'"
fi

echo "Waiting for the certificate..."
for _ in $(seq 30); do
  if curl -s -o /dev/null --max-time 5 "https://$IP:8443/"; then
    echo "Done: https://$IP:8443  (login: admin)"; exit 0
  fi
  sleep 3
done
echo "No certificate yet. Check: journalctl -u caddy -n 40"
exit 1
