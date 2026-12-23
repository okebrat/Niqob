#!/bin/bash
# sudo bash install-anubis.sh ./anubis_X.Y.Z_amd64.deb
set -e
[ "$(id -u)" = 0 ] || { echo "Run with sudo"; exit 1; }
[ -f "$1" ] || { echo "Usage: sudo bash install-anubis.sh ./anubis_..._amd64.deb"; exit 1; }
apt-get install -y "$(realpath "$1")" openssl
install -d /etc/anubis
(umask 077; cat > /etc/anubis/panel.env <<ENV
BIND=127.0.0.1:8923
BIND_NETWORK=tcp
TARGET=http://127.0.0.1:8924
METRICS_BIND=127.0.0.1:9091
DIFFICULTY=4
ED25519_PRIVATE_KEY_HEX=$(openssl rand -hex 32)
ENV
)
systemctl enable anubis@panel
systemctl restart anubis@panel
sleep 2
systemctl is-active anubis@panel && echo "Anubis is running"

# allow search/PageSpeed/AI-search bots; IP lists refresh weekly
HERE="$(cd "$(dirname "$0")" && pwd)"
install -m 755 "$HERE/update-bots.py" /usr/local/sbin/domain-panel-bots
printf '#!/bin/sh\n/usr/local/sbin/domain-panel-bots\n' > /etc/cron.weekly/domain-panel-bots
chmod 755 /etc/cron.weekly/domain-panel-bots
/usr/local/sbin/domain-panel-bots
