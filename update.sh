#!/bin/bash
# cd ~/Niqob && git pull && bash update.sh
set -e
[ "$(id -u)" = 0 ] || { echo "Run with sudo"; exit 1; }
SRC="$(cd "$(dirname "$0")" && pwd)"
install -m 644 "$SRC"/{app.py,stats.py,index.html,login.html,get-anubis.py,install-anubis.sh,update-bots.py} /opt/domain-panel/
systemctl restart domain-panel
sleep 1
systemctl is-active --quiet domain-panel && echo "Updated" || { echo "Panel did not start: journalctl -u domain-panel -n 30"; exit 1; }
