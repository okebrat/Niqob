#!/bin/bash
# cd ~/Niqob && git pull && bash update.sh
set -e
[ "$(id -u)" = 0 ] || { echo "Run with sudo"; exit 1; }
SRC="$(cd "$(dirname "$0")" && pwd)"
bash "$SRC/rename.sh"
install -m 644 "$SRC"/{app.py,stats.py,index.html,login.html,get-anubis.py,install-anubis.sh,update-bots.py} /opt/niqob/
git -c safe.directory="$SRC" -C "$SRC" rev-parse HEAD > /opt/niqob/commit 2>/dev/null || rm -f /opt/niqob/commit
echo "$SRC" > /opt/niqob/src           # for the update button
git -c safe.directory="$SRC" -C "$SRC" log -1 --format=%cd --date=format:%d.%m.%Y > /opt/niqob/date 2>/dev/null || rm -f /opt/niqob/date
systemctl restart niqob
# with Anubis installed, rebuild its rules so that rule changes reach this server
if [ -f /etc/anubis/panel.env ]; then
  install -m 755 "$SRC/update-bots.py" /usr/local/sbin/niqob-bots
  /usr/local/sbin/niqob-bots || echo "Bot rules were NOT updated. Run again later: niqob-bots"
fi
sleep 1
systemctl is-active --quiet niqob && echo "Updated" || { echo "Panel did not start: journalctl -u niqob -n 30"; exit 1; }
