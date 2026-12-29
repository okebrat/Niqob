#!/bin/bash
# cd ~/Niqob && git pull && bash update.sh
# If the new version does not start, the previous one is put back (exit code 3).
set -e
[ "$(id -u)" = 0 ] || { echo "Run with sudo"; exit 1; }
SRC="$(cd "$(dirname "$0")" && pwd)"
bash "$SRC/rename.sh"
APP=/opt/niqob
# Any change in these files needs a new number in VERSION: panels with the same number do not offer the update
CODE=(app.py stats.py index.html login.html get-anubis.py install-anubis.sh update-bots.py hosting.txt vpn.txt changes.json VERSION)

# 1: download (written by the panel), 2: install and restart, 3: bot rules. The panel shows it as a progress bar
step() { echo "$1" > "$APP/update.step"; }

# Waits until the panel really answers. "systemctl is-active" alone is not enough:
# a service that keeps crashing is "active" between its restarts.
answers() {
  local port
  port="$(sed -n 's/^PANEL_PORT=//p' /etc/niqob.env | tr -dc 0-9)"
  for _ in $(seq 20); do
    sleep 1
    python3 -I -c 'import http.client, sys
c = http.client.HTTPConnection("127.0.0.1", int(sys.argv[1]), timeout=3)
c.request("GET", "/")
sys.exit(c.getresponse().status != 200)' "${port:-8088}" 2>/dev/null && return 0
    systemctl is-failed --quiet niqob && return 1
  done
  return 1
}

put_new() {
  install -m 644 "${CODE[@]/#/$SRC/}" "$APP/" || return 1
  git -c safe.directory="$SRC" -C "$SRC" rev-parse HEAD > "$APP/commit" 2>/dev/null || rm -f "$APP/commit"
  echo "$SRC" > "$APP/src"           # for the update button
  git -c safe.directory="$SRC" -C "$SRC" log -1 --format=%cd --date=format:%d.%m.%Y > "$APP/date" 2>/dev/null || rm -f "$APP/date"
  systemctl restart niqob && answers
}

put_old() {
  local f
  for f in "${CODE[@]}" commit src date; do
    if [ -f "$OLD/$f" ]; then cp -a "$OLD/$f" "$APP/$f"; else rm -f "$APP/$f"; fi
  done
  systemctl reset-failed niqob         # after several crashes systemd refuses to start it
  systemctl restart niqob && answers
}

OLD="$(mktemp -d)"; trap 'rm -rf "$OLD"' EXIT
for f in "${CODE[@]}" commit src date; do
  if [ -f "$APP/$f" ]; then cp -a "$APP/$f" "$OLD/$f"; fi
done
step 2
if ! put_new; then
  echo "The new version did not start:"
  journalctl -u niqob -n 15 --no-pager || true
  if [ -f "$OLD/app.py" ] && put_old; then
    echo "The previous version is running again. Try to update later."; exit 3
  fi
  echo "Panel did not start: journalctl -u niqob -n 30"; exit 1
fi

# with Anubis installed, rebuild its rules so that rule changes reach this server
if [ -f /etc/anubis/panel.env ]; then
  step 3
  install -m 755 "$SRC/update-bots.py" /usr/local/sbin/niqob-bots
  /usr/local/sbin/niqob-bots || echo "Bot rules were NOT updated. Run again later: niqob-bots"
fi
echo "Updated"
