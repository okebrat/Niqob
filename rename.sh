#!/bin/bash
# Moves an installation made under the old name "domain-panel" to "niqob".
# Called by update.sh and public-panel.sh; does nothing on new installs.
set -e
R="${NIQOB_ROOT:-}"                 # only for testing
UNITS="$R/etc/systemd/system"
[ -f "$UNITS/domain-panel.service" ] || exit 0

if ! systemctl is-active --quiet niqob; then
  echo "Renaming domain-panel to niqob..."
  systemctl stop domain-panel
  # copy first, delete only after the new service runs
  rm -rf "$R/opt/niqob"
  cp -a "$R/opt/domain-panel" "$R/opt/niqob"
  cp -a "$R/etc/domain-panel.env" "$R/etc/niqob.env"
  sed -e 's/domain-panel/niqob/g' -e 's/^Description=.*/Description=Niqob proxy panel/' \
    "$UNITS/domain-panel.service" > "$UNITS/niqob.service"
  systemctl daemon-reload
  systemctl enable niqob
  systemctl start niqob || true
  sleep 2
  if ! systemctl is-active --quiet niqob; then
    systemctl disable --now niqob || true
    rm -f "$UNITS/niqob.service"; systemctl daemon-reload
    systemctl start domain-panel
    echo "Rename failed, the old panel is running again. Check: journalctl -u niqob -n 30"; exit 1
  fi
fi

# weekly bot list refresh (only with Anubis)
if [ -f "$R/usr/local/sbin/domain-panel-bots" ]; then
  mv "$R/usr/local/sbin/domain-panel-bots" "$R/usr/local/sbin/niqob-bots"
  printf '#!/bin/sh\n/usr/local/sbin/niqob-bots\n' > "$R/etc/cron.weekly/niqob-bots"
  chmod 755 "$R/etc/cron.weekly/niqob-bots"
  rm -f "$R/etc/cron.weekly/domain-panel-bots"
fi

systemctl disable --now domain-panel || true
rm -rf "$UNITS/domain-panel.service" "$R/opt/domain-panel" "$R/etc/domain-panel.env"
systemctl daemon-reload
echo "Renamed: the service is now niqob (files in /opt/niqob, settings in /etc/niqob.env)"
