#!/bin/bash
# Move the panel to another server (also works as a backup).
#   Old server:  sudo bash migrate.sh export
#   New server:  sudo bash install.sh   then   sudo bash migrate.sh import niqob-backup.tar.gz
set -e
umask 077
[ "$(id -u)" = 0 ] || { echo "Run with sudo"; exit 1; }
R="${NIQOB_ROOT:-}"                 # only for testing
OPT="$R/opt/niqob"
ENVF="$R/etc/niqob.env"
CERTS="$R/etc/caddy/panel-certs"

case "$1" in
export)
  OUT="${2:-niqob-backup.tar.gz}"
  # also works before an old "domain-panel" install has been updated
  N=niqob
  [ -f "$OPT/domains.json" ] || { [ -f "$R/opt/domain-panel/domains.json" ] && N=domain-panel; }
  [ -f "$R/opt/$N/domains.json" ] || { echo "No domains found: nothing to export"; exit 1; }
  LIST=()
  for f in etc/$N.env etc/caddy/panel-certs opt/$N/domains.json \
           opt/$N/telegram.json opt/$N/lang.txt opt/$N/waf.json; do
    [ -e "$R/$f" ] && LIST+=("$f")
  done
  tar czf "$OUT" -C "${R:-/}" "${LIST[@]}"
  chmod 600 "$OUT"
  echo "Saved: $OUT (contains passwords and private keys, keep it private)"
  echo "Copy it to the new server:  scp $OUT root@NEW_SERVER_IP:"
  ;;
import)
  [ -f "$2" ] || { echo "Usage: sudo bash migrate.sh import niqob-backup.tar.gz"; exit 1; }
  [ -f "$ENVF" ] && [ -d "$OPT" ] || { echo "Install the panel first: bash install.sh"; exit 1; }
  if [ -f "$OPT/domains.json" ] && [ "$(tr -d ' \n' < "$OPT/domains.json")" != "{}" ]; then
    echo "This panel already has domains. Import only into a fresh install."; exit 1
  fi
  TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
  tar xzf "$2" -C "$TMP" --no-same-owner
  # backups made before the rename use the old paths
  SRC="$TMP/opt/niqob"; OLDENV="$TMP/etc/niqob.env"
  [ -d "$SRC" ] || { SRC="$TMP/opt/domain-panel"; OLDENV="$TMP/etc/domain-panel.env"; }
  [ -f "$SRC/domains.json" ] || { echo "Not a Niqob backup"; exit 1; }
  if grep -q '"waf": true' "$SRC/domains.json" && ! systemctl is-active --quiet anubis@panel; then
    echo "Some domains use WAF, but Anubis is not running here. Install it first (see README, Anubis)."; exit 1
  fi
  systemctl stop niqob
  for f in domains.json telegram.json lang.txt waf.json; do
    [ -f "$SRC/$f" ] && install -m 600 "$SRC/$f" "$OPT/$f"
  done
  # settings of the old server, except its IP address
  [ -f "$OLDENV" ] && { sed '/^SERVER_IP=/d' "$OLDENV" > "$ENVF"; }
  if [ -d "$TMP/etc/caddy/panel-certs" ]; then
    mkdir -p "$CERTS"; cp -r "$TMP/etc/caddy/panel-certs/." "$CERTS/"
  fi
  systemctl start niqob      # writes the Caddy config of every domain
  if [ -f "$SRC/waf.json" ] && [ -x /usr/local/sbin/niqob-bots ]; then /usr/local/sbin/niqob-bots || true; fi
  echo "Imported. The panel password is now the one from the old server."
  echo "Next: 1) open the panel and check the domains"
  echo "      2) point the DNS A records to this server; the panel then asks for the certificates itself"
  echo "Keep the old server running until the sites open through this one."
  ;;
*)
  echo "Usage: sudo bash migrate.sh export | import FILE"; exit 1 ;;
esac
