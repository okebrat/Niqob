#!/bin/bash
# Run on the server where the SITES are (not on the panel server), as root:
#   curl -fsSL https://raw.githubusercontent.com/okebrat/Niqob/main/real-ip.sh | bash -s PANEL_IP
# Nginx then sees the real visitor IP in requests that come from the panel. One file for all sites;
# sites that do not go through the panel are not affected. Works for plain Nginx, ISPmanager and aaPanel.
# It changes nothing if something looks wrong, and takes its file back if Nginx does not accept it.
main() {
  local ip="$1" nginx=nginx dir=/etc/nginx/conf.d file other name
  [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$|^[0-9a-fA-F:]*:[0-9a-fA-F:]+$ ]] || { echo "STOPPED, nothing changed: give the IP address of the panel server"; return 1; }
  [ "$(id -u)" = 0 ] || { echo "STOPPED, nothing changed: run as root (sudo -i)"; return 1; }
  if [ -d /etc/nginx/vhosts-includes ]; then dir=/etc/nginx/vhosts-includes; fi          # ISPmanager
  if [ -d /www/server/panel/vhost/nginx ]; then dir=/www/server/panel/vhost/nginx nginx=/www/server/nginx/sbin/nginx; fi   # aaPanel
  file="$dir/niqob-real-ip.conf"
  command -v "$nginx" >/dev/null || { echo "STOPPED, nothing changed: Nginx is not installed on this server"; return 1; }
  [ -d "$dir" ] || { echo "STOPPED, nothing changed: there is no folder $dir"; return 1; }
  "$nginx" -t 2>/dev/null || { echo "STOPPED, nothing changed: the Nginx config already has an error, see: nginx -t"; return 1; }

  # a second real_ip_header would break Nginx or switch off the existing one (usually for Cloudflare)
  other="$("$nginx" -T 2>/dev/null | awk -v own="$file" '/^# configuration file /{c=$4; sub(/:$/,"",c)} {sub(/#.*/,"")}
    /(^|[ \t;{])real_ip_header[ \t]/ && c!=own {print c}' | sort -u)"
  if [ -n "$other" ]; then
    while read -r name; do
      if grep -qF "set_real_ip_from $ip;" "$name"; then echo "ALREADY DONE for this panel in $name"; return 0; fi
    done <<< "$other"
    echo "STOPPED, nothing changed: real visitor IP is already configured (for example, for Cloudflare) in:"
    echo "$other"
    echo "Add these lines to that file and delete the old real_ip_header line there, then: nginx -t && systemctl reload nginx"
    printf 'set_real_ip_from %s;\nreal_ip_header X-Forwarded-For;\nreal_ip_recursive on;\n' "$ip"
    return 1
  fi

  if [ -f "$file" ]; then cp -p "$file" "$file.old"; fi
  printf 'set_real_ip_from %s;\nreal_ip_header X-Forwarded-For;\nreal_ip_recursive on;\n' "$ip" > "$file"
  # -T: the file must really be in use, not only be correct
  if "$nginx" -t 2>/dev/null && "$nginx" -T 2>/dev/null | grep -qF "# configuration file $file:"; then
    rm -f "$file.old"
    if "$nginx" -s reload 2>/dev/null; then echo "DONE: $file"; else echo "SAVED, but Nginx is not running: $file"; fi
  else
    rm -f "$file"
    if [ -f "$file.old" ]; then mv "$file.old" "$file"; fi
    echo "UNDONE, nothing changed: Nginx did not accept $file"
    echo "Add these lines to the Nginx config of the site by hand:"
    printf 'set_real_ip_from %s;\nreal_ip_header X-Forwarded-For;\nreal_ip_recursive on;\n' "$ip"
    return 1
  fi
}
# Everything is started from the last line: a script that was not downloaded completely does nothing
main "$@"
