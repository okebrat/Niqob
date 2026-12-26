#!/bin/bash
# Run on the server where the SITES are (not on the panel server), as root:
#   curl -fsSL https://raw.githubusercontent.com/okebrat/Niqob/main/real-ip.sh | bash -s PANEL_IP
# Nginx then sees the real visitor IP in requests that come from the panel. One file for all sites;
# sites that do not go through the panel are not affected. Works for plain Nginx, FASTPANEL, ISPmanager and
# aaPanel. It never edits files of others, changes nothing if something looks wrong, and takes its file back
# if Nginx does not accept it.
main() {
  local ip="$1" nginx=nginx dir=/etc/nginx/conf.d file own=niqob-real-ip.conf line all other old f
  [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$|^[0-9a-fA-F:]*:[0-9a-fA-F:]+$ ]] || { echo "STOPPED, nothing changed: give the IP address of the panel server"; return 1; }
  [ "$(id -u)" = 0 ] || { echo "STOPPED, nothing changed: run as root (sudo -i)"; return 1; }
  if [ -d /etc/nginx/vhosts-includes ]; then dir=/etc/nginx/vhosts-includes; fi          # ISPmanager
  if [ -d /www/server/panel/vhost/nginx ]; then dir=/www/server/panel/vhost/nginx nginx=/www/server/nginx/sbin/nginx; fi   # aaPanel
  command -v "$nginx" >/dev/null || { echo "STOPPED, nothing changed: Nginx is not installed on this server"; return 1; }
  "$nginx" -t 2>/dev/null || { echo "STOPPED, nothing changed: the Nginx config already has an error, see: nginx -t"; return 1; }

  # Only this line: Nginx then reads X-Real-IP, or the header that is already set here, and the panel sends both.
  # A real_ip_header of our own would break Nginx as soon as there is a second one (usually for Cloudflare).
  line="set_real_ip_from $ip;"
  # every line of the running config without comments, with its file and depth of { } in front
  all="$("$nginx" -T 2>/dev/null | awk '/^# configuration file /{c=$4; sub(/:$/,"",c); d=0; next}
    {sub(/#.*/,""); n=split($0,p,/[;{}]/); s=$0; for(i=1;i<=n;i++){t=p[i]; gsub(/^[ \t]+|[ \t]+$/,"",t); gsub(/[ \t]+/," ",t);
     if(t!="") print c, d, t; s=substr(s,length(p[i])+1); k=substr(s,1,1); s=substr(s,2); if(k=="{") d++; if(k=="}") d--}}')"
  old="$(awk -v o="/$own" 'substr($1,length($1)-length(o)+1)==o {print $1}' <<< "$all" | sort -u)"
  all="$(awk -v o="/$own" 'substr($1,length($1)-length(o)+1)!=o' <<< "$all")"

  # Real visitor IP may be set up already, usually for Cloudflare (FASTPANEL does it by itself)
  other="$(awk '$3=="real_ip_header" || $3=="set_real_ip_from"' <<< "$all" | sort -u)"
  if [ -n "$other" ]; then
    f="$(awk '$3=="real_ip_header" && tolower($4)!="x-forwarded-for" && tolower($4)!="x-real-ip" {print $1 ": " $3 " " $4 ";"}' <<< "$other")"
    if [ -n "$f" ]; then
      echo "STOPPED, nothing changed: real visitor IP is already configured with another header in:"
      echo "$f"
      echo "If it is for Cloudflare, change it to: real_ip_header X-Forwarded-For;  (Cloudflare sends it too), then run this command again"
      return 1
    fi
    f="$(awk -v i="$ip" '$3=="set_real_ip_from" && $4==i {print $1; exit}' <<< "$other")"
    if [ -n "$f" ]; then echo "ALREADY DONE for this panel in $f"; return 0; fi
    # The same level is needed: a site with settings of its own does not see the common ones. "http" = the common
    # part of nginx.conf or a file that is included right there; otherwise the folder of that file
    f="$(awk '$1 ~ /\/nginx\.conf$/ && $2==1 && $3=="include" {p=$4; gsub(/["\47]/,"",p); if(p !~ /^\//) {d=$1; sub(/[^\/]*$/,"",d); p=d p} common[p]=1}
      $3=="real_ip_header" || $3=="set_real_ip_from" {if(($2==0 && $1 in common) || ($2==1 && $1 ~ /\/nginx\.conf$/)) print "http"; else if($2==0) {sub(/\/[^\/]*$/,"",$1); print $1} else print "site"}' <<< "$all" | sort -u)"
    case "$f" in
      http) if [ "$dir" = /etc/nginx/vhosts-includes ]; then dir=/etc/nginx/conf.d; fi ;;
      /etc/nginx/conf.d|/etc/nginx/vhosts-includes|/etc/nginx/fastpanel2-includes|/www/server/panel/vhost/nginx) dir="$f" ;;
      *) echo "STOPPED, nothing changed: real visitor IP is already configured in:"
         awk '{print $1}' <<< "$other" | sort -u
         echo "Add this line to each of these files, next to the same lines, then: nginx -t && systemctl reload nginx"
         echo "$line"
         return 1 ;;
    esac
  fi
  file="$dir/$own"
  [ -d "$dir" ] || { echo "STOPPED, nothing changed: there is no folder $dir"; return 1; }

  for f in $old; do mv "$f" "$f.old"; done
  echo "$line" > "$file"
  # -T: the file must really be in use, not only be correct
  if "$nginx" -t 2>/dev/null && "$nginx" -T 2>/dev/null | grep -qF "# configuration file $file:"; then
    for f in $old; do rm -f "$f.old"; done
    if "$nginx" -s reload 2>/dev/null; then echo "DONE: $file"; else echo "SAVED, but Nginx is not running: $file"; fi
  else
    rm -f "$file"
    for f in $old; do mv "$f.old" "$f"; done
    echo "UNDONE, nothing changed: Nginx did not accept $file"
    echo "Add this line to the Nginx config of the site by hand:"
    echo "$line"
    return 1
  fi
}
# Everything is started from the last line: a script that was not downloaded completely does nothing
main "$@"
