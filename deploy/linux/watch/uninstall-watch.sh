#!/usr/bin/env bash
# Remove the fleet watcher from its host.
#
#   uninstall-watch.sh [--purge]
#
# The service is stopped and disabled, and the unit, the program (with what
# upgrade-watch.sh kept beside it) and the installed README are removed.
# /etc/wea-watch and /var/lib/wea-watch are kept: a later install-watch.sh
# finds the same certificate authority, so no host has to enroll again.
#
# --purge also removes /etc/wea-watch (the bot token), /var/lib/wea-watch
# (the certificate authority and its key, the enrolled hosts, the roster)
# and the wea-watch account. After that every host needs the new ca.crt and
# a new token. backup-watch.sh --out FILE first, if the watcher may come
# back.
#
# No watched host is touched. Their notifiers log a failed heartbeat every
# minute until WEA_WATCH_URL is taken out of their environment file.
set -euo pipefail

die() { echo "uninstall-watch.sh: $*" >&2; exit 1; }

purge=0
while [ $# -gt 0 ]; do
  case "$1" in
    --purge) purge=1; shift ;;
    -h|--help) sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown argument $1" ;;
  esac
done
[ "$(id -u)" -eq 0 ] || die "run as root"

# WEA_INSTALL_ROOT is for the test beside this script.
root="${WEA_INSTALL_ROOT:-}"
target="$root/usr/local/bin/wea-watch"
etc="$root/etc/wea-watch"
dir="$root/var/lib/wea-watch"
unit="$root/etc/systemd/system/wea-watch.service"
[ -e "$target" ] || [ -e "$unit" ] || [ -d "$dir" ] || die "the watcher is not installed; nothing was changed"

systemctl disable --now wea-watch.service 2>/dev/null || true
rm -f "$unit"
systemctl daemon-reload
rm -f "$target" "$target.prev" "$target.prev.old" "$target.new" "$target.new.swap" "$target.install"
rm -rf "$root/usr/local/share/doc/wea-watch"

if [ "$purge" -eq 1 ]; then
  rm -rf "$etc" "$dir"
  ! getent passwd wea-watch >/dev/null || userdel wea-watch
  echo "uninstall-watch.sh: removed, with the certificate authority, the enrolled hosts, the roster and the bot settings"
else
  echo "uninstall-watch.sh: removed. $etc and $dir are kept (--purge removes them)"
fi
