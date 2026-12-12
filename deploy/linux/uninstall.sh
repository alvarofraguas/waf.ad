#!/usr/bin/env bash
# Detach the front door and remove it from a Linux host.
#
#   uninstall.sh [--purge] [PUBLIC:FRONTDOOR[,PUBLIC:FRONTDOOR..]]
#
# The map is read from the stored attach.env written by install.sh. A map
# on the command line is compared with the stored one and refused when it
# differs, so a shorter map cannot leave instances enabled while their
# binary is removed. When attach.env is missing (a partial install), the
# map argument is required.
#
# "attach detach" removes the nftables tables (the redirect, and the limit
# of a bypassed host) and the routing rules first, for IPv4 and for IPv6,
# so the web server is back on its own port before the front door stops.
# The IPv6 front doors (wea-frontdoor@PORT-v6.service) are removed with
# the IPv4 ones. --purge also removes the pack, the state directory, the
# attach state, the wea-frontdoor account and its group, and undoes the
# --key-group membership of install.sh.
set -euo pipefail

die() { echo "uninstall.sh: $*" >&2; exit 1; }

# For the tests in this directory only, as in install.sh. Empty on a host.
root="${WEA_INSTALL_ROOT:-}"
purge=0 map=""
while [ $# -gt 0 ]; do
  case "$1" in
    --purge) purge=1; shift ;;
    -h|--help) sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    -*) die "unknown option $1" ;;
    *) [ -z "$map" ] || die "the map is one argument"; map="$1"; shift ;;
  esac
done
[ "$(id -u)" -eq 0 ] || die "run as root"
attach="$root/usr/local/bin/wea-attach"
systemd="$root/etc/systemd/system"
etc="$root/etc/wea-frontdoor"
[ -x "$attach" ] || die "$attach is not installed; nothing was changed"

# The stored map, from the attach.env install.sh wrote.
stored_map=""
attach_env="$etc/attach.env"
if [ -f "$attach_env" ]; then
  stored_map="$(awk -F= '$1=="MAP"{print $2; exit}' "$attach_env")"
fi
if [ -n "$map" ] && [ -n "$stored_map" ] && [ "$map" != "$stored_map" ]; then
  die "the map '$map' differs from the stored map '$stored_map' in $attach_env; use the stored map or no map argument"
fi
if [ -z "$map" ] && [ -n "$stored_map" ]; then
  map="$stored_map"
fi
[ -n "$map" ] || die "usage: uninstall.sh [--purge] [PUBLIC:FRONTDOOR[,..]] (no stored map found in $attach_env)"
[[ "$map" =~ ^[0-9]+:[0-9]+(,[0-9]+:[0-9]+)*$ ]] || die "map '$map' is not PUBLIC:FRONTDOOR[,PUBLIC:FRONTDOOR..]"

# The supervisor first, so nothing puts the redirect back. The boot guard of
# a fail-closed install goes with it: left enabled, it would close the ports
# at the next boot with nothing behind it to open them.
systemctl disable --now wea-attach.service 2>/dev/null || true
systemctl disable --now wea-attach-guard.service 2>/dev/null || true
rm -f "$systemd/wea-attach-guard.service" "$etc/boot-guard.nft"
rm -rf "$systemd/wea-attach.service.d"

echo "uninstall.sh: detaching $map"
# -ipv6 whether or not the install set IPv6 up: detach then also removes the
# IPv6 routing rules, and removing a rule that is not there is not an error.
"$attach" detach -map "$map" -ipv6 -record "$root/var/lib/wea-attach/attach.rule" || die "detach failed; the front door is still installed and running"
for table in wea_attach wea_attach_bypass wea_attach_guard; do
  if nft list table inet "$table" >/dev/null 2>&1; then
    die "the table inet $table is still loaded; the front door is still installed and running"
  fi
done
# The IPv6 routing rules are gone too. A rule left behind would name the
# agent's routing table.
for family in -4 -6; do
  if ip "$family" rule list 2>/dev/null | grep -Eq 'lookup 5745( |$)'; then
    die "an ip $family rule still names routing table 5745; the front door is still installed and running"
  fi
done
echo "uninstall.sh: the web server is on its own port, IPv4 and IPv6"

# Each port's front door, and its IPv6 front door when there is one. They
# are stopped one by one: a unit that does not exist must not keep the
# others running.
IFS=, read -r -a pairs <<<"$map"
for pair in "${pairs[@]}"; do
  port="${pair%%:*}"
  for instance in "$port" "$port-v6"; do
    systemctl disable --now "wea-frontdoor@$instance.service" 2>/dev/null || true
  done
  rm -rf "$systemd/wea-frontdoor@$port-v6.service.d"
done
systemctl disable --now wea-frontdoor.target 2>/dev/null || true
rm -f "$systemd/wea-frontdoor.target" "$systemd/wea-frontdoor@.service" "$systemd/wea-attach.service"
rm -rf "$systemd/wea-frontdoor@.service.d"
systemctl daemon-reload
rm -f "$root/usr/local/bin/wea-frontdoor" "$root/usr/local/bin/wea-frontdoor.prev" "$attach" "$attach.prev"
rm -rf "$root/usr/local/share/doc/wea-frontdoor"

# The --key-group membership install.sh recorded in the unit's drop-in.
# The drop-in is already removed above; undo the group membership now.
if getent passwd wea-frontdoor >/dev/null 2>&1; then
  for grp in $(id -nG wea-frontdoor 2>/dev/null); do
    [ "$grp" != "wea-frontdoor" ] || continue
    gpasswd -d wea-frontdoor "$grp" >/dev/null 2>&1 || true
  done
fi

if [ "$purge" -eq 1 ]; then
  rm -rf "$etc" "$root/var/lib/wea-frontdoor" "$root/var/lib/wea-attach"
  if getent passwd wea-frontdoor >/dev/null 2>&1; then
    userdel wea-frontdoor 2>/dev/null || true
  fi
  if getent group wea-frontdoor >/dev/null 2>&1; then
    groupdel wea-frontdoor 2>/dev/null || true
  fi
  echo "uninstall.sh: removed, with the pack, the state, the attach state, the account and its group"
else
  echo "uninstall.sh: removed. /etc/wea-frontdoor, /var/lib/wea-frontdoor and /var/lib/wea-attach are kept (--purge removes them)"
fi
