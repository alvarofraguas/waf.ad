#!/usr/bin/env bash
# Remove the host agent and its notifier from a Linux host.
#
#   uninstall-agent.sh [--purge] [--discard-quarantine]
#
# The agent stops first, so nothing loads the egress table again. Then
# "wea-agent egress -remove" deletes the one nftables table the agent owns
# (inet wea_egress) and nothing else; the script stops if the table is still
# there. "wea-agent blocks -remove" does the same for the block_ip table
# (inet wea_block). The front door and its redirect are not touched: deploy/linux/
# uninstall.sh removes those.
#
# --purge also removes the cases, the pack state, the notifier's environment
# file, the notifier's client certificate state (/var/lib/wea-notify), and
# the wea-notify account and its group. When the data directory holds
# quarantined files or the agent held a service unit, --purge refuses and
# lists them unless --discard-quarantine is also given.
#
# The audit rules install-agent.sh wrote (/etc/audit/rules.d/wea.rules) are
# removed and the remaining rules loaded again. auditd itself is not
# touched.
set -euo pipefail

die() { echo "uninstall-agent.sh: $*" >&2; exit 1; }

# For the tests only, as in install.sh. Empty on a host.
root="${WEA_INSTALL_ROOT:-}"
purge=0 discard=0
while [ $# -gt 0 ]; do
  case "$1" in
    --purge) purge=1; shift ;;
    --discard-quarantine) discard=1; shift ;;
    -h|--help) sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown argument $1" ;;
  esac
done
[ "$(id -u)" -eq 0 ] || die "run as root"
agent="$root/usr/local/bin/wea-agent"
dir="$root/var/lib/wea-agent"
[ -x "$agent" ] || die "$agent is not installed; nothing was changed"

systemctl disable --now wea-notify.service wea-agent.service 2>/dev/null || true

echo "uninstall-agent.sh: removing the egress table"
"$agent" egress -dir "$dir" -remove || die "the egress table was not removed; the agent is still installed"
if nft list table inet wea_egress >/dev/null 2>&1; then
  die "the table inet wea_egress is still loaded; the agent is still installed"
fi

# block_ip: the agent's own table (inet wea_block). A unit the agent holds
# stays stopped and a quarantined file stays in $dir/quarantine: the
# operator starts the unit and moves the file back, or keeps $dir.
echo "uninstall-agent.sh: removing the block_ip table"
"$agent" blocks -dir "$dir" -remove || die "the block_ip table was not removed; the agent is still installed"
if nft list table inet wea_block >/dev/null 2>&1; then
  die "the table inet wea_block is still loaded; the agent is still installed"
fi

rm -f "$root/etc/systemd/system/wea-agent.service" "$root/etc/systemd/system/wea-notify.service"
rm -rf "$root/etc/systemd/system/wea-agent.service.d"
systemctl daemon-reload

# The audit rules, before the program they name is removed.
audit_file="$root/etc/audit/rules.d/wea.rules"
if [ -f "$audit_file" ]; then
  echo "uninstall-agent.sh: removing $audit_file"
  rm -f "$audit_file"
  if ! command -v augenrules >/dev/null 2>&1 || ! augenrules --load >/dev/null 2>&1; then
    echo "uninstall-agent.sh: warning: \"augenrules --load\" failed; the wea_exec, wea_net, wea_site and wea_read rules stay loaded until the next boot (a locked audit configuration does that)" >&2
  fi
fi
rm -f "$agent" "$agent.prev" "$agent.prev.old" "$agent.new" "$dir/notify.sock" "$dir/run.json"
rm -rf "$root/usr/local/share/doc/wea-agent"

if [ "$purge" -eq 1 ]; then
  # Guard: quarantined files and held units are listed and the purge is
  # refused unless --discard-quarantine says the operator accepts the loss.
  quarantine="$dir/quarantine"
  held=""
  if [ -d "$quarantine" ]; then
    held="$(find "$quarantine" -type f 2>/dev/null)" || true
  fi
  # Held units: the agent writes a hold record in $dir/holds/.
  holds_dir="$dir/holds"
  if [ -d "$holds_dir" ]; then
    held="${held}${held:+$'\n'}$(find "$holds_dir" -type f -name '*.json' 2>/dev/null)" || true
  fi
  if [ -n "$held" ] && [ "$discard" -eq 0 ]; then
    echo "uninstall-agent.sh: --purge would destroy these quarantined files and hold records:" >&2
    echo "$held" >&2
    die "add --discard-quarantine to confirm, or move the files first"
  fi

  rm -rf "$root/etc/wea-agent" "$dir" "$root/var/lib/wea-notify"
  if getent passwd wea-notify >/dev/null 2>&1; then
    userdel wea-notify 2>/dev/null || true
  fi
  if getent group wea-notify >/dev/null 2>&1; then
    groupdel wea-notify 2>/dev/null || true
  fi
  echo "uninstall-agent.sh: removed, with the cases, the pack state, the notifier's environment and state, the account and its group"
else
  echo "uninstall-agent.sh: removed. /etc/wea-agent, $dir and /var/lib/wea-notify are kept (--purge removes them)"
fi
