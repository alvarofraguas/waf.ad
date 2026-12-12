#!/usr/bin/env bash
# Replace the fleet watcher's program, and put the previous one back if the
# new one does not run.
#
#   upgrade-watch.sh --sha256 HEX [--bin DIR] [--settle SECONDS]
#   upgrade-watch.sh --rollback [--settle SECONDS]
#
#   --sha256 HEX      SHA-256 of the new "watch", as the build host printed
#                     it (sha256sum out/linux/watch). Pass it by another path
#                     than the file itself. A file with another hash is
#                     refused and nothing on the host changes.
#   --bin DIR         directory holding the new "watch" (default: the
#                     directory of this script)
#   --settle SECONDS  how long the service must stay up, without a restart,
#                     before the upgrade counts (default 10)
#   --rollback        put back the program kept by the last upgrade
#                     (/usr/local/bin/wea-watch.prev) and restart
#
# Order: check the hash, copy the file beside the installed program, check
# the copy's hash again, run the copy once ("hosts", as the wea-watch
# account) to see it starts on this host and reads the state, keep the
# installed program as wea-watch.prev, rename the copy into place, restart
# wea-watch.service, then check. The check: the service active, the same main
# process before and after the settle time, and "wea-watch hosts" answering.
#
# A failed check puts wea-watch.prev back, restarts and runs the same check.
# Exit status: 0 upgraded; 1 refused, nothing changed; 3 the new program
# failed and the previous one is running again; 4 the previous one does not
# pass the check either, the journal says why.
#
# No watched host depends on this service: while it restarts, heartbeats
# fail and the notifiers send the next one a minute later. The state in
# /var/lib/wea-watch (certificate authority, enrolled hosts, roster) and the
# unit are not touched. A release that changes the unit file says so, and
# install-watch.sh installs it.
set -euo pipefail

die() { echo "upgrade-watch.sh: $*" >&2; exit 1; }
say() { echo "upgrade-watch.sh: $*"; }
usage() { sed -n '2,35p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-2}"; }

here="$(cd "$(dirname "$0")" && pwd)"
want="" bin="$here" settle=10 rollback=0
# --target and --dir are for the test beside this script: another program
# path and another data directory.
target=/usr/local/bin/wea-watch dir=/var/lib/wea-watch
while [ $# -gt 0 ]; do
  case "$1" in
    --sha256) want="${2:-}"; shift 2 ;;
    --bin) bin="${2:-}"; shift 2 ;;
    --settle) settle="${2:-}"; shift 2 ;;
    --rollback) rollback=1; shift ;;
    --target) target="${2:-}"; shift 2 ;;
    --dir) dir="${2:-}"; shift 2 ;;
    -h|--help) usage 0 ;;
    *) die "unknown argument $1" ;;
  esac
done
unit=wea-watch.service
prev="$target.prev" staged="$target.new"

hash_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

# answers FILE: the program reads the state as the service account does.
# Never as root: a file root creates in the state directory is one the
# service cannot read.
answers() {
  runuser -u wea-watch -- "$1" hosts -dir "$dir" >/dev/null
}

# healthy: the service active, no restart during the settle time, and the
# program answers. Restart=always would hide a program that exits at once,
# so the main process id is compared across the wait.
healthy() {
  local before after
  sleep 2
  systemctl is-active --quiet "$unit" || { say "the service is not active"; return 1; }
  before="$(systemctl show "$unit" -p MainPID --value)"
  sleep "$settle"
  systemctl is-active --quiet "$unit" || { say "the service stopped during the settle time"; return 1; }
  after="$(systemctl show "$unit" -p MainPID --value)"
  [ "$before" = "$after" ] || { say "the service restarted during the settle time (main process $before, then $after)"; return 1; }
  [ "$after" != 0 ] || { say "the service has no main process"; return 1; }
  answers "$target" || { say "\"wea-watch hosts\" failed"; return 1; }
}

# swap_in FILE: put FILE at the program's path with one rename, so there is
# no moment without a program there.
swap_in() {
  install -m 0755 -o root -g root "$1" "$staged.swap"
  mv -f "$staged.swap" "$target"
}

put_back() {
  say "putting the previous program back"
  swap_in "$prev"
  systemctl restart "$unit" || true
  if healthy; then
    say "the previous program ($(hash_of "$target")) is running again"
    return 0
  fi
  say "the previous program does not pass the check either: journalctl -u wea-watch"
  return 1
}

[[ "$settle" =~ ^[0-9]+$ ]] && [ "$settle" -ge 1 ] && [ "$settle" -le 600 ] || die "--settle '$settle' is not a number of seconds from 1 to 600"
[ "$(uname -s)" = "Linux" ] || die "this script upgrades a Linux host"
[ "$(id -u)" -eq 0 ] || die "run as root"
for tool in systemctl runuser install; do
  command -v "$tool" >/dev/null 2>&1 || die "$tool is not installed"
done
[ -x "$target" ] || die "$target is not installed: install-watch.sh installs, this script only upgrades"

if [ "$rollback" -eq 1 ]; then
  [ -z "$want" ] || die "--rollback takes no --sha256"
  [ -f "$prev" ] || die "$prev does not exist: no upgrade kept a previous program"
  say "installed $(hash_of "$target"), previous $(hash_of "$prev")"
  [ "$(hash_of "$target")" != "$(hash_of "$prev")" ] || die "the kept program is the installed one. Nothing was changed."
  # The two change places, so a second --rollback undoes the first.
  cp -p "$target" "$staged"
  swap_in "$prev"
  mv -f "$staged" "$prev"
  systemctl restart "$unit" || true
  healthy || { say "the program that was put back does not pass the check; run --rollback again for the other one"; exit 4; }
  say "rolled back to $(hash_of "$target")"
  exit 0
fi

want="$(printf '%s' "$want" | tr 'A-F' 'a-f')"
[[ "$want" =~ ^[0-9a-f]{64}$ ]] || die "--sha256 HEX is required: the 64 hex digits the build host printed for the new watch"
new="$bin/watch"
[ -f "$new" ] || die "watch was not found in $bin (see --bin)"

got="$(hash_of "$new")"
[ "$got" = "$want" ] || die "$new has SHA-256 $got, not the expected $want. Nothing was changed."
old="$(hash_of "$target")"
if [ "$old" = "$want" ]; then
  say "$target already has that SHA-256. Nothing was changed."
  exit 0
fi

# The copy is what gets installed, so the copy is what is checked.
rm -f "$staged"
install -m 0755 -o root -g root "$new" "$staged"
got="$(hash_of "$staged")"
[ "$got" = "$want" ] || { rm -f "$staged"; die "the copy of $new has SHA-256 $got, not the expected $want. Nothing was changed."; }
answers "$staged" || { rm -f "$staged"; die "the new program does not run \"hosts\" on this host (wrong build for this machine?). Nothing was changed."; }

say "installed $old"
say "new       $want"
# The program kept by the upgrade before this one is set aside, and comes
# back if this upgrade fails: a failed upgrade leaves the host as it was.
rm -f "$prev.old"
[ ! -f "$prev" ] || mv -f "$prev" "$prev.old"
cp -p "$target" "$prev"
mv -f "$staged" "$target"
say "restarting $unit"
if systemctl restart "$unit" && healthy; then
  rm -f "$prev.old"
  say "upgraded. The previous program is kept as $prev (upgrade-watch.sh --rollback puts it back)."
  exit 0
fi

say "the new program failed the check"
journalctl -u "$unit" -n 20 --no-pager -o cat 2>/dev/null || true
rc=3
put_back || rc=4
if [ -f "$prev.old" ]; then
  mv -f "$prev.old" "$prev"
elif [ "$rc" -eq 3 ]; then
  rm -f "$prev" # it is the program that is installed again
fi
exit "$rc"
