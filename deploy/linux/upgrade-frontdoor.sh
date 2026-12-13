#!/usr/bin/env bash
# Replace the front door programs on a Linux host, and put the previous ones
# back if the new ones do not run.
#
#   upgrade-frontdoor.sh --sha256-frontdoor HEX [--sha256-attach HEX] [--bin DIR] [--settle SECONDS]
#   upgrade-frontdoor.sh [--sha256-frontdoor HEX] --sha256-attach HEX [--bin DIR] [--settle SECONDS]
#   upgrade-frontdoor.sh --rollback [--settle SECONDS]
#   upgrade-frontdoor.sh --restart --sha256-frontdoor HEX --sha256-attach HEX [--bin DIR]
#
#   --sha256-frontdoor HEX  SHA-256 of the new "frontdoor" program
#   --sha256-attach HEX     SHA-256 of the new "attach" program
#   --bin DIR               directory holding the new programs (default: the
#                           directory of this script)
#   --settle SECONDS        how long the services must stay up before the
#                           upgrade counts (default 5)
#   --rollback              put back the programs kept by the last upgrade
#                           and restart
#   --restart               when the installed programs already have the
#                           given hashes (a package upgrade put them there),
#                           restart the services and check them anyway:
#                           they still run the programs they started with
#
# Either or both hashes may be given. When only one is given, only that
# program is replaced. The front door has one service per public port
# (wea-frontdoor@PORT.service, possibly with IPv6 instances), and the
# supervisor wea-attach.service. When the front door program changes, its
# instances are restarted one at a time, then the supervisor. When only
# the attach program changes, only the supervisor is restarted.
#
# Self-test before the swap: "frontdoor -version" must exit 0; "attach
# fail-mode -pack .. -pub .. -host .." must exit 0 (the installed pack
# verifies with the new program).
#
# Health check after the restart: every front door instance is active, with
# the same main process before and after the settle time, and the
# supervisor is active with no bypass notice that has no return after it.
#
# After an upgrade or a rollback the agent's integrity record is updated for
# the programs that were replaced, and only those
# ("wea-agent integrity -accept -only binary:frontdoor,binary:attach"), so
# the agent does not report the operator's own upgrade as drift. The record
# is written as soon as the programs are in place, before the check, and
# again when a failed check puts the previous programs back.
#
# A failed check puts the previous programs back, restarts everything and
# checks again. Exit status: 0 upgraded; 1 refused, nothing changed;
# 3 the new programs failed and the previous ones are running again;
# 4 the previous ones do not pass the check either.
#
# The site stays attached the whole time. Do not stop the supervisor and
# do not stop wea-frontdoor.target. What a restart costs is what SPEC.md
# section 6.4 says a front door failure costs, for the second or two it
# takes.
set -euo pipefail

die() { echo "upgrade-frontdoor.sh: $*" >&2; exit 1; }
say() { echo "upgrade-frontdoor.sh: $*"; }
usage() { sed -n '2,/^set -euo/{ /^set -euo/d; s/^# \{0,1\}//; p; }' "$0"; exit "${1:-2}"; }

here="$(cd "$(dirname "$0")" && pwd)"
want_fd="" want_at="" bin="$here" settle=5 rollback=0 restart=0
# Test hooks: alternate program paths and configuration directory, and the
# agent whose integrity record names the programs.
target_fd=/usr/local/bin/wea-frontdoor target_at=/usr/local/bin/wea-attach
etc=/etc/wea-frontdoor
agent_bin=/usr/local/bin/wea-agent agent_dir=/var/lib/wea-agent
agent_cfg="${WEA_AGENT_CONFIG:-/etc/wea-agent/agent.json}"
while [ $# -gt 0 ]; do
  case "$1" in
    --sha256-frontdoor) want_fd="${2:-}"; shift 2 ;;
    --sha256-attach) want_at="${2:-}"; shift 2 ;;
    --bin) bin="${2:-}"; shift 2 ;;
    --settle) settle="${2:-}"; shift 2 ;;
    --rollback) rollback=1; shift ;;
    --restart) restart=1; shift ;;
    --target-frontdoor) target_fd="${2:-}"; shift 2 ;;
    --target-attach) target_at="${2:-}"; shift 2 ;;
    --etc) etc="${2:-}"; shift 2 ;;
    --agent-bin) agent_bin="${2:-}"; shift 2 ;;
    --agent-dir) agent_dir="${2:-}"; shift 2 ;;
    --agent-config) agent_cfg="${2:-}"; shift 2 ;;
    -h|--help) usage 0 ;;
    *) die "unknown argument $1" ;;
  esac
done

prev_fd="$target_fd.prev" staged_fd="$target_fd.new"
prev_at="$target_at.prev" staged_at="$target_at.new"

hash_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

# read_env KEY: the value of KEY= in any .env file of the configuration.
read_env() {
  local key="$1"
  grep -h "^${key}=" "$etc"/*.env 2>/dev/null | head -n1 | cut -d= -f2-
}

# instances: every enabled wea-frontdoor@* instance name.
instances() {
  systemctl list-units --type=service --state=active,activating --no-legend 'wea-frontdoor@*' 2>/dev/null |
    awk '{ print $1 }' | sort
}

# main_pid UNIT: the main PID of one service.
main_pid() {
  systemctl show "$1" -p MainPID --value 2>/dev/null
}

# healthy: every front door instance active, stable main processes across
# the settle time, the supervisor active, and no unmatched bypass notice.
healthy() {
  local units unit before after
  sleep 2
  units="$(instances)"
  [ -n "$units" ] || { say "no wea-frontdoor@* instance is active"; return 1; }
  for unit in $units; do
    systemctl is-active --quiet "$unit" || { say "$unit is not active"; return 1; }
  done
  systemctl is-active --quiet wea-attach.service || { say "wea-attach.service is not active"; return 1; }
  before=""
  for unit in $units; do
    before="$before $(main_pid "$unit")"
  done
  sleep "$settle"
  for unit in $units; do
    systemctl is-active --quiet "$unit" || { say "$unit stopped during the settle time"; return 1; }
  done
  systemctl is-active --quiet wea-attach.service || { say "wea-attach.service stopped during the settle time"; return 1; }
  after=""
  for unit in $units; do
    after="$after $(main_pid "$unit")"
  done
  [ "$before" = "$after" ] || { say "a front door restarted during the settle time (pids$before, then$after)"; return 1; }
  case "$after" in *" 0"*|*" 0 "*) say "a front door has no main process"; return 1 ;; esac
  # A bypass without a return means the front door was down long enough for
  # the supervisor to act.
  local journal bypass_count return_count
  journal="$(journalctl -u wea-attach.service -o cat -n 40 --no-pager 2>/dev/null)" || journal=""
  bypass_count="$(echo "$journal" | grep -c '"bypass"' 2>/dev/null)" || bypass_count=0
  return_count="$(echo "$journal" | grep -c '"return"' 2>/dev/null)" || return_count=0
  if [ "$bypass_count" -gt "$return_count" ]; then
    say "the supervisor bypassed the host and has not returned (bypass $bypass_count, return $return_count)"
    return 1
  fi
}

# restart_all: restart front door instances one at a time, then the
# supervisor.
restart_all() {
  local unit
  for unit in $(instances); do
    systemctl restart "$unit" || true
  done
  systemctl restart wea-attach.service || true
}

# restart_attach_only: when only the attach program changed.
restart_attach_only() {
  systemctl restart wea-attach.service || true
}

# record_integrity ITEMS: record the replaced programs in the agent's
# integrity record, on a host where the agent is installed and has written
# one. The agent hashes the programs beside its own, which are the ones this
# script replaces. A failure here leaves the programs in place: the agent
# then reports them as drift, which is what it is for.
record_integrity() {
  local items="$1"
  [ -n "$items" ] || return 0
  [ -x "$agent_bin" ] && [ -f "$agent_cfg" ] && [ -f "$agent_dir/integrity.json" ] || return 0
  if "$agent_bin" integrity -dir "$agent_dir" -config "$agent_cfg" -accept -only "$items" >/dev/null; then
    say "integrity record updated for $items"
  else
    say "warning: the integrity record was not updated; until it is, the agent reports $items as drift:"
    say "  $agent_bin integrity -dir $agent_dir -config $agent_cfg -accept -only $items"
  fi
}

# replaced FD AT: the item names of the programs that changed.
replaced() {
  local items=""
  [ "$1" -ne 1 ] || items="binary:frontdoor"
  [ "$2" -ne 1 ] || items="${items:+$items,}binary:attach"
  echo "$items"
}

swap_in() {
  local src="$1" dst="$2"
  install -m 0755 -o root -g root "$src" "$dst.new.swap"
  mv -f "$dst.new.swap" "$dst"
}

put_back() {
  say "putting the previous programs back"
  [ ! -f "$prev_fd" ] || swap_in "$prev_fd" "$target_fd"
  [ ! -f "$prev_at" ] || swap_in "$prev_at" "$target_at"
  restart_all
  if healthy; then
    say "the previous programs are running again"
    return 0
  fi
  say "the previous programs do not pass the check either: journalctl -u 'wea-*'"
  return 1
}

[[ "$settle" =~ ^[0-9]+$ ]] && [ "$settle" -ge 1 ] && [ "$settle" -le 600 ] || die "--settle '$settle' is not a number of seconds from 1 to 600"
[ "$(uname -s)" = "Linux" ] || die "this script upgrades a Linux host"
[ "$(id -u)" -eq 0 ] || die "run as root"
command -v systemctl >/dev/null 2>&1 || die "systemctl is not installed"
[ -x "$target_fd" ] || die "$target_fd is not installed: install.sh installs, this script only upgrades"
[ -x "$target_at" ] || die "$target_at is not installed: install.sh installs, this script only upgrades"

if [ "$rollback" -eq 1 ]; then
  [ -z "$want_fd" ] && [ -z "$want_at" ] || die "--rollback takes no --sha256-frontdoor or --sha256-attach"
  [ "$restart" -eq 0 ] || die "--rollback restarts anyway; it takes no --restart"
  have_prev=0
  [ ! -f "$prev_fd" ] || { say "frontdoor: installed $(hash_of "$target_fd"), previous $(hash_of "$prev_fd")"; have_prev=1; }
  [ ! -f "$prev_at" ] || { say "attach:    installed $(hash_of "$target_at"), previous $(hash_of "$prev_at")"; have_prev=1; }
  [ "$have_prev" -eq 1 ] || die "no upgrade kept a previous program"
  # Each program changes places with its kept copy, so a second --rollback
  # undoes the first.
  rb_fd=0 rb_at=0
  if [ -f "$prev_fd" ]; then
    cp -p "$target_fd" "$staged_fd"
    swap_in "$prev_fd" "$target_fd"
    mv -f "$staged_fd" "$prev_fd"
    rb_fd=1
  fi
  if [ -f "$prev_at" ]; then
    cp -p "$target_at" "$staged_at"
    swap_in "$prev_at" "$target_at"
    mv -f "$staged_at" "$prev_at"
    rb_at=1
  fi
  # The programs in place are the operator's choice either way.
  record_integrity "$(replaced "$rb_fd" "$rb_at")"
  restart_all
  healthy || { say "the programs that were put back do not pass the check; run --rollback again for the other ones"; exit 4; }
  say "rolled back"
  exit 0
fi

[ -n "$want_fd" ] || [ -n "$want_at" ] || die "pass --sha256-frontdoor HEX and/or --sha256-attach HEX"

do_fd=0 do_at=0

# --- frontdoor ---
if [ -n "$want_fd" ]; then
  want_fd="$(printf '%s' "$want_fd" | tr 'A-F' 'a-f')"
  [[ "$want_fd" =~ ^[0-9a-f]{64}$ ]] || die "--sha256-frontdoor: not 64 hex digits"
  new_fd="$bin/frontdoor"
  [ -f "$new_fd" ] || die "frontdoor was not found in $bin (see --bin)"
  got="$(hash_of "$new_fd")"
  [ "$got" = "$want_fd" ] || die "$new_fd has SHA-256 $got, not the expected $want_fd. Nothing was changed."
  old_fd="$(hash_of "$target_fd")"
  if [ "$old_fd" = "$want_fd" ]; then
    say "frontdoor already has that SHA-256"
  else
    rm -f "$staged_fd"
    install -m 0755 -o root -g root "$new_fd" "$staged_fd"
    got="$(hash_of "$staged_fd")"
    [ "$got" = "$want_fd" ] || { rm -f "$staged_fd"; die "the copy has SHA-256 $got, not the expected $want_fd. Nothing was changed."; }
    "$staged_fd" -version >/dev/null 2>&1 || { rm -f "$staged_fd"; die "the new frontdoor does not answer \"-version\" on this host. Nothing was changed."; }
    say "frontdoor installed $old_fd"
    say "frontdoor new       $want_fd"
    do_fd=1
  fi
fi

# --- attach ---
if [ -n "$want_at" ]; then
  want_at="$(printf '%s' "$want_at" | tr 'A-F' 'a-f')"
  [[ "$want_at" =~ ^[0-9a-f]{64}$ ]] || die "--sha256-attach: not 64 hex digits"
  new_at="$bin/attach"
  [ -f "$new_at" ] || die "attach was not found in $bin (see --bin)"
  got="$(hash_of "$new_at")"
  [ "$got" = "$want_at" ] || die "$new_at has SHA-256 $got, not the expected $want_at. Nothing was changed."
  old_at="$(hash_of "$target_at")"
  if [ "$old_at" = "$want_at" ]; then
    say "attach already has that SHA-256"
  else
    rm -f "$staged_at"
    install -m 0755 -o root -g root "$new_at" "$staged_at"
    got="$(hash_of "$staged_at")"
    [ "$got" = "$want_at" ] || { rm -f "$staged_at"; die "the copy has SHA-256 $got, not the expected $want_at. Nothing was changed."; }
    # Self-test: the new attach reads the installed pack.
    map="$(read_env MAP)"
    [ -n "$map" ] || { rm -f "$staged_at"; die "MAP is not in $etc/*.env: the host is not installed. Nothing was changed."; }
    # shellcheck disable=SC2086
    "$staged_at" print -map "$map" >/dev/null || { rm -f "$staged_at"; die "the new attach does not accept the installed map. Nothing was changed."; }
    pack_host="$(read_env PACK_HOST)"
    if [ -n "$pack_host" ] && [ -f "$etc/host.pack" ] && [ -f "$etc/signing.pub" ]; then
      "$staged_at" fail-mode -pack "$etc/host.pack" -pub "$etc/signing.pub" -host "$pack_host" >/dev/null ||
        { rm -f "$staged_at"; die "the new attach does not verify the installed pack. Nothing was changed."; }
    fi
    say "attach    installed $old_at"
    say "attach    new       $want_at"
    do_at=1
  fi
fi

if [ "$do_fd" -eq 0 ] && [ "$do_at" -eq 0 ]; then
  if [ "$restart" -eq 0 ]; then
    say "both programs already have the given hashes. Nothing was changed."
    exit 0
  fi
  # A package upgrade replaced the files; the services still run the
  # programs they started with until they restart (S-51).
  say "the programs already have the given hashes; restarting the services (--restart)"
  restart_all
  if healthy; then
    say "restarted"
    exit 0
  fi
  say "the services do not pass the check after the restart: journalctl -u 'wea-*'"
  exit 4
fi

# --- swap ---
if [ "$do_fd" -eq 1 ]; then
  rm -f "$prev_fd.old"
  [ ! -f "$prev_fd" ] || mv -f "$prev_fd" "$prev_fd.old"
  cp -p "$target_fd" "$prev_fd"
  mv -f "$staged_fd" "$target_fd"
fi
if [ "$do_at" -eq 1 ]; then
  rm -f "$prev_at.old"
  [ ! -f "$prev_at" ] || mv -f "$prev_at" "$prev_at.old"
  cp -p "$target_at" "$prev_at"
  mv -f "$staged_at" "$target_at"
fi

# The record follows the programs at once, before the check: the agent
# compares the two all the time, and would report the new programs as
# changed for as long as the check takes.
record_integrity "$(replaced "$do_fd" "$do_at")"

# --- restart ---
say "restarting services"
if [ "$do_fd" -eq 1 ]; then
  restart_all
else
  restart_attach_only
fi

if healthy; then
  [ "$do_fd" -ne 1 ] || rm -f "$prev_fd.old"
  [ "$do_at" -ne 1 ] || rm -f "$prev_at.old"
  say "upgraded. The previous programs are kept as .prev (upgrade-frontdoor.sh --rollback puts them back)."
  exit 0
fi

say "the new programs failed the check"
journalctl -u wea-attach.service -u 'wea-frontdoor@*' -n 20 --no-pager -o cat 2>/dev/null || true
rc=3

# --- rollback on failure ---
if [ "$do_fd" -eq 1 ]; then
  say "putting frontdoor back"
  swap_in "$prev_fd" "$target_fd"
fi
if [ "$do_at" -eq 1 ]; then
  say "putting attach back"
  swap_in "$prev_at" "$target_at"
fi
record_integrity "$(replaced "$do_fd" "$do_at")"
restart_all
if healthy; then
  say "the previous programs are running again"
else
  say "the previous programs do not pass the check either: journalctl -u 'wea-*'"
  rc=4
fi

# Restore the .prev files.
if [ "$do_fd" -eq 1 ]; then
  if [ -f "$prev_fd.old" ]; then
    mv -f "$prev_fd.old" "$prev_fd"
  elif [ "$rc" -eq 3 ]; then
    rm -f "$prev_fd"
  fi
fi
if [ "$do_at" -eq 1 ]; then
  if [ -f "$prev_at.old" ]; then
    mv -f "$prev_at.old" "$prev_at"
  elif [ "$rc" -eq 3 ]; then
    rm -f "$prev_at"
  fi
fi
exit "$rc"
