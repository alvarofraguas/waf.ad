#!/usr/bin/env bash
# Replace the host agent's program on a Linux host, and put the previous one
# back if the new one does not run.
#
#   upgrade-agent.sh --sha256 HEX [--bin DIR] [--settle SECONDS]
#   upgrade-agent.sh --manifest SHA256SUMS --release-pub FILE [--bin DIR] [--settle SECONDS]
#   upgrade-agent.sh --rollback [--settle SECONDS]
#
#   --sha256 HEX      SHA-256 of the new "agent", as the build host printed
#                     it (sha256sum out/linux/agent). Pass it by another
#                     path than the file itself. A file with another hash is
#                     refused and nothing on the host changes.
#   --bin DIR         directory holding the new "agent" (default: the
#                     directory of this script)
#   --settle SECONDS  how long both services must stay up, without a
#                     restart, before the upgrade counts (default 10)
#   --rollback        put back the program kept by the last upgrade
#                     (/usr/local/bin/wea-agent.prev) and restart
#   --manifest FILE   instead of --sha256: the signed release manifest names
#                     the hash. SHA256SUMS.sig beside it must verify with the
#                     pinned release key (../verify-release.sh)
#   --release-pub FILE  the release public key, release.pub
#   --release-pub-sha256 HEX  pin another release key (after a rotation)
#   --packsign FILE   a packsign from another source than --bin, where
#                     OpenSSL 3 is not installed
#   --restart         when the installed program already has the hash (a
#                     package upgrade put it there), restart both services
#                     and check them anyway
#
# Order: check the hash, copy the file beside the installed program, check
# the copy's hash again, run the copy once ("status") to see it starts on
# this host, keep the installed program as wea-agent.prev, rename the copy
# into place, restart wea-agent.service, then wea-notify.service, then
# check. The check: both services active, the same main process before and
# after the settle time, and "wea-agent status" answering.
#
# Before each restart the agent's integrity record is updated for the
# program that was replaced, and only for it ("wea-agent integrity -accept
# -only binary:agent"), so the agent does not report the operator's own
# upgrade as drift and still reports any other change.
#
# A failed check puts wea-agent.prev back, restarts both services and runs
# the same check. Exit status: 0 upgraded; 1 refused, nothing changed;
# 3 the new program failed and the previous one is running again; 4 the
# previous one does not pass the check either, the journal says why.
#
# The site and the front door do not depend on these two services. While
# they restart, front-door hits wait in the hit queue and notices wait in
# the outbox. Cases, the pack in force and the keyring are in
# /var/lib/wea-agent and are not touched. The units are not touched either:
# a release that changes a unit file says so, and install-agent.sh installs
# it.
set -euo pipefail

die() { echo "upgrade-agent.sh: $*" >&2; exit 1; }
say() { echo "upgrade-agent.sh: $*"; }
usage() { sed -n '2,47p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-2}"; }

# show_status PROGRAM: print "status", and after it a short notice when the
# telemetry level in force is 2: what is sent, and how to turn it off. On a
# host whose pack pins the host settings the settings command changes
# nothing, so the notice names the setting of the pack instead.
show_status() {
  local out how
  out="$("$1" status -dir "$dir")" || return 1
  printf '%s\n' "$out"
  case $'\n'"$out" in
    *$'\n'"telemetry: 2 "*)
      case $'\n'"$out" in
        *$'\n'"telemetry off: the pack in force pins "*)
          how="    keep it on this host, or turn it off: the pack in force pins the host
      settings, so \"$1 settings\" changes nothing here. Set \"telemetry\"
      to 1 or to 0 in the thresholds of the pack."
          ;;
        *)
          how="    keep it on this host:   $1 settings -dir $dir telemetry 1
    turn it off:            $1 settings -dir $dir telemetry 0"
          ;;
      esac
      cat <<EOF
upgrade-agent.sh: telemetry is on (level 2). The agent says so in a case, and
  the first messages leave on the first day (UTC) that begins 24 hours after
  that. No miss and no count recorded before that case's day ended is sent;
  a refusal you mark as wrong is sent as marked. At least once a day, more
  often when there is much to send, this host then sends the project three
  things, sealed: the shapes of request values, of paths and of header
  values that passed after a refusal, and of refusals counted as wrong (no
  request, no address; of a value
  only its punctuation and words of a fixed public list of the keywords and
  names the published rules look for; of a path, how deep it goes and the
  system directories of that list it names; of a header, one of four kinds
  and never its name), for each published rule that matched in a day what
  the host did, the range it was seen in and the range of its refusals
  counted as wrong (one of four ranges; your own rules together are one
  record with no name), and once a day a usage record of five words
  (operating system, version,
  whether a rules update is in force, kind of web server, age range of the
  install).
    what would be sent:     $1 misses -dir $dir
$how
EOF
      ;;
  esac
}

here="$(cd "$(dirname "$0")" && pwd)"
want="" bin="$here" settle=10 rollback=0 restart=0
# shellcheck disable=SC2034 # release_pub_sha256 and packsign: read by verify_release
manifest="" release_pub="" release_pub_sha256="" packsign=""
# --target and --dir are for the test beside this script: another program
# path and another data directory.
target=/usr/local/bin/wea-agent dir=/var/lib/wea-agent
rules_placed=0 telemetry_pub="" telemetry_placed=0 auto_placed=0
# How each key this run put in place got there: "placed" or "replaced".
rules_how="" telemetry_how="" auto_how=""
# shellcheck disable=SC2034 # release_pub_sha256 and packsign are read by verify_release
while [ $# -gt 0 ]; do
  case "$1" in
    --sha256) want="${2:-}"; shift 2 ;;
    --bin) bin="${2:-}"; shift 2 ;;
    --settle) settle="${2:-}"; shift 2 ;;
    --rollback) rollback=1; shift ;;
    --restart) restart=1; shift ;;
    --manifest) manifest="${2:-}"; shift 2 ;;
    --release-pub) release_pub="${2:-}"; shift 2 ;;
    --release-pub-sha256) release_pub_sha256="${2:-}"; shift 2 ;;
    --packsign) packsign="${2:-}"; shift 2 ;;
    --target) target="${2:-}"; shift 2 ;;
    --dir) dir="${2:-}"; shift 2 ;;
    -h|--help) usage 0 ;;
    *) die "unknown argument $1" ;;
  esac
done
units=(wea-agent.service wea-notify.service)
prev="$target.prev" staged="$target.new"

hash_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

# same_file: the two files are there and hold the same bytes. They are
# compared by SHA-256, with the tool this script already needs: a minimal
# host has no cmp, and a comparison that is not there must not read as a
# difference.
same_file() {
  local a b
  [ -f "$1" ] && [ -f "$2" ] || return 1
  a="$(hash_of "$1")" && b="$(hash_of "$2")" || die "could not read the SHA-256 of $1 and $2"
  [[ "$a" =~ ^[0-9a-f]{64}$ ]] && [[ "$b" =~ ^[0-9a-f]{64}$ ]] || die "could not read the SHA-256 of $1 and $2: sha256sum or shasum is needed"
  [ "$a" = "$b" ]
}

main_pids() {
  local unit
  for unit in "${units[@]}"; do
    systemctl show "$unit" -p MainPID --value
  done | tr '\n' ' '
}

# healthy: both services active, no restart during the settle time, and the
# agent answers. Restart=always would hide a program that exits at once, so
# the main process ids are compared across the wait.
healthy() {
  local before after
  sleep 2
  systemctl is-active --quiet "${units[@]}" || { say "a service is not active"; return 1; }
  before="$(main_pids)"
  sleep "$settle"
  systemctl is-active --quiet "${units[@]}" || { say "a service stopped during the settle time"; return 1; }
  after="$(main_pids)"
  [ "$before" = "$after" ] || { say "a service restarted during the settle time (main processes $before, then $after)"; return 1; }
  case " $after" in *" 0 "*) say "a service has no main process"; return 1 ;; esac
  "$target" status -dir "$dir" >/dev/null || { say "\"wea-agent status\" failed"; return 1; }
}

# record_integrity: the program changed, so record it in the agent's
# integrity record before the agent starts, and record nothing else
# ("integrity -accept -only binary:agent"): any other file that differs from
# the record stays drift for the agent to report. With no record yet there
# is nothing to update: the agent writes the first one on its first pass.
record_integrity() {
  [ -f "$dir/integrity.json" ] || return 0
  "$target" integrity -dir "$dir" -config "${WEA_AGENT_CONFIG:-/etc/wea-agent/agent.json}" -accept -only binary:agent >/dev/null || return 1
  record_keys
}

# record_keys: a key this run placed is recorded too, and only then.
record_keys() {
  [ -f "$dir/integrity.json" ] || return 0
  [ "$rules_placed" -eq 0 ] || "$target" integrity -dir "$dir" -config "${WEA_AGENT_CONFIG:-/etc/wea-agent/agent.json}" -accept -only key:rules.pub >/dev/null || return 1
  [ "$telemetry_placed" -eq 0 ] || "$target" integrity -dir "$dir" -config "${WEA_AGENT_CONFIG:-/etc/wea-agent/agent.json}" -accept -only key:telemetry.pub >/dev/null || return 1
  [ "$auto_placed" -eq 0 ] || "$target" integrity -dir "$dir" -config "${WEA_AGENT_CONFIG:-/etc/wea-agent/agent.json}" -accept -only key:rules-auto.pub >/dev/null
}

# say_keys: the keys this run placed on the host or replaced there. A key
# that was left as it was is not named; "status" says which keys the host
# has, and what follows from one that is missing.
say_keys() {
  [ "$rules_placed" -eq 0 ] || say "$rules_how the release key, which rules updates are verified with: $dir/rules.pub"
  [ "$telemetry_placed" -eq 0 ] || say "$telemetry_how the key telemetry is sealed to: $dir/telemetry.pub"
  [ "$auto_placed" -eq 0 ] || say "$auto_how the automation key, which automated rules updates are verified with: $dir/rules-auto.pub"
}

# place_key FROM NAME: put a key of the release in the agent's directory
# under NAME, and set key_how to how it got there.
place_key() {
  key_how=placed
  [ ! -f "$dir/$2" ] || key_how=replaced
  install -m 0644 -o root -g root "$1" "$dir/$2"
}

# restart_both: the agent first, because the notifier connects to its socket.
restart_both() {
  record_integrity &&
  systemctl restart wea-agent.service && systemctl restart wea-notify.service
}

# swap_in FILE: put FILE at the program's path with one rename, so there is
# no moment without a program there.
swap_in() {
  install -m 0755 -o root -g root "$1" "$staged.swap"
  mv -f "$staged.swap" "$target"
}

# An audit rule that names an executable is tied to the file that was there
# when the rule was loaded. Load the rules again for the new file. Where the
# installer of this release is beside this script and the install recorded
# its arguments, the rules are written again first, so a rule this release
# adds is loaded on a host an older release installed.
reload_audit() {
  [ -f /etc/audit/rules.d/wea.rules ] && command -v augenrules >/dev/null 2>&1 || return 0
  if [ -f "$here/install-agent.sh" ] && [ -f /etc/wea-agent/install.args ]; then
    if bash "$here/install-agent.sh" --refresh-audit-rules; then return 0; fi
    say "warning: the audit rules were not written again; loading the rules already there"
  fi
  augenrules --load >/dev/null 2>&1 || say "warning: \"augenrules --load\" failed; the audit rules still name the replaced file until the next boot"
}

put_back() {
  say "putting the previous program back"
  swap_in "$prev"
  restart_both || true
  reload_audit
  if healthy; then
    say "the previous program ($(hash_of "$target")) is running again"
    return 0
  fi
  say "the previous program does not pass the check either: journalctl -u wea-agent -u wea-notify"
  return 1
}

[[ "$settle" =~ ^[0-9]+$ ]] && [ "$settle" -ge 1 ] && [ "$settle" -le 600 ] || die "--settle '$settle' is not a number of seconds from 1 to 600"
[ "$(uname -s)" = "Linux" ] || die "this script upgrades a Linux host"
[ "$(id -u)" -eq 0 ] || die "run as root"
command -v systemctl >/dev/null 2>&1 || die "systemctl is not installed"
[ -x "$target" ] || die "$target is not installed: install-agent.sh installs, this script only upgrades"

if [ "$rollback" -eq 1 ]; then
  [ -z "$want" ] || die "--rollback takes no --sha256"
  [ -f "$prev" ] || die "$prev does not exist: no upgrade kept a previous program"
  say "installed $(hash_of "$target"), previous $(hash_of "$prev")"
  [ "$(hash_of "$target")" != "$(hash_of "$prev")" ] || die "the kept program is the installed one. Nothing was changed."
  # The two change places, so a second --rollback undoes the first.
  cp -p "$target" "$staged"
  swap_in "$prev"
  mv -f "$staged" "$prev"
  restart_both || true
  reload_audit
  healthy || { say "the program that was put back does not pass the check; run --rollback again for the other one"; exit 4; }
  say "rolled back to $(hash_of "$target")"
  exit 0
fi

# --- release manifest verification ---------------------------------------------------

# With --manifest the signed manifest vouches for the hash: the
# release key's hash is pinned and the verifier is not the bundle's packsign.
if [ -n "$manifest" ]; then
  new="$bin/agent"
  [ -f "$new" ] || die "agent was not found in $bin (see --bin)"
  lib="$here/../verify-release.sh"
  [ -f "$lib" ] || lib="$here/verify-release.sh"
  [ -f "$lib" ] || die "verify-release.sh was not found beside or above this script"
  # shellcheck source=/dev/null
  . "$lib"
  # shellcheck disable=SC2034 # read by verify_release
  vr_name=upgrade-agent.sh
  verify_release "$bin" "$here" -- "$new"
  want="$(hash_of "$new")"
  say "release manifest verified"
  # Every key of the release is checked before one is placed: the key
  # telemetry is sealed to (SPEC section 6.11), and the automation key of a
  # release that has one, for automated rules updates.
  vr_telemetry_key "$bin" "$new"
  vr_auto_key
  # The release key that was just verified against its pin is the key
  # rules updates are verified with (SPEC section 11.6).
  if [ -d "$dir" ] && ! same_file "$release_pub" "$dir/rules.pub"; then
    place_key "$release_pub" rules.pub
    rules_placed=1 rules_how="$key_how"
  fi
  # The same for the key telemetry is sealed to: without it nothing is sent.
  if [ -n "$telemetry_pub" ] && [ -d "$dir" ] && ! same_file "$telemetry_pub" "$dir/telemetry.pub"; then
    place_key "$telemetry_pub" telemetry.pub
    telemetry_placed=1 telemetry_how="$key_how"
  fi
  # A release without an automation key leaves the host's file as it is.
  if [ -n "$rules_auto_pub" ] && [ -d "$dir" ] && ! same_file "$rules_auto_pub" "$dir/rules-auto.pub"; then
    place_key "$rules_auto_pub" rules-auto.pub
    auto_placed=1 auto_how="$key_how"
  fi
elif [ -n "$release_pub" ]; then
  die "--release-pub requires --manifest"
fi

want="$(printf '%s' "$want" | tr 'A-F' 'a-f')"
[[ "$want" =~ ^[0-9a-f]{64}$ ]] || die "--sha256 HEX is required: the 64 hex digits the build host printed for the new agent"
new="$bin/agent"
[ -f "$new" ] || die "agent was not found in $bin (see --bin)"

got="$(hash_of "$new")"
[ "$got" = "$want" ] || die "$new has SHA-256 $got, not the expected $want. Nothing was changed."
old="$(hash_of "$target")"
if [ "$old" = "$want" ]; then
  if [ "$restart" -eq 0 ]; then
    if [ "$((rules_placed + telemetry_placed + auto_placed))" -eq 0 ]; then
      say "$target already has that SHA-256. Nothing was changed."
      exit 0
    fi
    # The program is the release's already; its keys were not all here.
    record_keys || die "the keys that were placed could not be recorded in the integrity record"
    say "$target already has that SHA-256 and was left as it is."
    say_keys
    exit 0
  fi
  # A package upgrade replaced the file; the services still run the program
  # they started with until they restart.
  say "$target already has that SHA-256; restarting wea-agent.service, then wea-notify.service (--restart)"
  if restart_both && healthy; then
    reload_audit
    say "restarted"
    say_keys
    exit 0
  fi
  say "the services do not pass the check after the restart: journalctl -u wea-agent -u wea-notify"
  exit 4
fi

# The copy is what gets installed, so the copy is what is checked.
rm -f "$staged"
install -m 0755 -o root -g root "$new" "$staged"
got="$(hash_of "$staged")"
[ "$got" = "$want" ] || { rm -f "$staged"; die "the copy of $new has SHA-256 $got, not the expected $want. Nothing was changed."; }
"$staged" status -dir "$dir" >/dev/null || { rm -f "$staged"; die "the new program does not run \"status\" on this host (wrong build for this machine?). Nothing was changed."; }

say "installed $old"
say "new       $want"
# The program kept by the upgrade before this one is set aside, and comes
# back if this upgrade fails: a failed upgrade leaves the host as it was.
rm -f "$prev.old"
[ ! -f "$prev" ] || mv -f "$prev" "$prev.old"
cp -p "$target" "$prev"
mv -f "$staged" "$target"
say "restarting wea-agent.service, then wea-notify.service"
if restart_both && healthy; then
  reload_audit
  rm -f "$prev.old"
  show_status "$target"
  say "upgraded. The previous program is kept as $prev (upgrade-agent.sh --rollback puts it back)."
  say_keys
  exit 0
fi

say "the new program failed the check"
journalctl -u wea-agent.service -u wea-notify.service -n 20 --no-pager -o cat 2>/dev/null || true
rc=3
put_back || rc=4
if [ -f "$prev.old" ]; then
  mv -f "$prev.old" "$prev"
elif [ "$rc" -eq 3 ]; then
  rm -f "$prev" # it is the program that is installed again
fi
exit "$rc"
