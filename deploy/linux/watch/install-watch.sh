#!/usr/bin/env bash
# Install the fleet watcher (SPEC.md section 13.1) on its own Linux host.
#
#   install-watch.sh --listen ADDRESS:PORT [--name NAME[,NAME..]] [--bin DIR]
#
#   --listen ADDRESS:PORT  the one private address the notifiers reach the
#                          watcher on, such as 10.0.0.6:8444. Not 0.0.0.0 and
#                          not [::]. Required at the first install; a later
#                          run without it keeps the address in force.
#   --name NAME[,NAME..]   DNS names and IP addresses for the server
#                          certificate, used once, when the certificate
#                          authority is made (default: the address of
#                          --listen). Notifiers must reach the watcher by
#                          one of them.
#   --bin DIR              directory holding the built "watch" (default: the
#                          directory of this script)
#
# What it does: installs /usr/local/bin/wea-watch, creates the account
# wea-watch, /var/lib/wea-watch (0700 wea-watch) and /etc/wea-watch
# (0750 root:wea-watch), installs wea-watch.service and starts it. On the
# first install it makes the certificate authority ("wea-watch init") as the
# wea-watch account. A certificate authority that exists is never made again:
# every enrolled host pins it.
#
# The bot token and the chat id go in /etc/wea-watch/watch.env, which this
# script creates empty, mode 0640 root:wea-watch, and never overwrites. This
# script writes no secret other than the certificate authority's own key,
# which "wea-watch init" creates in /var/lib/wea-watch and which never leaves
# this host except in a backup (backup-watch.sh).
set -euo pipefail

die() { echo "install-watch.sh: $*" >&2; exit 1; }
say() { echo "install-watch.sh: $*"; }
usage() { sed -n '2,29p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-2}"; }

here="$(cd "$(dirname "$0")" && pwd)"
listen="" names="" bin="$here"
while [ $# -gt 0 ]; do
  case "$1" in
    --listen) listen="${2:-}"; shift 2 ;;
    --name) names="${2:-}"; shift 2 ;;
    --bin) bin="${2:-}"; shift 2 ;;
    -h|--help) usage 0 ;;
    *) die "unknown argument $1" ;;
  esac
done

# WEA_INSTALL_ROOT is for the test beside this script: a directory that
# stands for the host's file system.
root="${WEA_INSTALL_ROOT:-}"
target="$root/usr/local/bin/wea-watch"
etc="$root/etc/wea-watch"
dir="$root/var/lib/wea-watch"
units="$root/etc/systemd/system"
doc="$root/usr/local/share/doc/wea-watch"

if [ -n "$listen" ]; then
  [[ "$listen" =~ ^([A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\]):([0-9]{1,5})$ ]] || die "--listen '$listen' is not ADDRESS:PORT (an IPv6 address goes in brackets)"
  listen_host="${BASH_REMATCH[1]}" listen_port="${BASH_REMATCH[2]}"
  [ "$listen_port" -ge 1 ] && [ "$listen_port" -le 65535 ] || die "--listen '$listen': the port is not a port"
  # The unit has no capability, so it cannot bind a port below 1024.
  [ "$listen_port" -ge 1024 ] || die "--listen '$listen': the watcher has no capability to bind a port below 1024"
  case "$listen_host" in
    0.0.0.0|"[::]"|"[::0]"|"[0:0:0:0:0:0:0:0]") die "--listen '$listen' is every address of this host: name the one private address" ;;
  esac
elif [ ! -f "$etc/listen.env" ]; then
  die "--listen ADDRESS:PORT is required at the first install"
fi
[ -z "$names" ] || [[ "$names" =~ ^[A-Za-z0-9.:_-]+(,[A-Za-z0-9.:_-]+)*$ ]] || die "--name '$names' is not a comma-separated list of names and addresses"

[ "$(uname -s)" = "Linux" ] || die "this script installs on Linux"
[ "$(id -u)" -eq 0 ] || die "run as root"
for tool in systemctl install useradd getent runuser; do
  command -v "$tool" >/dev/null 2>&1 || die "$tool is not installed"
done
[ -x "$bin/watch" ] || die "watch was not found in $bin (see --bin)"
[ -f "$here/wea-watch.service" ] || die "wea-watch.service is not beside this script"

say "installing the program, the account and the unit"
install -d -m 0755 "$(dirname "$target")"
# Beside the target first, then one rename: a running watcher keeps the file
# it started from, and there is no moment without a program at the path.
install -m 0755 -o root -g root "$bin/watch" "$target.install"
mv -f "$target.install" "$target"
getent passwd wea-watch >/dev/null || useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin wea-watch
install -d -m 0700 -o wea-watch -g wea-watch "$dir"
install -d -m 0750 -o root -g wea-watch "$etc"

if [ -n "$listen" ]; then
  printf '# Written by install-watch.sh. No secret here.\nWEA_WATCH_LISTEN=%s\n' "$listen" >"$etc/listen.env"
fi
chmod 0644 "$etc/listen.env"; chown root:root "$etc/listen.env"

if [ ! -f "$etc/watch.env" ]; then
  # Created with its final mode: the file is never readable by others, even
  # before the operator puts the token in it.
  (umask 027; cat >"$etc/watch.env" <<'ENV'
# Environment of wea-watch.service. Mode 0640 root:wea-watch.
# The watcher's own bot, not a host's. With no bot token, a silent host is
# logged to the journal and nothing is sent.
WEA_WATCH_BOT_TOKEN=
WEA_WATCH_CHAT_ID=
ENV
  )
fi
chmod 0640 "$etc/watch.env"; chown root:wea-watch "$etc/watch.env"

if [ ! -f "$dir/ca.crt" ]; then
  if [ -z "$names" ]; then
    names="$(sed -n 's/^WEA_WATCH_LISTEN=//p' "$etc/listen.env")"
    names="${names%:*}"; names="${names#\[}"; names="${names%\]}"
  fi
  say "making the certificate authority for $names"
  runuser -u wea-watch -- "$target" init -dir "$dir" -name "$names" || die "the certificate authority was not made; nothing was started"
elif [ -n "$names" ]; then
  say "the certificate authority exists and is kept; --name was not used"
fi

install -d -m 0755 "$doc" "$units"
[ ! -f "$here/README.md" ] || install -m 0644 "$here/README.md" "$doc/README.md"
install -m 0644 "$here/wea-watch.service" "$units/wea-watch.service"

systemctl daemon-reload
systemctl enable wea-watch.service
systemctl restart wea-watch.service
systemctl --no-pager --lines=0 status wea-watch.service || die "the unit did not start; the journal says why (journalctl -u wea-watch)"
runuser -u wea-watch -- "$target" hosts -dir "$dir"
say "installed. Next:"
say "  1. Put the watcher's bot token and chat id in $etc/watch.env, then: systemctl restart wea-watch.service"
say "  2. Give $dir/ca.crt (never ca.key) to each host, with a token from:"
say "       runuser -u wea-watch -- $target token -dir $dir -host HOSTNAME"
say "     and pass it to that host's install-agent.sh --watch-url / install-agent.ps1 -WatchUrl"
say "  3. Keep a copy of the state off this host: backup-watch.sh --out FILE"
