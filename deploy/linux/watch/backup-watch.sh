#!/usr/bin/env bash
# Copy the fleet watcher's state to one file, or put such a file back.
#
#   backup-watch.sh --out FILE
#   backup-watch.sh --restore FILE
#
#   --out FILE      write /var/lib/wea-watch as a tar file, mode 0600. FILE
#                   must not exist. The service keeps running: every file
#                   there is replaced by rename, never written in place.
#   --restore FILE  stop the service, move the state that is there aside as
#                   /var/lib/wea-watch.before-restore, unpack FILE, and start
#                   the service again if it was enabled.
#
# The file holds the certificate authority's key (ca.key): whoever has it can
# make a certificate the watcher accepts for any host name. Move it off this
# host, to where the operator keeps keys, and remove it here. It holds no
# pack signing key and no bot token (/etc/wea-watch/watch.env is not in it).
#
# Without a backup, a lost watcher host means a new certificate authority:
# every host needs the new ca.crt and a new enrollment token.
set -euo pipefail

die() { echo "backup-watch.sh: $*" >&2; exit 1; }
say() { echo "backup-watch.sh: $*"; }
usage() { sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-2}"; }

out="" restore=""
while [ $# -gt 0 ]; do
  case "$1" in
    --out) out="${2:-}"; shift 2 ;;
    --restore) restore="${2:-}"; shift 2 ;;
    -h|--help) usage 0 ;;
    *) die "unknown argument $1" ;;
  esac
done
[ -n "$out" ] || [ -n "$restore" ] || usage
[ -z "$out" ] || [ -z "$restore" ] || die "--out and --restore do not go together"
[ "$(id -u)" -eq 0 ] || die "run as root"
command -v tar >/dev/null 2>&1 || die "tar is not installed"

# WEA_INSTALL_ROOT is for the test beside this script.
root="${WEA_INSTALL_ROOT:-}"
dir="$root/var/lib/wea-watch"
parent="$(dirname "$dir")"

hash_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

if [ -n "$out" ]; then
  [ -f "$dir/ca.crt" ] && [ -f "$dir/ca.key" ] || die "$dir holds no certificate authority: nothing to back up"
  [ ! -e "$out" ] || die "$out exists; it was not overwritten"
  umask 077
  if ! tar -C "$parent" -cf "$out" wea-watch; then
    rm -f "$out"
    die "tar failed; no backup was written"
  fi
  say "wrote $out (SHA-256 $(hash_of "$out"))"
  say "it holds the certificate authority's key: move it off this host and remove it here"
  exit 0
fi

[ -f "$restore" ] || die "$restore not found"
# Only plain members below wea-watch/ are unpacked.
members="$(tar -tf "$restore")" || die "$restore is not a tar file"
while IFS= read -r member; do
  case "$member" in
    wea-watch|wea-watch/*) ;;
    *) die "$restore holds '$member', which is not below wea-watch/: not a backup made by this script" ;;
  esac
  case "/$member/" in
    */../*) die "$restore holds '$member': not a backup made by this script" ;;
  esac
done <<<"$members"
case "$members" in
  *wea-watch/ca.key*) ;;
  *) die "$restore holds no ca.key: not a backup made by this script" ;;
esac
aside="$dir.before-restore"
[ ! -e "$aside" ] || die "$aside exists from an earlier restore: look at it, then remove it"
getent passwd wea-watch >/dev/null || die "the account wea-watch does not exist: run install-watch.sh first, then restore"

enabled=0
! systemctl is-enabled --quiet wea-watch.service 2>/dev/null || enabled=1
systemctl stop wea-watch.service 2>/dev/null || true
[ ! -e "$dir" ] || mv "$dir" "$aside"
umask 077
if ! tar -C "$parent" -xpf "$restore"; then
  rm -rf "$dir"
  [ ! -e "$aside" ] || mv "$aside" "$dir"
  [ "$enabled" -eq 0 ] || systemctl start wea-watch.service || true
  die "tar failed; the state that was there is back in place"
fi
chown -R wea-watch:wea-watch "$dir"
chmod 0700 "$dir"
[ "$enabled" -eq 0 ] || systemctl start wea-watch.service || die "the state was restored but the service did not start: journalctl -u wea-watch"
say "restored $dir from $restore"
[ ! -e "$aside" ] || say "the state that was there is in $aside; remove it when the roster looks right (wea-watch hosts)"
