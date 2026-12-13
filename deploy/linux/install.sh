#!/usr/bin/env bash
# Install the front door on a Linux host and attach it to the web ports.
#
#   install.sh --host NAME --pack FILE --pub FILE [options] PUBLIC:FRONTDOOR[,PUBLIC:FRONTDOOR..]
#
#   PUBLIC:FRONTDOOR   each public web port and a free loopback port for its
#                      front door, for example 80:8080,443:8443
#   --host NAME        host name the pack's site part is for
#   --pack FILE        signed pack for this host (copied to /etc/wea-frontdoor)
#   --pub FILE         operator public key from "packsign keygen"
#   --bin DIR          directory holding the built "frontdoor" and "attach"
#                      (default: the directory of this script)
#   --manifest FILE    SHA256SUMS of the signed release. Required unless
#                      --unverified: SHA256SUMS.sig beside it must verify with
#                      the release key, and each program must be listed in it
#                      (verify-release.sh says how).
#   --release-pub FILE  the release public key, release.pub. Its SHA-256 must
#                      be the pinned one (docs/release.md).
#   --release-pub-sha256 HEX  pin another release key (after a rotation)
#   --packsign FILE    a packsign from another source than --bin, to verify
#                      the signature where OpenSSL 3 is not installed
#   --unverified       install programs that no signed manifest vouches for
#                      (a build of your own). Said in the output.
#   --tls PORT:CERT:KEY  the web server speaks TLS on PORT with this
#                      certificate and key, read where the web server keeps
#                      them (repeat per TLS port)
#   --key-group GROUP  group that may read the certificate key (for example
#                      ssl-cert); the front door joins it
#   --fail-closed      keep the ports closed while the front door is down
#   --fail-open        let traffic reach the web server, rate-limited, while
#                      the front door is down
#                      Default (SPEC.md section 6.4): the signed pack decides.
#                      A pack that arms hold_service for any rule fails
#                      closed; any other pack fails open. Either flag is the
#                      operator's choice against the pack and is recorded in
#                      /etc/wea-frontdoor/fail-mode.json.
#                      A fail-closed host is closed at boot as well:
#                      wea-attach-guard.service loads a drop table for the
#                      public ports before the network comes up, and the
#                      redirect is ordered before the units of the pack's
#                      unit_map (wea-attach.service.d/10-fail-closed.conf).
#   --health-port N    first loopback port of the front doors' health
#                      listeners, one per public port (default 47100); the
#                      supervisor's probe is a request they answer
#   --bypass-rate N    new connections per second one source may open while
#                      the host is bypassed (default 50)
#   --bypass-burst N   new connections one source may open at once while
#                      bypassed (default: twice the rate)
#   --no-ipv6          IPv4 only, for a host that has no IPv6 at all. Refused
#                      when the host has an IPv6 address and the web server
#                      holds a public port on IPv6: that port would be
#                      reached unfiltered.
#
# IPv6 is not a choice. For every public port the web server holds on an IPv6
# address ("ss -ltn6": [::], * or [::1]) a second front door is set up on
# [::1] (wea-frontdoor@PORT-v6.service) and the redirect covers IPv6 as well
# (attach -ipv6). A port held only on one IPv6 address that is not ::1 stops
# the install: the front door reaches the web server on loopback. Run
# install.sh again after the web server's listen addresses change.
#
# No web server file is edited. The pack and the public key come from the
# operator; this script creates no key. uninstall.sh with the same map puts
# the web server back on its own port.
set -euo pipefail

die() { echo "install.sh: $*" >&2; exit 1; }
usage() { awk 'NR > 1 { if (!/^#/) exit; sub(/^# ?/, ""); print }' "$0"; exit "${1:-2}"; }

here="$(cd "$(dirname "$0")" && pwd)"
# For the tests in this directory only: every path this script writes is
# taken under this directory. Empty on a host.
root="${WEA_INSTALL_ROOT:-}"
host="" pack="" pub="" bin="$here" key_group="" fail_override="" map=""
health_port=47100 bypass_rate="" bypass_burst="" no_ipv6=0
# shellcheck disable=SC2034 # release_pub_sha256 and packsign: read by verify_release
manifest="" release_pub="" release_pub_sha256="" packsign="" unverified=0
tls=()
# shellcheck disable=SC2034 # release_pub_sha256 and packsign are read by verify_release
while [ $# -gt 0 ]; do
  case "$1" in
    --host) host="${2:-}"; shift 2 ;;
    --pack) pack="${2:-}"; shift 2 ;;
    --pub) pub="${2:-}"; shift 2 ;;
    --bin) bin="${2:-}"; shift 2 ;;
    --manifest) manifest="${2:-}"; shift 2 ;;
    --release-pub) release_pub="${2:-}"; shift 2 ;;
    --release-pub-sha256) release_pub_sha256="${2:-}"; shift 2 ;;
    --packsign) packsign="${2:-}"; shift 2 ;;
    --unverified) unverified=1; shift ;;
    --tls) tls+=("${2:-}"); shift 2 ;;
    --key-group) key_group="${2:-}"; shift 2 ;;
    --fail-closed) [ "$fail_override" != open ] || die "--fail-closed and --fail-open do not go together"; fail_override=closed; shift ;;
    --fail-open) [ "$fail_override" != closed ] || die "--fail-closed and --fail-open do not go together"; fail_override=open; shift ;;
    --health-port) health_port="${2:-}"; shift 2 ;;
    --bypass-rate) bypass_rate="${2:-}"; shift 2 ;;
    --bypass-burst) bypass_burst="${2:-}"; shift 2 ;;
    --no-ipv6) no_ipv6=1; shift ;;
    -h|--help) usage 0 ;;
    -*) die "unknown option $1" ;;
    *) [ -z "$map" ] || die "the map is one argument: PUBLIC:FRONTDOOR[,PUBLIC:FRONTDOOR..]"; map="$1"; shift ;;
  esac
done

[ -n "$map" ] || usage
[[ "$map" =~ ^[0-9]+:[0-9]+(,[0-9]+:[0-9]+)*$ ]] || die "map '$map' is not PUBLIC:FRONTDOOR[,PUBLIC:FRONTDOOR..]"
[[ "$host" =~ ^[A-Za-z0-9._-]+$ ]] || die "--host NAME is required (letters, digits, dot, dash, underscore)"
[ -z "$key_group" ] || [[ "$key_group" =~ ^[A-Za-z0-9._-]+$ ]] || die "--key-group '$key_group' is not a group name"
[[ "$health_port" =~ ^[0-9]{4,5}$ ]] && [ "$health_port" -ge 1024 ] && [ "$health_port" -le 65000 ] || die "--health-port '$health_port' is not a port from 1024 to 65000"
[ -z "$bypass_rate" ] || [[ "$bypass_rate" =~ ^[1-9][0-9]{0,4}$ ]] || die "--bypass-rate '$bypass_rate' is not a number from 1; the limit cannot be turned off"
[ -z "$bypass_burst" ] || [[ "$bypass_burst" =~ ^[1-9][0-9]{0,4}$ ]] || die "--bypass-burst '$bypass_burst' is not a number from 1"
[ "$(uname -s)" = "Linux" ] || die "this script installs on Linux"
[ "$(id -u)" -eq 0 ] || die "run as root"
for tool in systemctl nft ip ss awk install useradd getent; do
  command -v "$tool" >/dev/null 2>&1 || die "$tool is not installed"
done
[ -x "$bin/frontdoor" ] && [ -x "$bin/attach" ] || die "frontdoor and attach were not found in $bin (see --bin)"
for unit in wea-frontdoor.target wea-frontdoor@.service wea-attach.service; do
  [ -f "$here/$unit" ] || die "$unit is not beside this script"
done

# Preflight: OS, kernel capabilities, ports, host state. Skipped under
# WEA_INSTALL_ROOT (the test fixture has no real host to check).
if [ -z "$root" ] && [ -f "$here/preflight.sh" ]; then
  preflight_args=(--map "$map" --health-port "$health_port")
  bash "$here/preflight.sh" "${preflight_args[@]}" || die "preflight failed; nothing was changed"
fi

# --- release manifest verification ---------------------------------------------------

# Verification is the default (S-49): a signed manifest, checked with a key
# whose hash is pinned and a verifier that is not in the bundle.
if [ -n "$manifest" ]; then
  [ "$unverified" -eq 0 ] || die "--manifest and --unverified do not go together"
  [ -f "$here/verify-release.sh" ] || die "verify-release.sh is not beside this script"
  # shellcheck source=/dev/null
  . "$here/verify-release.sh"
  # shellcheck disable=SC2034 # read by verify_release
  vr_name=install.sh
  verify_release "$bin" "$here" -- "$bin/frontdoor" "$bin/attach"
elif [ "$unverified" -eq 1 ]; then
  [ -z "$release_pub" ] || die "--release-pub requires --manifest"
  echo "install.sh: WARNING: --unverified: the programs in $bin are installed without a signed release manifest"
else
  die "pass --manifest SHA256SUMS --release-pub release.pub to verify the release, or --unverified to install programs no signed manifest vouches for. Nothing was changed."
fi

etc="$root/etc/wea-frontdoor"
systemd="$root/etc/systemd/system"
[ -n "$pack" ] || [ -f "$etc/host.pack" ] || die "--pack FILE is required"
[ -n "$pub" ] || [ -f "$etc/signing.pub" ] || die "--pub FILE is required"
[ -z "$pack" ] || [ -f "$pack" ] || die "pack $pack not found"
[ -z "$pub" ] || [ -f "$pub" ] || die "public key $pub not found"
[ -z "$key_group" ] || getent group "$key_group" >/dev/null || die "group $key_group does not exist"

# The fail mode comes from the signed pack (SPEC.md section 6.4): the attach
# program verifies the pack and answers "closed" when its site part arms
# hold_service for any rule, "open" otherwise. --fail-closed or --fail-open
# is the operator's choice against that. A pack that does not verify stops
# the install here, before anything on the host changes.
mode_args=(-pack "${pack:-$etc/host.pack}" -pub "${pub:-$etc/signing.pub}" -host "$host")
[ -z "$fail_override" ] || mode_args+=(-override "$fail_override")
fail_mode="$("$bin/attach" fail-mode "${mode_args[@]}")" || die "the fail mode could not be read from the pack"
case "$fail_mode" in
  closed) attach_args="-fail-closed" ;;
  open) attach_args="" ;;
  *) die "attach fail-mode answered '$fail_mode'" ;;
esac
[ -z "$bypass_rate" ] || attach_args="${attach_args:+$attach_args }-bypass-rate $bypass_rate"
[ -z "$bypass_burst" ] || attach_args="${attach_args:+$attach_args }-bypass-burst $bypass_burst"
# The attach program checks the map (ports, duplicates) and the limit before
# anything on the host changes.
# shellcheck disable=SC2086
"$bin/attach" print -map "$map" $attach_args >/dev/null || die "the map was refused"

# IPv6. A port the web server holds on an IPv6 address is reached over IPv6,
# so it gets a front door on [::1] and the redirect gets the IPv6 rule. The
# listeners are read from "ss -ltn6"; its fourth column is ADDRESS:PORT. An
# address of *, [::] or [::1] answers on ::1, where the front door connects.
# Any other address (an IPv4-mapped one aside, which is an IPv4 listener)
# does not, and that port cannot be left as it is: the install stops.
IFS=, read -r -a pairs <<<"$map"
listeners6="$(ss -ltn6)" || {
  # Only a host with no IPv6 address may go on without the answer.
  [ "$no_ipv6" -eq 1 ] && [ -z "$(ip -6 -o addr show 2>/dev/null)" ] || die "ss -ltn6 failed, so the web server's IPv6 listeners are not known; nothing was changed"
  listeners6=""
}
v6_ports=() v6_only_ports=()
for pair in "${pairs[@]}"; do
  public="${pair%%:*}"
  held="$(awk -v port="$public" '
    $1 == "LISTEN" {
      n = split($4, part, ":"); if (part[n] != port) next
      addr = substr($4, 1, length($4) - length(part[n]) - 1)
      if (addr == "*" || addr == "[::]" || addr == "[::1]") loopback = 1
      else if (tolower(addr) !~ /^\[::ffff:[0-9.]+\]$/) other = other " " addr
    }
    END { if (loopback) print "loopback"; else if (other != "") print "other" other }' <<<"$listeners6")"
  case "$held" in
    loopback) v6_ports+=("$public") ;;
    other*) v6_only_ports+=("$public (${held#other })") ;;
  esac
done
ipv6=0
if [ "${#v6_ports[@]}" -gt 0 ] || [ "${#v6_only_ports[@]}" -gt 0 ]; then
  held_list="${v6_ports[*]+${v6_ports[*]} }${v6_only_ports[*]+${v6_only_ports[*]}}"
  host_addrs6="$(ip -6 -o addr show)" || host_addrs6=""
  if [ "$no_ipv6" -eq 1 ]; then
    [ -z "$host_addrs6" ] || die "--no-ipv6 is for a host with no IPv6, and this host has IPv6 addresses while the web server holds port ${held_list% } on IPv6: it would be reached unfiltered. Run without --no-ipv6; nothing was changed"
    echo "install.sh: --no-ipv6: the host has no IPv6 address, IPv4 only"
  else
    [ "${#v6_only_ports[@]}" -eq 0 ] || die "the web server holds port ${v6_only_ports[*]} on IPv6 but not on ::1, where the front door reaches it. Make it listen on [::] or on [::1] as well, then run install.sh again; nothing was changed"
    grep -Eq '(^|[[:space:]])::1/128([[:space:]]|$)' <<<"$host_addrs6" || die "the web server holds port ${held_list% } on IPv6, but this host has no ::1 for the IPv6 front door. Bring IPv6 up on lo, or pass --no-ipv6 when the host has no IPv6 at all; nothing was changed"
    ipv6=1
    attach_args="${attach_args:+$attach_args }-ipv6"
    # shellcheck disable=SC2086
    "$bin/attach" print -map "$map" $attach_args >/dev/null || die "the map was refused with -ipv6"
  fi
elif [ "$no_ipv6" -eq 0 ]; then
  echo "install.sh: the web server holds no public port on IPv6, so IPv4 only. Run install.sh again if it starts to listen on IPv6"
fi
# Each front door has a health port: --health-port and the ports after it.
doors=$(( ${#pairs[@]} + ipv6 * ${#v6_ports[@]} ))
for (( health = health_port; health < health_port + doors; health++ )); do
  case ",${map//:/,}," in *",$health,"*) die "health port $health is a port of the map; pass --health-port" ;; esac
done

# TLS ports: PORT:CERT:KEY. The paths become arguments of the unit, so they
# may not hold spaces or quotes.
# One variable per port (tls_args_443), so the script needs no associative
# array and runs on any bash.
for entry in ${tls[@]+"${tls[@]}"}; do
  IFS=: read -r tport tcert tkey extra <<<"$entry"
  [ -n "$tport" ] && [ -n "$tcert" ] && [ -n "$tkey" ] && [ -z "${extra:-}" ] || die "--tls '$entry' is not PORT:CERT:KEY"
  [[ "$tcert$tkey" =~ ^[A-Za-z0-9/._+-]+$ ]] || die "--tls '$entry': a path holds a character the unit cannot carry"
  [ -f "$tcert" ] && [ -f "$tkey" ] || die "--tls '$entry': certificate or key not found"
  case ",$map" in *",$tport:"*) ;; *) die "--tls port $tport is not a public port of the map" ;; esac
  # The web server keeps its port and protocol, so the front door speaks
  # TLS to it and checks it presents this same certificate.
  printf -v "tls_args_$tport" '%s' "-cert $tcert -certkey $tkey -backend-tls"
done

say() { echo "install.sh: $*"; }
hash_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

# Stage the binaries and verify their hashes after the copy. A file that
# changed between the build host and here is caught before anything is
# installed.
staging="$root/usr/local/bin"
install -d -m 0755 "$staging" "$systemd"
install -m 0755 "$bin/frontdoor" "$staging/wea-frontdoor.staged"
install -m 0755 "$bin/attach" "$staging/wea-attach.staged"
staged_fd_hash="$(hash_of "$staging/wea-frontdoor.staged")"
staged_at_hash="$(hash_of "$staging/wea-attach.staged")"
origin_fd_hash="$(hash_of "$bin/frontdoor")"
origin_at_hash="$(hash_of "$bin/attach")"
[ "$staged_fd_hash" = "$origin_fd_hash" ] || { rm -f "$staging/wea-frontdoor.staged" "$staging/wea-attach.staged"; die "the copy of frontdoor has SHA-256 $staged_fd_hash, not $origin_fd_hash. Nothing was changed."; }
[ "$staged_at_hash" = "$origin_at_hash" ] || { rm -f "$staging/wea-frontdoor.staged" "$staging/wea-attach.staged"; die "the copy of attach has SHA-256 $staged_at_hash, not $origin_at_hash. Nothing was changed."; }

# Snapshot the previous programs so a failed install can be put back.
backup="$etc/install-backup"
rm -rf "$backup"
for prev_bin in "$root/usr/local/bin/wea-frontdoor" "$root/usr/local/bin/wea-attach"; do
  if [ -f "$prev_bin" ]; then
    mkdir -p "$backup/bin"
    cp -p "$prev_bin" "$backup/bin/$(basename "$prev_bin")"
  fi
done
for prev_file in "$etc/host.pack" "$etc/signing.pub" "$etc/attach.env" "$etc/fail-mode.json"; do
  if [ -f "$prev_file" ]; then
    mkdir -p "$backup/etc"
    cp -p "$prev_file" "$backup/etc/$(basename "$prev_file")"
  fi
done

say "installing programs and units"
mv -f "$staging/wea-frontdoor.staged" "$root/usr/local/bin/wea-frontdoor"
mv -f "$staging/wea-attach.staged" "$root/usr/local/bin/wea-attach"
getent passwd wea-frontdoor >/dev/null || useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin wea-frontdoor
install -d -m 0750 -o root -g wea-frontdoor "$etc"
[ -z "$pack" ] || install -m 0640 -o root -g wea-frontdoor "$pack" "$etc/host.pack"
[ -z "$pub" ] || install -m 0640 -o root -g wea-frontdoor "$pub" "$etc/signing.pub"
install -d -m 0755 "$root/usr/local/share/doc/wea-frontdoor"
[ ! -f "$here/../README.md" ] || install -m 0644 "$here/../README.md" "$root/usr/local/share/doc/wea-frontdoor/README.md"
for unit in wea-frontdoor.target wea-frontdoor@.service wea-attach.service; do
  install -m 0644 "$here/$unit" "$systemd/$unit"
done
dropin="$systemd/wea-frontdoor@.service.d"
rm -f "$dropin/key-group.conf"
if [ -n "$key_group" ]; then
  install -d -m 0755 "$dropin"
  printf '[Service]\nSupplementaryGroups=%s\n' "$key_group" >"$dropin/key-group.conf"
fi

# The decision is recorded beside the pack, with the rules that armed
# hold_service and whether a flag overrode it.
"$bin/attach" fail-mode "${mode_args[@]}" -out "$etc/fail-mode.json" >/dev/null || die "the fail mode could not be recorded"
chmod 0640 "$etc/fail-mode.json"
echo "install.sh: fail $fail_mode${fail_override:+ (by flag; see $etc/fail-mode.json)}"

# Fail closed and the boot. The redirect table does not survive a reboot and
# the web server starts on its own, so without these two the public port
# would reach the web server until "attach attach" has run, and for good when
# it fails.
#   boot-guard.nft and wea-attach-guard.service: one table that drops what
#     arrives for the public ports from outside, loaded before the network
#     comes up. "attach attach" removes it in the transaction that loads the
#     redirect; while attach fails it stays and the port is closed.
#   wea-attach.service.d/10-fail-closed.conf: the redirect is ordered before
#     the site's units, which the signed pack names in unit_map.
# The guard is enabled and not started here: on a host that is running, the
# attach below is what closes or filters the port. A fail-open install
# removes all three; its attach removes a guard table that is loaded.
guard_unit="$systemd/wea-attach-guard.service"
guard_rules="$etc/boot-guard.nft"
order_dropin="$systemd/wea-attach.service.d"
site_units=""
rm -f "$order_dropin/10-fail-closed.conf"
if [ "$fail_mode" = closed ]; then
  nft_path="$(command -v nft)"
  [[ "$nft_path" == /* ]] || die "nft was not found as a program file"
  # shellcheck disable=SC2086
  "$bin/attach" guard -map "$map" $attach_args >"$guard_rules.new" || die "the boot guard was refused"
  chmod 0640 "$guard_rules.new"
  mv "$guard_rules.new" "$guard_rules"
  cat >"$guard_unit" <<UNIT
# Written by install.sh for a fail-closed host. It loads the table
# "wea_attach_guard" before the network comes up: what arrives for the public
# web ports from outside is dropped until wea-attach.service has loaded the
# redirect, which removes this table in the same transaction. Loopback
# passes. Starting it by hand on a running host closes the ports until
# wea-attach.service is restarted.
[Unit]
Description=web_agent fail-closed boot guard (public web ports closed until the redirect is loaded)
Documentation=file:/usr/local/share/doc/wea-frontdoor/README.md
DefaultDependencies=no
# A host firewall that starts with "flush ruleset" must not remove the guard.
After=local-fs.target systemd-modules-load.service nftables.service
Wants=network-pre.target
Before=network-pre.target wea-attach.service shutdown.target
Conflicts=shutdown.target
ConditionPathExists=/etc/wea-frontdoor/boot-guard.nft

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$nft_path -f /etc/wea-frontdoor/boot-guard.nft
User=root
CapabilityBoundingSet=CAP_NET_ADMIN
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_NETLINK AF_UNIX
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
LimitCORE=0
SystemCallArchitectures=native
SystemCallFilter=@system-service
PrivateTmp=yes
PrivateDevices=yes
RestrictSUIDSGID=yes
IPAddressDeny=any

[Install]
WantedBy=sysinit.target
UNIT
  chmod 0644 "$guard_unit"
  site_units="$("$bin/attach" site-units -pack "${pack:-$etc/host.pack}" -pub "${pub:-$etc/signing.pub}" -host "$host")" || die "the site's units could not be read from the pack"
  site_units="$(tr '\n' ' ' <<<"$site_units")"; site_units="${site_units% }"
  install -d -m 0755 "$order_dropin"
  {
    echo "# Written by install.sh for a fail-closed host: the redirect is loaded"
    echo "# before the site's units start (unit_map of the signed pack). The boot"
    echo "# guard keeps the ports closed until then."
    echo "[Unit]"
    echo "After=wea-attach-guard.service"
    [ -z "$site_units" ] || echo "Before=$site_units"
  } >"$order_dropin/10-fail-closed.conf"
  chmod 0644 "$order_dropin/10-fail-closed.conf"
  if [ -n "$site_units" ]; then
    echo "install.sh: fail closed at boot: guard table before the network, redirect before $site_units"
  else
    echo "install.sh: fail closed at boot: guard table before the network. The pack's unit_map names no service unit, so the redirect is not ordered before the web server; the guard alone keeps the port closed until the redirect is loaded"
  fi
else
  # Disabled while the unit file is still there.
  [ ! -f "$guard_unit" ] || systemctl disable wea-attach-guard.service 2>/dev/null || true
  rm -f "$guard_unit" "$guard_rules"
  rmdir "$order_dropin" 2>/dev/null || true
fi

# One front door per public port on 127.0.0.1, and one more on [::1] for each
# port the web server holds on IPv6. Each answers the supervisor's health
# request on a unix socket in its runtime directory, which only the
# supervisor reaches (review S-16). --health-port is kept for the arguments
# of earlier installs and is not used.
probes="" instances=() stale=()
door_env() { # INSTANCE PUBLIC LISTEN BACKEND HEALTH-PORT
  local instance="$1" public="$2" tls_var="tls_args_$2"
  {
    echo "# Written by install.sh. Front door for public web port $public, on ${3%:*}."
    echo "LISTEN=$3"
    echo "BACKEND=$4"
    echo "PACK_HOST=$host"
    echo "EXTRA_ARGS=-health /run/wea-frontdoor/$instance/health.sock${!tls_var:+ ${!tls_var}}"
  } >"$etc/$instance.env"
  chmod 0640 "$etc/$instance.env"; chgrp wea-frontdoor "$etc/$instance.env"
  probes="${probes:+$probes,}/run/wea-frontdoor/$instance/health.sock"
  instances+=("wea-frontdoor@$instance.service")
}
index=0
for pair in "${pairs[@]}"; do
  public="${pair%%:*}" door="${pair##*:}"
  door_env "$public" "$public" "127.0.0.1:$door" "127.0.0.1:$public" $((health_port + index))
  index=$((index + 1))
done
for pair in "${pairs[@]}"; do
  public="${pair%%:*}" door="${pair##*:}"
  v6_dropin="$systemd/wea-frontdoor@$public-v6.service.d"
  case "$ipv6 ${v6_ports[*]+${v6_ports[*]}} " in
    1*" $public "*)
      door_env "$public-v6" "$public" "[::1]:$door" "[::1]:$public" $((health_port + index))
      index=$((index + 1))
      # The agent reloads wea-frontdoor@PORT.service for a new pack; the
      # IPv6 front door of that port reads the pack again with it.
      install -d -m 0755 "$v6_dropin"
      printf '[Unit]\nReloadPropagatedFrom=wea-frontdoor@%s.service\n' "$public" >"$v6_dropin/reload.conf"
      ;;
    *)
      # An IPv6 front door of an earlier install that this one does not set
      # up is stopped and its files are removed.
      [ ! -f "$etc/$public-v6.env" ] || stale+=("wea-frontdoor@$public-v6.service")
      rm -rf "$etc/$public-v6.env" "$v6_dropin"
      ;;
  esac
done
[ "$ipv6" -eq 0 ] || echo "install.sh: IPv6 front door on [::1] for port ${v6_ports[*]}"
{
  echo "# Written by install.sh. The redirect and the supervisor's probes (the"
  echo "# front doors' health listeners). Fail mode: $fail_mode, see fail-mode.json."
  echo "MAP=$map"
  echo "PROBE=$probes"
  echo "ATTACH_ARGS=$attach_args"
} >"$etc/attach.env"
chmod 0640 "$etc/attach.env"

# Persist the install arguments so a re-run without arguments reproduces
# the last install. The file holds the full command line.
{
  printf '%s\0' --host "$host" --bin "$bin" --health-port "$health_port"
  [ -z "$pack" ] || printf '%s\0' --pack "$pack"
  [ -z "$pub" ] || printf '%s\0' --pub "$pub"
  [ -z "$key_group" ] || printf '%s\0' --key-group "$key_group"
  [ -z "$fail_override" ] || printf '%s\0' "--fail-$fail_override"
  [ -z "$bypass_rate" ] || printf '%s\0' --bypass-rate "$bypass_rate"
  [ -z "$bypass_burst" ] || printf '%s\0' --bypass-burst "$bypass_burst"
  [ "$no_ipv6" -eq 0 ] || printf '%s\0' --no-ipv6
  for entry in ${tls[@]+"${tls[@]}"}; do printf '%s\0' --tls "$entry"; done
  printf '%s\0' "$map"
} >"$etc/install.args"
chmod 0640 "$etc/install.args"

# restore_backup: put the previous programs and configuration back and
# restart. Called when the health check fails after a new install.
restore_backup() {
  say "the health check failed; restoring the previous install"
  if [ -d "$backup/bin" ]; then
    for f in "$backup/bin"/*; do
      [ -f "$f" ] && cp -p "$f" "$root/usr/local/bin/$(basename "$f")"
    done
  fi
  if [ -d "$backup/etc" ]; then
    for f in "$backup/etc"/*; do
      [ -f "$f" ] && cp -p "$f" "$etc/$(basename "$f")"
    done
  fi
  systemctl daemon-reload
  systemctl restart "${instances[@]}" 2>/dev/null || true
  systemctl restart wea-attach.service 2>/dev/null || true
  say "the previous install has been restored"
}

systemctl daemon-reload
[ "${#stale[@]}" -eq 0 ] || systemctl disable --now "${stale[@]}" 2>/dev/null || true
systemctl enable wea-frontdoor.target "${instances[@]}" wea-attach.service
[ "$fail_mode" != closed ] || systemctl enable wea-attach-guard.service
say "starting the front door, then the redirect and its supervisor"
systemctl restart "${instances[@]}"
systemctl restart wea-attach.service
systemctl start wea-frontdoor.target
if ! systemctl --no-pager --lines=0 status "${instances[@]}" wea-attach.service; then
  if [ -d "$backup/bin" ]; then
    restore_backup
    die "a unit did not start. The previous install has been restored; the journal says why (journalctl -u 'wea-*'). Exit 3."
  fi
  die "a unit did not start; the journal says why (journalctl -u 'wea-*')"
fi
rm -rf "$backup"
say "attached $map. Supervisor notices: journalctl -u wea-attach.service -o cat"
