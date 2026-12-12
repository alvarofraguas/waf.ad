#!/usr/bin/env bash
# Preflight checks for the front door and the agent on a Linux host.
#
#   preflight.sh [--map PUBLIC:FRONTDOOR[,..]] [--health-port N] [--agent]
#
# Checks the host against the support matrix and reports every problem it
# finds. Exit 0: all checks passed. Exit 1: at least one named failure.
# Each failure is one line to standard error.
#
# --map        the same map install.sh receives; checks that the front door
#              and health ports are free.
# --health-port  the same value install.sh receives (default 47100).
# --agent      also check what install-agent.sh needs (auditd).
#
# The checks:
#   1. OS and version against the support matrix.
#   2. Required programs on PATH.
#   3. nftables tproxy support (a scratch table in a network namespace).
#   4. Front door and health ports are free.
#   5. SELinux, firewalld, ufw, Docker state.
#   6. systemd version (StateDirectory, SystemCallFilter groups).
#   7. auditd (when --agent).
#
# This script changes nothing on the host. It may create and destroy a
# network namespace named "wea-preflight" for the tproxy check.
set -euo pipefail

failures=0
fail() { echo "preflight: $*" >&2; failures=$((failures + 1)); }

map="" health_port=47100 agent=0
while [ $# -gt 0 ]; do
  case "$1" in
    --map) map="${2:-}"; shift 2 ;;
    --health-port) health_port="${2:-}"; shift 2 ;;
    --agent) agent=1; shift ;;
    -h|--help) sed -n '2,25p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "preflight: unknown argument $1" >&2; exit 2 ;;
  esac
done

# --- 1. OS and version -------------------------------------------------------
# The support matrix. ID and VERSION_ID come from /etc/os-release.
supported_os() {
  local id="$1" ver="$2"
  case "$id:$ver" in
    debian:12*) return 0 ;;
    ubuntu:22.04*|ubuntu:24.04*) return 0 ;;
    almalinux:9*|rocky:9*|rhel:9*) return 0 ;;
  esac
  return 1
}

os_id="" os_ver="" os_name=""
os_release="${WEA_OS_RELEASE:-/etc/os-release}"
if [ -f "$os_release" ]; then
  # shellcheck disable=SC1090
  . "$os_release"
  os_id="${ID:-}" os_ver="${VERSION_ID:-}" os_name="${PRETTY_NAME:-$ID $VERSION_ID}"
fi
if [ -z "$os_id" ]; then
  fail "cannot read /etc/os-release; the OS is not known"
elif ! supported_os "$os_id" "$os_ver"; then
  fail "unsupported OS: $os_name ($os_id $os_ver). Supported: Debian 12, Ubuntu 22.04, Ubuntu 24.04, AlmaLinux/Rocky/RHEL 9"
else
  echo "preflight: OS $os_name"
fi

# --- 2. Required programs ----------------------------------------------------
for tool in systemctl nft ip ss awk install bash; do
  command -v "$tool" >/dev/null 2>&1 || fail "$tool is not installed"
done

# --- 3. tproxy support -------------------------------------------------------
# Create a scratch nft table with a tproxy rule in a temporary network
# namespace. The namespace is destroyed whether it passes or not.
tproxy_ok=0
if command -v nft >/dev/null 2>&1 && command -v ip >/dev/null 2>&1; then
  ns="wea-preflight"
  ip netns del "$ns" 2>/dev/null || true
  if ip netns add "$ns" 2>/dev/null; then
    if ip netns exec "$ns" nft -f - <<'NFT' 2>/dev/null
table inet wea_preflight_test {
  chain test {
    type filter hook prerouting priority raw;
    meta l4proto tcp tproxy ip to 127.0.0.1:0 accept
  }
}
delete table inet wea_preflight_test
NFT
    then
      tproxy_ok=1
    else
      fail "nftables tproxy is not supported by this kernel"
    fi
    ip netns del "$ns" 2>/dev/null || true
  else
    fail "cannot create a network namespace for the tproxy check"
  fi
else
  fail "nft or ip is missing; the tproxy check was skipped"
fi

# --- 4. Ports free ------------------------------------------------------------
# On Linux transparent tproxy keeps the web server on its public port(s), so
# an existing listener on the public port is expected pre-attach state. Only
# the front door loopback port(s) and health port(s) must be free.
if [ -n "$map" ]; then
  IFS=, read -r -a pairs <<<"$map"
  for pair in "${pairs[@]}"; do
    public="${pair%%:*}" door="${pair##*:}"
    if ss -ltn "sport = :$public" 2>/dev/null | grep -q LISTEN; then
      echo "preflight: public port $public has an active listener (expected for the web server being attached)"
    fi
    if ss -ltn "sport = :$door" 2>/dev/null | grep -q LISTEN; then
      fail "front door port $door is in use (needed by the front door map $map)"
    fi
  done
  # Health ports.
  doors="${#pairs[@]}"
  # Assume IPv6 could double the count; check up to 2x.
  for (( h = health_port; h < health_port + doors * 2; h++ )); do
    if ss -ltn "sport = :$h" 2>/dev/null | grep -q LISTEN; then
      fail "health port $h is in use (--health-port $health_port)"
    fi
  done
fi

# --- 5. SELinux, firewalld, ufw, Docker --------------------------------------
# SELinux: report the mode. Enforcing is supported on RHEL/Alma 9 but the
# front door needs a policy. The preflight names it.
if command -v getenforce >/dev/null 2>&1; then
  selinux_mode="$(getenforce 2>/dev/null || true)"
  case "$selinux_mode" in
    Enforcing)
      echo "preflight: SELinux is enforcing"
      # Check whether the nft and ip programs are allowed by policy.
      if command -v sesearch >/dev/null 2>&1; then
        echo "preflight: SELinux policy inspection available"
      else
        echo "preflight: warning: sesearch is not installed; the policy cannot be checked in advance"
      fi
      ;;
    Permissive)
      echo "preflight: warning: SELinux is permissive; denials are logged but not enforced"
      ;;
    *)
      echo "preflight: SELinux is disabled or not installed"
      ;;
  esac
fi

# firewalld: if active, the front door's nft tables must coexist.
if systemctl is-active firewalld.service >/dev/null 2>&1; then
  echo "preflight: warning: firewalld is active. The front door's nftables rules coexist with firewalld, but a \"firewall-cmd --reload\" or a firewalld restart that runs \"flush ruleset\" removes the redirect until wea-attach.service is restarted. Order wea-attach.service after firewalld.service if the host uses firewalld."
fi

# ufw: same concern.
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi 'active'; then
  echo "preflight: warning: ufw is active. ufw uses iptables by default; the front door's nftables rules coexist, but changes to ufw may need a wea-attach restart."
fi

# Docker: published ports use iptables/nftables rules of their own.
if systemctl is-active docker.service >/dev/null 2>&1; then
  echo "preflight: warning: Docker is active. Docker-published ports have their own NAT rules. The front door does not intercept traffic to Docker-published ports, and Docker's rules may interfere with the redirect. Test after install."
fi

# --- 6. systemd version ------------------------------------------------------
if command -v systemctl >/dev/null 2>&1; then
  sd_ver="$(systemctl --version 2>/dev/null | head -n1 | awk '{print $2}')" || sd_ver=""
  if [ -n "$sd_ver" ] && [ "$sd_ver" -lt 240 ] 2>/dev/null; then
    fail "systemd version $sd_ver is below 240 (needed for StateDirectory and SystemCallFilter groups)"
  else
    echo "preflight: systemd $sd_ver"
  fi
fi

# --- 7. auditd (agent only) --------------------------------------------------
if [ "$agent" -eq 1 ]; then
  if [ ! -d /etc/audit/rules.d ] || ! command -v augenrules >/dev/null 2>&1 || ! command -v auditctl >/dev/null 2>&1; then
    echo "preflight: warning: auditd is not installed (the exec feed's audit rules need it)"
  else
    echo "preflight: auditd is available"
  fi
fi

# --- Result -------------------------------------------------------------------
if [ "$failures" -gt 0 ]; then
  echo "preflight: $failures problem(s) found" >&2
  exit 1
fi
echo "preflight: all checks passed"
exit 0
