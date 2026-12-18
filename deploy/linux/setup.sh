#!/usr/bin/env bash
# Guided setup wizard for WAF.ad on Linux (interactive & automated).
#
#   setup.sh [options]
#   setup.sh --detect-only [--json]
#   setup.sh --upgrade [--bin DIR] --manifest FILE --release-pub FILE
#   setup.sh --upgrade [--bin DIR] --unverified
#   setup.sh --uninstall [--purge] [--discard-quarantine]
#
# Modes:
#   (default)               Interactive guided wizard (auto-detects web servers,
#                           ports, doc roots, TLS certs/keys, and prompts for
#                           fix mode, signed pack, Telegram, and optional Ollama).
#   -y, --non-interactive   Run without interactive prompts using flags,
#                           --config FILE, environment variables, and defaults.
#   --detect-only           Auto-detect web servers/ports/TLS and exit without
#                           modifying the host.
#   --json                  With --detect-only: print machine-readable JSON.
#   --upgrade               Upgrade WEA binaries/units in place, accept
#                           integrity, restart services in order, and verify.
#                           After a package upgrade the programs are already
#                           in place: the services are restarted anyway, so
#                           they run the new programs.
#   --uninstall             Cleanly stop/detach and remove WEA (restores host).
#
# Options:
#   --config FILE           Read KEY=VALUE answers from FILE (safe parser).
#   --host NAME             Host name matching the signed pack's site part.
#   --pack FILE             Signed host.pack file.
#   --pub FILE              Operator public key (signing.pub).
#   --bin DIR               Directory containing frontdoor, attach, agent
#                           (default: auto-detect package binaries in
#                           /usr/local/bin or binaries beside this script).
#   --manifest FILE         SHA256SUMS from a signed release. Required unless
#                           --unverified: SHA256SUMS.sig beside it must verify
#                           and every program must be listed in it.
#   --release-pub FILE      Release public key, release.pub. Its SHA-256 must be
#                           the pinned one (docs/release.md).
#   --release-pub-sha256 HEX  Pin another release key (after a key rotation).
#   --packsign FILE         A packsign from another source than the bundle, to
#                           verify the signature where OpenSSL 3 is missing.
#   --unverified            Install programs no signed manifest vouches for
#                           (a build of your own).
#   --map PUBLIC:DOOR[,..]  Explicit port map (default: auto-detected).
#   --site NAME:PORT[:ROOT] Site mapping (repeatable; default: auto-detected).
#   --tls PORT:CERT:KEY     TLS certificate and key for PORT (repeatable).
#   --key-group GROUP       Group allowed to read TLS private key(s).
#   --probe URL             Loopback HTTP health probe URL for agent.json
#                           (repeatable; must be http://127.0.0.1:PORT/...).
#   --mode MODE             0|approve (default) or 1|auto (Auto + rollback).
#   --fail-closed           Fail closed while front door is down.
#   --fail-open             Fail open (rate-limited) while front door is down.
#   --health-port N         First loopback health port (default: 47100).
#   --no-ipv6               IPv4 only (for hosts with no IPv6 addresses).
#   --no-audit-rules        Skip writing /etc/audit/rules.d/wea.rules.
#   --notify-env FILE       Import existing notify.env (0640 root:wea-notify).
#   --telegram-chat-id ID   Telegram chat ID (non-secret).
#   --telegram-allow-users LIST  Comma-separated allowlisted Telegram user IDs.
#   --ollama-endpoint URL   Optional Ollama chat completions endpoint.
#   --ollama-model MODEL    Optional Ollama model ID (empty or "off" disables).
#   --watch-url URL         Optional fleet watcher URL (https://HOST:PORT).
#   --watch-ca FILE         Optional fleet watcher ca.crt.
#   --purge                 With --uninstall: remove config, state, and accounts.
#   --discard-quarantine    With --uninstall --purge: discard quarantined files.
#   --skip-preflight        Skip preflight checks (advanced / testing only).
#   --skip-health-check     Skip local HTTP/HTTPS curl/TCP health verification.
#   -h, --help              Show this help and exit.
#
# Secrets (never pass on the command line in shared environments):
#   WEA_TELEGRAM_BOT_TOKEN and OLLAMA_API_KEY are prompted securely with echo
#   disabled in interactive mode, or read from the environment / --notify-env
#   in non-interactive mode. /etc/wea-agent/notify.env is always kept at mode
#   0640 root:wea-notify (or 0600 root:root before wea-notify exists).
set -euo pipefail

die() { echo "wea-setup: error: $*" >&2; exit 1; }
warn() { echo "wea-setup: warning: $*" >&2; }
info() { echo "wea-setup: $*"; }
usage() { awk 'NR > 1 { if (!/^#/) exit; sub(/^# ?/, ""); print }' "$0"; exit "${1:-2}"; }

here="$(cd "$(dirname "$0")" && pwd)"
root="${WEA_INSTALL_ROOT:-}"
detect_root="${WEA_DETECT_ROOT:-$root}"

# --- defaults & CLI flags ----------------------------------------------------

action="install"
non_interactive=0
detect_json=0
config_file=""
host=""
pack=""
pub=""
bin_dir=""
manifest=""
release_pub=""
# shellcheck disable=SC2034 # release_pub_sha256 and packsign are read by verify_release
release_pub_sha256=""
packsign=""
unverified=0
map=""
key_group=""
fix_mode="approve"
fail_override=""
health_port="47100"
no_ipv6=0
no_audit_rules=0
notify_env_import=""
tg_chat_id="${WEA_TELEGRAM_CHAT_ID:-}"
tg_allow_users="${WEA_TELEGRAM_ALLOW_USER_IDS:-}"
tg_bot_token="${WEA_TELEGRAM_BOT_TOKEN:-}"
ollama_endpoint="${WEA_OLLAMA_ENDPOINT:-}"
ollama_model="${WEA_OLLAMA_MODEL:-}"
ollama_api_key="${OLLAMA_API_KEY:-}"
watch_url=""
watch_ca=""
purge=0
discard_quarantine=0
skip_preflight=0
skip_health_check=0

sites=()
tls_entries=()
probes=()

# Safe KEY=VALUE config file loader (no eval/source).
load_config_file() {
  local file="$1" line key val
  [ -f "$file" ] || die "config file not found: $file"
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line%$'\r'}"
    case "$line" in
      ''|'#'*) continue ;;
    esac
    case "$line" in
      *=*) ;;
      *) continue ;;
    esac
    key="${line%%=*}"
    val="${line#*=}"
    # Trim leading/trailing whitespace on key.
    key="$(printf '%s' "$key" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
    # Strip optional single pair of matching quotes on val.
    case "$val" in
      \"*\") val="${val#\"}"; val="${val%\"}" ;;
      \'*\') val="${val#\'}"; val="${val%\'}" ;;
    esac
    case "$key" in
      HOST|WEA_HOST) [ -n "$host" ] || host="$val" ;;
      PACK|WEA_PACK) [ -n "$pack" ] || pack="$val" ;;
      PUB|WEA_PUB) [ -n "$pub" ] || pub="$val" ;;
      BIN_DIR|WEA_BIN_DIR) [ -n "$bin_dir" ] || bin_dir="$val" ;;
      MANIFEST|WEA_MANIFEST) [ -n "$manifest" ] || manifest="$val" ;;
      RELEASE_PUB|WEA_RELEASE_PUB) [ -n "$release_pub" ] || release_pub="$val" ;;
      RELEASE_PUB_SHA256|WEA_RELEASE_PUB_SHA256) [ -n "$release_pub_sha256" ] || release_pub_sha256="$val" ;;
      PACKSIGN|WEA_PACKSIGN) [ -n "$packsign" ] || packsign="$val" ;;
      UNVERIFIED|WEA_UNVERIFIED) [ "$val" = "1" ] || [ "$val" = "true" ] && unverified=1 ;;
      MAP|WEA_MAP) [ -n "$map" ] || map="$val" ;;
      SITE|WEA_SITE) [ -z "$val" ] || sites+=("$val") ;;
      TLS|WEA_TLS) [ -z "$val" ] || tls_entries+=("$val") ;;
      KEY_GROUP|WEA_KEY_GROUP) [ -n "$key_group" ] || key_group="$val" ;;
      PROBE|WEA_PROBE) [ -z "$val" ] || probes+=("$val") ;;
      MODE|WEA_MODE) [ -z "$val" ] || fix_mode="$val" ;;
      FAIL_MODE|WEA_FAIL_MODE)
        case "$val" in
          closed|open) [ -n "$fail_override" ] || fail_override="$val" ;;
        esac
        ;;
      HEALTH_PORT|WEA_HEALTH_PORT) [ -z "$val" ] || health_port="$val" ;;
      NO_IPV6|WEA_NO_IPV6) [ "$val" = "1" ] || [ "$val" = "true" ] && no_ipv6=1 ;;
      NO_AUDIT_RULES|WEA_NO_AUDIT_RULES) [ "$val" = "1" ] || [ "$val" = "true" ] && no_audit_rules=1 ;;
      WEA_TELEGRAM_BOT_TOKEN) [ -n "$tg_bot_token" ] || tg_bot_token="$val" ;;
      WEA_TELEGRAM_CHAT_ID) [ -n "$tg_chat_id" ] || tg_chat_id="$val" ;;
      WEA_TELEGRAM_ALLOW_USER_IDS) [ -n "$tg_allow_users" ] || tg_allow_users="$val" ;;
      WEA_OLLAMA_ENDPOINT) [ -n "$ollama_endpoint" ] || ollama_endpoint="$val" ;;
      WEA_OLLAMA_MODEL) [ -n "$ollama_model" ] || ollama_model="$val" ;;
      OLLAMA_API_KEY) [ -n "$ollama_api_key" ] || ollama_api_key="$val" ;;
      WATCH_URL|WEA_WATCH_URL) [ -n "$watch_url" ] || watch_url="$val" ;;
      WATCH_CA|WEA_WATCH_CA) [ -n "$watch_ca" ] || watch_ca="$val" ;;
    esac
  done <"$file"
}

while [ $# -gt 0 ]; do
  case "$1" in
    -y|--non-interactive) non_interactive=1; shift ;;
    --detect-only) action="detect"; shift ;;
    --json) detect_json=1; shift ;;
    --upgrade) action="upgrade"; shift ;;
    --uninstall) action="uninstall"; shift ;;
    --config) config_file="${2:-}"; shift 2 ;;
    --host) host="${2:-}"; shift 2 ;;
    --pack) pack="${2:-}"; shift 2 ;;
    --pub) pub="${2:-}"; shift 2 ;;
    --bin) bin_dir="${2:-}"; shift 2 ;;
    --manifest) manifest="${2:-}"; shift 2 ;;
    --release-pub) release_pub="${2:-}"; shift 2 ;;
    --release-pub-sha256) release_pub_sha256="${2:-}"; shift 2 ;;
    --packsign) packsign="${2:-}"; shift 2 ;;
    --unverified) unverified=1; shift ;;
    --map) map="${2:-}"; shift 2 ;;
    --site) sites+=("${2:-}"); shift 2 ;;
    --tls) tls_entries+=("${2:-}"); shift 2 ;;
    --key-group) key_group="${2:-}"; shift 2 ;;
    --probe) probes+=("${2:-}"); shift 2 ;;
    --mode) fix_mode="${2:-}"; shift 2 ;;
    --fail-closed) fail_override="closed"; shift ;;
    --fail-open) fail_override="open"; shift ;;
    --health-port) health_port="${2:-}"; shift 2 ;;
    --no-ipv6) no_ipv6=1; shift ;;
    --no-audit-rules) no_audit_rules=1; shift ;;
    --notify-env) notify_env_import="${2:-}"; shift 2 ;;
    --telegram-chat-id) tg_chat_id="${2:-}"; shift 2 ;;
    --telegram-allow-users) tg_allow_users="${2:-}"; shift 2 ;;
    --ollama-endpoint) ollama_endpoint="${2:-}"; shift 2 ;;
    --ollama-model) ollama_model="${2:-}"; shift 2 ;;
    --watch-url) watch_url="${2:-}"; shift 2 ;;
    --watch-ca) watch_ca="${2:-}"; shift 2 ;;
    --purge) purge=1; shift ;;
    --discard-quarantine) discard_quarantine=1; shift ;;
    --skip-preflight) skip_preflight=1; shift ;;
    --skip-health-check) skip_health_check=1; shift ;;
    -h|--help) usage 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

if [ -n "$config_file" ]; then
  load_config_file "$config_file"
fi

# A value of notify.env is one line: a line break in it would add a line of
# its own to the file.
no_line_break() {
  case "$2" in
    *$'\n'*|*$'\r'*) die "$1 has a line break; nothing was changed" ;;
  esac
}
no_line_break WEA_TELEGRAM_BOT_TOKEN "$tg_bot_token"
no_line_break WEA_TELEGRAM_CHAT_ID "$tg_chat_id"
no_line_break WEA_TELEGRAM_ALLOW_USER_IDS "$tg_allow_users"
no_line_break WEA_OLLAMA_ENDPOINT "$ollama_endpoint"
no_line_break WEA_OLLAMA_MODEL "$ollama_model"
no_line_break OLLAMA_API_KEY "$ollama_api_key"

normalize_mode() {
  case "$1" in
    0|approve|Approve|APPROVE) echo "approve" ;;
    1|auto|Auto|AUTO) echo "auto" ;;
    *) die "invalid --mode '$1' (expected 0/approve or 1/auto)" ;;
  esac
}
fix_mode="$(normalize_mode "$fix_mode")"

# --- JSON & helper utilities -------------------------------------------------

json_escape() {
  printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'
}

hash_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

list_contains() {
  local needle="$1"
  shift
  local item
  for item in "$@"; do
    [ "$item" = "$needle" ] && return 0
  done
  return 1
}

port_in_use() {
  local p="$1" out
  command -v ss >/dev/null 2>&1 || return 1
  out="$(ss -ltn "sport = :$p" 2>/dev/null || true)"
  grep -q LISTEN <<<"$out"
}

choose_door_port() {
  local pub_port="$1" candidate
  case "$pub_port" in
    80) candidate=18080 ;;
    443) candidate=18443 ;;
    *) candidate=$((pub_port + 10000)) ;;
  esac
  if [ "$candidate" -gt 60000 ]; then
    candidate=$((20000 + (pub_port % 10000)))
  fi
  while port_in_use "$candidate"; do
    candidate=$((candidate + 1))
  done
  echo "$candidate"
}

# --- Auto-detection ----------------------------------------------------------

det_servers=()
det_services=()
det_web_user=""
det_http_ports=()
det_https_ports=()
det_doc_roots=()
det_tls=()         # PORT:CERT:KEY
det_configs=()     # KIND:PATH:SERVICE
det_key_group=""

add_unique_server() {
  local val="$1"
  [ -n "$val" ] || return 0
  if [ "${#det_servers[@]}" -eq 0 ] || ! list_contains "$val" "${det_servers[@]}"; then
    det_servers+=("$val")
  fi
}

add_unique_service() {
  local val="$1"
  [ -n "$val" ] || return 0
  if [ "${#det_services[@]}" -eq 0 ] || ! list_contains "$val" "${det_services[@]}"; then
    det_services+=("$val")
  fi
}

add_unique_http_port() {
  local val="$1"
  [[ "$val" =~ ^[0-9]+$ ]] && [ "$val" -ge 1 ] && [ "$val" -le 65535 ] || return 0
  if [ "${#det_http_ports[@]}" -eq 0 ] || ! list_contains "$val" "${det_http_ports[@]}"; then
    det_http_ports+=("$val")
  fi
}

add_unique_https_port() {
  local val="$1"
  [[ "$val" =~ ^[0-9]+$ ]] && [ "$val" -ge 1 ] && [ "$val" -le 65535 ] || return 0
  if [ "${#det_https_ports[@]}" -eq 0 ] || ! list_contains "$val" "${det_https_ports[@]}"; then
    det_https_ports+=("$val")
  fi
}

add_unique_doc_root() {
  local val="$1"
  val="${val%/}"
  [ -n "$val" ] || return 0
  case "$val" in /*) ;; *) return 0 ;; esac
  if [ "${#det_doc_roots[@]}" -eq 0 ] || ! list_contains "$val" "${det_doc_roots[@]}"; then
    det_doc_roots+=("$val")
  fi
}

add_unique_tls() {
  local entry="$1"
  [ -n "$entry" ] || return 0
  local port="${entry%%:*}" existing
  for existing in ${det_tls[@]+"${det_tls[@]}"}; do
    [ "${existing%%:*}" = "$port" ] && return 0
  done
  det_tls+=("$entry")
}

add_unique_config() {
  local entry="$1"
  [ -n "$entry" ] || return 0
  if [ "${#det_configs[@]}" -eq 0 ] || ! list_contains "$entry" "${det_configs[@]}"; then
    det_configs+=("$entry")
  fi
}

detect_nginx() {
  local base="$detect_root/etc/nginx"
  [ -d "$base" ] || return 0
  add_unique_server "nginx"
  add_unique_service "nginx.service"

  local conf files=() f
  [ -f "$base/nginx.conf" ] && files+=("$base/nginx.conf")
  for dir in "$base/sites-enabled" "$base/conf.d"; do
    [ -d "$dir" ] || continue
    for f in "$dir"/*; do
      [ -f "$f" ] || continue
      files+=("$f")
    done
  done

  if [ -f "$base/nginx.conf" ] && [ -z "$det_web_user" ]; then
    local u
    u="$(awk '/^[[:space:]]*user[[:space:]]+/ { gsub(/;/, "", $2); print $2; exit }' "$base/nginx.conf" 2>/dev/null || true)"
    [ -n "$u" ] && det_web_user="$u"
  fi
  [ -n "$det_web_user" ] || det_web_user="www-data"

  for conf in ${files[@]+"${files[@]}"}; do
    local rel="${conf#"$detect_root"}"
    add_unique_config "nginx:$rel:nginx.service"
    local parsed line kind a b
    parsed="$(awk '
      /^[[:space:]]*#/ { next }
      /^[[:space:]]*listen[[:space:]]+/ {
        line = $0
        sub(/^[[:space:]]*listen[[:space:]]+/, "", line)
        sub(/;.*/, "", line)
        is_ssl = (line ~ /(^|[[:space:]])ssl([[:space:]]|$)/)
        split(line, tok, /[[:space:]]+/)
        addr = tok[1]
        sub(/^.*:/, "", addr)
        if (addr ~ /^[0-9]+$/) {
          if (is_ssl || addr == "443" || addr == "8443") print "HTTPS " addr
          else print "HTTP " addr
        }
      }
      /^[[:space:]]*root[[:space:]]+/ {
        r = $2; gsub(/;/, "", r)
        if (r ~ /^\//) print "ROOT " r
      }
      /^[[:space:]]*ssl_certificate[[:space:]]+/ {
        c = $2; gsub(/;/, "", c)
        print "CERT " c
      }
      /^[[:space:]]*ssl_certificate_key[[:space:]]+/ {
        k = $2; gsub(/;/, "", k)
        print "KEY " k
      }
    ' "$conf" 2>/dev/null || true)"
    local c_cert="" c_key="" c_ssl_port=""
    while IFS=' ' read -r kind a b; do
      case "$kind" in
        HTTP) add_unique_http_port "$a" ;;
        HTTPS) add_unique_https_port "$a"; [ -n "$c_ssl_port" ] || c_ssl_port="$a" ;;
        ROOT) add_unique_doc_root "$a" ;;
        CERT) [ -n "$c_cert" ] || c_cert="$a" ;;
        KEY) [ -n "$c_key" ] || c_key="$a" ;;
      esac
    done <<<"$parsed"
    if [ -n "$c_cert" ] && [ -n "$c_key" ]; then
      add_unique_tls "${c_ssl_port:-443}:$c_cert:$c_key"
    fi
  done
}

detect_apache() {
  local base="" svc="" default_user=""
  if [ -d "$detect_root/etc/apache2" ]; then
    base="$detect_root/etc/apache2"
    svc="apache2.service"
    default_user="www-data"
    add_unique_server "apache2"
  elif [ -d "$detect_root/etc/httpd" ]; then
    base="$detect_root/etc/httpd"
    svc="httpd.service"
    default_user="apache"
    add_unique_server "httpd"
  else
    return 0
  fi
  add_unique_service "$svc"
  [ -n "$det_web_user" ] || det_web_user="$default_user"

  local files=() f
  for f in "$base/ports.conf" "$base/conf/httpd.conf"; do
    [ -f "$f" ] && files+=("$f")
  done
  for dir in "$base/sites-enabled" "$base/conf.d"; do
    [ -d "$dir" ] || continue
    for f in "$dir"/*.conf; do
      [ -f "$f" ] || continue
      files+=("$f")
    done
  done

  local conf
  for conf in ${files[@]+"${files[@]}"}; do
    local rel="${conf#"$detect_root"}"
    add_unique_config "apache:$rel:$svc"
    local parsed kind a
    parsed="$(awk '
      /^[[:space:]]*#/ { next }
      /^[[:space:]]*Listen[[:space:]]+/ {
        p = $2; sub(/^.*:/, "", p)
        if (p ~ /^[0-9]+$/) {
          if (p == "443" || p == "8443") print "HTTPS " p
          else print "HTTP " p
        }
      }
      /<VirtualHost[[:space:]]+/ {
        line = $0
        sub(/^.*:/, "", line); sub(/>.*/, "", line); sub(/[[:space:]].*/, "", line)
        if (line ~ /^[0-9]+$/) {
          if (line == "443" || line == "8443") print "HTTPS " line
          else print "HTTP " line
        }
      }
      /^[[:space:]]*DocumentRoot[[:space:]]+/ {
        r = $2; gsub(/"/, "", r)
        if (r ~ /^\//) print "ROOT " r
      }
      /^[[:space:]]*SSLCertificateFile[[:space:]]+/ {
        c = $2; gsub(/"/, "", c)
        print "CERT " c
      }
      /^[[:space:]]*SSLCertificateKeyFile[[:space:]]+/ {
        k = $2; gsub(/"/, "", k)
        print "KEY " k
      }
    ' "$conf" 2>/dev/null || true)"
    local c_cert="" c_key="" c_ssl_port=""
    while IFS=' ' read -r kind a; do
      case "$kind" in
        HTTP) add_unique_http_port "$a" ;;
        HTTPS) add_unique_https_port "$a"; [ -n "$c_ssl_port" ] || c_ssl_port="$a" ;;
        ROOT) add_unique_doc_root "$a" ;;
        CERT) [ -n "$c_cert" ] || c_cert="$a" ;;
        KEY) [ -n "$c_key" ] || c_key="$a" ;;
      esac
    done <<<"$parsed"
    if [ -n "$c_cert" ] && [ -n "$c_key" ]; then
      add_unique_tls "${c_ssl_port:-443}:$c_cert:$c_key"
    fi
  done
}

detect_caddy() {
  local cf="$detect_root/etc/caddy/Caddyfile"
  [ -f "$cf" ] || return 0
  add_unique_server "caddy"
  add_unique_service "caddy.service"
  [ -n "$det_web_user" ] || det_web_user="caddy"

  local parsed kind a b
  parsed="$(awk '
    /^[[:space:]]*#/ { next }
    /^[[:space:]]*root[[:space:]]+/ {
      for (i = 2; i <= NF; i++) {
        if ($i ~ /^\//) { print "ROOT " $i; break }
      }
    }
    /^[[:space:]]*tls[[:space:]]+\// {
      if (NF >= 3) print "TLS " $2 " " $3
    }
    /^http:\/\// { print "HTTP 80" }
    /^https:\/\// { print "HTTPS 443" }
    /^:([0-9]+)/ {
      p = $1; sub(/^:/, "", p); sub(/\{.*/, "", p)
      if (p == "443" || p == "8443") print "HTTPS " p
      else if (p ~ /^[0-9]+$/) print "HTTP " p
    }
  ' "$cf" 2>/dev/null || true)"
  while IFS=' ' read -r kind a b; do
    case "$kind" in
      HTTP) add_unique_http_port "$a" ;;
      HTTPS) add_unique_https_port "$a" ;;
      ROOT) add_unique_doc_root "$a" ;;
      TLS) add_unique_tls "443:$a:$b"; add_unique_https_port 443 ;;
    esac
  done <<<"$parsed"
}

detect_tomcat() {
  local xml="" candidate
  for candidate in \
    "$detect_root"/etc/tomcat*/server.xml \
    "$detect_root"/opt/tomcat/conf/server.xml \
    "$detect_root"/var/lib/tomcat*/conf/server.xml; do
    if [ -f "$candidate" ]; then
      xml="$candidate"
      break
    fi
  done
  [ -n "$xml" ] || return 0
  add_unique_server "tomcat"
  local svc="tomcat.service"
  case "$xml" in
    *tomcat10*) svc="tomcat10.service" ;;
    *tomcat9*) svc="tomcat9.service" ;;
  esac
  add_unique_service "$svc"
  [ -n "$det_web_user" ] || det_web_user="tomcat"
  add_unique_config "tomcat_server:${xml#"$detect_root"}:$svc"

  local parsed kind a
  parsed="$(awk '
    /<Connector[[:space:]]/ {
      in_conn = 1; buf = $0
    }
    in_conn && !/<Connector[[:space:]]/ { buf = buf " " $0 }
    in_conn && /\/>/ {
      in_conn = 0
      if (match(buf, /port="[0-9]+"/)) {
        p = substr(buf, RSTART+6, RLENGTH-7)
        if (buf ~ /SSLEnabled="true"/ || buf ~ /scheme="https"/ || p == "443" || p == "8443") print "HTTPS " p
        else print "HTTP " p
      }
      if (match(buf, /certificateFile="[^"]+"/)) {
        print "CERT " substr(buf, RSTART+17, RLENGTH-18)
      }
      if (match(buf, /certificateKeyFile="[^"]+"/)) {
        print "KEY " substr(buf, RSTART+20, RLENGTH-21)
      }
      buf = ""
    }
  ' "$xml" 2>/dev/null || true)"
  local c_cert="" c_key="" c_ssl_port=""
  while IFS=' ' read -r kind a; do
    case "$kind" in
      HTTP) add_unique_http_port "$a" ;;
      HTTPS) add_unique_https_port "$a"; [ -n "$c_ssl_port" ] || c_ssl_port="$a" ;;
      CERT) [ -n "$c_cert" ] || c_cert="$a" ;;
      KEY) [ -n "$c_key" ] || c_key="$a" ;;
    esac
  done <<<"$parsed"
  if [ -n "$c_cert" ] && [ -n "$c_key" ]; then
    add_unique_tls "${c_ssl_port:-8443}:$c_cert:$c_key"
  fi
}

detect_letsencrypt() {
  local le_dir="$detect_root/etc/letsencrypt/live"
  [ -d "$le_dir" ] || return 0
  local domain
  for domain in "$le_dir"/*; do
    [ -d "$domain" ] || continue
    if [ -f "$domain/fullchain.pem" ] && [ -f "$domain/privkey.pem" ]; then
      local rel_cert="${domain#"$detect_root"}/fullchain.pem"
      local rel_key="${domain#"$detect_root"}/privkey.pem"
      local ssl_port="${det_https_ports[0]:-443}"
      add_unique_tls "$ssl_port:$rel_cert:$rel_key"
      add_unique_https_port "$ssl_port"
      break
    fi
  done
}

detect_active_listeners() {
  command -v ss >/dev/null 2>&1 || return 0
  local out p
  out="$(ss -ltn 2>/dev/null || true)"
  for p in 80 8080 8000; do
    if printf '%s\n' "$out" | awk -v port="$p" '$1=="LISTEN" { n=split($4,a,":"); if (a[n]==port) found=1 } END { exit !found }'; then
      add_unique_http_port "$p"
    fi
  done
  for p in 443 8443; do
    if printf '%s\n' "$out" | awk -v port="$p" '$1=="LISTEN" { n=split($4,a,":"); if (a[n]==port) found=1 } END { exit !found }'; then
      add_unique_https_port "$p"
    fi
  done
}

detect_key_group() {
  [ -z "$det_key_group" ] || return 0
  local entry key_path grp
  for entry in ${det_tls[@]+"${det_tls[@]}"}; do
    key_path="${entry##*:}"
    if [ -f "$detect_root$key_path" ]; then
      grp="$(stat -c '%G' "$detect_root$key_path" 2>/dev/null || stat -f '%Sg' "$detect_root$key_path" 2>/dev/null || true)"
      if [ -n "$grp" ] && [ "$grp" != "root" ] && [ "$grp" != "wheel" ]; then
        det_key_group="$grp"
        return 0
      fi
    fi
  done
  if command -v getent >/dev/null 2>&1 && getent group ssl-cert >/dev/null 2>&1; then
    det_key_group="ssl-cert"
  fi
}

run_detection() {
  detect_nginx
  detect_apache
  detect_caddy
  detect_tomcat
  detect_active_listeners
  detect_letsencrypt
  detect_key_group
}

build_default_map() {
  local all_ports=() p res=""
  for p in ${det_http_ports[@]+"${det_http_ports[@]}"} ${det_https_ports[@]+"${det_https_ports[@]}"}; do
    if [ "${#all_ports[@]}" -eq 0 ] || ! list_contains "$p" "${all_ports[@]}"; then
      all_ports+=("$p")
    fi
  done
  for p in ${all_ports[@]+"${all_ports[@]}"}; do
    local door
    door="$(choose_door_port "$p")"
    res="${res:+$res,}$p:$door"
  done
  echo "$res"
}

print_detection_summary() {
  if [ "$detect_json" -eq 1 ]; then
    printf '{"servers":['
    local first=1 x
    for x in ${det_servers[@]+"${det_servers[@]}"}; do
      [ "$first" -eq 1 ] || printf ','
      printf '"%s"' "$(json_escape "$x")"
      first=0
    done
    printf '],"services":['
    first=1
    for x in ${det_services[@]+"${det_services[@]}"}; do
      [ "$first" -eq 1 ] || printf ','
      printf '"%s"' "$(json_escape "$x")"
      first=0
    done
    printf '],"web_user":"%s","http_ports":[' "$(json_escape "$det_web_user")"
    first=1
    for x in ${det_http_ports[@]+"${det_http_ports[@]}"}; do
      [ "$first" -eq 1 ] || printf ','
      printf '%s' "$x"
      first=0
    done
    printf '],"https_ports":['
    first=1
    for x in ${det_https_ports[@]+"${det_https_ports[@]}"}; do
      [ "$first" -eq 1 ] || printf ','
      printf '%s' "$x"
      first=0
    done
    printf '],"doc_roots":['
    first=1
    for x in ${det_doc_roots[@]+"${det_doc_roots[@]}"}; do
      [ "$first" -eq 1 ] || printf ','
      printf '"%s"' "$(json_escape "$x")"
      first=0
    done
    printf '],"tls":['
    first=1
    for x in ${det_tls[@]+"${det_tls[@]}"}; do
      [ "$first" -eq 1 ] || printf ','
      printf '"%s"' "$(json_escape "$x")"
      first=0
    done
    printf '],"key_group":"%s","suggested_map":"%s"}\n' \
      "$(json_escape "$det_key_group")" "$(json_escape "$(build_default_map)")"
    return 0
  fi

  echo "=== WAF.ad Host Auto-Detection ==="
  echo "Web servers : ${det_servers[*]:-none detected}"
  echo "Services    : ${det_services[*]:-none detected}"
  echo "Web user    : ${det_web_user:-unknown}"
  echo "HTTP ports  : ${det_http_ports[*]:-none}"
  echo "HTTPS ports : ${det_https_ports[*]:-none}"
  echo "Doc roots   : ${det_doc_roots[*]:-none}"
  if [ "${#det_tls[@]}" -gt 0 ]; then
    echo "TLS certs   : ${det_tls[*]}"
  else
    echo "TLS certs   : none"
  fi
  echo "Key group   : ${det_key_group:-none}"
  echo "Port map    : $(build_default_map)"
}

# --- Binaries staging helper -------------------------------------------------

staged_bin_tmp=""
cleanup_tmp() {
  [ -z "$staged_bin_tmp" ] || rm -rf "$staged_bin_tmp"
}
trap cleanup_tmp EXIT

resolve_bin_dir() {
  if [ -n "$bin_dir" ]; then
    [ -x "$bin_dir/frontdoor" ] && [ -x "$bin_dir/attach" ] && [ -x "$bin_dir/agent" ] \
      || die "--bin $bin_dir must contain executable frontdoor, attach, and agent"
    return 0
  fi
  # 1. Check beside this script (dist tarball layout).
  if [ -x "$here/frontdoor" ] && [ -x "$here/attach" ] && [ -x "$here/agent" ]; then
    bin_dir="$here"
    return 0
  fi
  # 2. Check package-installed binaries under /usr/local/bin/wea-*.
  local sys_bin="$root/usr/local/bin"
  if [ -x "$sys_bin/wea-frontdoor" ] && [ -x "$sys_bin/wea-attach" ] && [ -x "$sys_bin/wea-agent" ]; then
    staged_bin_tmp="$(mktemp -d)"
    ln -s "$sys_bin/wea-frontdoor" "$staged_bin_tmp/frontdoor"
    ln -s "$sys_bin/wea-attach" "$staged_bin_tmp/attach"
    ln -s "$sys_bin/wea-agent" "$staged_bin_tmp/agent"
    # The key telemetry is sealed to ships in the package beside these
    # scripts' directory, as a release ships it beside its programs: the
    # installer finds it with them and checks it against the manifest.
    if [ -f "$root/usr/share/web-edge-agent/telemetry.pub" ]; then
      ln -s "$root/usr/share/web-edge-agent/telemetry.pub" "$staged_bin_tmp/telemetry.pub"
    fi
    if [ -x "$sys_bin/wea-packsign" ]; then
      ln -s "$sys_bin/wea-packsign" "$staged_bin_tmp/packsign"
    elif command -v packsign >/dev/null 2>&1; then
      ln -s "$(command -v packsign)" "$staged_bin_tmp/packsign"
    fi
    bin_dir="$staged_bin_tmp"
    return 0
  fi
  die "could not find WEA binaries; install the web-edge-agent package or pass --bin DIR"
}

# verify_bundle: the programs in bin_dir are the release's, by the signed
# manifest, before anything on the host changes. Verification is the
# default; --unverified is the operator saying they install their own build.
verify_bundle() {
  if [ -n "$manifest" ]; then
    [ "$unverified" -eq 0 ] || die "--manifest and --unverified do not go together"
    [ -f "$here/verify-release.sh" ] || die "verify-release.sh is not beside this script"
    # shellcheck source=/dev/null
    . "$here/verify-release.sh"
    # shellcheck disable=SC2034 # read by verify_release
    vr_name=wea-setup
    verify_release "$bin_dir" "$here" -- "$bin_dir/frontdoor" "$bin_dir/attach" "$bin_dir/agent"
    # Every key of the release is checked here, before anything on the host
    # changes: the key telemetry is sealed to (SPEC section 6.11) and the
    # automation key of a release that has one (SPEC section 11.6). The
    # agent's installer checks them again before it places them.
    vr_telemetry_key "$bin_dir" "$bin_dir/agent"
    vr_auto_key
  elif [ "$unverified" -eq 1 ]; then
    [ -z "$release_pub" ] || die "--release-pub requires --manifest"
    warn "--unverified: the programs in $bin_dir are installed without a signed release manifest"
  else
    die "pass --manifest SHA256SUMS --release-pub release.pub to verify the release, or --unverified to install programs no signed manifest vouches for. Nothing was changed."
  fi
}

# verify_args: what install.sh and install-agent.sh are told about it.
verify_args() {
  if [ -n "$manifest" ]; then
    printf '%s\n' --manifest "$manifest" --release-pub "$release_pub"
    [ -z "$release_pub_sha256" ] || printf '%s\n' --release-pub-sha256 "$release_pub_sha256"
    [ -z "$packsign" ] || printf '%s\n' --packsign "$packsign"
  else
    printf '%s\n' --unverified
  fi
}

# --- Action: detect-only -----------------------------------------------------

if [ "$action" = "detect" ]; then
  run_detection
  print_detection_summary
  exit 0
fi

# --- Action: uninstall -------------------------------------------------------

if [ "$action" = "uninstall" ]; then
  [ "$(id -u)" -eq 0 ] || die "run as root"
  info "stopping and removing host agent + notifier"
  agent_uninst="$here/agent/uninstall-agent.sh"
  if [ -f "$agent_uninst" ] && [ -x "$root/usr/local/bin/wea-agent" ]; then
    uargs=()
    [ "$purge" -eq 1 ] && uargs+=(--purge)
    [ "$discard_quarantine" -eq 1 ] && uargs+=(--discard-quarantine)
    bash "$agent_uninst" ${uargs[@]+"${uargs[@]}"}
  else
    warn "wea-agent is not installed or $agent_uninst missing; skipping agent uninstall"
  fi
  fd_uninst="$here/uninstall.sh"
  if [ -f "$fd_uninst" ] && [ -x "$root/usr/local/bin/wea-attach" ] && [ -f "$root/etc/wea-frontdoor/attach.env" ]; then
    info "detaching and removing front door + supervisor"
    uargs=()
    [ "$purge" -eq 1 ] && uargs+=(--purge)
    bash "$fd_uninst" ${uargs[@]+"${uargs[@]}"}
  else
    warn "front door is not attached; skipping front door detach"
  fi
  info "uninstall complete"
  exit 0
fi

# --- Action: upgrade ---------------------------------------------------------

# upgraded_items: the names, in the agent's integrity record, of what an
# upgrade put in place: each installed program that is now the release's
# program, and each installed unit file that is the release's unit file (a
# package upgrade replaces those). Anything else that differs from the
# record is not this upgrade's doing and is left for the agent to report.
# Files are compared by SHA-256, with the tool the rest of this script
# already needs: a minimal host has no cmp.
upgraded_items() {
  local items="" item installed released src name
  while read -r item installed released; do
    [ -f "$root/usr/local/bin/$installed" ] || continue
    [ -f "$bin_dir/$released" ] || continue
    [ "$(hash_of "$root/usr/local/bin/$installed")" = "$(hash_of "$bin_dir/$released")" ] || continue
    items="${items:+$items,}$item"
  done <<'EOF'
binary:agent wea-agent agent
binary:frontdoor wea-frontdoor frontdoor
binary:attach wea-attach attach
EOF
  for src in "$here"/wea-*.service "$here"/wea-*.target "$here"/agent/wea-*.service; do
    [ -f "$src" ] || continue
    name="$(basename "$src")"
    [ -f "$root/etc/systemd/system/$name" ] || continue
    [ "$(hash_of "$src")" = "$(hash_of "$root/etc/systemd/system/$name")" ] || continue
    items="${items:+$items,}unit:$name"
  done
  printf '%s' "$items"
}

if [ "$action" = "upgrade" ]; then
  [ "$(id -u)" -eq 0 ] || die "run as root"
  resolve_bin_dir
  verify_bundle

  info "upgrading binaries and refreshing systemd units"
  if [ -f "$here/upgrade-frontdoor.sh" ] && [ -f "$root/etc/wea-frontdoor/attach.env" ]; then
    fd_sum="$(hash_of "$bin_dir/frontdoor")"
    at_sum="$(hash_of "$bin_dir/attach")"
    # --restart: after a package upgrade the programs are in place already
    # and the services still run the old ones.
    bash "$here/upgrade-frontdoor.sh" --restart \
      --sha256-frontdoor "$fd_sum" --sha256-attach "$at_sum" --bin "$bin_dir"
  fi
  if [ -f "$here/agent/upgrade-agent.sh" ] && [ -f "$root/etc/wea-agent/agent.json" ]; then
    if [ -n "$manifest" ]; then
      # The release that was verified is handed on, so the agent's upgrade
      # verifies it too and places its keys: the release key rules updates
      # are verified with, the key telemetry is sealed to, and the
      # automation key of a release that has one.
      up_verify=()
      while IFS= read -r arg; do up_verify+=("$arg"); done < <(verify_args)
      bash "$here/agent/upgrade-agent.sh" --restart --bin "$bin_dir" "${up_verify[@]}"
    else
      ag_sum="$(hash_of "$bin_dir/agent")"
      bash "$here/agent/upgrade-agent.sh" --restart --sha256 "$ag_sum" --bin "$bin_dir"
    fi
  fi
  if [ -x "$root/usr/local/bin/wea-agent" ] && [ -f "$root/etc/wea-agent/agent.json" ]; then
    # Only what this upgrade put in place is recorded. With no record yet
    # the agent writes the first one on its first pass.
    up_items="$(upgraded_items)"
    if [ -n "$up_items" ] && [ -f "$root/var/lib/wea-agent/integrity.json" ]; then
      "$root/usr/local/bin/wea-agent" integrity -dir "$root/var/lib/wea-agent" -config "$root/etc/wea-agent/agent.json" -accept -only "$up_items" >/dev/null \
        || die "failed to update integrity record"
      info "integrity record updated for $up_items"
    fi
    "$root/usr/local/bin/wea-agent" status -dir "$root/var/lib/wea-agent"
  fi
  info "upgrade complete"
  exit 0
fi

# --- Action: install (interactive wizard or non-interactive) -----------------

[ "$(id -u)" -eq 0 ] || die "run as root"
run_detection

# Fill defaults from detection.
if [ -z "$host" ]; then
  host="$(hostname -s 2>/dev/null || hostname 2>/dev/null || echo "web-01")"
fi
if [ -z "$map" ]; then
  map="$(build_default_map)"
fi
if [ "${#tls_entries[@]}" -eq 0 ] && [ "${#det_tls[@]}" -gt 0 ]; then
  tls_entries=("${det_tls[@]}")
fi
if [ -z "$key_group" ] && [ -n "$det_key_group" ]; then
  key_group="$det_key_group"
fi

# Interactive prompts when stdin is a TTY and --non-interactive is not set.
prompt_val() {
  local prompt="$1" default="$2" ans=""
  if [ -n "$default" ]; then
    printf '%s [%s]: ' "$prompt" "$default" >/dev/tty
  else
    printf '%s: ' "$prompt" >/dev/tty
  fi
  IFS= read -r ans </dev/tty || true
  if [ -z "$ans" ]; then
    printf '%s' "$default"
  else
    printf '%s' "$ans"
  fi
}

prompt_secret() {
  local prompt="$1" ans=""
  printf '%s (input hidden, Enter to keep/skip): ' "$prompt" >/dev/tty
  stty -echo </dev/tty 2>/dev/null || true
  IFS= read -r ans </dev/tty || true
  stty echo </dev/tty 2>/dev/null || true
  printf '\n' >/dev/tty
  printf '%s' "$ans"
}

if [ "$non_interactive" -eq 0 ] && [ -t 0 ] && [ -r /dev/tty ]; then
  echo ""
  echo "============================================================"
  echo "  WAF.ad — Guided Linux Setup Wizard"
  echo "============================================================"
  print_detection_summary
  echo ""

  host="$(prompt_val "Host name (must match signed pack site part)" "$host")"
  map="$(prompt_val "Port map PUBLIC:FRONTDOOR[,...]" "${map:-80:18080}")"

  # Site mapping default from first public port + first doc root.
  first_pub="${map%%:*}"
  first_root="${det_doc_roots[0]:-}"
  default_site="${det_servers[0]:-site}:$first_pub${first_root:+:$first_root}"
  if [ "${#sites[@]}" -eq 0 ]; then
    site_in="$(prompt_val "Site mapping NAME:PORT[:ROOT]" "$default_site")"
    [ -n "$site_in" ] && sites+=("$site_in")
  fi

  if [ "${#tls_entries[@]}" -gt 0 ]; then
    tls_in="$(prompt_val "TLS PORT:CERT:KEY (blank for none)" "${tls_entries[0]}")"
    if [ -n "$tls_in" ]; then
      tls_entries=("$tls_in")
      key_group="$(prompt_val "TLS key read group (e.g. ssl-cert, blank for none)" "$key_group")"
    else
      tls_entries=()
    fi
  fi

  echo ""
  echo "Fix Mode:"
  echo "  0) Approve (default) — code fixes, approve-tier posture fixes & vendor"
  echo "     patches wait for a Telegram approval tap."
  echo "  1) Auto + rollback   — validated fixes & patches for sites listed in"
  echo "     'auto-sites' in your signed pack apply automatically with loopback"
  echo "     health probes and automatic rollback on failure."
  mode_in="$(prompt_val "Select fix mode (0=Approve, 1=Auto)" "$( [ "$fix_mode" = "auto" ] && echo 1 || echo 0 )")"
  fix_mode="$(normalize_mode "$mode_in")"

  echo ""
  pack="$(prompt_val "Path to signed host.pack" "${pack:-/etc/wea-frontdoor/host.pack}")"
  pub="$(prompt_val "Path to operator signing.pub" "${pub:-/etc/wea-frontdoor/signing.pub}")"
  if [ -z "$manifest" ] && [ "$unverified" -eq 0 ]; then
    manifest="$(prompt_val "Release SHA256SUMS manifest (type 'unverified' for a build of your own)" "")"
    if [ "$manifest" = "unverified" ]; then
      manifest="" unverified=1
    fi
  fi
  if [ -n "$manifest" ] && [ -z "$release_pub" ]; then
    release_pub="$(prompt_val "Release public key (release.pub)" "")"
  fi

  echo ""
  echo "Telegram Notifier (stored root:wea-notify 0640 in /etc/wea-agent/notify.env):"
  if [ -z "$tg_bot_token" ]; then
    tg_bot_token="$(prompt_secret "WEA_TELEGRAM_BOT_TOKEN")"
  fi
  tg_chat_id="$(prompt_val "WEA_TELEGRAM_CHAT_ID" "$tg_chat_id")"
  tg_allow_users="$(prompt_val "WEA_TELEGRAM_ALLOW_USER_IDS (comma-separated)" "$tg_allow_users")"

  echo ""
  echo "Optional Ollama (case summaries & one-file code-fix drafts; blank disables):"
  ollama_endpoint="$(prompt_val "WEA_OLLAMA_ENDPOINT" "$ollama_endpoint")"
  ollama_model="$(prompt_val "WEA_OLLAMA_MODEL" "$ollama_model")"
  if [ -n "$ollama_model" ] && [ "$ollama_model" != "off" ] && [ -z "$ollama_api_key" ]; then
    ollama_api_key="$(prompt_secret "OLLAMA_API_KEY")"
  fi

  echo ""
  echo "--- Configuration Summary ---"
  echo "  Host      : $host"
  echo "  Map       : $map"
  echo "  Sites     : ${sites[*]}"
  echo "  TLS       : ${tls_entries[*]:-none}"
  echo "  Fix Mode  : $fix_mode"
  echo "  Pack      : $pack"
  echo "  Pub Key   : $pub"
  echo "  Telegram  : $( [ -n "$tg_bot_token" ] && echo "configured (token hidden)" || echo "local journal only" )"
  echo "  Ollama    : ${ollama_model:-disabled}"
  confirm="$(prompt_val "Proceed with installation? (yes/no)" "yes")"
  case "$confirm" in
    y|Y|yes|YES) ;;
    *) die "aborted by operator" ;;
  esac
fi

# Fill default site & probes if still empty (automation mode).
[ -n "$map" ] || die "could not determine port map; pass --map PUBLIC:FRONTDOOR"
if [ "${#sites[@]}" -eq 0 ]; then
  first_pub="${map%%:*}"
  first_root="${det_doc_roots[0]:-}"
  sites=("${det_servers[0]:-site}:$first_pub${first_root:+:$first_root}")
fi
# A mapped port that no site names gets a front door and no site of its own:
# say so now, the result is easy to miss later.
IFS=, read -r -a map_check <<<"$map"
for pair in "${map_check[@]}"; do
  p="${pair%%:*}"
  named=0
  for s in "${sites[@]}"; do
    rest="${s#*:}"
    [ "${rest%%:*}" = "$p" ] && named=1
  done
  [ "$named" -eq 1 ] || echo "setup.sh: warning: port $p is mapped but no --site names it; add --site NAME:${p}[:ROOT] for the site on that port" >&2
done
if [ "${#probes[@]}" -eq 0 ]; then
  # Plain-HTTP loopback health probes (required by agent.json LoopbackURL).
  IFS=, read -r -a map_pairs <<<"$map"
  for pair in "${map_pairs[@]}"; do
    p="${pair%%:*}"
    is_tls=0
    for te in ${tls_entries[@]+"${tls_entries[@]}"}; do
      [ "${te%%:*}" = "$p" ] && is_tls=1
    done
    if [ "$is_tls" -eq 0 ] && [ "$p" != "443" ] && [ "$p" != "8443" ]; then
      probes+=("http://127.0.0.1:$p/")
    fi
  done
  if [ "${#probes[@]}" -eq 0 ] && [ "${#det_http_ports[@]}" -gt 0 ]; then
    probes+=("http://127.0.0.1:${det_http_ports[0]}/")
  fi
fi

# Validate required inputs before changing host state.
[ -n "$pack" ] && [ -f "$pack" ] || die "--pack FILE is required and must exist"
[ -n "$pub" ] && [ -f "$pub" ] || die "--pub FILE is required and must exist"
resolve_bin_dir
verify_bundle
verify=()
while IFS= read -r arg; do verify+=("$arg"); done < <(verify_args)

# --- Step 1: Preflight -------------------------------------------------------
if [ "$skip_preflight" -eq 0 ] && [ -z "$root" ] && [ -f "$here/preflight.sh" ]; then
  info "running preflight checks"
  bash "$here/preflight.sh" --map "$map" --health-port "$health_port" --agent \
    || die "preflight failed; nothing was changed"
fi

# --- Step 2: Attach front door + supervisor ----------------------------------
info "attaching front door and supervisor"
fd_args=(--host "$host" --pack "$pack" --pub "$pub" --bin "$bin_dir" --health-port "$health_port" "${verify[@]}")
[ -z "$key_group" ] || fd_args+=(--key-group "$key_group")
[ -z "$fail_override" ] || fd_args+=("--fail-$fail_override")
[ "$no_ipv6" -eq 0 ] || fd_args+=(--no-ipv6)
for te in ${tls_entries[@]+"${tls_entries[@]}"}; do
  fd_args+=(--tls "$te")
done
fd_args+=("$map")
bash "$here/install.sh" "${fd_args[@]}"

# --- Step 3: Install agent WITHOUT starting wea-notify yet -------------------
info "installing host agent (holding wea-notify until health checks pass)"
ag_etc="$root/etc/wea-agent"
ag_dir="$root/var/lib/wea-agent"
ag_bin="$root/usr/local/bin/wea-agent"
ag_args=(--host "$host" --pub "$pub" --pack "$pack" --bin "$bin_dir" --no-start-notify "${verify[@]}")
[ "$no_audit_rules" -eq 0 ] || ag_args+=(--no-audit-rules)
[ -z "$watch_url" ] || ag_args+=(--watch-url "$watch_url" --watch-ca "$watch_ca")
# Reads of each site's key file are logged for the agent.
for te in ${tls_entries[@]+"${tls_entries[@]}"}; do
  [[ "${te##*:}" =~ ^/[A-Za-z0-9/._+-]*$ ]] && ag_args+=(--key-file "${te##*:}")
done
for s in "${sites[@]}"; do
  ag_args+=("$s")
done

if [ -z "$root" ]; then
  bash "$here/agent/install-agent.sh" "${ag_args[@]}"
else
  # Test mode under WEA_INSTALL_ROOT: install-agent.sh writes to /var/lib & /etc
  # directly; write the expected files cleanly under $root for test verification.
  install -d -m 0755 "$root/usr/local/bin" "$root/etc/systemd/system"
  install -m 0755 "$bin_dir/agent" "$ag_bin"
  install -d -m 0750 "$ag_dir" "$ag_etc"
  install -m 0644 "$pub" "$ag_dir/signing.pub"
  install -m 0644 "$here/agent/wea-agent.service" "$root/etc/systemd/system/wea-agent.service"
  install -m 0644 "$here/agent/wea-notify.service" "$root/etc/systemd/system/wea-notify.service"
  "$ag_bin" addpack -dir "$ag_dir" -host "$host" "$pack" >/dev/null
fi

# --- Step 4: Write enriched agent.json with loopback health probes -----------
write_agent_json() {
  local cfg="$ag_etc/agent.json"
  local audit_log_path=""
  if [ -f "$root/etc/audit/auditd.conf" ]; then
    audit_log_path="$(awk -F'=' '/^[[:space:]]*log_file[[:space:]]*=/ { gsub(/^[[:space:]]+|[[:space:]]+$/, "", $2); print $2 }' "$root/etc/audit/auditd.conf")"
  fi
  [ -n "$audit_log_path" ] || audit_log_path="/var/log/audit/audit.log"

  local primary_svc="${det_services[0]:-}"
  local has_https=0
  [ "${#tls_entries[@]}" -gt 0 ] && has_https=1

  local tmp
  tmp="$(mktemp "$cfg.XXXXXX")"
  {
    printf '{\n'
    printf '  "host": "%s",\n' "$(json_escape "$host")"
    printf '  "notifier_group": "wea-notify",\n'
    printf '  "front_door_pack": "/etc/wea-frontdoor/host.pack",\n'
    printf '  "front_door_group": "wea-frontdoor",\n'
    printf '  "attach_records": ["/var/lib/wea-attach/attach.rule"],\n'
    if [ -f "$root$audit_log_path" ]; then
      printf '  "exec_feed": "%s",\n' "$(json_escape "$audit_log_path")"
    fi
    printf '  "sites": [\n'
    local i=0 s name port sroot _extra
    for s in "${sites[@]}"; do
      IFS=: read -r name port sroot _extra <<<"$s"
      [ "$i" -eq 0 ] || printf ',\n'
      printf '    {\n'
      printf '      "name": "%s",\n' "$(json_escape "$name")"
      printf '      "port": %s,\n' "$port"
      printf '      "hit_queue": "/var/lib/wea-frontdoor/%s/hits"' "$port"
      if [ -n "${sroot:-}" ]; then
        printf ',\n      "root": "%s"' "$(json_escape "$sroot")"
      fi
      if [ -n "$primary_svc" ]; then
        printf ',\n      "service": "%s"' "$(json_escape "$primary_svc")"
      fi
      if [ -n "$det_web_user" ]; then
        printf ',\n      "web_user": "%s"' "$(json_escape "$det_web_user")"
      fi
      if [ "$has_https" -eq 1 ]; then
        printf ',\n      "https": true'
      fi
      # The key file the site's port is served with, for the posture scan.
      local te
      for te in ${tls_entries[@]+"${tls_entries[@]}"}; do
        if [ "${te%%:*}" = "$port" ]; then
          printf ',\n      "tls_key": "%s"' "$(json_escape "${te##*:}")"
          break
        fi
      done
      if [ "${#det_configs[@]}" -gt 0 ]; then
        printf ',\n      "configs": ['
        local ci=0 ce ckind cpath csvc
        for ce in "${det_configs[@]}"; do
          IFS=: read -r ckind cpath csvc <<<"$ce"
          [ "$ci" -eq 0 ] || printf ','
          printf '{"kind":"%s","path":"%s"' "$(json_escape "$ckind")" "$(json_escape "$cpath")"
          [ -z "$csvc" ] || printf ',"service":"%s"' "$(json_escape "$csvc")"
          printf '}'
          ci=$((ci + 1))
        done
        printf ']'
      fi
      if [ "${#probes[@]}" -gt 0 ]; then
        printf ',\n      "probes": ['
        local pi=0 pu
        for pu in "${probes[@]}"; do
          [ "$pi" -eq 0 ] || printf ','
          printf '"%s"' "$(json_escape "$pu")"
          pi=$((pi + 1))
        done
        printf ']'
      fi
      printf '\n    }'
      i=$((i + 1))
    done
    printf '\n  ]\n}\n'
  } >"$tmp"
  chmod 0640 "$tmp"
  [ -n "$root" ] || chown root:root "$tmp"
  mv -f "$tmp" "$cfg"
}

write_agent_json

# Record chosen operator fix mode (informational; signed pack remains authority).
{
  echo "# Recorded by wea-setup. Signed pack 'auto-sites' remains authoritative."
  echo "WEA_FIX_MODE=$fix_mode"
} >"$ag_etc/setup.mode"
chmod 0640 "$ag_etc/setup.mode"
if [ "$fix_mode" = "auto" ]; then
  info "Mode 1 (Auto + rollback) selected: ensure your signed site.json lists site(s) in \"auto-sites\"."
fi

# --- Step 5: Configure notify.env with strict root:wea-notify 0640 perms -----
# set_env_kv FILE KEY VALUE: set one line of an environment file and keep the
# others. Only shell builtins see VALUE: a bot token or an API key on the
# command line of awk or sed would be in the audit log, since the execve rule
# install-agent.sh loads records every argv. The temporary file is made
# by mktemp, mode 0600.
set_env_kv() {
  local file="$1" key="$2" val="$3" tmp line seen=0
  tmp="$(mktemp "$file.XXXXXX")"
  {
    while IFS= read -r line || [ -n "$line" ]; do
      if [ "${line#"$key="}" != "$line" ]; then
        [ "$seen" -eq 1 ] || printf '%s=%s\n' "$key" "$val"
        seen=1
        continue
      fi
      printf '%s\n' "$line"
    done <"$file"
    [ "$seen" -eq 1 ] || printf '%s=%s\n' "$key" "$val"
  } >"$tmp"
  mv -f "$tmp" "$file"
}

notify_env="$ag_etc/notify.env"
if [ -n "$notify_env_import" ]; then
  [ -f "$notify_env_import" ] || die "--notify-env file not found: $notify_env_import"
  cp "$notify_env_import" "$notify_env"
elif [ ! -f "$notify_env" ]; then
  cat >"$notify_env" <<'ENV'
# Environment of wea-notify.service. Mode 0640 root:wea-notify.
# With no bot token, notices are logged to the journal and nothing is sent.
WEA_TELEGRAM_BOT_TOKEN=
WEA_TELEGRAM_CHAT_ID=
WEA_TELEGRAM_ALLOW_USER_IDS=
WEA_OLLAMA_ENDPOINT=
WEA_OLLAMA_MODEL=
OLLAMA_API_KEY=
ENV
fi
[ -z "$tg_bot_token" ] || set_env_kv "$notify_env" WEA_TELEGRAM_BOT_TOKEN "$tg_bot_token"
[ -z "$tg_chat_id" ] || set_env_kv "$notify_env" WEA_TELEGRAM_CHAT_ID "$tg_chat_id"
[ -z "$tg_allow_users" ] || set_env_kv "$notify_env" WEA_TELEGRAM_ALLOW_USER_IDS "$tg_allow_users"
[ -z "$ollama_endpoint" ] || set_env_kv "$notify_env" WEA_OLLAMA_ENDPOINT "$ollama_endpoint"
[ -z "$ollama_model" ] || set_env_kv "$notify_env" WEA_OLLAMA_MODEL "$ollama_model"
[ -z "$ollama_api_key" ] || set_env_kv "$notify_env" OLLAMA_API_KEY "$ollama_api_key"

if [ -z "$root" ] && getent group wea-notify >/dev/null 2>&1; then
  chown root:wea-notify "$notify_env"
  chmod 0640 "$notify_env"
else
  chmod 0600 "$notify_env"
fi

# --- Step 6: Accept integrity & start wea-agent (baseline + verification) ----
info "accepting initial self-integrity record"
"$ag_bin" integrity -dir "$ag_dir" -config "$ag_etc/agent.json" -accept >/dev/null \
  || die "agent integrity -accept failed"

info "starting wea-agent.service (recording initial baseline)"
systemctl daemon-reload
systemctl enable wea-agent.service wea-notify.service
systemctl restart wea-agent.service
systemctl is-active --quiet wea-agent.service || die "wea-agent.service did not become active"

# --- Step 7: Verify local HTTP/HTTPS health + agent status -------------------
if [ "$skip_health_check" -eq 0 ] && [ -z "$root" ]; then
  info "verifying local HTTP/HTTPS health"
  for pu in ${probes[@]+"${probes[@]}"}; do
    if command -v curl >/dev/null 2>&1; then
      curl -fsS --max-time 5 -o /dev/null "$pu" \
        || die "local health probe failed for $pu; wea-notify was NOT started"
    fi
  done
  for te in ${tls_entries[@]+"${tls_entries[@]}"}; do
    tport="${te%%:*}"
    if command -v curl >/dev/null 2>&1; then
      curl -kfsS --max-time 5 -o /dev/null "https://127.0.0.1:$tport/" \
        || warn "local HTTPS check on 127.0.0.1:$tport returned non-2xx (check Host header / vhost)"
    fi
  done
fi

info "checking agent status"
"$ag_bin" status -dir "$ag_dir" || die "agent status check failed; wea-notify was NOT started"

# --- Step 8: Start wea-notify ONLY after all checks passed -------------------
info "all health and integrity checks passed; starting wea-notify.service"
systemctl restart wea-notify.service
systemctl is-active --quiet wea-notify.service || die "wea-notify.service did not become active"

info "setup complete! Services active: wea-frontdoor.target, wea-attach, wea-agent, wea-notify"
