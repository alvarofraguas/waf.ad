#!/usr/bin/env bash
# Install the host agent and its notifier on a Linux host.
#
#   install-agent.sh --host NAME --pub FILE [options] SITE:PORT[:ROOT] [SITE:PORT[:ROOT]..]
#
#   SITE:PORT[:ROOT]   each mapped site: its name in the pack's unit map, its
#                      public web port (the front door instance), and the
#                      directory it is served from (optional: script hash and
#                      secret file checks need it)
#   --host NAME        host name the pack's site part is for
#   --pub FILE         operator public key from "packsign keygen"
#   --pack FILE        signed pack to put in force now (optional; later:
#                      wea-agent addpack -dir /var/lib/wea-agent FILE)
#   --bin DIR          directory holding the built "agent" (default: the
#                      directory of this script)
#   --access-log FILE  the site's access log in common or combined format
#                      (repeat per log). Its recent lines are checked for
#                      one source address making nearly every request.
#                      Default: the nginx and Apache logs that exist.
#   --no-audit-rules   do not write /etc/audit/rules.d/wea.rules (you keep
#                      the exec feed's audit rules yourself)
#   --key-file FILE    a site's TLS key file; reads of it are logged with
#                      the other key files and system secrets. Repeatable.
#   --refresh-audit-rules write and load the audit rules of the last install
#                      again, from its recorded arguments, and stop. An
#                      upgrade runs this, so a rule a newer release adds is
#                      loaded on a host installed by an older one.
#   --print-audit-rules   print the audit rules for these sites and stop;
#                      nothing on the host is read or changed
#   --check-access-log    run only the access log check and stop
#   --machine NAME     with --print-audit-rules: print for this machine
#                      type (default: uname -m)
#   --watch-url URL    the fleet watcher's address, such as
#                      https://10.0.0.6:8444 (SPEC.md section 13.1). With
#                      --watch-ca. Written to notify.env as WEA_WATCH_URL.
#   --watch-ca FILE    the watcher's ca.crt, copied from the watcher host.
#                      Installed as /etc/wea-agent/watch-ca.crt and named in
#                      notify.env as WEA_WATCH_CA.
#   --manifest FILE    SHA256SUMS of the signed release. Required unless
#                      --unverified: SHA256SUMS.sig beside it must verify with
#                      the pinned release key and "agent" must be listed in it
#                      (../verify-release.sh says how)
#   --release-pub FILE  the release public key, release.pub
#   --release-pub-sha256 HEX  pin another release key (after a rotation)
#   --packsign FILE    a packsign from another source than --bin, where
#                      OpenSSL 3 is not installed
#   --unverified       install an agent no signed manifest vouches for
#   --enroll-only      on a host where the agent is installed: write only
#                      the two watcher settings and restart the notifier.
#                      Takes no --host and no site.
#
# The watcher's one-time enrollment token is a secret and is not an option of
# this script: put it in notify.env as WEA_WATCH_ENROLL_TOKEN (the line is
# there, empty) and restart wea-notify.service. The notifier keeps its client
# certificate in /var/lib/wea-notify, which the unit creates.
#
# Two services are installed: wea-agent.service (root) and wea-notify.service
# (account wea-notify). The bot token, the chat id, the allowlisted user ids
# and the Ollama settings go in /etc/wea-agent/notify.env, which this script
# creates empty, mode 0640 root:wea-notify. This script writes no secret and
# creates no key. It installs no audit daemon, no audit log and no database
# engine.
#
# Running this script is the operator's consent to the exec feed's audit
# rules: where auditd is installed it writes /etc/audit/rules.d/wea.rules
# and loads it with "augenrules --load". The agent itself never loads a
# rule. uninstall-agent.sh removes the file.
set -euo pipefail

die() { echo "install-agent.sh: $*" >&2; exit 1; }
warn() { echo "install-agent.sh: warning: $*" >&2; }
usage() { sed -n '2,61p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-2}"; }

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
install-agent.sh: telemetry is on (level 2). The agent says so in a case, and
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

agent_bin=/usr/local/bin/wea-agent
audit_file=/etc/audit/rules.d/wea.rules

# audit_rules MACHINE AUDITD ROOT..: the exec feed's rules file, on standard
# output. The keys are the ones internal/execfeed reads.
#
# What is logged: every program start and every connect, by every user
# (root too: a site unit may run as root), and every write or attribute
# change below each site root. Not logged: what the agent's own executable
# and the audit daemon do. They are named by executable and not by login
# id, because a service started by systemd has no login id either, so
# "auid!=unset" would hide the very site units the feed is for. A connect is
# logged whatever it returns: a non-blocking connect returns "in progress",
# which the audit system counts as a failure.
#
# A 64-bit host gets the rules for both call tables, or a 32-bit program
# would be invisible. The 64-bit rules and the watches come first: if this
# kernel refuses the 32-bit rules, the others are already loaded.
audit_rules() {
  # The second argument (the auditd path) is kept for the callers; the
  # rules do not depend on it.
  local machine="$1" archs arch root
  shift 2
  case "$machine" in
    x86_64|aarch64|ppc64*|s390x) archs="b64 b32" ;;
    i?86|arm*|ppc|s390) archs="b32" ;;
    *) archs="b64" ;;
  esac
  # No exe!= exclusion: auditctl 3.0.9 on Debian 12 stores "-F exe!=X" as
  # "-F exe=X", which would record only the agent and makes the whole rule
  # set fail to load. The agent's own programs are
  # recorded too; the classifier flags only processes of site units.
  echo "# web_agent exec feed. Written by install-agent.sh and"
  echo "# removed by uninstall-agent.sh. The agent reads the audit log and never"
  echo "# loads a rule itself. Edit nothing here: the installer writes it again."
  arch="${archs%% *}"
  echo "-a always,exit -F arch=$arch -S execve,execveat -k wea_exec"
  echo "-a always,exit -F arch=$arch -S connect -k wea_net"
  for root in "$@"; do
    echo "-w $root -p wa -k wea_site"
  done
  if [ "$archs" = "b64 b32" ]; then
    echo "-a always,exit -F arch=b32 -S execve,execveat -k wea_exec"
    echo "-a always,exit -F arch=b32 -S connect -k wea_net"
  fi
  # A 32-bit program on these machines may connect through socketcall;
  # call 3 is connect. ARM has no socketcall.
  case "$archs:$machine" in
    *b32*:x86_64|*:i?86|*b32*:ppc*|*b32*:s390*)
      echo "-a always,exit -F arch=b32 -S socketcall -F a0=3 -k wea_net"
      ;;
  esac
  # Reads of key files and system secrets, last: a watch this kernel or
  # this auditctl refuses leaves every rule above loaded. A watch needs its
  # path to be there, so only the paths of this host are written; with
  # --print-audit-rules nothing on the host is read and all are printed.
  local secret
  for secret in $read_watches ${keyfiles[@]+"${keyfiles[@]}"}; do
    if [ "$only" = rules ] || [ -e "$secret" ]; then
      echo "-w $secret -p r -k wea_read"
    fi
  done
}

# The files and directories whose reads are logged on every host, besides
# the key files named with --key-file.
read_watches="/etc/shadow /etc/gshadow /etc/sudoers /etc/ssl/private /etc/pki/tls/private /etc/letsencrypt /root/.ssh"

# source_check FILE: warn when one address made nearly every recent request.
# The first field of a common or combined log line is the peer the web
# server saw. Fewer than 200 recent lines say nothing.
source_check() {
  local log="$1" found top count total
  [ -f "$log" ] && [ -r "$log" ] || { warn "$log: not a readable file; the source check was skipped for it"; return 0; }
  found="$(tail -n 2000 "$log" | awk '
    $1 ~ /^[0-9A-Fa-f:.]+$/ && $1 ~ /[.:]/ { n++; c[$1]++ }
    END {
      for (a in c) if (c[a] > m) { m = c[a]; top = a }
      if (n >= 200 && m * 100 >= n * 90) printf "%s %d %d\n", top, m, n
    }')"
  [ -n "$found" ] || return 0
  read -r top count total <<<"$found"
  warn "$log: $count of the last $total requests came from $top."
  warn "  That is likely a proxy or a load balancer in front of the site. Unless the"
  warn "  pack names it in trusted_hops, every case, login count, rate limit and"
  warn "  block_ip names the proxy and not the client. Add it to the site part's"
  warn "  trusted_hops and sign a new pack. If it is already there, ignore this."
}

# set_env FILE KEY VALUE: set one line of an environment file and keep the
# others. The file is replaced by rename and keeps its owner and mode. Only
# shell builtins see VALUE, so nothing of notify.env is ever on a command
# line the execve audit rule records.
set_env() {
  local file="$1" key="$2" value="$3" tmp line seen=0
  case "$value" in *$'\n'*|*$'\r'*) die "the value of $key has a line break" ;; esac
  tmp="$(mktemp "$file.XXXXXX")"
  {
    while IFS= read -r line || [ -n "$line" ]; do
      if [ "${line#"$key="}" != "$line" ]; then
        [ "$seen" -eq 1 ] || printf '%s=%s\n' "$key" "$value"
        seen=1
        continue
      fi
      printf '%s\n' "$line"
    done <"$file"
    [ "$seen" -eq 1 ] || printf '%s=%s\n' "$key" "$value"
  } >"$tmp"
  chmod 0640 "$tmp"; chown root:wea-notify "$tmp"
  mv -f "$tmp" "$file"
}

# watch_settings ETC: the fleet watcher's certificate authority and address
# for the notifier. Both values were checked, so nothing needs escaping.
watch_settings() {
  local etc="$1"
  [ -n "$watch_url" ] || return 0
  install -m 0644 -o root -g root "$watch_ca" "$etc/watch-ca.crt"
  set_env "$etc/notify.env" WEA_WATCH_URL "$watch_url"
  set_env "$etc/notify.env" WEA_WATCH_CA "$watch_ca_path"
  grep -q '^WEA_WATCH_ENROLL_TOKEN=' "$etc/notify.env" || set_env "$etc/notify.env" WEA_WATCH_ENROLL_TOKEN ""
  echo "install-agent.sh: the notifier reports to the fleet watcher at $watch_url"
  if [ ! -f /var/lib/wea-notify/watch-client.crt ] && grep -q '^WEA_WATCH_ENROLL_TOKEN=$' "$etc/notify.env"; then
    echo "install-agent.sh: to enroll, put the one-time token (\"wea-watch token -host NAME\" on the watcher) in $etc/notify.env as WEA_WATCH_ENROLL_TOKEN, then: systemctl restart wea-notify.service"
  fi
}

# load_audit_rules: write the exec feed's audit rules for the sites of this
# run and load them.
load_audit_rules() {
  if [ "$audit" -eq 0 ]; then
    echo "install-agent.sh: --no-audit-rules: $audit_file was not written"
  elif [ ! -d /etc/audit/rules.d ] || ! command -v augenrules >/dev/null 2>&1 || ! command -v auditctl >/dev/null 2>&1; then
    warn "auditd is not installed (no /etc/audit/rules.d, augenrules or auditctl). No audit rule was"
    warn "  written, and this script installs no audit daemon. Until auditd is installed and this"
    warn "  script is run again, the shell, new-file and connection rules do not run and the agent"
    warn "  keeps one needs_help case saying so."
  else
    echo "install-agent.sh: writing $audit_file and loading it"
    rules_tmp="$(mktemp /etc/audit/rules.d/.wea.rules.XXXXXX)"
    audit_rules "$(uname -m)" "$(command -v auditd 2>/dev/null || true)" ${roots[@]+"${roots[@]}"} >"$rules_tmp"
    chmod 0640 "$rules_tmp"; chown root:root "$rules_tmp"
    mv -f "$rules_tmp" "$audit_file"
    if ! augenrules --load >/dev/null 2>&1; then
      warn "\"augenrules --load\" failed. If the audit configuration is locked (auditctl -s shows"
      warn "  \"enabled 2\"), the rules load at the next boot. Otherwise run it by hand to see why."
    fi
    loaded="$(auditctl -l 2>/dev/null || true)"
    for key in wea_exec wea_net wea_read; do
      case "$loaded" in
        *"$key"*) ;;
        *) warn "no loaded audit rule has the key $key: \"auditctl -l\" shows what is loaded" ;;
      esac
    done
  fi
}

here="$(cd "$(dirname "$0")" && pwd)"
host="" pub="" pack="" bin="$here" audit=1 only="" machine=""
watch_url="" watch_ca="" manifest="" release_pub="" no_start_notify=0
# shellcheck disable=SC2034 # read by verify_release
release_pub_sha256="" packsign="" unverified=0 telemetry_pub=""
# --etc is for the test in deploy/linux/watch: another configuration
# directory.
etc=/etc/wea-agent
sites=() logs=() keyfiles=()
if [ "${1:-}" = "--refresh-audit-rules" ]; then
  shift
  if [ "${1:-}" = "--etc" ]; then etc="${2:-}"; shift 2; fi
  [ $# -eq 0 ] || die "--refresh-audit-rules takes no other argument but --etc DIR"
  [ -f "$etc/install.args" ] || die "$etc/install.args does not exist: this script did not install the agent on this host"
  saved=()
  # The fleet watcher's settings name files of the first run; the audit
  # rules do not depend on them.
  skip=0
  while IFS= read -r -d '' word; do
    if [ "$skip" -eq 1 ]; then skip=0; continue; fi
    case "$word" in --watch-url|--watch-ca) skip=1; continue ;; esac
    saved+=("$word")
  done <"$etc/install.args"
  set -- "${saved[@]}" --etc "$etc"
  only=refresh
fi
# shellcheck disable=SC2034 # release_pub_sha256 and packsign are read by verify_release
while [ $# -gt 0 ]; do
  case "$1" in
    --host) host="${2:-}"; shift 2 ;;
    --pub) pub="${2:-}"; shift 2 ;;
    --pack) pack="${2:-}"; shift 2 ;;
    --bin) bin="${2:-}"; shift 2 ;;
    --manifest) manifest="${2:-}"; shift 2 ;;
    --release-pub) release_pub="${2:-}"; shift 2 ;;
    --release-pub-sha256) release_pub_sha256="${2:-}"; shift 2 ;;
    --packsign) packsign="${2:-}"; shift 2 ;;
    --unverified) unverified=1; shift ;;
    --access-log) [ -n "${2:-}" ] || die "--access-log needs a file"; logs+=("$2"); shift 2 ;;
    --no-audit-rules) audit=0; shift ;;
    --key-file)
      [[ "${2:-}" =~ ^/[A-Za-z0-9/._+-]*$ ]] || die "--key-file needs a plain absolute path"
      keyfiles+=("$2"); shift 2 ;;
    --no-start-notify) no_start_notify=1; shift ;;
    --print-audit-rules) only=rules; shift ;;
    --check-access-log) only=logs; shift ;;
    --machine) machine="${2:-}"; shift 2 ;;
    --watch-url) watch_url="${2:-}"; [ -n "$watch_url" ] || die "--watch-url needs an address"; shift 2 ;;
    --watch-ca) watch_ca="${2:-}"; [ -n "$watch_ca" ] || die "--watch-ca needs a file"; shift 2 ;;
    --enroll-only) only=enroll; shift ;;
    --etc) etc="${2:-}"; shift 2 ;;
    -h|--help) usage 0 ;;
    -*) die "unknown option $1" ;;
    *) sites+=("$1"); shift ;;
  esac
done

if [ "${#logs[@]}" -eq 0 ]; then
  for log in /var/log/nginx/access.log /var/log/apache2/access.log /var/log/httpd/access_log; do
    [ ! -f "$log" ] || logs+=("$log")
  done
fi
if [ "$only" = logs ]; then
  for log in ${logs[@]+"${logs[@]}"}; do source_check "$log"; done
  exit 0
fi

# The fleet watcher's settings are checked before anything is changed.
if [ -n "$watch_url$watch_ca" ]; then
  [ -n "$watch_url" ] && [ -n "$watch_ca" ] || die "--watch-url and --watch-ca go together"
  [[ "$watch_url" =~ ^https://([A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(:[0-9]{1,5})?$ ]] || die "--watch-url '$watch_url' is not https://ADDRESS[:PORT]"
  [ -f "$watch_ca" ] && [ -r "$watch_ca" ] || die "--watch-ca $watch_ca is not a readable file"
  grep -q 'BEGIN CERTIFICATE' "$watch_ca" || die "--watch-ca $watch_ca holds no certificate: it is the watcher's ca.crt"
  # ca.key stays on the watcher. A host that held it could make a
  # certificate for any other host.
  ! grep -q 'PRIVATE KEY' "$watch_ca" || die "--watch-ca $watch_ca holds a key: copy the watcher's ca.crt, never ca.key"
fi
# What WEA_WATCH_CA names is the path on the host, whatever --etc says.
watch_ca_path=/etc/wea-agent/watch-ca.crt

if [ "$only" = enroll ]; then
  [ -n "$watch_url" ] || die "--enroll-only needs --watch-url and --watch-ca"
  [ "${#sites[@]}" -eq 0 ] || die "--enroll-only takes no site"
  [ "$(uname -s)" = "Linux" ] || die "this script installs on Linux"
  [ "$(id -u)" -eq 0 ] || die "run as root"
  [ -f "$etc/notify.env" ] || die "$etc/notify.env does not exist: the agent is not installed on this host"
  watch_settings "$etc"
  systemctl restart wea-notify.service
  exit 0
fi

[ "${#sites[@]}" -gt 0 ] || usage
# The site list becomes JSON. Every value is checked first, so nothing in it
# needs escaping.
entries=""
roots=()
for site in "${sites[@]}"; do
  IFS=: read -r name port root extra <<<"$site"
  [[ "$name" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || die "site '$site': the name is not a site name"
  [[ "$port" =~ ^[0-9]+$ ]] && [ "$port" -ge 1 ] && [ "$port" -le 65535 ] || die "site '$site': the port is not a port"
  [ -z "${extra:-}" ] || die "site '$site' is not SITE:PORT[:ROOT]"
  entry="{\"name\":\"$name\",\"port\":$port,\"hit_queue\":\"/var/lib/wea-frontdoor/$port/hits\""
  if [ -n "${root:-}" ]; then
    [[ "$root" =~ ^/[A-Za-z0-9/._+-]*$ ]] || die "site '$site': the root is not a plain absolute path"
    [ -d "$root" ] || die "site '$site': $root is not a directory"
    entry="$entry,\"root\":\"$root\""
    roots+=("$root")
  fi
  entries="${entries:+$entries,}$entry}"
done

if [ "$only" = rules ]; then
  audit_rules "${machine:-$(uname -m)}" "$(command -v auditd 2>/dev/null || true)" ${roots[@]+"${roots[@]}"}
  exit 0
fi
if [ "$only" = refresh ]; then
  [ "$(uname -s)" = "Linux" ] || die "this script installs on Linux"
  [ "$(id -u)" -eq 0 ] || die "run as root"
  load_audit_rules
  # The agent keeps a record of this file. The installer wrote it, so the
  # record is updated for it, and for nothing else.
  if [ "$audit" -eq 1 ] && [ -f "$audit_file" ] && [ -f /var/lib/wea-agent/integrity.json ]; then
    "$agent_bin" integrity -dir /var/lib/wea-agent -config "$etc/agent.json" -accept -only audit:wea.rules >/dev/null \
      || warn "the integrity record was not updated for $audit_file: the agent will report the file as changed"
  fi
  exit 0
fi

[[ "$host" =~ ^[A-Za-z0-9._-]+$ ]] || die "--host NAME is required (letters, digits, dot, dash, underscore)"
[ "$(uname -s)" = "Linux" ] || die "this script installs on Linux"
[ "$(id -u)" -eq 0 ] || die "run as root"
for tool in systemctl nft install useradd getent; do
  command -v "$tool" >/dev/null 2>&1 || die "$tool is not installed"
done
[ -x "$bin/agent" ] || die "agent was not found in $bin (see --bin)"
for unit in wea-agent.service wea-notify.service; do
  [ -f "$here/$unit" ] || die "$unit is not beside this script"
done

# Preflight: OS, kernel capabilities, host state.
preflight="$here/../preflight.sh"
if [ -f "$preflight" ]; then
  bash "$preflight" --agent || die "preflight failed; nothing was changed"
fi

dir=/var/lib/wea-agent
[ -n "$pub" ] || [ -f "$dir/signing.pub" ] || die "--pub FILE is required"
[ -z "$pub" ] || [ -f "$pub" ] || die "public key $pub not found"
[ -z "$pack" ] || [ -f "$pack" ] || die "pack $pack not found"

# --- release manifest verification ---------------------------------------------------

hash_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

# Verification is the default: see ../verify-release.sh.
if [ -n "$manifest" ]; then
  [ "$unverified" -eq 0 ] || die "--manifest and --unverified do not go together"
  lib="$here/../verify-release.sh"
  [ -f "$lib" ] || lib="$here/verify-release.sh"
  [ -f "$lib" ] || die "verify-release.sh was not found beside or above this script"
  # shellcheck source=/dev/null
  . "$lib"
  # shellcheck disable=SC2034 # read by verify_release
  vr_name=install-agent.sh
  verify_release "$bin" "$here" -- "$bin/agent"
  # Every key of the release is checked before anything is placed: the key
  # telemetry is sealed to (SPEC section 6.11) and the automation key of a
  # release that has one (SPEC section 11.6).
  vr_telemetry_key "$bin" "$bin/agent"
  vr_auto_key
elif [ "$unverified" -eq 1 ]; then
  [ -z "$release_pub" ] || die "--release-pub requires --manifest"
  echo "install-agent.sh: WARNING: --unverified: $bin/agent is installed without a signed release manifest"
else
  die "pass --manifest SHA256SUMS --release-pub release.pub to verify the release, or --unverified to install an agent no signed manifest vouches for. Nothing was changed."
fi

# Stage the binary and verify its hash after the copy.
staged_bin="$agent_bin.staged"
rm -f "$staged_bin"
install -m 0755 "$bin/agent" "$staged_bin"
staged_hash="$(hash_of "$staged_bin")"
origin_hash="$(hash_of "$bin/agent")"
if [ "$staged_hash" != "$origin_hash" ]; then
  rm -f "$staged_bin"
  die "the copy of agent has SHA-256 $staged_hash, not $origin_hash. Nothing was changed."
fi

# Snapshot the previous binary so a failed install can be put back.
if [ -f "$agent_bin" ]; then
  cp -p "$agent_bin" "$agent_bin.prev"
fi

echo "install-agent.sh: installing the program, the account and the units"
mv -f "$staged_bin" "$agent_bin"
getent passwd wea-notify >/dev/null || useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin wea-notify
# The notifier's group may enter the directory to reach the socket. Every
# file the agent keeps there is 0600 root.
install -d -m 0750 -o root -g wea-notify "$dir"
install -d -m 0750 -o root -g wea-notify "$etc"
[ -z "$pub" ] || install -m 0644 -o root -g root "$pub" "$dir/signing.pub"
# The release key that was just verified against its pin is the key rules
# updates are verified with (SPEC section 11.6). An unverified install
# places none, and that host takes no rules update.
[ -z "$manifest" ] || install -m 0644 -o root -g root "$release_pub" "$dir/rules.pub"
# The same for the key telemetry is sealed to: without it nothing is sent.
[ -z "$telemetry_pub" ] || install -m 0644 -o root -g root "$telemetry_pub" "$dir/telemetry.pub"
# The automation key of a release that has one (rules-auto.pub beside the
# manifest, listed in it): the key automated rules updates are verified
# with. A release without one places none, and the host takes no automated
# update.
[ -z "${rules_auto_pub:-}" ] || install -m 0644 -o root -g root "$rules_auto_pub" "$dir/rules-auto.pub"

front_door_pack="" front_door_group=""
if [ -d /etc/wea-frontdoor ]; then
  front_door_pack=/etc/wea-frontdoor/host.pack
  front_door_group=wea-frontdoor
fi

# The audit log path: read from auditd.conf when it exists, fall back to the
# default. The agent reads the log auditd writes and never loads a rule.
audit_log_path=""
if [ -f /etc/audit/auditd.conf ]; then
  audit_log_path="$(awk -F'=' '/^[[:space:]]*log_file[[:space:]]*=/ { gsub(/^[[:space:]]+|[[:space:]]+$/, "", $2); print $2 }' /etc/audit/auditd.conf)"
fi
[ -n "$audit_log_path" ] || audit_log_path=/var/log/audit/audit.log

{
  printf '{"host":"%s","notifier_group":"wea-notify","sites":[%s]' "$host" "$entries"
  [ -z "$front_door_pack" ] || printf ',"front_door_pack":"%s","front_door_group":"%s"' "$front_door_pack" "$front_door_group"
  [ ! -d /etc/wea-frontdoor ] || printf ',"attach_records":["/var/lib/wea-attach/attach.rule"]'
  # The exec feed: the log auditd already writes. The agent only reads it
  # and installs no audit rule; without the file the shell, new-file and
  # connection signals are not read.
  [ ! -f "$audit_log_path" ] || printf ',"exec_feed":"%s"' "$audit_log_path"
  printf '}\n'
} >"$etc/agent.json"
chmod 0640 "$etc/agent.json"; chown root:root "$etc/agent.json"

if [ ! -f "$etc/notify.env" ]; then
  cat >"$etc/notify.env" <<'ENV'
# Environment of wea-notify.service. Mode 0640 root:wea-notify.
# With no bot token, notices are logged to the journal and nothing is sent.
WEA_TELEGRAM_BOT_TOKEN=
WEA_TELEGRAM_CHAT_ID=
WEA_TELEGRAM_ALLOW_USER_IDS=
# Empty endpoint: the endpoint of SPEC.md section 14. Empty model or "off":
# cases are summarized by the fixed template and no model call is made.
WEA_OLLAMA_ENDPOINT=
WEA_OLLAMA_MODEL=
OLLAMA_API_KEY=
ENV
fi
chmod 0640 "$etc/notify.env"; chown root:wea-notify "$etc/notify.env"
watch_settings "$etc"

install -d -m 0755 /usr/local/share/doc/wea-agent
[ ! -f "$here/README.md" ] || install -m 0644 "$here/README.md" /usr/local/share/doc/wea-agent/README.md
for unit in wea-agent.service wea-notify.service; do
  install -m 0644 "$here/$unit" "/etc/systemd/system/$unit"
done

# wea-agent.service keeps /home, /root and /run/user read-only. A site root
# below one of them is made writable again, and nothing else there:
# quarantine moves a file out of it and a code fix writes one file in it.
dropin=/etc/systemd/system/wea-agent.service.d
rm -f "$dropin/10-site-roots.conf"
writable=""
for root in ${roots[@]+"${roots[@]}"}; do
  case "$root/" in
    /home/*|/root/*|/run/user/*) writable="${writable:+$writable }$root" ;;
  esac
done
if [ -n "$writable" ]; then
  install -d -m 0755 "$dropin"
  printf '# Written by install-agent.sh: site roots below a read-only home.\n[Service]\nReadWritePaths=%s\n' "$writable" >"$dropin/10-site-roots.conf"
  chmod 0644 "$dropin/10-site-roots.conf"
fi

# The exec feed's audit rules. Loaded after the program is in place: a rule
# that names an executable needs the file to exist.
load_audit_rules

if [ -n "$pack" ]; then
  "$agent_bin" addpack -dir "$dir" -host "$host" "$pack" || die "the pack was refused; nothing was started"
fi

# Persist the install arguments so a re-run without arguments reproduces
# the last install. The file holds the full command line.
{
  printf '%s\0' --host "$host" --bin "$bin"
  [ -z "$pub" ] || printf '%s\0' --pub "$pub"
  [ -z "$pack" ] || printf '%s\0' --pack "$pack"
  [ "$audit" -eq 1 ] || printf '%s\0' --no-audit-rules
  for key_arg in ${keyfiles[@]+"${keyfiles[@]}"}; do printf '%s\0' --key-file "$key_arg"; done
  for log_arg in ${logs[@]+"${logs[@]}"}; do printf '%s\0' --access-log "$log_arg"; done
  [ -z "$watch_url" ] || printf '%s\0' --watch-url "$watch_url" --watch-ca "$watch_ca"
  for site in "${sites[@]}"; do printf '%s\0' "$site"; done
} >"$etc/install.args"
chmod 0640 "$etc/install.args"; chown root:root "$etc/install.args"

# restore_agent: put the previous binary back and restart.
restore_agent() {
  echo "install-agent.sh: the health check failed; restoring the previous program"
  if [ -f "$agent_bin.prev" ]; then
    cp -p "$agent_bin.prev" "$agent_bin"
    "$agent_bin" integrity -dir "$dir" -config "$etc/agent.json" -accept >/dev/null 2>&1 || true
    systemctl restart wea-agent.service 2>/dev/null || true
    systemctl restart wea-notify.service 2>/dev/null || true
    echo "install-agent.sh: the previous program has been restored"
  fi
}

systemctl daemon-reload
systemctl enable wea-agent.service wea-notify.service
"$agent_bin" integrity -dir "$dir" -config "$etc/agent.json" -accept >/dev/null || die "the integrity record could not be written"
systemctl restart wea-agent.service
if [ "$no_start_notify" -eq 0 ]; then
  systemctl restart wea-notify.service
  check_units=(wea-agent.service wea-notify.service)
else
  check_units=(wea-agent.service)
fi
if ! systemctl --no-pager --lines=0 status "${check_units[@]}"; then
  if [ -f "$agent_bin.prev" ]; then
    restore_agent
    die "a unit did not start. The previous program has been restored; the journal says why (journalctl -u wea-agent -u wea-notify). Exit 3."
  fi
  die "a unit did not start; the journal says why (journalctl -u wea-agent -u wea-notify)"
fi
rm -f "$agent_bin.prev"
show_status "$agent_bin"
for log in ${logs[@]+"${logs[@]}"}; do source_check "$log"; done
echo "install-agent.sh: installed. Put the bot token, chat id and allowlist in $etc/notify.env, then: systemctl restart wea-notify.service"
