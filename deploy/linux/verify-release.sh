# shellcheck shell=bash
# shellcheck disable=SC2154 # manifest and release_pub are the caller's
# Release verification for the Linux install and upgrade scripts. Sourced,
# not run: install.sh, setup.sh, agent/install-agent.sh and
# agent/upgrade-agent.sh read it and call verify_release.
#
# What is checked, in this order (S-49):
#
#   1. The release public key is the pinned one: its SHA-256 is
#      wea_release_pub_pin below, or the one the operator passed with
#      --release-pub-sha256 after a key rotation (docs/keys.md).
#   2. SHA256SUMS.sig, beside the manifest, verifies over SHA256SUMS with that
#      key. The verifier never comes from the bundle being verified: a
#      packsign there could be the attacker's and say "verified" to anything.
#      It is, in this order: the packsign the operator named with --packsign,
#      OpenSSL 3 (Ed25519 with -rawin), or a packsign on PATH outside the
#      bundle's directories. With none of them the install stops.
#   3. Each program to install has its SHA-256 on a line of the manifest.
#
# The caller sets: manifest, release_pub, release_pub_sha256 (may be empty),
# packsign (may be empty), and has die(). Arguments: the bundle directories
# (no verifier is taken from them), "--", then the files to check. vr_name,
# when set, starts the line that says what verified the signature.

# SHA-256 of the release public key (release.pub, the PEM file) of this
# project. docs/release.md and README.md print the same value.
wea_release_pub_pin=6663443dcd4963d7c6ff9b19379e98170182dc3d67046ace947a30738b5f5ce9

vr_hash() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

# vr_realdir FILE: the physical directory FILE is in.
vr_realdir() {
  (cd "$(dirname "$1")" 2>/dev/null && pwd -P)
}

# vr_inside FILE DIR...: FILE is in one of the directories (after links).
vr_inside() {
  local file="$1" real d rd
  shift
  real="$(vr_realdir "$file")" || return 1
  # A link to the program counts where it points.
  if [ -L "$file" ]; then
    local target
    target="$(readlink "$file")"
    case "$target" in /*) ;; *) target="$(dirname "$file")/$target" ;; esac
    real="$(vr_realdir "$target")" || return 1
  fi
  for d in "$@"; do
    rd="$(cd "$d" 2>/dev/null && pwd -P)" || continue
    [ "$real" != "$rd" ] || return 0
  done
  return 1
}

# vr_openssl PUB MANIFEST SIG: 0 verified, 1 refused, 2 OpenSSL cannot check
# an Ed25519 signature here (absent, or older than 3.0).
vr_openssl() {
  local pub="$1" man="$2" sig="$3" msg out
  command -v openssl >/dev/null 2>&1 || return 2
  msg="$(mktemp)"
  # The signed message: "wea-release/1 manifest", a line feed, the manifest.
  { printf 'wea-release/1 manifest\n'; cat "$man"; } >"$msg"
  out="$(openssl pkeyutl -verify -pubin -inkey "$pub" -rawin -in "$msg" -sigfile "$sig" 2>&1)" && {
    rm -f "$msg"
    case "$out" in *"Verified Successfully"*) return 0 ;; esac
    return 1
  }
  rm -f "$msg"
  case "$out" in *"Verification Failure"*|*"verification failure"*) return 1 ;; esac
  return 2
}

# vr_listed MANIFEST HASH NAME: true when a line of the manifest lists HASH
# for the program NAME of a Linux build, "HASH  linux-ARCH/NAME".
vr_listed() {
  awk -v hash="$2" -v name="$3" '
    NF == 2 && $1 == hash && $2 ~ /^linux-[a-z0-9]+\/[^\/]+$/ {
      file = $2; sub(/^[^\/]+\//, "", file)
      if (file == name) found = 1
    }
    END { exit !found }' "$1" 2>/dev/null
}

# vr_telemetry_key DIR PROGRAM: the key telemetry is sealed to (SPEC section
# 6.11). A release that has one ships it beside the programs as
# telemetry.pub, and the signed manifest lists it by that name for the same
# build as the program, "HASH  linux-ARCH/telemetry.pub". Call it after
# verify_release, with the bundle directory and the program that was
# verified: it sets telemetry_pub to the file, or to nothing for a release
# without one. A file that is there and that the manifest does not list is
# not the release's, and a manifest that lists one for this build that is
# not there is not the whole release: either way the install stops. Call it
# before anything is placed, so that nothing was changed when it stops.
vr_telemetry_key() {
  local file="$1/telemetry.pub" program="$2" build got
  # shellcheck disable=SC2034 # read by the caller
  telemetry_pub=""
  if [ ! -f "$file" ]; then
    # The build is the one the manifest lists the program under.
    build="$(awk -v hash="$(vr_hash "$program")" -v name="$(basename "$program")" '
      NF == 2 && $1 == hash && $2 ~ /^linux-[a-z0-9]+\/[^\/]+$/ {
        split($2, part, "/")
        if (part[2] == name) { print part[1]; exit }
      }' "$manifest" 2>/dev/null)"
    if [ -n "$build" ] && awk -v want="$build/telemetry.pub" 'NF == 2 && $2 == want { found = 1 } END { exit !found }' "$manifest" 2>/dev/null; then
      die "$manifest lists $build/telemetry.pub and $file is not there. The release is not whole. Nothing was changed."
    fi
    return 0
  fi
  got="$(vr_hash "$file")"
  vr_listed "$manifest" "$got" telemetry.pub \
    || die "$file is not in $manifest as telemetry.pub. The release is not authentic. Nothing was changed."
  # shellcheck disable=SC2034
  telemetry_pub="$file"
}

# vr_auto_key: the automation key of the release, the key automated rules
# updates are verified with (SPEC section 11.6). A release that has one
# ships it beside the manifest as rules-auto.pub, and the signed manifest
# lists it on a line "HASH  rules-auto.pub". Call it after verify_release:
# it sets rules_auto_pub to the file, or to nothing for a release without
# one. A file that is there and that the manifest does not list is not the
# release's, and a manifest that lists one that is not there is not the
# whole release: either way the install stops. Call it before anything is
# placed, so that nothing was changed when it stops.
vr_auto_key() {
  local file got
  # shellcheck disable=SC2034 # read by the caller
  rules_auto_pub=""
  file="$(dirname "$manifest")/rules-auto.pub"
  if [ ! -f "$file" ]; then
    if awk 'NF == 2 && $2 == "rules-auto.pub" { found = 1 } END { exit !found }' "$manifest" 2>/dev/null; then
      die "$manifest lists rules-auto.pub and $file is not there. The release is not whole. Nothing was changed."
    fi
    return 0
  fi
  got="$(vr_hash "$file")"
  awk -v hash="$got" 'NF == 2 && $1 == hash && $2 == "rules-auto.pub" { found = 1 } END { exit !found }' "$manifest" 2>/dev/null \
    || die "$file SHA-256 $got is not in $manifest as rules-auto.pub. The release is not authentic. Nothing was changed."
  # shellcheck disable=SC2034
  rules_auto_pub="$file"
}

verify_release() {
  local dirs=() files=() pin got sig cand verifier="" f
  while [ $# -gt 0 ]; do
    [ "$1" != "--" ] || { shift; break; }
    dirs+=("$1"); shift
  done
  files=("$@")
  [ -f "$manifest" ] || die "manifest $manifest not found"
  [ -n "$release_pub" ] || die "--release-pub FILE is required with --manifest"
  [ -f "$release_pub" ] || die "release public key $release_pub not found"
  sig="$(dirname "$manifest")/SHA256SUMS.sig"
  [ -f "$sig" ] || die "$sig not found: a manifest without its signature proves nothing about the release. Nothing was changed."

  pin="$wea_release_pub_pin"
  if [ -n "${release_pub_sha256:-}" ]; then
    pin="$(printf '%s' "$release_pub_sha256" | tr 'A-F' 'a-f')"
    [[ "$pin" =~ ^[0-9a-f]{64}$ ]] || die "--release-pub-sha256: not 64 hex digits"
  fi
  got="$(vr_hash "$release_pub")"
  [ "$got" = "$pin" ] || die "$release_pub has SHA-256 $got, not the pinned release key $pin. Nothing was changed."

  if [ -n "${packsign:-}" ]; then
    [ -x "$packsign" ] || die "--packsign $packsign is not an executable file"
    ! vr_inside "$packsign" ${dirs[@]+"${dirs[@]}"} || die "--packsign $packsign is in the bundle being verified; use one from another source"
    "$packsign" verify-manifest -pub "$release_pub" -manifest "$manifest" -sig "$sig" >/dev/null \
      || die "SHA256SUMS.sig does not verify against $release_pub. Nothing was changed."
    verifier="$packsign"
  else
    local rc=0
    vr_openssl "$release_pub" "$manifest" "$sig" || rc=$?
    case "$rc" in
      0) verifier="openssl" ;;
      1) die "SHA256SUMS.sig does not verify against $release_pub. Nothing was changed." ;;
    esac
  fi
  if [ -z "$verifier" ]; then
    cand="$(command -v packsign 2>/dev/null || true)"
    if [ -n "$cand" ] && [ -x "$cand" ] && ! vr_inside "$cand" ${dirs[@]+"${dirs[@]}"}; then
      "$cand" verify-manifest -pub "$release_pub" -manifest "$manifest" -sig "$sig" >/dev/null \
        || die "SHA256SUMS.sig does not verify against $release_pub. Nothing was changed."
      verifier="$cand"
    fi
  fi
  [ -n "$verifier" ] || die "nothing here can check SHA256SUMS.sig without trusting the bundle: install OpenSSL 3, or pass --packsign FILE naming a packsign from another source (not the one in the bundle). Nothing was changed."
  echo "${vr_name:-verify-release.sh}: release manifest signature verified ($verifier, key $pin)"

  # A line vouches for the file it names: the hash must be listed for this
  # program, "HASH  linux-ARCH/NAME", not for another file of a release.
  for f in ${files[@]+"${files[@]}"}; do
    got="$(vr_hash "$f")"
    vr_listed "$manifest" "$got" "$(basename "$f")" \
      || die "$f SHA-256 $got is not in $manifest as $(basename "$f"). The release is not authentic. Nothing was changed."
  done
}
