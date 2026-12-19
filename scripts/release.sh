#!/usr/bin/env bash
# Release build: every program in cmd/, for every supported target, from one
# clean tagged commit, with the toolchain pinned in go.mod.
#
#   scripts/release.sh vX.Y.Z[-pre] [-o DIR] [--sign KEY]
#
# Output (default DIR is dist/<tag>, which .gitignore already covers):
#   DIR/linux-amd64/<program>        DIR/linux-arm64/<program>
#   DIR/windows-amd64/<program>.exe
#   DIR/<target>/telemetry.pub  the key telemetry is sealed to, in each of them
#   DIR/rules-auto.pub the key automated rules updates are verified with
#   DIR/RELEASE        tag, commit, toolchain, targets, programs
#   DIR/sbom.cdx.json  CycloneDX list of the toolchain, the modules and the files
#   DIR/SHA256SUMS     SHA-256 of every file above
#   DIR/SHA256SUMS.sig detached ed25519 signature (when --sign KEY is given)
#
# The same commit and tag give byte-identical files on any machine: the build
# uses -trimpath, an empty build id, CGO_ENABLED=0 and exactly the toolchain
# named in go.mod, and nothing in the output carries a clock time, a host name
# or a path of the build machine.
#
# The script refuses, and writes nothing to DIR, when:
#   - the tag is not a plain semantic version, does not exist, or does not
#     point at HEAD;
#   - the working tree has a modified, staged or untracked file;
#   - go.mod pins no toolchain, pins one older than MIN_TOOLCHAIN, or the go
#     command cannot run exactly the pinned one;
#   - the Go environment would change the output (GOFLAGS, GOEXPERIMENT, ...);
#   - a target does not have the same programs as the others;
#   - one of the two public keys of a release is not in deploy/keys;
#   - a built file does not carry the pinned toolchain, this commit, the tag
#     as its version, or prints anything but the tag for -version;
#   - DIR already holds a build of another commit (a release is one commit for
#     every OS), or a build of this commit with different bytes.
#
# It makes no network call of its own. The go command downloads the pinned
# toolchain or a module only when the local caches lack them. Vulnerability
# and test checks are not run here: CI and `make release` run them first.
#
# Portable: bash 3.2 + BSD or GNU userland.

set -euo pipefail

# The oldest toolchain a release may be built with. go.mod may pin a newer
# one; lowering the pin below this is refused. Raise both together.
MIN_TOOLCHAIN="go1.26.12"

# Every release is built for all of these, never for a subset.
TARGETS="linux/amd64 linux/arm64 windows/amd64"

die() {
  echo "release: refused: $*" >&2
  exit 1
}

usage() {
  sed -n '2,13p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//' >&2
  exit 2
}

tag=""
out=""
sign_key=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help) usage ;;
    -o) [[ $# -ge 2 ]] || usage; out="$2"; shift 2 ;;
    --sign) [[ $# -ge 2 ]] || usage; sign_key="$2"; shift 2 ;;
    -*) echo "release: unknown option $1" >&2; usage ;;
    *) [[ -z "$tag" ]] || usage; tag="$1"; shift ;;
  esac
done
[[ -n "$tag" ]] || usage
if [[ -n "$sign_key" ]]; then
  [[ -f "$sign_key" ]] || die "--sign: key file $sign_key not found"
fi

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(git -C "$script_dir" rev-parse --show-toplevel 2>/dev/null)" \
  || die "scripts/release.sh is not inside a git checkout"
cd "$root"

# --- the tag -----------------------------------------------------------------

semver='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$'
[[ "$tag" =~ $semver ]] || die "tag '$tag' is not vMAJOR.MINOR.PATCH or vMAJOR.MINOR.PATCH-PRERELEASE"
[[ ${#tag} -le 64 ]] || die "tag '$tag' is longer than the 64 bytes a version stamp carries"

head="$(git rev-parse --verify -q 'HEAD^{commit}')" || die "the checkout has no commit"
tag_commit="$(git rev-parse --verify -q "refs/tags/$tag^{commit}")" \
  || die "tag $tag does not exist in this checkout (create it on the release commit first)"
[[ "$tag_commit" == "$head" ]] \
  || die "tag $tag points at $tag_commit but HEAD is $head; check out the tag"

# --- the tree ----------------------------------------------------------------

tree_state() { git status --porcelain --untracked-files=all; }

dirty="$(tree_state)"
if [[ -n "$dirty" ]]; then
  printf '%s\n' "$dirty" | head -n 20 >&2
  die "the working tree is not clean (modified, staged or untracked files above)"
fi

# --- the keys of a release -------------------------------------------------------

# Every release ships the two public keys of deploy/keys: the installers
# place them from the bundle, and a host without them sends no telemetry and
# takes no automated rules update. There is no release without them.
KEY_TELEMETRY="deploy/keys/telemetry.pub"
KEY_RULES_AUTO="deploy/keys/rules-auto.pub"
for key in "$KEY_TELEMETRY" "$KEY_RULES_AUTO"; do
  [[ -f "$key" && ! -L "$key" && -s "$key" ]] \
    || die "$key is not in the tree: a release ships both public keys of deploy/keys (the key telemetry is sealed to and the key automated rules updates are verified with)"
  git ls-files --error-unmatch -- "$key" >/dev/null 2>&1 \
    || die "$key is not a file of this commit"
done

# --- the output directory ------------------------------------------------------

[[ -n "$out" ]] || out="dist/$tag"
case "$out" in
  /*) ;;
  *) out="$root/$out" ;;
esac
case "$out" in
  "$root"|"$root/") die "the output directory cannot be the checkout itself" ;;
  "$root"/*)
    git check-ignore -q "$out" \
      || die "output directory $out is inside the checkout and not ignored by git; it would make the tree dirty"
    ;;
esac
if [[ -e "$out" ]]; then
  [[ -d "$out" ]] || die "$out exists and is not a directory"
  if [[ -n "$(ls -A "$out")" ]]; then
    [[ -f "$out/RELEASE" && -f "$out/SHA256SUMS" ]] \
      || die "$out is not empty and is not a finished release build; choose another directory or remove it"
    old_commit="$(awk '$1=="commit"{print $2}' "$out/RELEASE")"
    [[ "$old_commit" == "$head" ]] \
      || die "$out holds a build of commit ${old_commit:-unknown}, HEAD is $head; one release is one commit for every OS. Remove $out to build again"
  fi
fi

# --- the toolchain -------------------------------------------------------------

# Prints "MAJOR MINOR PATCH" for goMAJOR.MINOR.PATCH; fails on anything else
# (release candidates, development builds, custom suffixes).
go_triple() {
  local re='^go([0-9]+)\.([0-9]+)\.([0-9]+)$'
  [[ "$1" =~ $re ]] || return 1
  echo "$((10#${BASH_REMATCH[1]})) $((10#${BASH_REMATCH[2]})) $((10#${BASH_REMATCH[3]}))"
}

# older A B: true when toolchain A is older than toolchain B.
older() {
  local a b
  a="$(go_triple "$1")" || return 2
  b="$(go_triple "$2")" || return 2
  # shellcheck disable=SC2086
  set -- $a $b
  [[ $1 -lt $4 ]] && return 0
  [[ $1 -gt $4 ]] && return 1
  [[ $2 -lt $5 ]] && return 0
  [[ $2 -gt $5 ]] && return 1
  [[ $3 -lt $6 ]]
}

pinned="$(awk '$1=="toolchain"{print $2}' go.mod)"
[[ -n "$pinned" ]] || die "go.mod has no toolchain line; a release needs a pinned toolchain"
go_triple "$pinned" >/dev/null || die "go.mod toolchain '$pinned' is not a released Go version (goMAJOR.MINOR.PATCH)"
if older "$pinned" "$MIN_TOOLCHAIN"; then
  die "go.mod pins $pinned, older than $MIN_TOOLCHAIN (the first toolchain without the known standard-library findings)"
fi

command -v go >/dev/null 2>&1 || die "the go command is not installed"

# Exactly the pinned toolchain: the go command runs it, fetching it when the
# local one differs, or fails. Never "this version or newer".
export GOTOOLCHAIN="$pinned"
export CGO_ENABLED=0
export GOFLAGS=-mod=readonly
export GOWORK=off
export GOAMD64=v1
export GOARM64=v8.0
unset GOOS GOARCH GOEXPERIMENT GOFIPS140 GO386 GOARM GODEBUG GOROOT

running="$(go env GOVERSION 2>&1)" || die "the go command cannot run $pinned: $running"
[[ "$running" == "$pinned" ]] \
  || die "the go command runs $running, go.mod pins $pinned (install $pinned or allow the go command to fetch it)"

# Settings that change the bytes of a build can also come from the user's
# `go env -w` file. Check what is in force, not what this script exported.
expect_env() {
  local got
  got="$(go env "$1")"
  [[ "$got" == "$2" ]] || die "go env $1 is '$got', a release needs '$2' (check \`go env -w\` settings and the environment)"
}
expect_env CGO_ENABLED 0
expect_env GOFLAGS -mod=readonly
expect_env GOEXPERIMENT ""
expect_env GOFIPS140 off
expect_env GOAMD64 v1
expect_env GOARM64 v8.0
expect_env GOWORK off

module="$(go list -m)"
host_os="$(go env GOHOSTOS)"
host_arch="$(go env GOHOSTARCH)"

# --- the programs --------------------------------------------------------------

programs_for() {
  GOOS="${1%/*}" GOARCH="${1#*/}" go list -f '{{if eq .Name "main"}}{{.ImportPath}}{{end}}' ./cmd/... \
    | LC_ALL=C sort
}

packages=""
for target in $TARGETS; do
  found="$(programs_for "$target")"
  [[ -n "$found" ]] || die "no program in cmd/ builds for $target"
  if [[ -z "$packages" ]]; then
    packages="$found"
  elif [[ "$found" != "$packages" ]]; then
    die "$target does not build the same programs as the other targets"
  fi
done
programs="$(printf '%s\n' "$packages" | sed 's|.*/||' | tr '\n' ' ' | sed 's/ $//')"

# --- build ---------------------------------------------------------------------

mkdir -p "$(dirname "$out")"
stage="$(mktemp -d "$(dirname "$out")/.release-stage.XXXXXX")"
trap 'rm -rf "$stage"' EXIT

fips_env=()
if [[ "${WEA_FIPS:-0}" == "1" ]]; then
  fips_env=(GOFIPS140=v1.0.0)
  echo "release: FIPS 140-3 mode enabled (GOFIPS140=v1.0.0)"
fi

for target in $TARGETS; do
  os="${target%/*}"
  arch="${target#*/}"
  echo "release: building $tag for $target with $pinned"
  mkdir "$stage/$os-$arch"
  # shellcheck disable=SC2086
  env "${fips_env[@]}" GOOS="$os" GOARCH="$arch" go build -trimpath -buildvcs=true \
    -ldflags "-s -w -X $module/internal/build.Version=$tag -buildid=" \
    -o "$stage/$os-$arch/" $packages
done

# The commit and the tree must be what they were before the first build.
[[ "$(git rev-parse --verify -q 'HEAD^{commit}')" == "$head" ]] || die "HEAD moved during the build"
[[ -z "$(tree_state)" ]] || die "the working tree changed during the build"

# --- verify every file -----------------------------------------------------------

for target in $TARGETS; do
  os="${target%/*}"
  arch="${target#*/}"
  ext=""
  [[ "$os" == "windows" ]] && ext=".exe"
  for program in $programs; do
    file="$stage/$os-$arch/$program$ext"
    [[ -f "$file" ]] || die "$os-$arch/$program$ext was not built"
    info="$(go version -m "$file")" || die "cannot read the build record of $os-$arch/$program$ext"
    # Fields of the record, tab separated: "build KEY=VALUE", "mod PATH VERSION".
    field() { printf '%s\n' "$info" | awk -F'\t' -v k="$1" '$2=="build" && index($3, k"=")==1 {print substr($3, length(k)+2)}'; }
    # The first line, without a pipe into head: with pipefail, printf's
    # broken pipe on a long record failed the build.
    built_with="${info%%$'\n'*}"
    built_with="${built_with##*: }"
    [[ "$built_with" == "$pinned" ]] || die "$os-$arch/$program$ext was built with $built_with, not $pinned"
    [[ "$(field vcs.revision)" == "$head" ]] || die "$os-$arch/$program$ext carries commit '$(field vcs.revision)', not $head"
    [[ "$(field vcs.modified)" == "false" ]] || die "$os-$arch/$program$ext was built from a modified tree"
    [[ "$(field GOOS)" == "$os" && "$(field GOARCH)" == "$arch" ]] || die "$os-$arch/$program$ext is a $(field GOOS)/$(field GOARCH) program"
    [[ "$(field CGO_ENABLED)" == "0" ]] || die "$os-$arch/$program$ext was built with cgo"
    [[ "$(field -trimpath)" == "true" ]] || die "$os-$arch/$program$ext was built without -trimpath"
    mod_version="$(printf '%s\n' "$info" | awk -F'\t' '$2=="mod"{print $4}')"
    [[ "$mod_version" == "$tag" ]] \
      || die "$os-$arch/$program$ext records module version '$mod_version', not $tag (another version tag on this commit, or a tag the go command does not accept)"
    LC_ALL=C grep -a -q -F -- "$tag" "$file" || die "$os-$arch/$program$ext does not contain the version stamp $tag"
    # A program for this machine can be run: its -version line is the proof.
    if [[ "$os" == "$host_os" && "$arch" == "$host_arch" ]]; then
      line="$("$file" -version 2>&1)" || die "$program -version failed: $line"
      [[ "$line" == "$program $tag $os/$arch" ]] || die "$program -version printed '$line', expected '$program $tag $os/$arch'"
    fi
  done
  # Nothing but the programs.
  count="$(find "$stage/$os-$arch" -type f | wc -l | tr -d ' ')"
  # shellcheck disable=SC2086
  set -- $programs
  [[ "$count" -eq $# ]] || die "$os-$arch holds $count files, expected $#"
done

# --- manifest, SBOM, checksums -----------------------------------------------------

if command -v sha256sum >/dev/null 2>&1; then
  sha256() { sha256sum "$@"; }
elif command -v shasum >/dev/null 2>&1; then
  sha256() { shasum -a 256 "$@"; }
else
  die "neither sha256sum nor shasum is installed"
fi

commit_time="$(git show -s --format=%cI "$head")"

{
  echo "tag $tag"
  echo "commit $head"
  echo "commit_time $commit_time"
  echo "toolchain $pinned"
  echo "module $module"
  echo "targets $TARGETS"
  echo "programs $programs"
} > "$stage/RELEASE"

binaries="$(cd "$stage" && find . -type f -path './*-*/*' | sed 's|^\./||' | LC_ALL=C sort)"

# Modules linked into any program: "path version sum", from the build records.
deps="$(
  for f in $binaries; do go version -m "$stage/$f"; done \
    | awk -F'\t' '$2=="dep"{print $3, $4, $5}' | LC_ALL=C sort -u
)"
safe='^[A-Za-z0-9._/+:=@-]+$'
{
  echo '{'
  echo '  "bomFormat": "CycloneDX",'
  echo '  "specVersion": "1.5",'
  echo '  "version": 1,'
  echo '  "metadata": {'
  echo "    \"timestamp\": \"$commit_time\","
  echo '    "component": {'
  echo '      "type": "application",'
  echo "      \"bom-ref\": \"pkg:golang/$module@$tag\","
  echo "      \"name\": \"$module\","
  echo "      \"version\": \"$tag\","
  echo "      \"purl\": \"pkg:golang/$module@$tag\""
  echo '    },'
  echo '    "properties": ['
  echo "      {\"name\": \"wea:commit\", \"value\": \"$head\"},"
  echo "      {\"name\": \"wea:toolchain\", \"value\": \"$pinned\"},"
  echo "      {\"name\": \"wea:targets\", \"value\": \"$TARGETS\"}"
  echo '    ]'
  echo '  },'
  echo '  "components": ['
  echo '    {'
  echo '      "type": "library",'
  echo "      \"bom-ref\": \"pkg:golang/stdlib@v${pinned#go}\","
  echo '      "name": "stdlib",'
  echo "      \"version\": \"v${pinned#go}\","
  echo "      \"purl\": \"pkg:golang/stdlib@v${pinned#go}\""
  echo '    }'
  if [[ -n "$deps" ]]; then
    printf '%s\n' "$deps" | while read -r path version sum; do
      [[ "$path" =~ $safe && "$version" =~ $safe && "$sum" =~ $safe ]] || exit 1
      echo '    ,{'
      echo '      "type": "library",'
      echo "      \"bom-ref\": \"pkg:golang/$path@$version\","
      echo "      \"name\": \"$path\","
      echo "      \"version\": \"$version\","
      echo "      \"purl\": \"pkg:golang/$path@$version\","
      echo "      \"properties\": [{\"name\": \"wea:go-sum\", \"value\": \"$sum\"}]"
      echo '    }'
    done
  fi
  for f in $binaries; do
    [[ "$f" =~ $safe ]] || exit 1
    sum="$(sha256 "$stage/$f" | awk '{print $1}')"
    echo '    ,{'
    echo '      "type": "file",'
    echo "      \"bom-ref\": \"file:$f\","
    echo "      \"name\": \"$f\","
    echo "      \"version\": \"$tag\","
    echo "      \"hashes\": [{\"alg\": \"SHA-256\", \"content\": \"$sum\"}]"
    echo '    }'
  done
  echo '  ]'
  echo '}'
} > "$stage/sbom.cdx.json" || die "could not write the SBOM (a module or file name with an unexpected character)"

# --- deploy scripts and units in the manifest -----------------------------------------

deploy_dir="$stage/deploy"
mkdir -p "$deploy_dir/linux/agent" "$deploy_dir/linux/watch" "$deploy_dir/windows/agent"

# Every script and unit under deploy/ ships, so a new one (preflight.sh,
# upgrade-frontdoor.sh, ...) cannot be left out of a release by a list that was
# not updated. Tests, test fixtures and READMEs stay in the repository.
for sub in linux linux/agent linux/watch windows windows/agent; do
  [[ -d "$root/deploy/$sub" ]] || continue
  for f in "$root/deploy/$sub"/*.sh "$root/deploy/$sub"/*.ps1 "$root/deploy/$sub"/*.service "$root/deploy/$sub"/*.target; do
    [[ -f "$f" ]] || continue
    case "$(basename "$f")" in netns-in-docker.sh|*_test.*) continue ;; esac
    mkdir -p "$deploy_dir/$sub"
    cp "$f" "$deploy_dir/$sub/"
  done
done

deploy_files="$(cd "$stage" && find deploy -type f | LC_ALL=C sort)"

# --- the public keys ---------------------------------------------------------------

# The key telemetry is sealed to goes beside the programs of every target,
# where the agent's installer looks for it, and the automation key beside
# the manifest. Both are listed in the manifest by the names the installers
# check them under: "<target>/telemetry.pub" and "rules-auto.pub".
key_files=""
for target in $TARGETS; do
  os="${target%/*}"
  arch="${target#*/}"
  cp "$root/$KEY_TELEMETRY" "$stage/$os-$arch/telemetry.pub"
  chmod 644 "$stage/$os-$arch/telemetry.pub"
  key_files="$key_files $os-$arch/telemetry.pub"
done
cp "$root/$KEY_RULES_AUTO" "$stage/rules-auto.pub"
chmod 644 "$stage/rules-auto.pub"
key_files="$key_files rules-auto.pub"

(
  cd "$stage"
  # shellcheck disable=SC2086
  sha256 $binaries $key_files $deploy_files RELEASE sbom.cdx.json | sed 's/ \*/  /'
) > "$stage/SHA256SUMS.tmp"
mv "$stage/SHA256SUMS.tmp" "$stage/SHA256SUMS"

# --- sign the manifest ----------------------------------------------------------------

if [[ -n "$sign_key" ]]; then
  # The packsign of this build, or one built from this tree: never one
  # found on PATH, which could be any program that writes a signature file.
  packsign_cmd="$stage/$host_os-$host_arch/packsign"
  if [[ ! -x "$packsign_cmd" ]]; then
    # The build host is not a release target (a Mac, say): build packsign for
    # it, with the same pinned toolchain, outside the release directory.
    packsign_cmd="$(mktemp -d)/packsign"
    (cd "$root" && CGO_ENABLED=0 GOOS="$host_os" GOARCH="$host_arch" go build -trimpath -o "$packsign_cmd" ./cmd/packsign) \
      || die "packsign for this build host ($host_os/$host_arch) could not be built for --sign"
  fi
  "$packsign_cmd" sign-manifest -key "$sign_key" -manifest "$stage/SHA256SUMS" -sig "$stage/SHA256SUMS.sig"
  echo "release: SHA256SUMS.sig: signed with $(basename "$sign_key")"
fi

# --- put it in place -----------------------------------------------------------------

if [[ -f "$out/SHA256SUMS" ]]; then
  # A build of this same commit is already there: it must be these bytes.
  # Compared by SHA-256: a comparison tool that is not there must not read
  # as a difference.
  if [[ "$(sha256 <"$out/SHA256SUMS")" != "$(sha256 <"$stage/SHA256SUMS")" ]]; then
    diff "$out/SHA256SUMS" "$stage/SHA256SUMS" >&2 || true
    die "$out holds a build of this commit with different bytes; the build is not reproducible here. Nothing was replaced"
  fi
  (cd "$out" && sha256 -c SHA256SUMS >/dev/null) \
    || die "$out no longer matches its own SHA256SUMS. Nothing was replaced"
  echo "release: $out already holds this build, byte for byte"
else
  rmdir "$out" 2>/dev/null || true
  mv "$stage" "$out"
  trap - EXIT
  # mktemp made the directory private to this user; a release is read by others.
  chmod 755 "$out"
fi

echo "release: $tag ($head) built with $pinned in $out"
cat "$out/SHA256SUMS"
if [[ -f "$out/SHA256SUMS.sig" ]]; then
  echo "release: SHA256SUMS.sig present (detached ed25519 signature)"
fi
