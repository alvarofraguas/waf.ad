#!/usr/bin/env bash
# Build the Windows .msi of a release with wixl (msitools), on macOS or Linux,
# from packaging/windows/wea.wxs.
#
#   scripts/package-windows.sh --version TAG --dist DIR [--out DIR] [--test-build]
#
# DIR is a release directory from scripts/release.sh whose Windows programs
# are already Authenticode-signed (the .msi carries them as they are) and
# which holds SHA256SUMS, SHA256SUMS.sig and release.pub. The .msi itself is
# signed afterwards, like the programs.
#
# Windows Installer compares only the first three version fields, so a tag
# maps to MAJOR.MINOR.BUILD with BUILD = PATCH*1000 + N for vM.m.p-beta.N
# (N 1..499), PATCH*1000 + 500 + N for vM.m.p-rc.N (N 1..498), and
# PATCH*1000 + 999 for the release: v1.0.0-beta.1 is 1.0.1, v1.0.0-rc.1 is
# 1.0.501, v1.0.0 is 1.0.999, v1.0.1-beta.1 is 1.0.1001. Each upgrades the
# one before it. Only -beta.N and -rc.N pre-releases are accepted.
set -euo pipefail

die() { echo "package-windows.sh: $*" >&2; exit 1; }

version="" dist="" out="" test_build=0
while (($#)); do
	case $1 in
	--version) version=${2:-}; shift 2 ;;
	--dist) dist=${2:-}; shift 2 ;;
	--out) out=${2:-}; shift 2 ;;
	--test-build) test_build=1; shift ;;
	-h | --help) sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
	*) die "unknown option $1" ;;
	esac
done
[[ -n $version && -n $dist ]] || die "usage: package-windows.sh --version TAG --dist DIR [--out DIR]"
command -v wixl >/dev/null || die "wixl is needed (brew install msitools, or apt install wixl)"

if [[ $version =~ ^v([0-9]+)\.([0-9]+)\.([0-9]+)(-(beta|rc)\.([0-9]+))?$ ]]; then
	major=${BASH_REMATCH[1]} minor=${BASH_REMATCH[2]} patch=${BASH_REMATCH[3]}
	pre_kind=${BASH_REMATCH[5]:-} pre_num=${BASH_REMATCH[6]:-}
else
	die "version $version is not vMAJOR.MINOR.PATCH, vMAJOR.MINOR.PATCH-beta.N, or vMAJOR.MINOR.PATCH-rc.N"
fi
((major <= 255 && minor <= 255 && patch <= 64)) || die "version $version is out of the .msi version range"
case "$pre_kind" in
beta)
	((pre_num >= 1 && pre_num <= 499)) || die "beta.$pre_num is out of range (1..499)"
	build=$((patch * 1000 + pre_num))
	;;
rc)
	((pre_num >= 1 && pre_num <= 498)) || die "rc.$pre_num is out of range (1..498)"
	build=$((patch * 1000 + 500 + pre_num))
	;;
"")
	build=$((patch * 1000 + 999))
	;;
esac
msi_version="$major.$minor.$build"

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
# The deploy scripts a package carries come from this checkout: they must be
# the tag's. --test-build skips this for a test build of an unreleased tree.
if ((!test_build)); then
	git -C "$root" rev-parse -q --verify "$version^{commit}" >/dev/null || die "no tag $version here (--test-build for a test build)"
	git -C "$root" diff --quiet "$version" -- deploy ||
		die "deploy/ differs from $version; check out the tag (--test-build for a test build)"
fi
dist=$(cd "$dist" && pwd) || die "no directory $dist"
out=${out:-$dist/packages}
mkdir -p "$out"
out=$(cd "$out" && pwd)
bin="$dist/windows-amd64"
for f in "$bin/frontdoor.exe" "$bin/attach.exe" "$bin/agent.exe" "$bin/packsign.exe" "$dist/SHA256SUMS" "$dist/SHA256SUMS.sig" "$dist/release.pub" \
	"$bin/telemetry.pub" "$dist/rules-auto.pub"; do
	[[ -f $f ]] || die "$f is missing"
done
# Whether the signature verifies is for the signer to check, against the
# code-signing chain; here an unsigned program must not be packaged.
command -v osslsigncode >/dev/null || die "osslsigncode is needed to check the programs are signed"
for f in "$bin"/*.exe; do
	if grep -q 'No signature found' <<<"$(osslsigncode verify -in "$f" 2>&1)"; then
		die "$f is not Authenticode-signed; sign the programs before packaging"
	fi
done

# The product and package codes are derived from the tag: the same tag
# gives the same codes, and every tag gets its own.
guid() {
	local h
	h=$(printf '%s' "$1" | shasum -a 256 | cut -c1-32 | tr a-f A-F)
	echo "${h:0:8}-${h:8:4}-${h:12:4}-${h:16:4}-${h:20:12}"
}
name="web-edge-agent-${version#v}-x64.msi"
wixl -a x64 \
	-D "MsiVersion=$msi_version" -D "DisplayVersion=${version#v}" \
	-D "ProductCode=$(guid "web-edge-agent product $version")" \
	-D "PackageCode=$(guid "web-edge-agent package $version")" \
	-D "BinDir=$bin" -D "DeployDir=$root/deploy/windows" -D "ReleaseDir=$dist" \
	-o "$out/$name" "$root/packaging/windows/wea.wxs"
echo "$name ($msi_version)"
