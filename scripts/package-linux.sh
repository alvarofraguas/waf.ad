#!/usr/bin/env bash
# Build the Linux .deb and .rpm packages of a release with nFPM
# (packaging/nfpm.yaml). nFPM is a Go program pinned below and run with
# "go run", so the packages build the same on Linux and macOS with nothing
# else installed, and go.mod is not changed.
#
#   scripts/package-linux.sh --version TAG --dist DIR [--out DIR] [--format deb|rpm|all] [--test-build]
#
# DIR is a release directory from scripts/release.sh; each of linux-amd64 and
# linux-arm64 it holds gives one package per format. A pre-release tag
# (v1.0.0-rc.7) becomes 1.0.0~rc.7 in both formats, so 1.0.0 sorts after it.
# Every file's time is the tag commit's time, so the same tag gives the same
# package bytes on any machine.
set -euo pipefail

NFPM=github.com/goreleaser/nfpm/v2/cmd/nfpm@v2.41.1

die() { echo "package-linux.sh: $*" >&2; exit 1; }

version="" dist="" out="" test_build=0 format=all
while (($#)); do
	case $1 in
	--version) version=${2:-}; shift 2 ;;
	--dist) dist=${2:-}; shift 2 ;;
	--out) out=${2:-}; shift 2 ;;
	--test-build) test_build=1; shift ;;
	--format) format=${2:-}; shift 2 ;;
	-h | --help) sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
	*) die "unknown option $1" ;;
	esac
done
[[ -n $version && -n $dist ]] || die "usage: package-linux.sh --version TAG --dist DIR [--out DIR] [--format deb|rpm|all]"
[[ ${version#v} =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || die "version $version is not vMAJOR.MINOR.PATCH[-PRERELEASE]"
case $format in deb) formats=(deb) ;; rpm) formats=(rpm) ;; all) formats=(deb rpm) ;; *) die "--format is deb, rpm or all" ;; esac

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

# The time of every file in the package: the tag's commit when the tag
# exists here, otherwise SOURCE_DATE_EPOCH, otherwise HEAD.
if git -C "$root" rev-parse -q --verify "$version^{commit}" >/dev/null; then
	epoch=$(git -C "$root" show -s --format=%ct "$version^{commit}")
else
	epoch=${SOURCE_DATE_EPOCH:-$(git -C "$root" show -s --format=%ct HEAD)}
fi

# "go run" fetches the pinned nFPM and checks it against the Go checksum
# database. A setting that skips that check is refused.
[[ $(go env GOSUMDB) != off ]] || die "GOSUMDB is off: the pinned nFPM would not be checked against the checksum database"
for v in GONOSUMDB GOPRIVATE GOINSECURE GOFLAGS; do
	val=$(go env "$v")
	[[ -z $val ]] || die "$v is set ($val): the pinned nFPM would not be checked as fetched; unset it (go env -u $v)"
done

built=0
for arch in amd64 arm64; do
	bin="$dist/linux-$arch"
	[[ -d $bin ]] || continue
	for p in frontdoor attach agent; do
		[[ -x $bin/$p ]] || die "$bin/$p is missing or not executable"
	done
	[[ -f $bin/telemetry.pub ]] || die "$bin/telemetry.pub is missing: $dist is not a build of scripts/release.sh"
	for f in "${formats[@]}"; do
		# nFPM does not expand variables in file paths: the binary
		# directory is written into a copy of the config.
		cfg=$(mktemp "$root/packaging/.nfpm-XXXXXX")
		sed "s|\${WEA_BIN_DIR}|$bin|g" "$root/packaging/nfpm.yaml" >"$cfg"
		if ! (cd "$root" && WEA_VERSION=${version#v} WEA_ARCH=$arch SOURCE_DATE_EPOCH=$epoch \
			go run "$NFPM" package --config "$cfg" --packager "$f" --target "$out/") >/dev/null; then
			rm -f "$cfg"
			die "nfpm could not build the $arch $f package"
		fi
		rm -f "$cfg"
		built=$((built + 1))
	done
done
((built)) || die "$dist holds no linux-amd64 or linux-arm64 directory"
# GitHub stores a release file named with "~" under "." instead, so the
# files are named that way here and the signed manifest names them as they
# are published. The version inside each package keeps "~", which is what
# makes 1.0.0 sort after 1.0.0~rc.N.
shopt -s nullglob
for f in "$out"/*~*.deb "$out"/*~*.rpm; do
	mv -f "$f" "${f//\~/.}"
done
for f in "$out"/*.deb "$out"/*.rpm; do
	echo "${f##*/}"
done
