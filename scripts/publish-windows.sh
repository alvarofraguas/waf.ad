#!/usr/bin/env bash
# Publish the Windows part of a release the CI release job left as a draft.
#
#   scripts/publish-windows.sh vX.Y.Z[-pre] DIR CHAIN.pem [RELEASE.pub] --sign RELEASE.key
#
# DIR is the operator's build of the tag (scripts/release.sh), after the
# Windows programs were Authenticode-signed and SHA256SUMS signed again.
# CHAIN.pem is the code-signing chain osslsigncode verifies against.
# RELEASE.key is the release signing key (packsign keygen): it signs
# SHA256SUMS.archives, so the archives and packages people download are
# covered by the release signature too, not only the files in them.
#
# The script refuses, and changes nothing on GitHub, when:
#   - the release of the tag is not a draft;
#   - a Windows program is not Authenticode-signed, or does not verify;
#   - SHA256SUMS does not match DIR, or SHA256SUMS.sig does not verify;
#   - a Linux line of the draft's manifest differs from DIR's (the CI build
#     and this one are not the same files);
#   - a draft archive holds a file that is not the one of the same name in
#     DIR (by the signed SHA256SUMS), lacks one, holds anything else, or is
#     not one of the archives the CI job makes;
#   - DIR/packages holds an .msi that is not Authenticode-signed, or a
#     package the signed SHA256SUMS does not name.
# Then it uploads the Windows archive, the native packages of DIR/packages
# (.msi, .deb, .rpm), the full SHA256SUMS and its signature, and
# SHA256SUMS.archives over every archive and package with its signature
# SHA256SUMS.archives.sig, and publishes the release.
#
# SOURCE_DATE_EPOCH, when set, is the time of the files in the Windows
# archive; otherwise the tag's commit time.
set -euo pipefail

die() { echo "publish-windows.sh: $*" >&2; exit 1; }
usage="usage: publish-windows.sh TAG DIR CHAIN.pem [RELEASE.pub] --sign RELEASE.key"
sign_key="" args=()
while (($#)); do
	case $1 in
	--sign) [[ $# -ge 2 ]] || die "$usage"; sign_key=$2; shift 2 ;;
	-h | --help) sed -n '2,29p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
	*) args+=("$1"); shift ;;
	esac
done
((${#args[@]} >= 3 && ${#args[@]} <= 4)) || die "$usage"
tag=${args[0]} dir=${args[1]} chain=${args[2]}
pub=${args[3]:-$dir/release.pub}
[[ -n $sign_key ]] || die "--sign RELEASE.key is required: the archives are published with a signature over them"
[[ -f $sign_key ]] || die "--sign: $sign_key not found"
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)

tar=tar
grep -q 'GNU tar' <<<"$(tar --version 2>/dev/null)" || tar=gtar
command -v "$tar" >/dev/null || die "GNU tar is needed (gtar on macOS)"
command -v osslsigncode >/dev/null || die "osslsigncode is needed"
[[ -f $dir/SHA256SUMS && -f $dir/SHA256SUMS.sig && -f $pub ]] || die "$dir needs SHA256SUMS, SHA256SUMS.sig and the release key"
# The two public keys of a release (scripts/release.sh puts them there): the
# installers stop on a release whose manifest lists a key it does not hold.
[[ -f $dir/rules-auto.pub && -f $dir/windows-amd64/telemetry.pub ]] ||
	die "$dir lacks rules-auto.pub or windows-amd64/telemetry.pub: it is not a build of scripts/release.sh"

draft=$(gh release view "$tag" --json isDraft -q .isDraft) || die "no release $tag on GitHub"
[[ $draft == true ]] || die "release $tag is already published"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# packsign from this checkout, never one found on PATH.
(cd "$root" && CGO_ENABLED=0 go build -trimpath -o "$work/packsign" ./cmd/packsign) || die "packsign could not be built from $root"
packsign=$work/packsign

shopt -s nullglob
exes=("$dir"/windows-amd64/*.exe)
((${#exes[@]})) || die "no Windows programs in $dir"
for e in "${exes[@]}"; do
	grep -q '^Signature verification: ok' <<<"$(osslsigncode verify -CAfile "$chain" "$e" 2>&1)" ||
		die "$e is not Authenticode-signed or does not verify"
done
(cd "$dir" && shasum -a 256 -c --quiet SHA256SUMS) || die "SHA256SUMS does not match $dir"
packages=("$dir"/packages/*.msi "$dir"/packages/*.deb "$dir"/packages/*.rpm)
for p in "${packages[@]}"; do
	grep -q "  packages/${p##*/}\$" "$dir/SHA256SUMS" || die "the signed SHA256SUMS does not name packages/${p##*/}"
	if [[ $p == *.msi ]]; then
		grep -q '^Signature verification: ok' <<<"$(osslsigncode verify -CAfile "$chain" "$p" 2>&1)" ||
			die "$p is not Authenticode-signed or does not verify"
	fi
done
"$packsign" verify-manifest -pub "$pub" -manifest "$dir/SHA256SUMS" -sig "$dir/SHA256SUMS.sig" >/dev/null ||
	die "SHA256SUMS.sig does not verify"

gh release download "$tag" -D "$work/draft" -p SHA256SUMS -p '*.tar.gz'
while read -r line; do
	grep -qxF "$line" "$dir/SHA256SUMS" || die "the draft's manifest line differs from this build: $line"
done <"$work/draft/SHA256SUMS"
echo "draft's $(wc -l <"$work/draft/SHA256SUMS" | tr -d ' ') manifest lines match this build"

# The draft's archives: each must hold exactly the files of its
# target in DIR, by the signed SHA256SUMS, with RELEASE, sbom.cdx.json,
# rules-auto.pub and the draft's SHA256SUMS, and nothing else.
drafts=("$work/draft"/*.tar.gz)
((${#drafts[@]})) || die "the draft holds no archive"
for archive in "${drafts[@]}"; do
	name=${archive##*/}
	target=${name#web-edge-agent-"$tag"-}
	target=${target%.tar.gz}
	[[ $name == "web-edge-agent-$tag-$target.tar.gz" && $target =~ ^linux-(amd64|arm64)$ ]] ||
		die "the draft holds an archive the CI job does not make: $name"
	unpacked="$work/unpacked/$target"
	mkdir -p "$unpacked"
	"$tar" -xzf "$archive" -C "$unpacked" || die "$name does not unpack"
	[[ -z $(find "$unpacked" ! -type f ! -type d) ]] || die "$name holds a link or a special file"
	listed=$(grep -c "  $target/" "$dir/SHA256SUMS" || true)
	found=0
	while IFS= read -r -d '' f; do
		rel=${f#"$unpacked"/}
		case $rel in
		SHA256SUMS)
			[[ "$(shasum -a 256 <"$f")" == "$(shasum -a 256 <"$work/draft/SHA256SUMS")" ]] || die "$name: its SHA256SUMS is not the draft's"
			continue
			;;
		RELEASE | sbom.cdx.json | rules-auto.pub) ;;
		"$target"/*) found=$((found + 1)) ;;
		*) die "$name holds $rel, which is not part of a $target archive" ;;
		esac
		sum=$(shasum -a 256 "$f" | cut -d' ' -f1)
		grep -qxF "$sum  $rel" "$dir/SHA256SUMS" || die "$name: $rel is not the file of this build (SHA-256 $sum)"
	done < <(find "$unpacked" -type f -print0)
	[[ $found -eq $listed ]] || die "$name holds $found files of $target, the signed SHA256SUMS lists $listed"
	[[ -f $unpacked/rules-auto.pub ]] || die "$name lacks rules-auto.pub, which the signed SHA256SUMS lists"
	echo "$name: every file is the one of this build"
done

when=$(git -C "$root" show -s --format=%cI "$tag^{commit}" 2>/dev/null || true)
[[ -z ${SOURCE_DATE_EPOCH:-} ]] || when="@$SOURCE_DATE_EPOCH"
[[ -n $when ]] || die "no tag $tag in $root (or set SOURCE_DATE_EPOCH)"
win="$work/web-edge-agent-$tag-windows-amd64.tar.gz"
"$tar" --sort=name --owner=0 --group=0 --numeric-owner --mtime="$when" \
	-C "$dir" -cf - windows-amd64 RELEASE SHA256SUMS SHA256SUMS.sig rules-auto.pub sbom.cdx.json | gzip -n >"$win"
cp "$win" "$work/draft/"
((${#packages[@]} == 0)) || cp "${packages[@]}" "$work/draft/"
(cd "$work/draft" && shasum -a 256 ./*.tar.gz ./*.deb ./*.rpm ./*.msi 2>/dev/null | sed 's|\./||' >"$work/SHA256SUMS.archives")
"$packsign" sign-manifest -key "$sign_key" -manifest "$work/SHA256SUMS.archives" -sig "$work/SHA256SUMS.archives.sig" >/dev/null ||
	die "SHA256SUMS.archives could not be signed"
"$packsign" verify-manifest -pub "$pub" -manifest "$work/SHA256SUMS.archives" -sig "$work/SHA256SUMS.archives.sig" >/dev/null ||
	die "SHA256SUMS.archives.sig does not verify with $pub: --sign is not the release key"

gh release upload "$tag" --clobber "$win" ${packages[@]+"${packages[@]}"} "$dir/SHA256SUMS" "$dir/SHA256SUMS.sig" "$dir/rules-auto.pub" \
	"$work/SHA256SUMS.archives" "$work/SHA256SUMS.archives.sig"
gh release edit "$tag" --draft=false
echo "published $tag with the signed Windows archive, ${#packages[@]} packages and the signed SHA256SUMS.archives"
