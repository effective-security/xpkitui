#!/usr/bin/env bash
# sign-release.sh signs a release of xpkitui on the machine of a maintainer,
# away from CI (Documentation/release.md, DESIGN.md decision D4):
#
#   scripts/sign-release.sh <tag> <secret key> [<previous public key>]
#   scripts/sign-release.sh --candidate <version> <folder>
#
# A release: run it in a clean checkout of the tag. It downloads the
# archives and checksums.txt of the draft release of the tag with gh,
# checks the digests of the archives, signs checksums.txt with minisign and
# the secret key, with the trusted comment "xpkitui <tag>", and checks the
# signature twice: with minisign and the public key of the checkout, and as
# the program does, with the key compiled into it (TestReleaseDir, which
# also checks that the archives are the three of the tag). Then it uploads
# checksums.txt.minisig to the draft and prints the command that publishes
# it.
#
# The release that brings a new key is signed with the previous one, which
# the binaries that upgrade to it trust: give its public key, and both
# checks use it in place of the key of the checkout.
#
# A release candidate: a folder with the archives and checksums.txt (the
# artifact "release" of a run of the workflow for a pull request). It is
# signed with a key pair that the script makes for it and throws away, never
# with the key of the releases, and checked the same way with that key. It
# shows that a candidate is built so that it can be signed and verified,
# and it signs nothing that can pass for a release.
#
# It needs minisign, go, sha256sum or shasum, and gh for a release.
set -euo pipefail

repo=effective-security/xpkitui
pub=internal/release/minisign.pub

usage() {
	echo "usage: $0 <tag> <secret key> [<previous public key>]" >&2
	echo "       $0 --candidate <version> <folder>" >&2
	exit 2
}

[ -f "${pub}" ] || { echo "run it in the root of a checkout of xpkitui" >&2; exit 2; }
if command -v sha256sum >/dev/null 2>&1; then
	sha256=(sha256sum)
else
	sha256=(shasum -a 256)
fi

# key_line prints the line of base64 of a public key file, without a
# carriage return: minisign and the program read a file with CRLF as the
# same key.
key_line() {
	tail -n 1 "$1" | tr -d '\r'
}

# check_archives checks the archives of a folder against its checksums.txt,
# not signed yet: first as the program reads it, which refuses a name that
# is not the name of a file in the folder (../outside, an absolute path),
# then with sha256sum, which would read such a file.
check_archives() {
	local folder=$1 version=$2
	echo "Checking checksums.txt and the archives of ${version} as the program does"
	XPKITUI_RELEASE_DIR="${folder}" XPKITUI_RELEASE_VERSION="${version}" \
		XPKITUI_RELEASE_SIGNED="" XPKITUI_RELEASE_KEY="" \
		go test -count=1 -run TestReleaseDir ./internal/release
	echo "Checking the archives against checksums.txt"
	(cd "${folder}" && "${sha256[@]}" -c checksums.txt)
}

# check_as_program checks a signed folder as the program does: the
# signature, its trusted comment and the archives of the version.
check_as_program() {
	local folder=$1 version=$2 comment=$3 key=${4:-}
	echo "Checking the release as the program does"
	XPKITUI_RELEASE_DIR="${folder}" XPKITUI_RELEASE_VERSION="${version}" \
		XPKITUI_RELEASE_SIGNED="${comment}" XPKITUI_RELEASE_KEY="${key}" \
		go test -count=1 -run TestReleaseDir -v ./internal/release
}

if [ "${1:-}" = "--candidate" ]; then
	[ $# -eq 3 ] || usage
	version=$2
	# absolute: the test runs in the folder of its package
	folder=$(cd "$3" && pwd)
	comment="xpkitui ${version} candidate, not a release"
	keys=$(mktemp -d)
	trap 'rm -rf "${keys}"' EXIT
	check_archives "${folder}" "${version}"
	echo "Signing checksums.txt with a key pair made for the candidate"
	minisign -G -W -p "${keys}/candidate.pub" -s "${keys}/candidate.key" >/dev/null
	rm -f "${folder}/checksums.txt.minisig"
	minisign -S -m "${folder}/checksums.txt" -s "${keys}/candidate.key" -t "${comment}"
	echo "Checking the signature with minisign"
	minisign -V -m "${folder}/checksums.txt" -p "${keys}/candidate.pub"
	check_as_program "${folder}" "${version}" "${comment}" "${keys}/candidate.pub"
	echo "Signed with a key that is thrown away: ${folder}/checksums.txt.minisig"
	exit 0
fi

[ $# -eq 2 ] || [ $# -eq 3 ] || usage
tag=$1
key=$2
comment="xpkitui ${tag}"
[ -f "${key}" ] || { echo "no secret key at ${key}" >&2; exit 2; }
# the key that checks the signature: the one of the checkout, or the
# previous one for the release that brings a new key (absolute: the test
# runs in the folder of its package)
trusted=
check_pub=${pub}
if [ $# -eq 3 ]; then
	[ -f "$3" ] || { echo "no previous public key at $3" >&2; exit 2; }
	trusted=$(cd "$(dirname "$3")" && pwd)/$(basename "$3")
	[ "$(key_line "${trusted}")" != "$(key_line "${pub}")" ] ||
		{ echo "$3 is the key of the checkout, not a previous one" >&2; exit 2; }
	check_pub=${trusted}
	echo "A new key: the signature is checked with ${trusted}, not ${pub}"
fi

# the key of the checkout checks the signature: it must be the one of the tag
head=$(git rev-parse HEAD)
tagged=$(git rev-parse --verify --quiet "refs/tags/${tag}^{commit}") ||
	{ echo "no tag ${tag} in this checkout: git fetch --tags" >&2; exit 1; }
[ "${head}" = "${tagged}" ] || { echo "the checkout is not at ${tag}: git checkout ${tag}" >&2; exit 1; }
[ -z "$(git status --porcelain)" ] || { echo "the checkout has changes" >&2; exit 1; }
# the draft is of the tag on GitHub, which a stale local tag may not be:
# the commit of an annotated tag is on its line ^{}, of a lightweight one
# on the line of the tag
remote=$(git ls-remote --tags "https://github.com/${repo}" "refs/tags/${tag}" "refs/tags/${tag}^{}")
remote=$(printf '%s\n' "${remote}" | awk -v t="refs/tags/${tag}" '
	$2 == t "^{}" { peeled = $1 }
	$2 == t { plain = $1 }
	END { print (peeled != "" ? peeled : plain) }')
[ "${remote}" = "${head}" ] || { echo "${tag} on GitHub is not the commit of the checkout" >&2; exit 1; }
# a failure of gh stops the script with its own error
draft=$(gh release view "${tag}" -R "${repo}" --json isDraft -q .isDraft)
[ "${draft}" = "true" ] || { echo "${tag} is not a draft release" >&2; exit 1; }

folder=$(mktemp -d)
echo "Downloading the draft release ${tag} to ${folder}"
gh release download "${tag}" -R "${repo}" --dir "${folder}" --pattern '*.tar.gz' --pattern checksums.txt
check_archives "${folder}" "${tag}"

echo "Signing checksums.txt with the key of ${check_pub}"
minisign -S -m "${folder}/checksums.txt" -s "${key}" -t "${comment}"
echo "Checking the signature with minisign"
minisign -V -m "${folder}/checksums.txt" -p "${check_pub}"
check_as_program "${folder}" "${tag}" "${comment}" "${trusted}"

gh release upload "${tag}" -R "${repo}" --clobber "${folder}/checksums.txt.minisig"
if [ -n "${trusted}" ]; then
	# the notes name the key of the checkout, the new one: a download of
	# this release is checked with the previous one
	echo "Naming the previous key in the notes of the release"
	notes="${folder}/notes.md"
	gh release view "${tag}" -R "${repo}" --json body -q .body |
		awk -v new="$(key_line "${pub}")" -v old="$(key_line "${trusted}")" '{
			# literal: base64 has + and /; what is put in is not searched
			# again
			out = ""
			rest = $0
			while ((i = index(rest, new)) > 0) {
				out = out substr(rest, 1, i - 1) old
				rest = substr(rest, i + length(new))
			}
			print out rest
		}' >"${notes}"
	printf '\nThis release carries a new key of the releases, %s; the releases after it are signed with it.\n' \
		"$(head -n 1 "${pub}" | awk '{ print $NF }')" >>"${notes}"
	gh release edit "${tag}" -R "${repo}" --notes-file "${notes}"
fi
echo "Signed. To publish the release:"
echo "  gh release edit ${tag} -R ${repo} --draft=false"
