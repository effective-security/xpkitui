#!/usr/bin/env bash
# sign-release.sh signs the checksum file of a release of xpkitui
# (Documentation/release.md, DESIGN.md decision D4):
#
#   scripts/sign-release.sh <tag> <folder> <secret key> [<previous release>]
#   scripts/sign-release.sh --candidate <version> <folder>
#
# A release: the workflow of a release runs it in its checkout of the tag,
# on the folder with the archives and checksums.txt that it built, with the
# secret key of the secret XPKITUI_RELEASE_KEY. It checks the archives
# against checksums.txt, signs checksums.txt with minisign and the secret
# key, with the trusted comment "xpkitui <tag>", and checks the signature
# twice: with minisign, and as the program does, with the key compiled into
# it (TestReleaseDir, which also checks that the archives are the three of
# the tag). It writes the notes of the release, notes.md, into the folder.
#
# The release that brings a new key, whose key is not the one of the
# previous release (the tag of the latest release that was published, which
# the workflow gives), is signed with the previous key, which the binaries
# that upgrade to it trust: the secret holds the previous key until that
# release is published. The script refuses a secret key that is not the one
# the tag is signed with, checks the signature with it and names it in the
# notes.
#
# A release candidate: a folder with the archives and checksums.txt (the
# artifact xpkitui_<version> of a run of the workflow without a tag). It is signed
# with a key pair that the script makes for it and throws away, never with
# the key of the releases, and checked the same way with that key. It
# shows that a candidate is built so that it can be signed and verified,
# and it signs nothing that can pass for a release.
#
# It needs minisign, go, git, and sha256sum or shasum. A secret key with a
# password is refused: nothing types it.
set -euo pipefail

pub=internal/release/minisign.pub

usage() {
	echo "usage: $0 <tag> <folder> <secret key> [<previous release>]" >&2
	echo "       $0 --candidate <version> <folder>" >&2
	exit 2
}

[ -f "${pub}" ] || { echo "run it in the root of a checkout of xpkitui" >&2; exit 2; }
if command -v sha256sum >/dev/null 2>&1; then
	sha256=(sha256sum)
else
	sha256=(shasum -a 256)
fi

# key_line prints the line of base64 of a public key file, the last line
# that is not empty, without a carriage return: minisign and the program
# read a file with CRLF as the same key.
key_line() {
	tr -d '\r' <"$1" | awk 'NF { line = $0 } END { print line }'
}

# key_id prints the ID of a public key file, from its comment.
key_id() {
	head -n 1 "$1" | tr -d '\r' | awk '{ print $NF }'
}

# check_archives checks the archives of a folder against its checksums.txt,
# not signed yet: first as the program reads it, which refuses a name that
# is not the name of a file in the folder (../outside, an absolute path),
# then with sha256sum, which would read such a file.
check_archives() {
	local folder=$1 version=$2
	echo "Checking checksums.txt and the archives of ${version} as the program does"
	XPKITUI_RELEASE_DIR="${folder}" XPKITUI_RELEASE_VERSION="${version}" \
		XPKITUI_RELEASE_SIGNED="" XPKITUI_RELEASE_PUBKEY="" \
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
		XPKITUI_RELEASE_SIGNED="${comment}" XPKITUI_RELEASE_PUBKEY="${key}" \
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
	minisign -V -H -m "${folder}/checksums.txt" -p "${keys}/candidate.pub"
	check_as_program "${folder}" "${version}" "${comment}" "${keys}/candidate.pub"
	echo "Signed with a key that is thrown away: ${folder}/checksums.txt.minisig"
	exit 0
fi

[ $# -eq 3 ] || [ $# -eq 4 ] || usage
tag=$1
# absolute: the test runs in the folder of its package
folder=$(cd "$2" && pwd)
key=$3
previous=${4:-}
comment="xpkitui ${tag}"
[ -f "${key}" ] || { echo "no secret key at ${key}" >&2; exit 2; }

# the key of the checkout is compiled into the release: it must be the one
# of the tag
head=$(git rev-parse HEAD)
tagged=$(git rev-parse --verify --quiet "refs/tags/${tag}^{commit}") ||
	{ echo "no tag ${tag} in this checkout: git fetch --tags" >&2; exit 1; }
[ "${head}" = "${tagged}" ] || { echo "the checkout is not at ${tag}: git checkout ${tag}" >&2; exit 1; }
[ -z "$(git status --porcelain)" ] || { echo "the checkout has changes" >&2; exit 1; }

check_archives "${folder}" "${tag}"

# The key that signs: the key of the tag or, for the release that brings
# a new key, the key of the previous release, which the binaries that
# upgrade to this one trust. The public key of the secret key, which
# minisign recreates from it, must be that one.
keys=$(mktemp -d)
trap 'rm -rf "${keys}"' EXIT
signing="${keys}/signing.pub"
minisign -R -s "${key}" -p "${signing}" </dev/null >/dev/null
expected=${pub}
trusted=
# A previous release must be a tag of the checkout; one made before the
# releases were signed has no key, and its binaries check nothing.
if [ -n "${previous}" ]; then
	git rev-parse --verify --quiet "refs/tags/${previous}^{commit}" >/dev/null ||
		{ echo "no tag ${previous} of the previous release in this checkout: git fetch --tags" >&2; exit 1; }
	if git cat-file -e "refs/tags/${previous}:${pub}" 2>/dev/null; then
		git show "refs/tags/${previous}:${pub}" >"${keys}/previous.pub"
	else
		echo "${previous} has no key of the releases"
		previous=
	fi
fi
if [ -n "${previous}" ] && [ "$(key_line "${keys}/previous.pub")" != "$(key_line "${pub}")" ]; then
	expected="${keys}/previous.pub"
	trusted=${expected}
	echo "A new key: ${tag} is signed with the key of ${previous}, which the binaries that upgrade to it trust"
fi
[ "$(key_line "${signing}")" = "$(key_line "${expected}")" ] || {
	echo "the secret key is $(key_id "${signing}"), and ${tag} is signed with $(key_id "${expected}")" >&2
	exit 1
}

echo "Signing checksums.txt with the key $(key_id "${expected}")"
rm -f "${folder}/checksums.txt.minisig"
minisign -S -m "${folder}/checksums.txt" -s "${key}" -t "${comment}" </dev/null
echo "Checking the signature with minisign"
minisign -V -H -m "${folder}/checksums.txt" -p "${expected}"
check_as_program "${folder}" "${tag}" "${comment}" "${trusted}"

# the notes of the release: how to check a download, with the key that
# signed it
{
	echo "To check a download, with the public key of the releases:"
	echo
	echo '```'
	echo "minisign -Vm checksums.txt -P $(key_line "${expected}")"
	echo "sha256sum --ignore-missing -c checksums.txt"
	echo '```'
	if [ -n "${trusted}" ]; then
		printf '\nThis release carries a new key of the releases, %s; the releases after it are signed with it.\n' \
			"$(key_id "${pub}")"
	fi
} >"${folder}/notes.md"
echo "Signed: ${folder}/checksums.txt.minisig, notes in ${folder}/notes.md"
