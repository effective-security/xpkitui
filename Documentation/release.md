# Releases

A release of `xpkitui` is a GitHub release with three archives, a checksum
file and its signature:

| File                                       | What it is                                                         |
| ------------------------------------------ | ------------------------------------------------------------------ |
| `xpkitui_<version>_linux_amd64.tar.gz`     | the binary with every provider (cgo), `LICENSE` and `README.md`    |
| `xpkitui_<version>_linux_arm64.tar.gz`     | the same for linux/arm64                                           |
| `xpkitui_<version>_darwin_arm64.tar.gz`    | the same for macOS on Apple silicon                                |
| `checksums.txt`                            | the SHA-256 of each archive, in the format of `sha256sum`          |
| `checksums.txt.minisig`                    | the signature of `checksums.txt`, made with minisign (decision D4) |

The binaries are built with `-trimpath`, and each one reports its version
(`xpkitui --version`) as its tag. The Linux binaries are built on Ubuntu
22.04, so they need glibc 2.35 or newer. The macOS binary is not signed by
Apple and not notarized, so macOS quarantines a download from a browser
(`xattr -d com.apple.quarantine xpkitui`).

## The key of the releases

The checksum file is signed with an Ed25519 key of
[minisign](https://jedisct1.github.io/minisign/), in its default format,
which signs the BLAKE2b-512 of the file (the program refuses the legacy
format):

```
untrusted comment: minisign public key 8E4F6926B668F77C
RWR892i2JmlPjpUM3XqoplFsg83Ik7DUZXXKWzcV0dUvCGHBWHCnyuK6
```

The public key is `internal/release/minisign.pub`, and it is compiled into
the program: About shows its ID after the version. Release 2 checks an
upgrade with it (DESIGN.md, section 13), so a binary trusts the key it
was built with. A new key therefore needs one release signed with the old
key that carries the new one.

The secret key never reaches CI. A maintainer keeps it offline, encrypted
with a password (`minisign -C -s <file>` sets one), and signs each release
on their own machine.

## Checking a download

```
minisign -Vm checksums.txt -P RWR892i2JmlPjpUM3XqoplFsg83Ik7DUZXXKWzcV0dUvCGHBWHCnyuK6
sha256sum --ignore-missing -c checksums.txt
```

On macOS use `shasum -a 256 --ignore-missing -c checksums.txt`. minisign
prints the trusted comment, which the signature covers: it is
`xpkitui <version>` and must name the version that was downloaded. An
older checksum file, also signed, has another version there.

## Making a release

1. **Tag.** Run the workflow *Set Tag* (`settag.yml`) on `main`. It tags
   the commit `v0.1.<commits>`, or the tag it is given. Then it calls the
   workflow *Release* (`release.yml`) for the tag. A tag `v*` pushed with
   git starts *Release* by itself.
2. **Build.** *Release* builds each archive on its own platform with
   `make release RELEASE_VERSION=<tag>`. The target checks that the binary
   reports the tag. The workflow writes `checksums.txt` and checks it as
   the program reads it (`TestReleaseDir`). It then makes a **draft**
   release of the tag with the archives and `checksums.txt`. A draft is
   not seen by those who download releases.
3. **Sign.** On the machine that has the secret key, in a clean checkout
   of the tag, with `minisign`, `gh` and Go:

   ```
   git fetch --tags && git checkout <tag>
   scripts/sign-release.sh <tag> <secret key>
   ```

   The script refuses a checkout that is not at the tag, or that has
   changes, and a release that is not a draft. Before you sign, read
   what the tag is: the commit of `main` that settag tagged, and the run
   of *Release* that built the draft. Anyone who can push a tag `v*` gets
   a draft, and the signature vouches for it. The script downloads the
   draft and checks the archives against `checksums.txt`. It signs
   `checksums.txt` with the trusted comment `xpkitui <tag>` and checks
   the signature twice. The first check is with minisign. The second is
   as the program does: with the compiled key, and the archives must be
   the three of the tag (`TestReleaseDir`). Then it uploads
   `checksums.txt.minisig` to the draft.
4. **Publish.** `gh release edit <tag> --draft=false`.

The key of the releases signs nothing but a release: not a candidate, not
a test. A signature is good for the version its trusted comment names, so
one over a build that was not reviewed would pass for that release.

## A release candidate

A pull request that changes how a release is built (`release.yml`,
`settag.yml`, the `Makefile`, `internal/release` or the script) runs
*Release* without a tag. That run builds the three archives of a
**release candidate** and its checksum file into the artifact `release`,
with the version of `make version`, and publishes nothing. To check that
the candidate can be signed and verified, run the script with
`--candidate`. It signs with a key pair that it makes and throws away, and
needs no secret key:

```
gh run download <run> --name release --dir <folder>
scripts/sign-release.sh --candidate <version of the archives> <folder>
```

The trusted comment is `xpkitui <version> candidate, not a release`, and
the checks are those of a release, with that key in place of the compiled
one. The compiled key is shown to verify what minisign signs with its
secret key by a fixture: `internal/release/testdata/release.minisig`,
which signs a checksum file of no archive (`TestVerifyRelease`).

## A new key

`minisign -G -p internal/release/minisign.pub -s <secret key>` writes a
new pair. In the same change, update the ID of the tests
(`releaseKeyID` in `internal/release/minisign_test.go`) and of this file, and sign
`testdata/release.minisig` again (`internal/release/testdata/README.md`).

The first release with the new key is signed with the **previous** one,
which the binaries that upgrade to it trust. Keep the previous public key
in a file outside the checkout, which must stay clean, and give it to the
script. It checks the signature with it in place of the key of the
checkout, and puts it in the command of the notes of the release, which
name the new key:

```
previous=$(mktemp)
git show <previous tag>:internal/release/minisign.pub > "${previous}"
scripts/sign-release.sh <tag> <previous secret key> "${previous}"
```

The releases after it are signed with the new key.
