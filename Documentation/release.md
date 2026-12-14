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

The secret key is the secret `XPKITUI_RELEASE_KEY` on GitHub, the file of
minisign without a password: nothing in CI could type one. Only the job
`sign` of *Release* reads it, for a tag, and it runs the script of the
commit it signs. Whoever can choose the workflow or the script that runs
with the secret can read the key, so:

- Keep it as a secret of the environment `release`, not of the
  repository: a secret of the repository reaches a workflow of any branch,
  and a pull request from a branch of the repository can change
  `release.yml`. A pull request from a fork gets no secret.
- Let only the branch `main` deploy to `release` (*Settings*,
  *Environments*, *Deployment branches and tags*), so that only the
  workflow of `main` reads the key. A run on another branch fails at the
  job `sign`. Add required reviewers to `release` to approve each
  signature.
- *Release* does not start on a pushed tag: the workflow of a pushed tag
  is the one of its commit, which may be any commit. A tag reaches it as
  the input of *Set Tag* or of a run by hand on `main`, and the job
  `commit` refuses a tag whose commit is not in the history of `main`.

Anyone who can run *Set Tag* or *Release* on `main` gets a signed draft of
a commit of `main`.

## Checking a download

```
minisign -Vm checksums.txt -P RWR892i2JmlPjpUM3XqoplFsg83Ik7DUZXXKWzcV0dUvCGHBWHCnyuK6
sha256sum --ignore-missing -c checksums.txt
```

On macOS use `shasum -a 256 --ignore-missing -c checksums.txt`. minisign
prints the trusted comment, which the signature covers: it is
`xpkitui <version>` and must name the version that was downloaded. An
older checksum file, also signed, has another version there.

`xpkitui upgrade` makes the same checks before it replaces the
executable, with the key compiled into the running program: the
signature of `checksums.txt`, the trusted comment `xpkitui <tag>` of the
release it asked for, and the digest of the archive of its platform. It
keeps the previous executable as `xpkitui.old` (DESIGN.md, section 13).
Without a network, `xpkitui upgrade --from <archive> --checksums
<checksums.txt>` makes them on files brought on removable media, with the
signature next to the checksum file: the release is the one the trusted
comment names, and the archive must be the one of that release for the
platform, with its name. Without a network nothing says that it is the
latest release: an older one, also signed, is installed when it is newer
than the build.

## Making a release

1. **Tag.** Run the workflow *Set Tag* (`settag.yml`) on `main`. It tags
   the commit `v0.1.<commits>`, or the tag it is given. Then it calls the
   workflow *Release* (`release.yml`) for the tag. For a tag pushed with
   git, run *Release* on `main` with the tag as its input.
2. **Build.** *Release* builds each archive on its own platform with
   `make release RELEASE_VERSION=<tag>`. The target checks that the binary
   reports the tag. The workflow writes `checksums.txt` and checks it as
   the program reads it (`TestReleaseDir`).
3. **Sign.** The job `sign`, in a checkout of the tag, runs
   `scripts/sign-release.sh <tag> dist <secret key>` with the key of the
   secret, written to a file that only the runner reads and removed after.
   The script refuses a checkout that is not at the tag, so a tag moved
   since the build, and a secret key that is not the key the tag is
   signed with. It checks the archives
   against `checksums.txt`, signs `checksums.txt` with the trusted comment
   `xpkitui <tag>` and checks the signature twice. The first check is with
   minisign. The second is as the program does: with the compiled key, and
   the archives must be the three of the tag (`TestReleaseDir`). It writes
   the notes of the release, with the command that checks a download.
4. **Draft.** The job `draft` makes a **draft** release of the tag with
   the archives, `checksums.txt` and `checksums.txt.minisig`. A draft is
   not seen by those who download releases.
5. **Publish.** Read what the tag is: the commit of `main` that settag
   tagged, and the run of *Release* that built and signed the draft. Then
   `gh release edit <tag> --draft=false`.

The same script signs by hand, if CI cannot: download the artifact
`xpkitui_<tag>` of the run of the tag (`gh run download <run> --name
xpkitui_<tag> --dir <folder>`), and in a clean checkout of the tag run
`scripts/sign-release.sh <tag> <folder> <secret key> <previous release>`,
where the previous release is the tag of the latest release that was
published (`gh release list --exclude-drafts --exclude-pre-releases
--limit 1`), if there is one. Then make the draft with the files of the
folder and its `notes.md`.

The artifacts of a run are named after the version, the tag or the
version of a candidate: `xpkitui_<version>_<platform>` holds the archive
of a platform, `xpkitui_<version>` the three archives and
`checksums.txt`, and `xpkitui_<version>_signature`, for a tag,
`checksums.txt.minisig` and the notes.

The key of the releases signs nothing but a release: not a candidate, not
a test. A signature is good for the version its trusted comment names, so
one over a build that was not reviewed would pass for that release.

## A release candidate

A pull request that changes how a release is built (`release.yml`,
`settag.yml`, the `Makefile`, `internal/release` or the script) runs
*Release* without a tag, and so does a run of *Release* started by hand
with no tag. That run builds the three archives of a **release
candidate**, with the version of `make version`, and publishes nothing. To check that
the candidate can be signed and verified, run the script with
`--candidate`. It signs with a key pair that it makes and throws away, and
needs no secret key:

```
gh run download <run> --name xpkitui_<version> --dir <folder>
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
which the binaries that upgrade to it trust: keep the previous secret key
in `XPKITUI_RELEASE_KEY` until that release is published. The script sees
that the key of the tag is not the key of the previous release, the latest
one that was published, refuses any secret key but the previous one,
checks the signature with the previous public key, and puts it in the
command of the notes, which name the new key. Then put the new secret key
in `XPKITUI_RELEASE_KEY`: the releases after it are signed with it. A
draft that is thrown away is not a release, so the next tag is signed
with the previous key again.
