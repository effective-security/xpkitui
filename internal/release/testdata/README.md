# Fixtures of `internal/release`

minisign 0.12 made these files, so that the verifier of the package is
tested against the reference tool and not against itself.

- `checksums.txt`: `sha256sum` of two files that held `alpha\n` and
  `beta\n`, under the names of archives of a release.
- `test.pub`: the public key of a key pair made for the tests
  (`minisign -G -W`, key ID `D178AAECC5575A5F`). Its secret key was thrown
  away.
- `hashed.minisig`: `checksums.txt` signed with that key in the default
  format, which signs the BLAKE2b-512 of the file:
  `minisign -S -s test.key -m checksums.txt -t "xpkitui v0.1.1"`.
- `legacy.minisig`: the same in the legacy format (`-l`), which signs the
  file itself.
- `release.minisig`: `checksums.txt` signed with the key of the releases
  (`internal/release/minisign.pub`, key ID `8E4F6926B668F77C`), with the
  trusted comment `xpkitui test fixture, not a release`. It shows that
  the key compiled into the program verifies what minisign signs with its
  secret key.

Check one with `minisign -V -p test.pub -m checksums.txt -x hashed.minisig`.
