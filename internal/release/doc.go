// Package release verifies a release of xpkitui: the signature of its
// checksum file, made with the key of the releases, and the digest of an
// archive against that file (DESIGN.md, section 12, decision D4).
//
// A release has the archives of its platforms, checksums.txt with the
// SHA-256 of each (the format of sha256sum), and checksums.txt.minisig,
// the signature of checksums.txt in the format of minisign: Ed25519, by a
// key that a maintainer keeps offline. The public key is compiled into
// the binary (minisign.pub), so that a release can check the next one
// (release 2, section 13) and the About workspace can name the key.
//
// The package does not import Bubble Tea and reads no file: the caller
// gives it the content.
package release
