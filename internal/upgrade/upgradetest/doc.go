// Package upgradetest makes releases of xpkitui for the tests of an
// upgrade: an archive as make release builds it, with a binary that
// reports its version, the checksum file, and its signature of minisign
// with a key of the test, served by a fake GitHub. It is imported by
// tests only.
package upgradetest
