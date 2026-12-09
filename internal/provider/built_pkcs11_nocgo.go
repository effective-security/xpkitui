//go:build !cgo && !xpki_without_pkcs11

package provider

// pkcs11Excluded is why the build has no PKCS#11 provider.
const pkcs11Excluded = ExcludedNoCGO
