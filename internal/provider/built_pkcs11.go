//go:build cgo && !xpki_without_pkcs11

package provider

// pkcs11Excluded is empty: the build has the PKCS#11 provider.
const pkcs11Excluded = ""
