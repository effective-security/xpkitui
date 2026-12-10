package provider

import "github.com/effective-security/xpki/v2/cryptoprov"

// Why a build does not have a provider.
const (
	// ExcludedByTag says that the program was built with the tag of xpki
	// that leaves the provider out: xpki_without_pkcs11, xpki_without_aws
	// or xpki_without_gcp.
	ExcludedByTag = "build tag"
	// ExcludedNoCGO says that the program was built without cgo, which
	// the PKCS#11 provider needs.
	ExcludedNoCGO = "no cgo"
)

// Compiled is a kind of provider and whether the build has it.
type Compiled struct {
	// Type is the type of the provider.
	Type cryptoprov.ProviderType
	// Name names the kind for the operator.
	Name string
	// Excluded is why the build does not have the provider: ExcludedByTag
	// or ExcludedNoCGO. It is empty when the build has it. A
	// configuration of a provider the build does not have is not opened:
	// its loader fails with cryptoprov.ErrProviderExcluded.
	Excluded string
}

// Built returns the kinds of providers the program knows, each with
// whether this build has it. The provider that keeps its keys in memory is
// in every build.
//
// What a build has is decided by the build constraints of xpki, which the
// files built_*.go of this package repeat; a test of the reduced builds
// (make test-tags) checks the two against each other.
func Built() []Compiled {
	return []Compiled{
		{
			Type:     cryptoprov.ProviderTypePKCS11,
			Name:     "PKCS#11",
			Excluded: pkcs11Excluded,
		},
		{
			Type:     cryptoprov.ProviderTypeAWS,
			Name:     "AWS KMS",
			Excluded: awsExcluded,
		},
		{
			Type:     cryptoprov.ProviderTypeGCP,
			Name:     "GCP KMS",
			Excluded: gcpExcluded,
		},
		{
			Type: cryptoprov.ProviderTypeInMemory,
			Name: "in memory",
		},
	}
}

// PKCS11Excluded returns why this build has no PKCS#11 provider:
// ExcludedByTag or ExcludedNoCGO, and nothing when it has one. Without the
// provider a module is not loaded, also not to list its tokens.
func PKCS11Excluded() string {
	return pkcs11Excluded
}
