package ceremony

import (
	"fmt"
	"slices"
	"strings"

	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/csr"

	"github.com/effective-security/xpkitui/internal/pkiconf"
)

// What the providers of a KMS make, read in xpki v2.1.338 on 2026-12-10:
// awskmscrypto.Provider.GenerateKey (the table keySpecs) and
// gcpkmscrypto.Provider.GenerateKey (rsaAlgorithms, ecAlgorithms,
// mldsaAlgorithms). Both refuse a size that is not here, and a key that
// encrypts, with cryptoprov.ErrNotSupported before they ask the service.
// The tables of the library are not exported: these are copies.
const (
	rsa2048 = 2048
	rsa3072 = 3072
	rsa4096 = 4096

	// algoMLDSAShort is ML-DSA without its hyphen, which the library
	// takes as well.
	algoMLDSAShort = "MLDSA"

	awsName = "AWS KMS"
	gcpName = "Cloud KMS"

	// gcpMLDSADate is the day Cloud KMS was last seen to refuse every
	// ML-DSA algorithm for a key of an HSM (gcpkmscrypto, package
	// comment).
	gcpMLDSADate = "2026-11-12"
)

var (
	kmsRSA   = []int{rsa2048, rsa3072, rsa4096}
	kmsMLDSA = []int{cryptoprov.MLDSA44, cryptoprov.MLDSA65, cryptoprov.MLDSA87}

	awsECDSA = []int{csr.CurveP256, csr.CurveP384, csr.CurveP521}
	// Cloud KMS has no signing algorithm for P-521.
	gcpECDSA = []int{csr.CurveP256, csr.CurveP384}
)

// normalizeAlgo returns the name of a key algorithm as the library
// compares it: in capitals, "MLDSA" as "ML-DSA".
func normalizeAlgo(algo string) string {
	upper := strings.ToUpper(strings.TrimSpace(algo))
	if upper == algoMLDSAShort {
		return csr.AlgoMLDSA
	}
	return upper
}

// keySupport says what is known, without asking a provider, about a key
// the library takes and a kind of provider does not make: the severity
// and the reason, or no severity for a key that is made, and for a
// provider of which nothing is known (a PKCS#11 token makes what its
// module has).
func keySupport(kind cryptoprov.ProviderType, algo string, size int, purpose csr.KeyPurpose) (pkiconf.Severity, string) {
	var (
		name  string
		ecdsa []int
	)
	switch kind {
	case cryptoprov.ProviderTypeAWS:
		name, ecdsa = awsName, awsECDSA
	case cryptoprov.ProviderTypeGCP:
		name, ecdsa = gcpName, gcpECDSA
	default:
		return 0, ""
	}
	if purpose == csr.EncryptionKey {
		return pkiconf.Error, name + " makes keys that sign, and no key that encrypts"
	}

	sizes := kmsRSA
	switch algo = normalizeAlgo(algo); algo {
	case csr.AlgoECDSA:
		sizes = ecdsa
	case csr.AlgoMLDSA:
		sizes = kmsMLDSA
	}
	if !slices.Contains(sizes, size) {
		return pkiconf.Error, fmt.Sprintf("%s makes no %s key of the size %d: it has %s",
			name, algo, size, strings.Trim(fmt.Sprint(sizes), "[]"))
	}
	if kind == cryptoprov.ProviderTypeGCP && algo == csr.AlgoMLDSA {
		return pkiconf.Warning, fmt.Sprintf("%s had no %s key in an HSM on %s: the library asks for it, and the service decides",
			name, algo, gcpMLDSADate)
	}
	return 0, ""
}

// supported checks the key of a root or of a request against what its
// provider makes.
func (l *linter) supported(key *newKey) {
	if key.provider == nil || !key.valid || key.algo == "" {
		return
	}
	severity, reason := keySupport(key.provider.kind, key.algo, key.size, key.purpose)
	if severity == 0 {
		return
	}
	l.add(severity, RuleKeySupport, l.at(key.entry, keyProvider),
		fmt.Sprintf("%s: %s", key.entry, reason),
		"another key in the CSR profile, or another provider")
}
