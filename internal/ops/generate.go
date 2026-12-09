package ops

import (
	"context"
	"fmt"
	"strings"
	"time"
	"unicode"
	"uuid"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
	"github.com/effective-security/xpki/v2/csr"

	"github.com/effective-security/xpkitui/internal/provider"
)

const (
	// LabelSuffix at the end of a key label is replaced by a time stamp
	// and a random part, so that the labels of a series differ.
	LabelSuffix = "*"

	// labelStamp is the layout of the time stamp in a key label.
	labelStamp = "20060102150405"

	// labelRandom is the number of characters of a UUID that make the
	// random part of a key label.
	labelRandom = 4
)

// ErrOutputRequired is the cause when a key that no provider keeps is asked
// for without a file to write it to: it would be lost, since a private key
// is never shown.
var ErrOutputRequired = errors.New("a key in plain needs an output file")

// KeySizes returns the sizes a key of the algorithm can have, the usual one
// first: the bits of an RSA key, the curve of an ECDSA key, the parameter
// set of an ML-DSA key. An algorithm that is not known has none.
func KeySizes(algo string) []int {
	kind, err := KeyType(algo)
	if err != nil {
		return nil
	}
	switch kind {
	case csr.AlgoRSA:
		return []int{3072, 2048, 4096}
	case csr.AlgoECDSA:
		return []int{csr.CurveP256, csr.CurveP384, csr.CurveP521}
	default:
		return []int{csr.MLDSA65, csr.MLDSA44, csr.MLDSA87}
	}
}

// ParsePurpose returns the purpose a name stands for, with the names
// hsm-tool takes: s, sign, signing, e, encrypt, encryption.
func ParsePurpose(name string) (csr.KeyPurpose, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "s", "sign", "signing":
		return csr.SigningKey, nil
	case "e", "encrypt", "encryption":
		return csr.EncryptionKey, nil
	default:
		return csr.Undefined, errors.Errorf("unsupported purpose: %q", name)
	}
}

// GenerateKeyRequest asks for a new key: hsm key generate.
type GenerateKeyRequest struct {
	// Provider is the provider that makes and keeps the key; the zero
	// value is the default one. It is not used with Plain.
	Provider provider.Ref
	// Plain makes the key in memory and not in a provider, and writes it
	// to Output in plain: the --plain-key of hsm-tool.
	Plain bool
	// Label names the key. A trailing LabelSuffix is replaced by a time
	// stamp and a random part (KeyLabel).
	Label string
	// Algo is the algorithm: RSA, ECDSA or ML-DSA.
	Algo string
	// Size is the size in bits of an RSA key, the curve of an ECDSA key
	// (256, 384, 521) or the parameter set of an ML-DSA key (44, 65, 87).
	Size int
	// Purpose is what the key is for: csr.SigningKey or csr.EncryptionKey.
	Purpose csr.KeyPurpose
	// Output is the file that gets the key: the PEM of a key in plain, the
	// pkcs11: URI of a key a provider keeps. It is optional for a key a
	// provider keeps, and written with mode 0600.
	Output string
	// Force replaces Output when the file exists.
	Force bool
}

// Validate reports a request that can not be served by any provider. It
// needs no provider and reads no file.
func (req *GenerateKeyRequest) Validate() error {
	if req == nil {
		return errors.New("invalid generate key request: nil")
	}
	if req.Label == "" {
		return errors.New("key label is required")
	}
	if strings.ContainsFunc(req.Label, unicode.IsControl) {
		return errors.New("key label has a control character")
	}
	if req.Purpose != csr.SigningKey && req.Purpose != csr.EncryptionKey {
		return errors.Errorf("invalid key purpose: %d", req.Purpose)
	}
	kr := csr.KeyRequest{
		L: req.Label,
		A: req.Algo,
		S: req.Size,
		P: req.Purpose,
	}
	if err := kr.Validate(); err != nil {
		return err
	}
	if req.Plain && req.Output == "" {
		return errors.WithStack(ErrOutputRequired)
	}
	return nil
}

// NeedsOutput reports whether a key must be written to a file because no
// provider keeps it: a key in plain, or a key of the provider that keeps
// its keys in memory. kind is the type of the provider the key is made in.
// A form asks for the file with it before GenerateKey refuses.
func NeedsOutput(plain bool, kind cryptoprov.ProviderType) bool {
	return plain || kind == cryptoprov.ProviderTypeInMemory
}

// KeyLabel returns the label a key is created with: label itself, or, when
// it ends with LabelSuffix, label with a time stamp and a random part in
// its place, as hsm-tool makes it: "ca*" becomes "ca_20261208120405_" and
// eight hex digits. random is a UUID in text; its first four characters are
// used.
func KeyLabel(label string, now time.Time, random string) string {
	base, ok := strings.CutSuffix(label, LabelSuffix)
	if !ok {
		return label
	}
	return fmt.Sprintf("%s_%s_%x", base, now.UTC().Format(labelStamp), random[:min(labelRandom, len(random))])
}

// GenerateKeyResult describes the key that was made. It has no private
// key: a key in plain is in the output file and nowhere else.
type GenerateKeyResult struct {
	// Provider names the provider that keeps the key; the zero value when
	// the key is in plain and no provider keeps it.
	Provider provider.Ref
	// KeyID is the ID of the key in its provider.
	KeyID string
	// Label is the label the key was created with.
	Label string
	// URI is the pkcs11: URI of a key a provider keeps; empty for a key in
	// plain.
	URI string
	// Plain reports a private key that was written in plain to Output.
	Plain bool
	// Public is the public key in PEM; empty when the provider did not
	// give it.
	Public string
	// Output is the file that was written; empty when none was.
	Output string
}

// GenerateKey makes a key and, with an output file, writes what loads the
// key again: its URI, or the key itself when no provider keeps it.
//
// The output is checked before the key is made. When a step after that
// fails, the key exists already: the result then describes it as far as it
// is known and is returned with the error.
func (r *Runner) GenerateKey(ctx context.Context, req *GenerateKeyRequest) (*GenerateKeyResult, error) {
	if err := req.Validate(); err != nil {
		return nil, err
	}

	var (
		p   cryptoprov.Provider
		err error
	)
	if req.Plain {
		p = inmemcrypto.NewProvider()
	} else if p, err = r.providers.Provider(req.Provider); err != nil {
		return nil, err
	}
	if NeedsOutput(req.Plain, p.Type()) && req.Output == "" {
		return nil, errors.WithStack(ErrOutputRequired)
	}
	if req.Output != "" {
		if err := checkOutput(req.Output, req.Force); err != nil {
			return nil, err
		}
	}

	label := KeyLabel(req.Label, r.now(), uuid.NewV4().String())
	prv, err := csr.NewProvider(p).NewKeyRequest(label, req.Algo, req.Size, req.Purpose).Generate(ctx)
	if err != nil {
		return nil, err
	}

	// from here on the key exists
	res := &GenerateKeyResult{
		Label: label,
	}
	if !req.Plain {
		res.Provider = provider.Ref{
			Manufacturer: p.Manufacturer(),
			Model:        p.Model(),
		}
	}
	keyID, created, err := p.IdentifyKey(ctx, prv)
	if err != nil {
		return res, errors.WithMessagef(err, "the key %q was created, but it could not be identified", label)
	}
	res.KeyID = keyID
	if created != "" {
		res.Label = created
	}
	logger.KV(xlog.NOTICE,
		"status", "generated",
		"manufacturer", p.Manufacturer(),
		"model", p.Model(),
		"id", keyID,
		"label", res.Label,
		"algo", req.Algo,
		"size", req.Size,
		"plain", NeedsOutput(req.Plain, p.Type()),
	)

	uri, exported, err := p.ExportKey(ctx, keyID)
	defer clear(exported)
	if err != nil {
		return res, errors.WithMessagef(err, "the key %q was created, but its reference could not be read", keyID)
	}
	res.URI = uri
	res.Plain = uri == ""
	if keys, ok := p.(cryptoprov.KeyManager); ok {
		// the public key is an extra: the key is good without it
		if info, err := keys.KeyInfo(ctx, keyID, cryptoprov.KeyFieldPublicKey); err == nil {
			res.Public = info.PublicKey
		} else {
			logger.KV(xlog.WARNING,
				"reason", "public_key",
				"id", keyID,
				"err", err.Error(),
			)
		}
	}

	if req.Output != "" {
		content := exported
		if !res.Plain {
			content = []byte(uri)
		}
		if err := writeSecret(req.Output, content, req.Force); err != nil {
			return res, errors.WithMessagef(err, "the key %q was created, but its file was not written", keyID)
		}
		res.Output = req.Output
	}
	return res, nil
}
