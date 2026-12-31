package ceremony

import (
	"bytes"
	"context"
	"crypto"
	"encoding/json"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/cryptoprov"

	"github.com/effective-security/xpkitui/internal/evidence"
	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/provider"
)

// ProviderFinder finds a loaded provider: a provider.Manager, or the
// Providers of a session.
type ProviderFinder interface {
	Provider(ref provider.Ref) (cryptoprov.Provider, error)
}

// PublicKeys returns what evidence.Verify reads the key of a result back
// with (evidence.VerifyOptions.PublicKey): the key that the URI of the key
// names, in the provider of its manufacturer and model among providers.
// A key without a URI is not looked for by its label: a label can be on
// more keys than one.
func PublicKeys(providers ProviderFinder) func(ctx context.Context, key evidence.Key) (crypto.PublicKey, error) {
	return func(ctx context.Context, key evidence.Key) (crypto.PublicKey, error) {
		if key.URI == "" {
			return nil, errors.New("the key has no URI")
		}
		uri, err := cryptoprov.ParsePrivateKeyURI(key.URI)
		if err != nil {
			return nil, errors.WithMessage(err, "the URI of the key")
		}
		p, err := providers.Provider(provider.Ref{
			Manufacturer: uri.Manufacturer(),
			Model:        uri.Model(),
		})
		if err != nil {
			return nil, err
		}
		prv, err := p.GetKey(ctx, uri.ID())
		if err != nil {
			return nil, errors.WithMessagef(err, "the key %q", uri.ID())
		}
		signer, ok := prv.(crypto.Signer)
		if !ok {
			return nil, errors.Errorf("the key %q does not sign", uri.ID())
		}
		return signer.Public(), nil
	}
}

// ApprovalDigest is evidence.VerifyOptions.ApprovalDigest: the digest
// (ops.Digest) of the request of a step.start record, read back into the
// request of its operation. A field the request does not have is an
// error, as is an operation in which no key signs.
func ApprovalDigest(operation string, request json.RawMessage) (string, error) {
	var req ops.Signing
	switch operation {
	case (&ops.CreateCSRRequest{}).Operation():
		req = &ops.CreateCSRRequest{}
	case (&ops.CreateRootRequest{}).Operation():
		req = &ops.CreateRootRequest{}
	case (&ops.SignCSRRequest{}).Operation():
		req = &ops.SignCSRRequest{}
	case (&ops.SignCRLRequest{}).Operation():
		req = &ops.SignCRLRequest{}
	default:
		return "", errors.Errorf("%q is not an operation in which a key signs", operation)
	}
	dec := json.NewDecoder(bytes.NewReader(request))
	dec.DisallowUnknownFields()
	if err := dec.Decode(req); err != nil {
		return "", errors.WithMessage(err, "the request of the step")
	}
	digest := ops.Digest(req)
	if digest == "" {
		return "", errors.New("the request of the step has no digest")
	}
	return digest, nil
}
