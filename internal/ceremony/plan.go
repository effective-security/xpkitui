package ceremony

import (
	"fmt"

	"github.com/cockroachdb/errors"
	"go.yaml.in/yaml/v3"

	"github.com/effective-security/xpkitui/internal/evidence"
)

const (
	// PlanFile is the name of the file of a plan. A plan is a folder with
	// this file and the files it names.
	PlanFile = "ceremony.yaml"

	// Version is the version of the plan schema this program reads.
	Version = 1

	// ProviderDefault names the default provider of the crypto
	// configuration, in the provider of a root or of a request.
	ProviderDefault = "default"
)

// Plan is the script of a ceremony, as ceremony.yaml has it (ceremony.md,
// section 4). The paths in it are relative to the folder of the file.
type Plan struct {
	// Version is the version of the schema: Version.
	Version int `yaml:"version"`
	// Name is a part of the names of the session folders, and is in the
	// reports.
	Name string `yaml:"name"`
	// Description says in a line what the ceremony makes.
	Description string `yaml:"description"`
	// Crypto is the file with the providers of the sessions: a crypto
	// configuration or a token configuration; "inmem" is the provider
	// that keeps its keys in memory.
	Crypto string `yaml:"crypto"`
	// CAConfig is the file with the certificate profiles the roots and
	// the signings name.
	CAConfig string `yaml:"ca_config"`
	// Output says how the files of the results are named.
	Output Output `yaml:"output"`
	// Options are the settings of a session.
	Options Settings `yaml:"options"`
	// Roots are made in a request session: a key and its self-signed
	// certificate each, in one step.
	Roots []Root `yaml:"roots"`
	// Requests are made in a request session: a key and the certificate
	// request it signs.
	Requests []Request `yaml:"requests"`
	// Signings are made in a signing session: a request in, a certificate
	// out.
	Signings []Signing `yaml:"signings"`
	// Bundles are files with several certificates, written by a signing
	// session.
	Bundles []Bundle `yaml:"bundles"`
}

// Output says how the files of the results are named.
type Output struct {
	// Prefix starts the name of every file: the entry "root" writes
	// <prefix>root.pem, .csr and .key.
	Prefix string `yaml:"prefix"`
}

// Settings are the settings of a session.
type Settings struct {
	// Network allows the requests for a CRL, an OCSP response or the
	// certificate of an issuer during a session. Without it a session
	// asks no address.
	Network bool `yaml:"network"`
}

// Root is a root of the plan: its key is created and signs its own
// certificate, in one step of a request session.
type Root struct {
	// ID names the entry and its files.
	ID string `yaml:"id"`
	// Provider is where the key is created: ProviderDefault, the
	// manufacturer of a provider of the crypto configuration, or its
	// manufacturer and model with "/" between them.
	Provider string `yaml:"provider"`
	// CSRProfile is the file with the subject and the key of the request.
	CSRProfile string `yaml:"csr_profile"`
	// KeyLabel is the label of the new key. A "*" at its end is replaced
	// by a time stamp and a random part.
	KeyLabel string `yaml:"key_label"`
	// SAN replaces the subject alternative names of the CSR profile.
	SAN []string `yaml:"san"`
	// Profile names the certificate profile, of a CA, in the CA
	// configuration.
	Profile string `yaml:"profile"`
}

// Request is a key and its certificate request, made in a request session.
// Another key signs its certificate, in a signing session.
type Request struct {
	// ID names the entry and its files. The signing with the same ID
	// signs this request.
	ID string `yaml:"id"`
	// Provider is where the key is created, as in Root.
	Provider string `yaml:"provider"`
	// CSRProfile is the file with the subject and the key of the request.
	CSRProfile string `yaml:"csr_profile"`
	// KeyLabel is the label of the new key, as in Root.
	KeyLabel string `yaml:"key_label"`
	// SAN replaces the subject alternative names of the CSR profile.
	SAN []string `yaml:"san"`
	// PlainKey makes the key in memory and writes it to a file in plain.
	// It is refused for the key of a CA.
	PlainKey bool `yaml:"plain_key"`
}

// Signing is a certificate a signing session makes: of the request with
// the same ID, or of a request in a file.
type Signing struct {
	// ID names the entry and its certificate, and the request of the plan
	// that is signed.
	ID string `yaml:"id"`
	// CSR is the file of a request that does not come from this plan: its
	// key was created elsewhere.
	CSR string `yaml:"csr"`
	// Issuer is who signs.
	Issuer Issuer `yaml:"issuer"`
	// Profile names the certificate profile in the CA configuration.
	Profile string `yaml:"profile"`
	// SAN replaces the subject alternative names of the request.
	SAN []string `yaml:"san"`
	// Chain adds the certificates of the issuers, without the root, to
	// the file of the certificate.
	Chain bool `yaml:"chain"`
}

// Bundle is a file with the certificates of several signings, one after
// the other.
type Bundle struct {
	// ID names the entry and its file.
	ID string `yaml:"id"`
	// Certs are the IDs of the signings, in the order of the file.
	Certs []string `yaml:"certs"`
}

// Issuer is who signs a certificate: a root or another signing of the
// plan, named by its ID, or a CA that is not in the plan, with the files
// of its certificate and of its key. In the file it is a text or a
// mapping with "cert" and "key".
type Issuer struct {
	// ID is the ID of a root or of a signing of the plan.
	ID string
	// Cert is the file with the certificate of a CA that is not in the
	// plan, and Key the file with the pkcs11: URI of its key.
	Cert string
	Key  string
}

// The keys of an issuer that is not in the plan.
const (
	issuerCert = "cert"
	issuerKey  = "key"
)

// IsZero reports an issuer that names nothing.
func (i Issuer) IsZero() bool {
	return i == Issuer{}
}

// External reports an issuer that is not in the plan.
func (i Issuer) External() bool {
	return i.ID == "" && !i.IsZero()
}

// String returns the issuer as a message names it.
func (i Issuer) String() string {
	if i.External() {
		return i.Cert
	}
	return i.ID
}

// UnmarshalYAML reads an issuer: the ID of an entry, or a mapping with
// "cert" and "key". Another key is an error with its line, as the unknown
// key of every other part of a plan is.
func (i *Issuer) UnmarshalYAML(node *yaml.Node) error {
	*i = Issuer{}
	switch node.Kind {
	case yaml.ScalarNode:
		if node.ShortTag() == nullTag {
			return nil
		}
		i.ID = node.Value
		return nil
	case yaml.MappingNode:
		for at := 0; at+1 < len(node.Content); at += 2 {
			key, value := node.Content[at], node.Content[at+1]
			if value.Kind != yaml.ScalarNode {
				return errors.Errorf("line %d: %s of an issuer is the path of a file", value.Line, key.Value)
			}
			switch key.Value {
			case issuerCert:
				i.Cert = value.Value
			case issuerKey:
				i.Key = value.Value
			default:
				return errors.Errorf("line %d: unknown key %q of an issuer: the keys are %s and %s",
					key.Line, key.Value, issuerCert, issuerKey)
			}
		}
		return nil
	}
	return errors.Errorf("line %d: an issuer is the id of a root or of a signing, or the files %s and %s of a CA",
		node.Line, issuerCert, issuerKey)
}

// nullTag is the tag of a value of YAML that is not set.
const nullTag = "!!null"

// The kinds of entries of a plan, as a message names them, and the keys
// of their lists.
const (
	kindRoot    = evidence.KindRoot
	kindRequest = evidence.KindRequest
	kindSigning = evidence.KindSigning
	kindBundle  = evidence.KindBundle

	listRoots    = "roots"
	listRequests = "requests"
	listSignings = "signings"
	listBundles  = "bundles"
)

// entry is one entry of a plan: where it is and what it is called.
type entry struct {
	kind  string
	list  string
	index int
	id    string
}

// String names the entry in a message: by its ID, or by its place when it
// has none.
func (e entry) String() string {
	if e.id == "" {
		return fmt.Sprintf("%s %d", e.kind, e.index+1)
	}
	return fmt.Sprintf("%s %q", e.kind, e.id)
}

// entries returns the entries of the plan in the order of the file: the
// roots, the requests, the signings, the bundles.
func (p *Plan) entries() []entry {
	list := make([]entry, 0, len(p.Roots)+len(p.Requests)+len(p.Signings)+len(p.Bundles))
	for i, r := range p.Roots {
		list = append(list, entry{
			kind:  kindRoot,
			list:  listRoots,
			index: i,
			id:    r.ID,
		})
	}
	for i, r := range p.Requests {
		list = append(list, entry{
			kind:  kindRequest,
			list:  listRequests,
			index: i,
			id:    r.ID,
		})
	}
	for i, s := range p.Signings {
		list = append(list, entry{
			kind:  kindSigning,
			list:  listSignings,
			index: i,
			id:    s.ID,
		})
	}
	for i, b := range p.Bundles {
		list = append(list, entry{
			kind:  kindBundle,
			list:  listBundles,
			index: i,
			id:    b.ID,
		})
	}
	return list
}
