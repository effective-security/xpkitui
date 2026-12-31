package filekind

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

// Kind is what a file or folder is.
type Kind string

// The kinds that are recognized.
const (
	// Unknown is a file that is none of the others.
	Unknown Kind = ""
	// Folder is a directory.
	Folder Kind = "folder"
	// Session is the directory of a ceremony session.
	Session Kind = "session"
	// Token is the configuration of one provider.
	Token Kind = "token"
	// Crypto is a crypto configuration: a list of token configurations.
	Crypto Kind = "crypto"
	// CAConfig is an authority configuration with certificate profiles.
	CAConfig Kind = "ca_config"
	// CSRProfile is the profile of a certificate request.
	CSRProfile Kind = "csr_profile"
	// Plan is a ceremony plan.
	Plan Kind = "plan"
	// Certificate is a certificate or a chain of certificates.
	Certificate Kind = "certificate"
	// Request is a certificate request.
	Request Kind = "request"
	// CRL is a certificate revocation list.
	CRL Kind = "crl"
	// OCSP is an OCSP response.
	OCSP Kind = "ocsp"
	// KeyRef is a reference to a key that is kept by a provider.
	KeyRef Kind = "key_ref"
	// PlainKey is a private key in plain.
	PlainKey Kind = "plain_key"
)

var names = map[Kind]string{
	Unknown:     "",
	Folder:      "folder",
	Session:     "ceremony session",
	Token:       "token config",
	Crypto:      "crypto config",
	CAConfig:    "CA config",
	CSRProfile:  "CSR profile",
	Plan:        "ceremony plan",
	Certificate: "certificate",
	Request:     "request",
	CRL:         "CRL",
	OCSP:        "OCSP response",
	KeyRef:      "key reference",
	PlainKey:    "PLAIN KEY",
}

// String returns the name of the kind as it is shown.
func (k Kind) String() string {
	return names[k]
}

// Info is what was found out about a file.
type Info struct {
	// Kind is what the file is.
	Kind Kind
	// Summary is one line about the content. It has text of the file in
	// it and must be sanitized before it is drawn. It never has a PIN, a
	// key or the URI of a key in it.
	Summary string
}

// MaxRead is the number of bytes of a file that are read. A larger file is
// recognized by its beginning and is not parsed.
const MaxRead = 1 << 20

// The files that make a directory the directory of a ceremony session.
const (
	sessionManifest   = "manifest.json"
	sessionTranscript = "transcript.jsonl"
)

const dateLayout = "2006-01-02"

// Describe looks at a file or folder. It reads the beginning of a regular
// file and nothing else: a device, pipe or socket is not opened. It gives
// the file to no provider and follows no reference in it.
func Describe(path string) Info {
	stat, err := os.Stat(path)
	if err != nil {
		return Info{Summary: "not readable"}
	}
	if stat.IsDir() {
		for _, name := range []string{sessionManifest, sessionTranscript} {
			if s, err := os.Stat(filepath.Join(path, name)); err == nil && s.Mode().IsRegular() {
				return Info{Kind: Session}
			}
		}
		return Info{Kind: Folder}
	}
	if !stat.Mode().IsRegular() {
		return Info{Summary: "not a regular file"}
	}
	if stat.Size() == 0 {
		// also the files of /proc, some of which never end
		return Info{Summary: "empty"}
	}
	f, err := os.Open(path)
	if err != nil {
		return Info{Summary: "not readable"}
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, MaxRead+1))
	if err != nil {
		return Info{Summary: "not readable"}
	}
	if len(data) > MaxRead {
		return DescribeContent(data[:MaxRead], false)
	}
	return DescribeContent(data, true)
}

// DescribeContent recognizes the content of a file. complete says whether
// data is the whole file; a part is recognized but not parsed.
func DescribeContent(data []byte, complete bool) Info {
	text := bytes.TrimSpace(data)
	switch {
	case len(text) == 0:
		return Info{Summary: "empty"}
	case bytes.HasPrefix(text, []byte("pkcs11:")):
		// the URI may carry a PIN: it is not shown
		return Info{Kind: KeyRef, Summary: "key kept by a provider"}
	case hasPEMHeader(data):
		return describePEM(data, complete)
	case text[0] == 0x30 && !utf8.Valid(data):
		if !complete {
			return Info{Summary: "large binary file"}
		}
		return describeDER(data)
	case !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0:
		return Info{Summary: "binary file"}
	case !complete:
		return Info{Summary: "large text file"}
	}
	return describeConfig(text)
}

// hasPEMHeader reports whether a line of data starts a PEM block. PEM text
// inside a value of a JSON or YAML file does not start a line.
func hasPEMHeader(data []byte) bool {
	const begin = "-----BEGIN "
	return bytes.HasPrefix(data, []byte(begin)) || bytes.Contains(data, []byte("\n"+begin))
}

// describePEM recognizes a PEM file by its first block and counts the
// blocks of that type.
func describePEM(data []byte, complete bool) Info {
	first, rest := pem.Decode(data)
	if first == nil {
		// no complete block: the header of the first one says what it is
		info := Info{Kind: pemKind(pemHeaderType(data))}
		if complete {
			info.Summary = "invalid PEM"
		} else {
			info.Summary = "large file"
		}
		return info
	}
	kind := pemKind(first.Type)
	count := 1
	for {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		if pemKind(block.Type) == kind {
			count++
		}
	}

	info := Info{Kind: kind}
	switch kind {
	case Certificate:
		info.Summary = certificateSummary(first.Bytes)
	case Request:
		info.Summary = requestSummary(first.Bytes)
	case CRL:
		info.Summary = crlSummary(first.Bytes)
	case OCSP:
		info.Summary = ocspSummary(first.Bytes)
	case PlainKey:
		info.Summary = "private key in plain"
	default:
		info.Summary = "PEM " + first.Type
	}
	if count > 1 && kind != Unknown {
		info.Summary += fmt.Sprintf(" (+%d more)", count-1)
	}
	if !complete {
		info.Summary += " (large file)"
	}
	return info
}

// pemHeaderType returns the type of the first PEM header in data.
func pemHeaderType(data []byte) string {
	const begin, end = "-----BEGIN ", "-----"
	after, found := bytes.CutPrefix(data, []byte(begin))
	if !found {
		_, after, _ = bytes.Cut(data, []byte("\n"+begin))
	}
	name, _, found := bytes.Cut(after, []byte(end))
	if !found || len(name) > 64 || bytes.ContainsAny(name, "\r\n") {
		return ""
	}
	return string(name)
}

func pemKind(blockType string) Kind {
	switch {
	case blockType == "CERTIFICATE":
		return Certificate
	case blockType == "CERTIFICATE REQUEST", blockType == "NEW CERTIFICATE REQUEST":
		return Request
	case blockType == "X509 CRL":
		return CRL
	case blockType == "OCSP RESPONSE":
		return OCSP
	case strings.HasSuffix(blockType, "PRIVATE KEY"):
		return PlainKey
	}
	return Unknown
}

// describeDER recognizes a DER file by what parses it.
func describeDER(der []byte) Info {
	if _, err := x509.ParseCertificate(der); err == nil {
		return Info{Kind: Certificate, Summary: certificateSummary(der)}
	}
	if _, err := x509.ParseCertificateRequest(der); err == nil {
		return Info{Kind: Request, Summary: requestSummary(der)}
	}
	if _, err := x509.ParseRevocationList(der); err == nil {
		return Info{Kind: CRL, Summary: crlSummary(der)}
	}
	if summary, ok := parseOCSP(der); ok {
		return Info{Kind: OCSP, Summary: summary}
	}
	return Info{Summary: "binary file"}
}

func certificateSummary(der []byte) string {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return "not parsed: " + err.Error()
	}
	summary := cert.Subject.String()
	if cert.IsCA {
		summary += ", CA"
	}
	return summary + ", expires " + cert.NotAfter.UTC().Format(dateLayout)
}

func requestSummary(der []byte) string {
	req, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return "not parsed: " + err.Error()
	}
	return req.Subject.String() + ", " + req.PublicKeyAlgorithm.String() + " key"
}

func crlSummary(der []byte) string {
	crl, err := x509.ParseRevocationList(der)
	if err != nil {
		return "not parsed: " + err.Error()
	}
	return fmt.Sprintf("%s, %d revoked, next update %s",
		crl.Issuer.String(), len(crl.RevokedCertificateEntries), crl.NextUpdate.UTC().Format(dateLayout))
}

func ocspSummary(der []byte) string {
	summary, ok := parseOCSP(der)
	if !ok {
		return "not parsed"
	}
	return summary
}

// ocspResponse is the outer structure of an OCSP response, RFC 6960,
// section 4.2.1. It is enough to recognize one; the response is parsed and
// verified where it is shown.
type ocspResponse struct {
	Status   asn1.Enumerated
	Response struct {
		Type     asn1.ObjectIdentifier
		Response []byte
	} `asn1:"explicit,tag:0,optional"`
}

var ocspStatus = []string{"successful", "malformed request", "internal error", "try later", "", "signature required", "unauthorized"}

// idPKIXOCSPBasic is the type of the response every responder gives.
var idPKIXOCSPBasic = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 1}

func parseOCSP(der []byte) (string, bool) {
	var resp ocspResponse
	rest, err := asn1.Unmarshal(der, &resp)
	if err != nil || len(rest) > 0 {
		return "", false
	}
	status := int(resp.Status)
	if status < 0 || status >= len(ocspStatus) || ocspStatus[status] == "" {
		return "", false
	}
	if status == 0 && !resp.Response.Type.Equal(idPKIXOCSPBasic) {
		return "", false
	}
	return "response status: " + ocspStatus[status], true
}

// describeConfig recognizes a YAML or JSON file by its top-level keys. The
// names of the keys are compared without their case: the JSON form of a
// token configuration has "Manufacturer", the YAML form "manufacturer".
func describeConfig(text []byte) Info {
	raw := make(map[string]any)
	if text[0] == '{' {
		if err := json.Unmarshal(text, &raw); err != nil {
			return Info{}
		}
	} else if err := yaml.Unmarshal(text, &raw); err != nil {
		return Info{}
	}
	doc := make(map[string]any, len(raw))
	for key, value := range raw {
		doc[strings.ToLower(key)] = value
	}

	switch {
	case has(doc, "manufacturer"):
		// the PIN of the file is not a part of the summary
		return Info{Kind: Token, Summary: join(" ", str(doc["manufacturer"]), str(doc["model"]))}

	// a plan of the template "root" has roots and nothing else, and one that
	// renews the CRL of a CA has CRLs only
	case has(doc, "roots") || has(doc, "requests") || has(doc, "signings") || has(doc, "crls"):
		return Info{Kind: Plan, Summary: join(", ",
			str(doc["name"]),
			count(doc["roots"], "root", "roots"),
			count(doc["requests"], "request", "requests"),
			count(doc["signings"], "signing", "signings"),
			count(doc["bundles"], "bundle", "bundles"),
			count(doc["crls"], "CRL", "CRLs"))}

	case has(doc, "profiles") || has(doc, "authority"):
		var profiles []string
		if m, ok := doc["profiles"].(map[string]any); ok {
			for name := range m {
				profiles = append(profiles, name)
			}
			slices.Sort(profiles)
		}
		var issuers string
		if authority, ok := doc["authority"].(map[string]any); ok {
			issuers = count(authority["issuers"], "issuer", "issuers")
		}
		summary := issuers
		if len(profiles) > 0 {
			summary = join(", ", issuers, "profiles: "+strings.Join(profiles, " "))
		}
		return Info{Kind: CAConfig, Summary: summary}

	case has(doc, "providers") || has(doc, "pkcs11_manufacturers") || isString(doc["default"]):
		var def string
		if s := str(doc["default"]); s != "" {
			def = "default " + filepath.Base(s)
		}
		return Info{Kind: Crypto, Summary: join(", ", def, count(doc["providers"], "provider", "providers"))}

	case has(doc, "common_name") || has(doc, "names") && has(doc, "key"):
		var key string
		if m, ok := doc["key"].(map[string]any); ok {
			key = join(" ", "key", str(m["algo"]), str(m["size"]))
		}
		var cn string
		if s := str(doc["common_name"]); s != "" {
			cn = "CN=" + s
		}
		return Info{Kind: CSRProfile, Summary: join(", ", cn, key)}
	}
	return Info{}
}

func has(doc map[string]any, key string) bool {
	_, ok := doc[key]
	return ok
}

func isString(v any) bool {
	_, ok := v.(string)
	return ok
}

// str returns a scalar of a configuration as text, and "" for what is not
// a scalar.
func str(v any) string {
	switch v := v.(type) {
	case string:
		return v
	case int, int64, uint64, float64:
		return fmt.Sprint(v)
	}
	return ""
}

// count returns the length of a list with its unit, or "" for what is not
// a list.
func count(v any, one, many string) string {
	list, ok := v.([]any)
	if !ok {
		return ""
	}
	if len(list) == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", len(list), many)
}

// join joins the parts that are not empty.
func join(sep string, parts ...string) string {
	parts = slices.DeleteFunc(parts, func(s string) bool { return s == "" })
	return strings.Join(parts, sep)
}
