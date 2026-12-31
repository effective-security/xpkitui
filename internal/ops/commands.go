package ops

// Mapping says where the function of one flag or argument of a tool is in
// this program. The parity test compares the mappings with the command
// line of the tool: every flag has one mapping, and no mapping is left for
// a flag that is gone.
type Mapping struct {
	// Command is the command the flag belongs to, as it is typed: "hsm key
	// list". It is empty for a flag of the tool itself.
	Command string
	// Flag is the flag with its dashes, "--token", or the name of an
	// argument in angle brackets, "<id>".
	Flag string
	// Field names the field that has the function: a field of a request of
	// this package, "ListKeysRequest.Token.Label", or of another package,
	// "provider.Source.Config". The test checks that the field exists.
	Field string
	// Reason says where the function is when no field has it. A mapping
	// has a Field or a Reason.
	Reason string
}

// HSMToolCommands names the operations of each command of hsm-tool: the
// methods of Runner. Most commands are one operation; csr gen-cert is a
// root in one step, or a request and its signature. A command of Pending
// has none yet.
var HSMToolCommands = map[string][]string{
	"hsm key list":     {"ListKeys"},
	"hsm key info":     {"KeyInfo"},
	"hsm key generate": {"GenerateKey"},
	"hsm key remove":   {"DestroyKey"},
	"csr create":       {"CreateCSR"},
	"csr gen-cert":     {"CreateRoot", "CreateCSR", "SignCSR"},
	"csr sign":         {"SignCSR"},
}

// Pending are the commands of hsm-tool that have no operation. A command
// that an update of xpki adds can wait here until it has one; its flags
// then have no mapping.
//
// softhsm install (xpki v2.1.362) downloads a SoftHSM and makes a token for
// development: this program loads the token configuration it writes, and
// make hsmconfig makes the token of the fixtures.
var Pending = []string{
	"softhsm install",
}

// HSMTool has the mapping of every flag and argument of hsm-tool, except
// those of the commands in Pending. The --plain-key of the tool is the
// Plain of every request that creates a key (GenerateKeyRequest,
// CreateCSRRequest, CreateRootRequest); the table names the first.
var HSMTool = []Mapping{
	{Flag: "--help", Reason: "the list of the keys of every screen (? or f1)"},
	{Flag: "--version", Reason: "xpkitui --version, and the About workspace"},
	{Flag: "--cfg", Field: "provider.Source.Config"},
	{Flag: "--crypto", Field: "provider.Source.Additional"},
	{Flag: "--plain-key", Field: "GenerateKeyRequest.Plain"},
	{Flag: "--debug", Field: "state.Settings.LogLevel"},
	{Flag: "--log-level", Field: "state.Settings.LogLevel"},

	{Command: "hsm key list", Flag: "--token", Field: "ListKeysRequest.Token.Label"},
	{Command: "hsm key list", Flag: "--serial", Field: "ListKeysRequest.Token.Serial"},
	{Command: "hsm key list", Flag: "--prefix", Field: "ListKeysRequest.Prefix"},
	{Command: "hsm key list", Flag: "--label", Field: "ListKeysRequest.Label"},
	{Command: "hsm key list", Flag: "--usage", Field: "ListKeysRequest.Usage"},
	{Command: "hsm key list", Flag: "--type", Field: "ListKeysRequest.Types"},
	{Command: "hsm key list", Flag: "--tag", Field: "ListKeysRequest.Tags"},
	{Command: "hsm key list", Flag: "--state", Field: "ListKeysRequest.States"},
	{Command: "hsm key list", Flag: "--limit", Field: "ListKeysRequest.PageSize"},
	{Command: "hsm key list", Flag: "--all", Field: "ListKeysRequest.AllTypes"},

	{Command: "hsm key info", Flag: "<id>", Field: "KeyInfoRequest.ID"},
	{Command: "hsm key info", Flag: "--token", Field: "KeyInfoRequest.Token.Label"},
	{Command: "hsm key info", Flag: "--serial", Field: "KeyInfoRequest.Token.Serial"},
	{Command: "hsm key info", Flag: "--public", Field: "KeyInfoRequest.Public"},
	{Command: "hsm key info", Flag: "--tags", Field: "KeyInfoRequest.Tags"},

	{Command: "hsm key generate", Flag: "--algo", Field: "GenerateKeyRequest.Algo"},
	{Command: "hsm key generate", Flag: "--size", Field: "GenerateKeyRequest.Size"},
	{Command: "hsm key generate", Flag: "--purpose", Field: "GenerateKeyRequest.Purpose"},
	{Command: "hsm key generate", Flag: "--label", Field: "GenerateKeyRequest.Label"},
	{Command: "hsm key generate", Flag: "--output", Field: "GenerateKeyRequest.Output"},
	{Command: "hsm key generate", Flag: "--force", Field: "GenerateKeyRequest.Force"},

	{Command: "hsm key remove", Flag: "<id>", Field: "DestroyKeyRequest.ID"},
	{Command: "hsm key remove", Flag: "--token", Field: "DestroyKeyRequest.Token.Label"},
	{Command: "hsm key remove", Flag: "--serial", Field: "DestroyKeyRequest.Token.Serial"},

	{Command: "csr create", Flag: "--csr-profile", Field: "CreateCSRRequest.CSRProfile"},
	{Command: "csr create", Flag: "--key-label", Field: "CreateCSRRequest.KeyLabel"},
	{Command: "csr create", Flag: "--output", Field: "CreateCSRRequest.Output"},

	// a certificate that a CA signs is CreateCSR, then SignCSR; one that
	// signs itself is CreateRoot, which has the same fields
	{Command: "csr gen-cert", Flag: "--self-sign", Reason: "Certificates: Issue asks who signs; a certificate that signs itself is CreateRoot"},
	{Command: "csr gen-cert", Flag: "--ca-cert", Field: "SignCSRRequest.CACert"},
	{Command: "csr gen-cert", Flag: "--ca-key", Field: "SignCSRRequest.CAKey"},
	{Command: "csr gen-cert", Flag: "--ca-config", Field: "CreateRootRequest.CAConfig"},
	{Command: "csr gen-cert", Flag: "--csr-profile", Field: "CreateRootRequest.CSRProfile"},
	{Command: "csr gen-cert", Flag: "--profile", Field: "CreateRootRequest.Profile"},
	{Command: "csr gen-cert", Flag: "--key-label", Field: "CreateRootRequest.KeyLabel"},
	{Command: "csr gen-cert", Flag: "--san", Field: "CreateRootRequest.SAN"},
	{Command: "csr gen-cert", Flag: "--pem-info", Field: "CreateRootRequest.PemInfo"},
	{Command: "csr gen-cert", Flag: "--output", Field: "CreateRootRequest.Output"},

	{Command: "csr sign", Flag: "<csr>", Field: "SignCSRRequest.CSR"},
	{Command: "csr sign", Flag: "--ca-cert", Field: "SignCSRRequest.CACert"},
	{Command: "csr sign", Flag: "--ca-key", Field: "SignCSRRequest.CAKey"},
	{Command: "csr sign", Flag: "--ca-config", Field: "SignCSRRequest.CAConfig"},
	{Command: "csr sign", Flag: "--profile", Field: "SignCSRRequest.Profile"},
	{Command: "csr sign", Flag: "--san", Field: "SignCSRRequest.SAN"},
	{Command: "csr sign", Flag: "--aia-url", Field: "SignCSRRequest.AiaURL"},
	{Command: "csr sign", Flag: "--ocsp-url", Field: "SignCSRRequest.OcspURL"},
	{Command: "csr sign", Flag: "--crl-url", Field: "SignCSRRequest.CrlURL"},
	{Command: "csr sign", Flag: "--pem-info", Field: "SignCSRRequest.PemInfo"},
	{Command: "csr sign", Flag: "--output", Field: "SignCSRRequest.Output"},
}

// XPKIToolCommands names the operations of each command of xpki-tool: the
// methods of Runner. A command that writes a file with --out or --output
// is its operation and Save, which writes what the operation returned.
var XPKIToolCommands = map[string][]string{
	"csr-info":      {"CSRInfo"},
	"cert info":     {"CertInfo", "Save"},
	"cert validate": {"ValidateCert", "Save"},
	"crl info":      {"CRLInfo"},
	"crl fetch":     {"FetchCRL", "Save"},
	"ocsp info":     {"OCSPInfo"},
	"ocsp fetch":    {"FetchOCSP", "Save"},
}

// PendingXPKITool are the commands of xpki-tool that have no operation
// yet: none.
var PendingXPKITool = []string{}

// XPKITool has the mapping of every flag and argument of xpki-tool. The
// file of a view is an Input, which is also what was pasted: the "-" of
// the tool. Validate and the fetches take the certificates of the view
// that is open, so their argument is a field with certificates and not
// one with a path.
var XPKITool = []Mapping{
	{Flag: "--help", Reason: "the list of the keys of every screen (? or f1)"},
	{Flag: "--version", Reason: "xpkitui --version, and the About workspace"},
	{Flag: "--timeout", Field: "state.Settings.HTTPTimeout"},

	{Command: "csr-info", Flag: "<csr>", Field: "CSRInfoRequest.In"},

	{Command: "cert info", Flag: "<in>", Field: "CertInfoRequest.In"},
	{Command: "cert info", Flag: "--out", Field: "SaveRequest.Files"},
	{Command: "cert info", Flag: "--not-after", Field: "CertInfoRequest.NotAfter"},
	{Command: "cert info", Flag: "--no-expired", Field: "CertInfoRequest.NoExpired"},
	{Command: "cert info", Flag: "--extensions", Field: "CertInfoRequest.Extensions"},

	{Command: "cert validate", Flag: "<cert>", Field: "ValidateCertRequest.Certs"},
	{Command: "cert validate", Flag: "--ca", Field: "ValidateCertRequest.CA"},
	{Command: "cert validate", Flag: "--root", Field: "ValidateCertRequest.Root"},
	{Command: "cert validate", Flag: "--out", Field: "SaveRequest.Files"},
	{Command: "cert validate", Flag: "--revocation", Field: "ValidateCertRequest.Revocation"},
	{Command: "cert validate", Flag: "--proxy", Field: "ValidateCertRequest.Proxy"},
	{Command: "cert validate", Flag: "--with-aia", Field: "ValidateCertRequest.WithAIA"},

	{Command: "crl info", Flag: "<in>", Field: "CRLInfoRequest.In"},

	{Command: "crl fetch", Flag: "<cert>", Field: "FetchCRLRequest.Certs"},
	{Command: "crl fetch", Flag: "--output", Field: "SaveRequest.Folder"},
	{Command: "crl fetch", Flag: "--all", Field: "FetchCRLRequest.All"},
	{Command: "crl fetch", Flag: "--proxy", Field: "FetchCRLRequest.Proxy"},
	{Command: "crl fetch", Flag: "--print", Reason: "a CRL that was fetched is always shown"},

	{Command: "ocsp info", Flag: "<in>", Field: "OCSPInfoRequest.In"},
	{Command: "ocsp info", Flag: "--issuer", Field: "OCSPInfoRequest.Issuer"},

	{Command: "ocsp fetch", Flag: "<cert>", Field: "FetchOCSPRequest.Cert"},
	{Command: "ocsp fetch", Flag: "--ca", Field: "FetchOCSPRequest.CA"},
	{Command: "ocsp fetch", Flag: "--out", Field: "SaveRequest.Folder"},
	{Command: "ocsp fetch", Flag: "--proxy", Field: "FetchOCSPRequest.Proxy"},
	{Command: "ocsp fetch", Flag: "--print", Reason: "a response that was fetched is always shown"},
}
