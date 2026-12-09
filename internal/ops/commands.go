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

// HSMToolCommands names the operation of each command of hsm-tool: the
// method of Runner. A command of Pending has none yet.
var HSMToolCommands = map[string]string{
	"hsm key list":     "ListKeys",
	"hsm key info":     "KeyInfo",
	"hsm key generate": "GenerateKey",
	"hsm key remove":   "DestroyKey",
}

// Pending are the commands of hsm-tool that have no operation yet. Their
// flags have no mapping; the design has the plan for them
// (Documentation/design/DESIGN.md, the appendix).
var Pending = []string{
	"csr create",
	"csr gen-cert",
	"csr sign",
}

// HSMTool has the mapping of every flag and argument of hsm-tool, except
// those of the commands in Pending.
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
}
