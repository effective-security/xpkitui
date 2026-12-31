package ops

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/alecthomas/kong"
	"github.com/effective-security/x/ctl"
	"github.com/effective-security/xpki/v2/cmd/hsm-tool/cli"
	xpkicli "github.com/effective-security/xpki/v2/cmd/xpki-tool/cli"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/provider"
	"github.com/effective-security/xpkitui/internal/state"
)

// hsmTool is the command line of hsm-tool: the struct of its main package,
// which can not be imported. TestHSMToolRoot compares it with the source.
type hsmTool struct {
	cli.Cli
	Hsm cli.HsmCmd `cmd:"" help:"HSM commands"`
	Csr cli.CsrCmd `cmd:"" help:"Csr commands"`

	Softhsm cli.SoftHSMCmd `cmd:"" help:"SoftHSM commands"`
}

// xpkiTool is the command line of xpki-tool: the struct of its main
// package. TestXPKIToolRoot compares it with the source.
type xpkiTool struct {
	xpkicli.Cli
	CsrInfo xpkicli.CsrInfoCmd `cmd:"" help:"print CSR info"`
	Crl     xpkicli.CRLCmd     `cmd:"" help:"CRL commands"`
	Cert    xpkicli.CertsCmd   `cmd:"" help:"Certificate commands"`
	Ocsp    xpkicli.OCSPCmd    `cmd:"" help:"OCSP commands"`
}

// fieldRoots are the types a Mapping.Field can start with.
var fieldRoots = map[string]reflect.Type{
	"ListKeysRequest":    reflect.TypeFor[ListKeysRequest](),
	"KeyInfoRequest":     reflect.TypeFor[KeyInfoRequest](),
	"GenerateKeyRequest": reflect.TypeFor[GenerateKeyRequest](),
	"DestroyKeyRequest":  reflect.TypeFor[DestroyKeyRequest](),
	"CreateCSRRequest":   reflect.TypeFor[CreateCSRRequest](),
	"CreateRootRequest":  reflect.TypeFor[CreateRootRequest](),
	"SignCSRRequest":     reflect.TypeFor[SignCSRRequest](),
	"provider.Source":    reflect.TypeFor[provider.Source](),
	"state.Settings":     reflect.TypeFor[state.Settings](),

	"CSRInfoRequest":      reflect.TypeFor[CSRInfoRequest](),
	"CertInfoRequest":     reflect.TypeFor[CertInfoRequest](),
	"CRLInfoRequest":      reflect.TypeFor[CRLInfoRequest](),
	"OCSPInfoRequest":     reflect.TypeFor[OCSPInfoRequest](),
	"ValidateCertRequest": reflect.TypeFor[ValidateCertRequest](),
	"FetchCRLRequest":     reflect.TypeFor[FetchCRLRequest](),
	"FetchOCSPRequest":    reflect.TypeFor[FetchOCSPRequest](),
	"SaveRequest":         reflect.TypeFor[SaveRequest](),
}

// model builds the kong model of a command line. Nothing is parsed and no
// command runs.
func model(t *testing.T, grammar any) *kong.Application {
	t.Helper()
	k, err := kong.New(grammar,
		kong.Name("hsm-tool"),
		ctl.BoolPtrMapper,
		kong.Vars{"version": "test"},
	)
	require.NoError(t, err)
	return k.Model
}

// surface returns the flags and arguments of every command of a model,
// and the commands that have no command below them. The flags of the tool
// itself are under the empty command.
func surface(app *kong.Application) (flags map[string][]string, leaves []string) {
	flags = make(map[string][]string)
	var walk func(node *kong.Node, path string)
	walk = func(node *kong.Node, path string) {
		for _, flag := range node.Flags {
			flags[path] = append(flags[path], "--"+flag.Name)
		}
		for _, arg := range node.Positional {
			flags[path] = append(flags[path], "<"+arg.Name+">")
		}
		if node.Leaf() && path != "" {
			leaves = append(leaves, path)
		}
		for _, child := range node.Children {
			walk(child, strings.TrimSpace(path+" "+child.Name))
		}
	}
	walk(app.Node, "")
	return flags, leaves
}

// resolve reports whether a Mapping.Field names a field that exists.
func resolve(field string) error {
	var (
		root reflect.Type
		rest string
	)
	for name, typ := range fieldRoots {
		if after, ok := strings.CutPrefix(field, name+"."); ok {
			root, rest = typ, after
		}
	}
	if root == nil {
		return fmt.Errorf("%s: no such request", field)
	}
	for name := range strings.SplitSeq(rest, ".") {
		if root.Kind() != reflect.Struct {
			return fmt.Errorf("%s: %s is not a struct", field, root)
		}
		f, ok := root.FieldByName(name)
		if !ok {
			return fmt.Errorf("%s: %s has no field %s", field, root, name)
		}
		root = f.Type
	}
	return nil
}

// compare returns what differs between the command line of a tool and the
// table of this package: a flag or command without an entry, an entry
// without a flag, an entry that names no field.
func compare(app *kong.Application, table []Mapping, commands map[string][]string, pending []string) []string {
	flags, leaves := surface(app)
	var problems []string
	say := func(format string, args ...any) {
		problems = append(problems, fmt.Sprintf(format, args...))
	}

	for _, command := range pending {
		if !slices.Contains(leaves, command) {
			say("pending command %q is not a command of the tool", command)
		}
		if _, ok := commands[command]; ok {
			say("command %q is pending and has an operation", command)
		}
	}
	for _, command := range leaves {
		operations := commands[command]
		switch {
		case slices.Contains(pending, command):
		case len(operations) == 0:
			say("command %q has no operation", command)
		default:
			for _, operation := range operations {
				if _, ok := reflect.TypeFor[*Runner]().MethodByName(operation); !ok {
					say("command %q: Runner has no method %s", command, operation)
				}
			}
		}
	}
	for command := range commands {
		if !slices.Contains(leaves, command) {
			say("operation of %q: not a command of the tool", command)
		}
	}

	for command, list := range flags {
		if slices.Contains(pending, command) {
			continue
		}
		for _, flag := range list {
			n := 0
			for _, m := range table {
				if m.Command == command && m.Flag == flag {
					n++
				}
			}
			if n != 1 {
				say("%q %s has %d entries", command, flag, n)
			}
		}
	}
	for _, m := range table {
		if !slices.Contains(flags[m.Command], m.Flag) {
			say("entry %q %s: the tool has no such flag", m.Command, m.Flag)
		}
		if slices.Contains(pending, m.Command) {
			say("entry %q %s: the command is pending", m.Command, m.Flag)
		}
		switch {
		case (m.Field == "") == (m.Reason == ""):
			say("entry %q %s: one of Field and Reason is expected", m.Command, m.Flag)
		case m.Field != "":
			if err := resolve(m.Field); err != nil {
				say("entry %q %s: %v", m.Command, m.Flag, err)
			}
		}
	}
	slices.Sort(problems)
	return problems
}

// Every command, flag and argument of hsm-tool has a place in the
// operations, but for the one that installs a token for development.
func TestHSMToolParity(t *testing.T) {
	t.Parallel()
	app := model(t, &hsmTool{})
	assert.Empty(t, compare(app, HSMTool, HSMToolCommands, Pending))
	assert.Equal(t, []string{"softhsm install"}, Pending, "every other command of hsm-tool has its operation")

	flags, leaves := surface(app)
	assert.ElementsMatch(t, []string{
		"hsm key list", "hsm key info", "hsm key generate", "hsm key remove",
		"csr create", "csr gen-cert", "csr sign",
		"softhsm install",
	}, leaves)
	assert.Contains(t, flags[""], "--cfg")
	assert.Contains(t, flags["hsm key info"], "<id>")
}

// Every command, flag and argument of xpki-tool has a place in the
// operations, and no command is pending: with TestHSMToolParity, goal G2.
func TestXPKIToolParity(t *testing.T) {
	t.Parallel()
	app := model(t, &xpkiTool{})
	assert.Empty(t, compare(app, XPKITool, XPKIToolCommands, PendingXPKITool))
	assert.Empty(t, PendingXPKITool, "every command of xpki-tool has its operation")

	flags, leaves := surface(app)
	assert.ElementsMatch(t, []string{
		"csr-info", "cert info", "cert validate", "crl info", "crl fetch", "ocsp info", "ocsp fetch",
	}, leaves)
	assert.Contains(t, flags[""], "--timeout")
	assert.Contains(t, flags["cert info"], "--no-expired")
	assert.Contains(t, flags["ocsp fetch"], "<cert>")
}

// certInfoWithFlag is cert info after an update of xpki added a flag.
type certInfoWithFlag struct {
	xpkicli.CertInfoCmd
	JSON bool `help:"a flag that is new"`
}

// updatedXPKITool is xpki-tool after an update: a new flag of a command,
// a command more and a command less.
type updatedXPKITool struct {
	xpkicli.Cli
	CsrInfo xpkicli.CsrInfoCmd `cmd:""`
	Crl     xpkicli.CRLCmd     `cmd:""`
	Cert    struct {
		Info certInfoWithFlag `cmd:""`
		Diff struct{}         `cmd:""`
	} `cmd:""`
	Ocsp xpkicli.OCSPCmd `cmd:""`
}

// A flag or a command that xpki adds to xpki-tool, and one it takes away,
// fail the comparison.
func TestXPKIToolParityFindsADifference(t *testing.T) {
	t.Parallel()
	assert.Equal(t, []string{
		`"cert info" --json has 0 entries`,
		`command "cert diff" has no operation`,
		`entry "cert validate" --ca: the tool has no such flag`,
		`entry "cert validate" --out: the tool has no such flag`,
		`entry "cert validate" --proxy: the tool has no such flag`,
		`entry "cert validate" --revocation: the tool has no such flag`,
		`entry "cert validate" --root: the tool has no such flag`,
		`entry "cert validate" --with-aia: the tool has no such flag`,
		`entry "cert validate" <cert>: the tool has no such flag`,
		`operation of "cert validate": not a command of the tool`,
	}, compare(model(t, &updatedXPKITool{}), XPKITool, XPKIToolCommands, PendingXPKITool))
}

// lsWithFlag is hsm key list after an update of xpki added a flag to it.
type lsWithFlag struct {
	cli.HsmLsKeyCmd
	Something string `help:"a flag that is new"`
}

// updatedTool is hsm-tool after an update: a new flag of a command, a new
// flag of the tool and a new command.
type updatedTool struct {
	cli.Cli
	Region string `help:"a flag of the tool that is new"`
	Hsm    struct {
		Key struct {
			List     lsWithFlag        `cmd:""`
			Info     cli.HsmKeyInfoCmd `cmd:""`
			Generate cli.HsmGenKeyCmd  `cmd:""`
			Rotate   struct{}          `cmd:""`
		} `cmd:""`
	} `cmd:""`
	Csr cli.CsrCmd `cmd:""`
}

// A flag or a command that xpki adds, and one it takes away, fail the
// comparison.
func TestParityFindsADifference(t *testing.T) {
	t.Parallel()
	assert.Equal(t, []string{
		`"" --region has 0 entries`,
		`"hsm key list" --something has 0 entries`,
		`command "hsm key rotate" has no operation`,
		`entry "hsm key remove" --serial: the tool has no such flag`,
		`entry "hsm key remove" --token: the tool has no such flag`,
		`entry "hsm key remove" <id>: the tool has no such flag`,
		`operation of "hsm key remove": not a command of the tool`,
	}, compare(model(t, &updatedTool{}), HSMTool, HSMToolCommands, nil))

	// a command that is pending has no operation and no entry
	app := model(t, &hsmTool{})
	pending := []string{"csr gen-cert", "csr revoke", "softhsm install"}
	table := slices.DeleteFunc(slices.Clone(HSMTool), func(m Mapping) bool {
		return m.Command == "csr gen-cert"
	})
	table = append(table,
		Mapping{Command: "hsm key list", Flag: "--all", Field: "ListKeysRequest.AllTypes"},
		Mapping{Command: "csr gen-cert", Flag: "--san", Field: "ListKeysRequest.Label"},
	)
	table[0] = Mapping{Flag: "--help"}
	table[1] = Mapping{Flag: "--version", Field: "ListKeysRequest.Version"}
	table[2] = Mapping{Flag: "--cfg", Field: "Source.Config"}
	table[3] = Mapping{Flag: "--crypto", Field: "provider.Source.Config.Path", Reason: "both"}
	table[4] = Mapping{Flag: "--plain-key", Field: "provider.Source.Config.Path"}
	assert.Equal(t, []string{
		`"hsm key list" --all has 2 entries`,
		`command "csr create": Runner has no method Review`,
		`command "csr gen-cert" is pending and has an operation`,
		`command "csr sign" has no operation`,
		`command "hsm key info": Runner has no method Describe`,
		`entry "" --cfg: Source.Config: no such request`,
		`entry "" --crypto: one of Field and Reason is expected`,
		`entry "" --help: one of Field and Reason is expected`,
		`entry "" --plain-key: provider.Source.Config.Path: string is not a struct`,
		`entry "" --version: ListKeysRequest.Version: ops.ListKeysRequest has no field Version`,
		`entry "csr gen-cert" --san: the command is pending`,
		`pending command "csr revoke" is not a command of the tool`,
	}, compare(app, table, map[string][]string{
		"hsm key list":     {"ListKeys"},
		"hsm key info":     {"Describe"},
		"hsm key generate": {"GenerateKey"},
		"hsm key remove":   {"DestroyKey"},
		"csr create":       {"CreateCSR", "Review"},
		"csr gen-cert":     {"CreateRoot"},
		"csr sign":         {},
	}, pending))
}

// The struct of this test that stands for the command line of hsm-tool has
// the fields of the one in its main package. The test reads the source of
// the module, which a build with -trimpath or a vendor folder does not
// have: it is skipped there.
func TestHSMToolRoot(t *testing.T) {
	t.Parallel()
	sameRoot(t, reflect.ValueOf((*cli.Cli).Context).Pointer(), reflect.TypeFor[hsmTool]())
}

// The same for xpki-tool.
func TestXPKIToolRoot(t *testing.T) {
	t.Parallel()
	sameRoot(t, reflect.ValueOf((*xpkicli.Cli).Context).Pointer(), reflect.TypeFor[xpkiTool]())
}

// sameRoot compares the fields of mine with the struct app in the main.go
// of a tool. pc is a function of the cli package of the tool, which is in
// the folder below the one of main.go.
func sameRoot(t *testing.T, pc uintptr, mine reflect.Type) {
	t.Helper()
	file, _ := runtime.FuncForPC(pc).FileLine(pc)
	main := filepath.Join(filepath.Dir(filepath.Dir(file)), "main.go")
	if _, err := os.Stat(main); err != nil {
		t.Skipf("the source of the tool is not at %s: %v", main, err)
	}

	parsed, err := parser.ParseFile(token.NewFileSet(), main, nil, parser.SkipObjectResolution)
	require.NoError(t, err)
	var source []string
	ast.Inspect(parsed, func(n ast.Node) bool {
		spec, ok := n.(*ast.TypeSpec)
		if !ok || spec.Name.Name != "app" {
			return true
		}
		for _, field := range spec.Type.(*ast.StructType).Fields.List {
			name := "(embedded)"
			if len(field.Names) > 0 {
				name = field.Names[0].Name
			}
			source = append(source, name+" "+types.ExprString(field.Type))
		}
		return false
	})
	require.NotEmpty(t, source, "%s has no struct app", main)

	var fields []string
	for field := range mine.Fields() {
		name := field.Name
		if field.Anonymous {
			name = "(embedded)"
		}
		fields = append(fields, name+" "+field.Type.String())
	}
	assert.Equal(t, source, fields, "the command line of the tool has changed: update %s and the table", mine)
}
