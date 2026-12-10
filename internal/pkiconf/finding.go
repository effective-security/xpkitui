package pkiconf

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
)

// Severity says how much a finding matters.
type Severity int

// The severities, the least severe first.
const (
	// Note says what a file leaves to another place, such as the region
	// of a provider that the environment decides. Nothing is wrong.
	Note Severity = iota + 1
	// Warning is a choice that is allowed and seldom meant.
	Warning
	// Error means that the file must not be used as it is: the library
	// refuses it, or does not read what is written.
	Error
)

// The names of the severities, as they are shown.
const (
	noteName    = "note"
	warningName = "warning"
	errorName   = "error"
)

// String returns the name of the severity as it is shown.
func (s Severity) String() string {
	switch s {
	case Note:
		return noteName
	case Warning:
		return warningName
	case Error:
		return errorName
	}
	return fmt.Sprintf("severity(%d)", int(s))
}

// Rule names the check a finding comes from. The names are stable: a test,
// and later the evidence of a ceremony, refer to them.
type Rule string

// The rules of every kind of file.
const (
	// RuleSyntax: the file is not YAML or JSON, or is empty.
	RuleSyntax Rule = "syntax"
	// RuleUnknownKey: a key the library does not know. It ignores the key
	// in a token configuration and refuses the file otherwise.
	RuleUnknownKey Rule = "unknown-key"
	// RuleDuplicateKey: a key that is set twice.
	RuleDuplicateKey Rule = "duplicate-key"
	// RuleRejected: the library refuses the file.
	RuleRejected Rule = "rejected"
)

// The rules of a token configuration and a crypto configuration
// (DESIGN.md, section 6.1).
const (
	// RuleManufacturer: the manufacturer selects no provider.
	RuleManufacturer Rule = "manufacturer"
	// RuleDuplicateProvider: two configurations with the same manufacturer
	// and model.
	RuleDuplicateProvider Rule = "duplicate-provider"
	// RuleTokenConfig: a token configuration a crypto configuration names
	// cannot be read.
	RuleTokenConfig Rule = "token-config"
	// RulePKCS11Manufacturers: a name that cannot be a PKCS#11
	// manufacturer.
	RulePKCS11Manufacturers Rule = "pkcs11-manufacturers"
	// RuleModuleMissing: the file of the PKCS#11 module is not there.
	RuleModuleMissing Rule = "module-missing"
	// RuleModuleWritable: the group of the module file or everybody may
	// change it.
	RuleModuleWritable Rule = "module-writable"
	// RuleModulePath: the path of the module is not absolute.
	RuleModulePath Rule = "module-path"
	// RuleTokenSelector: neither a serial number nor a label selects the
	// token.
	RuleTokenSelector Rule = "token-selector"
	// RulePINFile: the file of the PIN is not there, or is not a file.
	RulePINFile Rule = "pin-file"
	// RulePINFileMode: the group of the PIN file or everybody may read it.
	RulePINFileMode Rule = "pin-file-mode"
	// RulePINLiteral: the PIN is written in the configuration.
	RulePINLiteral Rule = "pin-literal"
	// RuleAttributes: the attributes are not what the provider takes.
	RuleAttributes Rule = "attributes"
	// RuleRegion: an AWS KMS configuration without a region.
	RuleRegion Rule = "region"
	// RuleKeyring: the key ring of a Cloud KMS configuration is missing or
	// is not a resource name.
	RuleKeyring Rule = "keyring"
)

// The rules of the live level.
const (
	// RuleLiveTokens: the provider did not list its tokens.
	RuleLiveTokens Rule = "live-tokens"
	// RuleLiveKeys: the provider did not list its keys.
	RuleLiveKeys Rule = "live-keys"
)

// Finding is one result of a check.
type Finding struct {
	// Severity says how much it matters.
	Severity Severity
	// Rule names the check.
	Rule Rule
	// File is the path of the file the finding is about.
	File string
	// Line is the line in File, from 1; 0 when the finding is about the
	// file as a whole.
	Line int
	// Message says what was found. It may quote the file and is sanitized
	// before it is drawn. It never has a PIN in it.
	Message string
	// Suggestion says what to do, when the check knows. It may be empty.
	Suggestion string
}

// String returns the finding on one line: where, how severe, what, and the
// suggestion in parentheses.
func (f Finding) String() string {
	var b strings.Builder
	if f.File != "" {
		b.WriteString(f.File)
		if f.Line > 0 {
			fmt.Fprintf(&b, ":%d", f.Line)
		}
		b.WriteString(": ")
	}
	b.WriteString(f.Severity.String())
	b.WriteString(": ")
	b.WriteString(f.Message)
	if f.Suggestion != "" {
		b.WriteString(" (")
		b.WriteString(f.Suggestion)
		b.WriteString(")")
	}
	return b.String()
}

// Findings are the results of a check.
type Findings []Finding

// Count returns the number of findings with the severity.
func (l Findings) Count(s Severity) int {
	n := 0
	for _, f := range l {
		if f.Severity == s {
			n++
		}
	}
	return n
}

// HasErrors reports whether a finding is an error.
func (l Findings) HasErrors() bool {
	return l.Count(Error) > 0
}

// Of returns the findings of a rule.
func (l Findings) Of(rule Rule) Findings {
	var list Findings
	for _, f := range l {
		if f.Rule == rule {
			list = append(list, f)
		}
	}
	return list
}

// Summary returns the numbers of the findings by severity, such as
// "2 errors, 1 warning", or "no findings".
func (l Findings) Summary() string {
	var parts []string
	for _, s := range []Severity{Error, Warning, Note} {
		switch n := l.Count(s); n {
		case 0:
		case 1:
			parts = append(parts, "1 "+s.String())
		default:
			parts = append(parts, fmt.Sprintf("%d %ss", n, s))
		}
	}
	if len(parts) == 0 {
		return "no findings"
	}
	return strings.Join(parts, ", ")
}

// Sorted returns the findings in the order they are shown: the files in
// the order they were first named, then by line, the most severe first on
// a line. The order of findings that agree in all three is kept.
func (l Findings) Sorted() Findings {
	return sorted(l)
}

// sorted returns the findings in the order they are shown, as Sorted says.
func sorted(list Findings) Findings {
	order := make(map[string]int)
	for _, f := range list {
		if _, ok := order[f.File]; !ok {
			order[f.File] = len(order)
		}
	}
	res := slices.Clone(list)
	slices.SortStableFunc(res, func(a, b Finding) int {
		return cmp.Or(
			cmp.Compare(order[a.File], order[b.File]),
			cmp.Compare(a.Line, b.Line),
			cmp.Compare(b.Severity, a.Severity),
		)
	})
	return res
}

// Level is one of the three levels a configuration is checked at.
type Level int

// The levels, in the order they are checked in.
const (
	// LevelSyntax: the file is read as the library reads it, and a key
	// the library does not know is found.
	LevelSyntax Level = iota
	// LevelStatic: the rules of the values. No provider is loaded.
	LevelStatic
	// LevelLive: the providers that are open list their tokens and keys.
	LevelLive
)

// String returns the name of the level.
func (l Level) String() string {
	switch l {
	case LevelSyntax:
		return "syntax"
	case LevelLive:
		return "live"
	}
	return "static"
}

// Level returns the level a rule belongs to.
func (r Rule) Level() Level {
	switch r {
	case RuleSyntax, RuleUnknownKey, RuleDuplicateKey, RuleRejected:
		return LevelSyntax
	case RuleLiveTokens, RuleLiveKeys:
		return LevelLive
	}
	return LevelStatic
}

// At returns the findings of a level.
func (l Findings) At(level Level) Findings {
	var out Findings
	for _, finding := range l {
		if finding.Rule.Level() == level {
			out = append(out, finding)
		}
	}
	return out
}
