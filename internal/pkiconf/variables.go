package pkiconf

import (
	"cmp"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/x/configloader"
	"github.com/effective-security/xpki/v2/authority"
	"github.com/effective-security/xpki/v2/csr"
	"go.yaml.in/yaml/v3"
)

// RuleVariable: a ${NAME} of a CSR profile or of a CA configuration whose
// variable is not set, or, in a file of a plan, a value that is still of the
// environment once its variables have their values.
const RuleVariable Rule = "variable"

// Lookup returns the value of a variable and whether it is set, as
// os.LookupEnv does.
type Lookup func(name string) (value string, ok bool)

// Variable is a ${NAME} of a file.
type Variable struct {
	// Name is its name, and Value what the file has in its place.
	Name  string
	Value string
	// Line is the line of its first use, in a YAML or a JSON file.
	Line int
}

// variableUse is a ${NAME} in a value.
var variableUse = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

// expand returns the content of a file with the values of its variables, as
// fill puts them in (csr.ExpandProfile, authority.ExpandConfig), and the
// variables. A nil lookup is the environment of the process. Without a
// content, what is wrong is in the findings: each variable that is not set,
// at its line, and what else the library refuses. The library is asked
// about every file, as an operation asks it: a variable may be written with
// escapes ("\u0024{NAME}"), which a look at the bytes does not see.
func (d *document) expand(lookup Lookup, fill func(string, []byte, func(string) (string, bool)) ([]byte, error)) ([]byte, []Variable, Findings) {
	if lookup == nil {
		lookup = os.LookupEnv
	}
	// the line of the first use of each variable
	lines := make(map[string]*yaml.Node)
	d.scalars(d.root, 0, func(n *yaml.Node) {
		for _, m := range variableUse.FindAllStringSubmatch(n.Value, -1) {
			if lines[m[1]] == nil {
				lines[m[1]] = n
			}
		}
	})

	values := make(map[string]string)
	out, err := fill(d.path, d.data, func(name string) (string, bool) {
		value, ok := lookup(name)
		if ok {
			values[name] = value
		}
		return value, ok
	})
	if err != nil {
		var findings Findings
		if _, unset, ok := strings.Cut(err.Error(), variablesNotSet); ok {
			for name := range strings.SplitSeq(unset, ", ") {
				findings = append(findings, d.finding(Error, RuleVariable, lines[name],
					fmt.Sprintf("the variable %s is not set: the file is not checked further", name),
					fmt.Sprintf("set %s in the environment, and start the program again", name)))
			}
		}
		if len(findings) == 0 {
			findings = Findings{{
				Severity: Error,
				Rule:     RuleVariable,
				File:     d.path,
				Line:     d.errorLine(err),
				Message:  "the variables of the file are not replaced: " + errorText(err),
			}}
		}
		return nil, nil, findings
	}

	vars := make([]Variable, 0, len(values))
	for name, value := range values {
		v := Variable{
			Name:  name,
			Value: value,
		}
		if n := lines[name]; n != nil {
			v.Line = n.Line
		}
		vars = append(vars, v)
	}
	slices.SortFunc(vars, func(a, b Variable) int {
		return cmp.Or(cmp.Compare(a.Line, b.Line), strings.Compare(a.Name, b.Name))
	})
	return out, vars, nil
}

// variablesNotSet is in the error of the library about variables that are
// not set, before their names.
const variablesNotSet = "variables are not set: "

// DecodeCSRProfile reads the content of a CSR profile into req, as the
// library does (csr.DecodeProfile), with the values of the environment in
// the place of its variables (csr.ExpandProfile). name is the name of its
// file, whose extension says the format.
func DecodeCSRProfile(name string, data []byte, req *csr.CertificateRequest) error {
	content, err := csr.ExpandProfile(name, data, os.LookupEnv)
	if err != nil {
		return err
	}
	return csr.DecodeProfile(name, content, req)
}

// expandCAConfig returns the content of a CA configuration with the values
// of the environment in the place of its variables.
func expandCAConfig(name string, data []byte) ([]byte, error) {
	content, err := authority.ExpandConfig(name, data, os.LookupEnv)
	if err == nil {
		return content, nil
	}
	// a variable of another place, ${file://...}, is said as such
	var outside *OutsideValueError
	if _, perr := authority.ParseConfig(name, data, contentOnly()); errors.As(perr, &outside) {
		return nil, outside
	}
	return nil, err
}

// fromEnvironment returns a finding for every key and value of the file that
// the loader of the library would take from the environment although the
// variables have their values: env://NAME, and a variable in a key. A plan
// has none: its digest is of its files, and has to say what they are.
func (d *document) fromEnvironment() Findings {
	var findings Findings
	d.scalars(d.root, 0, func(n *yaml.Node) {
		if !strings.Contains(n.Value, configloader.EnvSource) && !strings.Contains(n.Value, envOpen) {
			return
		}
		findings = append(findings, d.finding(Error, RuleVariable, n,
			fmt.Sprintf("%q is taken from the environment when the file is used, and the digest of the plan does not have it", n.Value),
			"write ${NAME} as the value: the plan has what the variable is when it is checked"))
	})
	return findings
}
