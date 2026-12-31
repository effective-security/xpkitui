package ceremony

import (
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/pkiconf"
)

// A third level below the Level 2 CA of the plan of the tests: a request
// and its signing.
const (
	thirdRequest = "  - id: l3\n    provider: AWSKMS\n    csr_profile: csr_profile/server.yaml\n    key_label: l3*\n"
	thirdSigning = "  - id: l3\n    issuer: l2_ca\n    profile: server\n"
)

// third adds the third level to a plan: a request before the signings and
// a signing before the bundles.
func third(f *fixture) {
	f.plan("signings:\n", thirdRequest+"\nsignings:\n")
	f.plan("bundles:\n", thirdSigning+"\nbundles:\n")
}

// crls gives a plan these CRLs.
func crls(f *fixture, list string) {
	f.plan("    certs: [l2_ca, l1_ca]\n", "    certs: [l2_ca, l1_ca]\ncrls:\n"+list)
}

// rule is a test of one rule: a change of the plan of the tests, and the
// finding it gives.
type rule struct {
	name string
	// change makes the plan wrong.
	change func(f *fixture)
	// rule, severity and message are the finding: its message has every
	// text of message.
	rule     pkiconf.Rule
	severity pkiconf.Severity
	message  []string
	// at is a text on the line of the finding, in the plan file or in
	// file; empty for a finding of the plan without a line.
	at string
	// file is the file of the finding when it is not the plan.
	file string
	// suggestion is a text of the suggestion.
	suggestion string
	// more are the rules of other findings the change gives as well.
	more []pkiconf.Rule
	// rehearsed says that the error stops a session and not a rehearsal.
	rehearsed bool
}

func (r rule) run(t *testing.T) {
	t.Parallel()
	f := newPlan(t)
	r.change(f)
	report := f.lint()

	rules := map[pkiconf.Rule]bool{r.rule: true}
	for _, other := range r.more {
		rules[other] = true
	}
	for _, finding := range report.Findings {
		assert.True(t, rules[finding.Rule], "another finding: %s: %s", finding.Rule, finding)
	}

	// the finding of the rule in the file it is expected in
	file := f.path(f.name)
	if r.file != "" {
		file = f.path(r.file)
	}
	var in pkiconf.Findings
	for _, finding := range report.Findings.Of(r.rule) {
		if finding.File == file {
			in = append(in, finding)
		}
	}
	require.Len(t, in, 1, "findings of %s in %s:\n%s", r.rule, file, text(report.Findings))
	finding := in[0]
	assert.Equal(t, r.severity, finding.Severity, "%s", finding)
	for _, part := range r.message {
		assert.Contains(t, finding.Message, part)
	}
	assert.Contains(t, finding.Suggestion, r.suggestion)
	switch {
	case r.file != "" && r.at != "":
		assert.Equal(t, lineOf(t, f.read(r.file), r.at), finding.Line, "%s", finding)
	case r.file != "":
	case r.at != "":
		assert.Equal(t, f.line(r.at), finding.Line, "%s", finding)
	default:
		assert.Zero(t, finding.Line, "%s", finding)
	}
	if r.severity == pkiconf.Error {
		assert.True(t, report.BlocksSession())
		assert.Equal(t, !r.rehearsed, report.BlocksRehearsal())
	} else {
		assert.False(t, report.BlocksSession())
		assert.False(t, report.BlocksRehearsal())
	}
}

// TestRules has a case for each rule of a plan (ceremony.md, section 4,
// "Plan lint"), and for each rule the implementation adds to them.
func TestRules(t *testing.T) {
	t.Parallel()
	rules := []rule{
		// the keys of the plan
		{
			name: "unknown key",
			change: func(f *fixture) {
				f.plan("description:", "Description:")
			},
			rule:       pkiconf.RuleUnknownKey,
			severity:   pkiconf.Error,
			message:    []string{`unknown key "Description"`, "a plan with it is not run"},
			at:         "Description:",
			suggestion: `write "description"`,
		},
		{
			// a root has no plain_key: the key of a root is never in a file
			name: "plain_key of a root",
			change: func(f *fixture) {
				f.plan("    profile: ROOT\n", "    profile: ROOT\n    plain_key: true\n")
			},
			rule:     pkiconf.RuleUnknownKey,
			severity: pkiconf.Error,
			message:  []string{`unknown key "plain_key"`},
			at:       "plain_key: true",
		},
		{
			name: "a value of another type",
			change: func(f *fixture) {
				f.plan("network: false", "network: sometimes")
			},
			rule:     pkiconf.RuleRejected,
			severity: pkiconf.Error,
			message:  []string{"the plan is not read"},
			at:       "network: sometimes",
		},
		{
			name: "a key twice",
			change: func(f *fixture) {
				f.plan("    profile: ROOT\n", "    profile: ROOT\n    profile: L1_CA # twice\n")
			},
			rule:     pkiconf.RuleRejected,
			severity: pkiconf.Error,
			message:  []string{"already defined"},
			at:       "# twice",
		},
		{
			name: "unknown key of an issuer",
			change: func(f *fixture) {
				f.plan("issuer: root", "issuer: {cert: in/root.pem, keys: in/root.key}")
			},
			rule:     pkiconf.RuleRejected,
			severity: pkiconf.Error,
			message:  []string{`unknown key "keys" of an issuer`, "cert and key"},
			at:       "keys: in/root.key",
		},
		{
			name: "an issuer that is a list",
			change: func(f *fixture) {
				f.plan("issuer: root", "issuer: [root]")
			},
			rule:     pkiconf.RuleRejected,
			severity: pkiconf.Error,
			message:  []string{"an issuer is the id of a root or of a signing"},
			at:       "issuer: [root]",
		},
		{
			name: "not YAML",
			change: func(f *fixture) {
				f.write(f.name, "version: 1\nname: [\n")
			},
			rule:     pkiconf.RuleSyntax,
			severity: pkiconf.Error,
			message:  []string{"not valid YAML"},
			at:       "name: [",
		},
		{
			name: "empty file",
			change: func(f *fixture) {
				f.write(f.name, "# nothing yet\n")
			},
			rule:     pkiconf.RuleSyntax,
			severity: pkiconf.Error,
			message:  []string{"the file is empty"},
		},

		// the plan as a whole
		{
			name: "no version",
			change: func(f *fixture) {
				f.plan("version: 1\n", "")
			},
			rule:       RuleVersion,
			severity:   pkiconf.Error,
			message:    []string{"no version"},
			suggestion: "version: 1",
		},
		{
			name: "another version",
			change: func(f *fixture) {
				f.plan("version: 1", "version: 2")
			},
			rule:     RuleVersion,
			severity: pkiconf.Error,
			message:  []string{"version 2", "reads version 1"},
			at:       "version: 2",
		},
		{
			name: "no name",
			change: func(f *fixture) {
				f.plan("name: trustyca-prod\n", "")
			},
			rule:     RuleName,
			severity: pkiconf.Error,
			message:  []string{"no name"},
		},
		{
			name: "a name that is no folder name",
			change: func(f *fixture) {
				f.plan("name: trustyca-prod", "name: ../prod")
			},
			rule:       RuleName,
			severity:   pkiconf.Error,
			message:    []string{`"../prod"`},
			at:         "name: ../prod",
			suggestion: "letters, digits",
		},
		{
			name: "a prefix that leaves the folder",
			change: func(f *fixture) {
				f.plan("prefix: trustyca_", "prefix: ../trustyca_")
			},
			rule:     RuleName,
			severity: pkiconf.Error,
			message:  []string{`"../trustyca_"`, "prefix"},
			at:       "prefix: ../trustyca_",
		},
		{
			name: "another file name",
			change: func(f *fixture) {
				require.NoError(f.t, os.Rename(f.path(PlanFile), f.path("prod.yaml")))
				f.name = "prod.yaml"
			},
			rule:     RuleName,
			severity: pkiconf.Error,
			message:  []string{`"prod.yaml"`, PlanFile},
		},
		{
			name: "no step",
			change: func(f *fixture) {
				f.write(f.name, "version: 1\nname: empty\ncrypto: inmem\n")
			},
			rule:     RuleEmpty,
			severity: pkiconf.Error,
			message:  []string{"no root, no request, no signing and no CRL"},
		},

		// every provider, issuer, profile and file reference resolves
		{
			name: "a provider that is not there",
			change: func(f *fixture) {
				f.plan("provider: AWSKMS/trustyca", "provider: AWSKMS/other")
			},
			rule:       RuleProvider,
			severity:   pkiconf.Error,
			message:    []string{`"AWSKMS/other"`, "not in the crypto configuration"},
			at:         "provider: AWSKMS/other",
			suggestion: "SoftHSM/xpki_ceremony, AWSKMS/trustyca, GCPKMS/trustyca",
		},
		{
			name: "a manufacturer with two providers",
			change: func(f *fixture) {
				f.write("tokens/aws2.yaml", "manufacturer: AWSKMS\nmodel: second\nattributes: Region=us-east-1\n")
				f.edit(cryptoFile, "  - tokens/gcpkms.yaml\n", "  - tokens/gcpkms.yaml\n  - tokens/aws2.yaml\n")
			},
			rule:       RuleProvider,
			severity:   pkiconf.Error,
			message:    []string{`"AWSKMS"`, "2 providers"},
			at:         "provider: AWSKMS\n",
			suggestion: "AWSKMS/second",
		},
		{
			name: "no provider",
			change: func(f *fixture) {
				f.plan("    provider: default\n", "")
			},
			rule:       RuleProvider,
			severity:   pkiconf.Error,
			message:    []string{`root "root" has no provider`},
			at:         "  - id: root",
			suggestion: ProviderDefault,
		},
		{
			name: "an issuer that is not there",
			change: func(f *fixture) {
				f.plan("issuer: root", "issuer: Root")
			},
			rule:       RuleIssuer,
			severity:   pkiconf.Error,
			message:    []string{`signing "l1_ca"`, `"Root"`, "no root and no signing"},
			at:         "issuer: Root",
			suggestion: `write "root"`,
		},
		{
			name: "an issuer that is a request without a signing",
			change: func(f *fixture) {
				f.plan("signings:\n", thirdRequest+"\nsignings:\n")
				f.plan("issuer: l1_ca", "issuer: l3")
			},
			rule:       RuleIssuer,
			severity:   pkiconf.Error,
			message:    []string{`"l3"`, "a request the plan does not sign"},
			at:         "issuer: l3",
			suggestion: "l1_ca, root",
		},
		{
			name: "no issuer",
			change: func(f *fixture) {
				f.plan("    issuer: root\n", "")
			},
			rule:     RuleIssuer,
			severity: pkiconf.Error,
			message:  []string{`signing "l1_ca" has no issuer`},
			at:       "  - id: l1_ca\n    profile: L1_CA",
		},
		{
			name: "an issuer that is the signing",
			change: func(f *fixture) {
				f.plan("issuer: root", "issuer: l1_ca # itself")
			},
			rule:     RuleIssuer,
			severity: pkiconf.Error,
			message:  []string{"names itself", "is a root"},
			at:       "# itself",
		},
		{
			name: "issuers in a circle",
			change: func(f *fixture) {
				f.plan("issuer: root", "issuer: l2_ca")
			},
			rule:     RuleIssuer,
			severity: pkiconf.Error,
			message:  []string{`the issuers of signing "l1_ca" lead back to it`},
			at:       "issuer: l2_ca",
			// and the Level 2 profile lets its CA sign no CA
			more: []pkiconf.Rule{pkiconf.RulePathLength},
		},
		{
			name: "a profile that is not there",
			change: func(f *fixture) {
				f.plan("profile: L1_CA", "profile: l1_ca")
			},
			rule:       pkiconf.RuleNoProfile,
			severity:   pkiconf.Error,
			message:    []string{`signing "l1_ca"`, `no profile "l1_ca"`},
			at:         "profile: l1_ca",
			suggestion: `write "L1_CA"`,
		},
		{
			name: "no profile",
			change: func(f *fixture) {
				f.plan("    profile: ROOT\n", "")
			},
			rule:     pkiconf.RuleNoProfile,
			severity: pkiconf.Error,
			message:  []string{`root "root" has no profile`},
			at:       "  - id: root",
		},
		{
			name: "a file that is not there",
			change: func(f *fixture) {
				f.plan("csr_profile: csr_profile/l1_ca.yaml", "csr_profile: csr_profile/l1.yaml")
			},
			rule:     RuleFile,
			severity: pkiconf.Error,
			message:  []string{`csr_profile "csr_profile/l1.yaml"`, "does not exist"},
			at:       "csr_profile: csr_profile/l1.yaml",
		},
		{
			name: "a folder in the place of a file",
			change: func(f *fixture) {
				f.plan("ca_config: ca-config.yaml", "ca_config: csr_profile")
			},
			rule:     RuleFile,
			severity: pkiconf.Error,
			message:  []string{`ca_config "csr_profile"`, "not a regular file"},
			at:       "ca_config: csr_profile",
		},
		{
			name: "a file above the folder of the plan",
			change: func(f *fixture) {
				require.NoError(f.t, os.WriteFile(filepath.Join(f.dir, "..", "ca.yaml"), []byte(baseCA), 0o600))
				f.plan("ca_config: ca-config.yaml", "ca_config: ../ca.yaml")
			},
			rule:       RuleFile,
			severity:   pkiconf.Error,
			message:    []string{`ca_config "../ca.yaml"`, "not in the folder of the plan"},
			at:         "ca_config: ../ca.yaml",
			suggestion: "copy the file",
		},
		{
			name: "a file with an absolute path",
			change: func(f *fixture) {
				f.plan("csr_profile: csr_profile/root.yaml", "csr_profile: /etc/root.yaml")
			},
			rule:     RuleFile,
			severity: pkiconf.Error,
			message:  []string{`"/etc/root.yaml"`, "not in the folder of the plan"},
			at:       "csr_profile: /etc/root.yaml",
		},
		{
			name: "a path with a control character",
			change: func(f *fixture) {
				f.plan("csr_profile: csr_profile/root.yaml", `csr_profile: "csr_profile/\e[2Jroot.yaml"`)
			},
			rule:     RuleFile,
			severity: pkiconf.Error,
			message:  []string{"control character"},
			at:       `csr_profile: "csr_profile/\e`,
		},
		{
			name: "no CSR profile",
			change: func(f *fixture) {
				f.plan("    csr_profile: csr_profile/root.yaml\n", "")
			},
			rule:     RuleFile,
			severity: pkiconf.Error,
			message:  []string{"csr_profile names no file"},
			at:       "  - id: root",
		},
		{
			name: "no crypto",
			change: func(f *fixture) {
				f.plan("crypto: crypto.yaml\n", "")
			},
			rule:       RuleFile,
			severity:   pkiconf.Error,
			message:    []string{"no crypto"},
			suggestion: "inmem",
		},
		{
			name: "a crypto that is no configuration",
			change: func(f *fixture) {
				f.plan("crypto: crypto.yaml", "crypto: csr_profile/root.yaml")
			},
			rule:     RuleFile,
			severity: pkiconf.Error,
			message:  []string{"neither a crypto configuration nor a token configuration"},
			at:       "crypto: csr_profile/root.yaml",
		},
		{
			name: "no CA configuration",
			change: func(f *fixture) {
				f.plan("ca_config: ca-config.yaml\n", "")
			},
			rule:     RuleFile,
			severity: pkiconf.Error,
			message:  []string{"no ca_config"},
		},
		{
			name: "a token configuration outside the folder of the plan",
			change: func(f *fixture) {
				outside := filepath.Join(f.dir, "..", "gcpkms.yaml")
				require.NoError(f.t, os.Rename(f.path(gcpFile), outside))
				f.edit(cryptoFile, gcpFile, "../gcpkms.yaml")
			},
			rule:     RuleFile,
			severity: pkiconf.Error,
			message:  []string{"the token configuration", "gcpkms.yaml", "not in the folder of the plan"},
			at:       "crypto: crypto.yaml",
		},

		// a signing names a request of the plan or a csr file, not both
		{
			name: "a signing with two requests",
			change: func(f *fixture) {
				f.write("in/l1_ca.csr", request(f.t, "Level 1"))
				f.plan("    issuer: root\n", "    issuer: root\n    csr: in/l1_ca.csr\n")
			},
			rule:     RuleRequest,
			severity: pkiconf.Error,
			message:  []string{`signing "l1_ca" has a csr`, `the request "l1_ca"`},
			at:       "csr: in/l1_ca.csr",
		},
		{
			name: "a signing without a request",
			change: func(f *fixture) {
				f.plan("  - id: l2_ca\n    issuer: l1_ca", "  - id: L2_ca\n    issuer: l1_ca")
				f.plan("certs: [l2_ca, l1_ca]", "certs: [L2_ca, l1_ca]")
			},
			rule:       RuleRequest,
			severity:   pkiconf.Error,
			message:    []string{`signing "L2_ca" signs no request`},
			at:         "  - id: L2_ca",
			suggestion: `write "l2_ca"`,
		},
		{
			name: "a csr that is no request",
			change: func(f *fixture) {
				f.write("in/ext.csr", "not a request\n")
				f.plan("bundles:\n", "  - id: ext\n    csr: in/ext.csr\n    issuer: l2_ca\n    profile: server\n\nbundles:\n")
			},
			rule:     RuleFile,
			severity: pkiconf.Error,
			message:  []string{`csr "in/ext.csr"`, "not a certificate request"},
			at:       "csr: in/ext.csr",
		},
		{
			name: "a csr that is not signed with its key",
			change: func(f *fixture) {
				f.write("in/ext.csr", forged(f.t, request(f.t, "one")))
				f.plan("bundles:\n", "  - id: ext\n    csr: in/ext.csr\n    issuer: l2_ca\n    profile: server\n\nbundles:\n")
			},
			rule:     RuleFile,
			severity: pkiconf.Error,
			message:  []string{"not signed with its own key"},
			at:       "csr: in/ext.csr",
		},

		// no root has the id of a request or of a signing; no two entries
		// write the same file
		{
			name: "a root with the id of a request",
			change: func(f *fixture) {
				f.plan("  - id: l1_ca\n    provider: AWSKMS/trustyca", "  - id: root # again\n    provider: AWSKMS/trustyca")
				f.plan("  - id: l1_ca\n    issuer: root", "  - id: l1\n    csr: in/l1.csr\n    issuer: root")
				f.plan("issuer: l1_ca", "issuer: l1")
				f.plan("certs: [l2_ca, l1_ca]", "certs: [l2_ca, l1]")
				f.write("in/l1.csr", request(f.t, "Level 1"))
			},
			rule:     RuleID,
			severity: pkiconf.Error,
			message:  []string{`request "root" has the id of root "root"`, "trustyca_root.csr"},
			at:       "# again",
		},
		{
			name: "a root with the id of a signing",
			change: func(f *fixture) {
				f.write("in/other.csr", request(f.t, "Another"))
				f.plan("bundles:\n", "  - id: root # signing\n    csr: in/other.csr\n    issuer: l2_ca\n    profile: server\n\nbundles:\n")
			},
			rule:     RuleID,
			severity: pkiconf.Error,
			message:  []string{`signing "root" has the id of root "root"`, "both write trustyca_root.pem"},
			at:       "# signing",
		},
		{
			name: "two signings with one id",
			change: func(f *fixture) {
				f.plan("bundles:\n", "  - id: l2_ca # again\n    issuer: root\n    profile: L1_CA\n\nbundles:\n")
			},
			rule:     RuleID,
			severity: pkiconf.Error,
			message:  []string{`signing "l2_ca" has the id of signing "l2_ca"`, "trustyca_l2_ca.pem"},
			at:       "# again",
		},
		{
			name: "a bundle with the id of a signing",
			change: func(f *fixture) {
				f.plan("  - id: cabundle", "  - id: l2_ca # bundle")
			},
			rule:     RuleID,
			severity: pkiconf.Error,
			message:  []string{`bundle "l2_ca" has the id of signing "l2_ca"`, "trustyca_l2_ca.pem"},
			at:       "# bundle",
		},
		{
			name: "no id",
			change: func(f *fixture) {
				f.plan("  - id: cabundle\n    certs:", "  - certs:")
			},
			rule:     RuleID,
			severity: pkiconf.Error,
			message:  []string{"bundle 1 has no id"},
			at:       "  - certs:",
		},
		{
			name: "an id that is no file name",
			change: func(f *fixture) {
				f.plan("  - id: cabundle", `  - id: "ca/\e[2Jbundle"`)
			},
			rule:       RuleID,
			severity:   pkiconf.Error,
			message:    []string{`"ca/\x1b[2Jbundle"`},
			at:         `  - id: "ca/`,
			suggestion: "letters, digits",
		},
		{
			name: "ids that differ by case",
			change: func(f *fixture) {
				f.plan("  - id: cabundle", "  - id: L2_CA")
			},
			rule:     RuleOutput,
			severity: pkiconf.Error,
			message:  []string{`bundle "L2_CA" and signing "l2_ca" write the same file`, "trustyca_L2_CA.pem"},
			at:       "  - id: L2_CA",
		},

		// the profile of a root has ca_constraint.is_ca and cert sign
		{
			name: "a root with the profile of a leaf",
			change: func(f *fixture) {
				f.plan("profile: ROOT", "profile: server")
			},
			rule:     pkiconf.RuleCAProfile,
			severity: pkiconf.Error,
			message:  []string{`root "root"`, `profile "server" is used for a root`, "no ca_constraint.is_ca"},
			at:       "profile: server",
			// and what it signs lives longer than a server
			more: []pkiconf.Rule{pkiconf.RuleExpiry},
		},
		{
			name: "a root that signs no certificate",
			change: func(f *fixture) {
				f.edit(caFile, "  ROOT:\n    expiry: 43800h\n    backdate: 30m\n    usages:\n      - cert sign\n",
					"  ROOT:\n    expiry: 43800h\n    backdate: 30m\n    usages:\n")
			},
			rule:     pkiconf.RuleCAProfile,
			severity: pkiconf.Error,
			message:  []string{`root "root"`, `lacks the usage "cert sign"`},
			at:       "profile: ROOT",
			// the file says the same about its profile, as a warning
			more: []pkiconf.Rule{pkiconf.RuleCAProfile},
		},

		// a signing whose result issues others uses a profile of a CA, and
		// path lengths allow the chain
		{
			name: "an issuer with the profile of a leaf",
			change: func(f *fixture) {
				f.plan("profile: L1_CA", "profile: server")
			},
			rule:     pkiconf.RuleCAProfile,
			severity: pkiconf.Error,
			message:  []string{`signing "l1_ca"`, `profile "server" is used for a CA`},
			at:       "profile: server",
			// and what it signs lives longer than a server
			more: []pkiconf.Rule{pkiconf.RuleExpiry},
		},
		{
			name: "a CA below a CA that may sign none",
			change: func(f *fixture) {
				third(f)
				f.plan("profile: server", "profile: L2_CA # third")
			},
			rule:     pkiconf.RulePathLength,
			severity: pkiconf.Error,
			message:  []string{`signing "l3"`, "its issuer l2_ca has the path length 0"},
			at:       "# third",
			// the CSR profile of the third level is the one of a server
			more: []pkiconf.Rule{pkiconf.RuleSubject},
		},
		{
			// the Level 2 profile would allow a CA below it, and the
			// Level 1 CA above it allows one CA only
			name: "a path length further up",
			change: func(f *fixture) {
				third(f)
				f.plan("profile: L2_CA", "profile: L1_CA # second")
				f.plan("profile: server", "profile: L2_CA # third")
			},
			rule:     pkiconf.RulePathLength,
			severity: pkiconf.Error,
			message:  []string{`signing "l3"`, "its issuer l2_ca has the path length 0"},
			at:       "# third",
			// the CSR profile of the third level is the one of a server
			more: []pkiconf.Rule{pkiconf.RuleSubject},
		},

		// a subordinate does not outlive its issuer
		{
			name: "a CA that outlives its issuer",
			change: func(f *fixture) {
				f.edit(caFile, "  L1_CA:\n    expiry: 43800h", "  L1_CA:\n    expiry: 87600h")
			},
			rule:     pkiconf.RuleExpiry,
			severity: pkiconf.Warning,
			message:  []string{`signing "l1_ca"`, "after the certificate of its issuer root"},
			at:       "profile: L1_CA",
		},

		// no key label is used twice without *
		{
			name: "a key label twice",
			change: func(f *fixture) {
				f.plan("key_label: prod_trustyca_l1_ca*", "key_label: prod_ca")
				f.plan("key_label: prod_trustyca_l2_ca*", "key_label: prod_ca # again")
			},
			rule:       RuleKeyLabel,
			severity:   pkiconf.Error,
			message:    []string{`request "l2_ca" and request "l1_ca"`, `"prod_ca"`},
			at:         "# again",
			suggestion: "ends with *",
		},
		{
			name: "no key label",
			change: func(f *fixture) {
				f.plan("    key_label: prod_trustyca_root*\n", "")
			},
			rule:     RuleKeyLabel,
			severity: pkiconf.Error,
			message:  []string{`root "root" has no key_label`},
			at:       "  - id: root",
		},
		{
			name: "a key label with a control character",
			change: func(f *fixture) {
				f.plan("key_label: prod_trustyca_root*", `key_label: "prod\e[2J"`)
			},
			rule:     RuleKeyLabel,
			severity: pkiconf.Error,
			message:  []string{"control character"},
			at:       `key_label: "prod`,
		},
		{
			name: "a key label of the CSR profile",
			change: func(f *fixture) {
				f.edit(rootProfile, "key:\n", "key:\n  label: root_of_the_profile\n")
			},
			rule:       RuleKeyLabel,
			severity:   pkiconf.Warning,
			message:    []string{`"root_of_the_profile"`, "key_label of the plan is not used"},
			at:         "key_label: prod_trustyca_root*",
			suggestion: "remove label",
		},

		// plain_key is not set on the request of a CA
		{
			name: "the key of a CA in plain",
			change: func(f *fixture) {
				f.plan("    provider: AWSKMS/trustyca\n", "    plain_key: true\n")
			},
			rule:     RulePlainKey,
			severity: pkiconf.Error,
			message:  []string{`request "l1_ca" has plain_key`, "the key of a CA is not written to a file"},
			at:       "plain_key: true",
			// a rehearsal writes no key
			rehearsed: true,
		},
		{
			name: "a key in plain with a provider",
			change: func(f *fixture) {
				third(f)
				f.plan("    key_label: l3*\n", "    key_label: l3*\n    plain_key: true\n")
			},
			rule:     RulePlainKey,
			severity: pkiconf.Warning,
			message:  []string{`request "l3" has plain_key`, `provider "AWSKMS" is not used`},
			at:       "provider: AWSKMS\n    csr_profile: csr_profile/server.yaml",
		},
		{
			name: "the key of a CA in the provider that keeps keys in memory",
			change: func(f *fixture) {
				f.edit(cryptoFile, "  - tokens/gcpkms.yaml\n", "  - tokens/gcpkms.yaml\n  - inmem\n")
				f.plan("provider: AWSKMS/trustyca", "provider: inmem")
			},
			rule:     RulePlainKey,
			severity: pkiconf.Warning,
			message:  []string{`request "l1_ca"`, "written to a file in plain"},
			at:       "provider: inmem",
		},

		// the key of a request is supported by its provider
		{
			name: "a curve Cloud KMS does not have",
			change: func(f *fixture) {
				f.edit(l2Profile, "size: 384", "size: 521")
				f.plan("provider: AWSKMS\n", "provider: GCPKMS\n")
			},
			rule:     RuleKeySupport,
			severity: pkiconf.Error,
			message:  []string{`request "l2_ca"`, "Cloud KMS makes no ECDSA key of the size 521", "256 384"},
			at:       "provider: GCPKMS",
		},
		{
			name: "ML-DSA in Cloud KMS",
			change: func(f *fixture) {
				f.plan("provider: AWSKMS/trustyca", "provider: GCPKMS/trustyca")
			},
			rule:     RuleKeySupport,
			severity: pkiconf.Warning,
			message:  []string{`request "l1_ca"`, "Cloud KMS had no ML-DSA key in an HSM on 2026-11-12"},
			at:       "provider: GCPKMS/trustyca",
		},
		{
			name: "a key that encrypts in a KMS",
			change: func(f *fixture) {
				third(f)
				f.edit(leafProfile, "algo: ECDSA\n  size: 256\n", "algo: RSA\n  size: 3072\n  purpose: 2\n")
			},
			rule:     RuleKeySupport,
			severity: pkiconf.Error,
			message:  []string{`request "l3"`, "AWS KMS makes keys that sign"},
			at:       "provider: AWSKMS\n    csr_profile: csr_profile/server.yaml",
		},

		// the bundles
		{
			name: "a bundle with a certificate that is no signing",
			change: func(f *fixture) {
				f.plan("certs: [l2_ca, l1_ca]", "certs: [l2_ca, L1_CA]")
			},
			rule:       RuleBundle,
			severity:   pkiconf.Error,
			message:    []string{`bundle "cabundle"`, `"L1_CA" is no signing`},
			at:         "certs: [l2_ca, L1_CA]",
			suggestion: `write "l1_ca"`,
		},
		{
			name: "a bundle with a root",
			change: func(f *fixture) {
				f.plan("certs: [l2_ca, l1_ca]", "certs: [l2_ca, l1_ca, root]")
			},
			rule:     RuleBundle,
			severity: pkiconf.Error,
			message:  []string{`"root" is a root`},
			at:       "certs: [l2_ca, l1_ca, root]",
		},
		{
			name: "a bundle without certificates",
			change: func(f *fixture) {
				f.plan("certs: [l2_ca, l1_ca]", "certs: []")
			},
			rule:       RuleBundle,
			severity:   pkiconf.Error,
			message:    []string{`bundle "cabundle" has no certificates`},
			at:         "certs: []",
			suggestion: "l1_ca, l2_ca",
		},
		// the CRLs
		{
			name: "a CRL with the id of a signing",
			change: func(f *fixture) {
				crls(f, `  - id: l1_ca # crl
    issuer: root
    valid: 720h
`)
			},
			rule:       RuleID,
			severity:   pkiconf.Error,
			message:    []string{`CRL "l1_ca" has the id of signing "l1_ca"`},
			at:         `- id: l1_ca # crl`,
			suggestion: `l1_ca_crl`,
		},
		{
			name: "a CRL of an unknown CA",
			change: func(f *fixture) {
				crls(f, `  - id: crl_1
    issuer: Root
    valid: 720h
`)
			},
			rule:       RuleIssuer,
			severity:   pkiconf.Error,
			message:    []string{`CRL "crl_1"`, `issuer "Root" is no root and no signing`},
			at:         `issuer: Root`,
			suggestion: `write "root"`,
		},
		{
			name: "a CRL without an issuer",
			change: func(f *fixture) {
				crls(f, `  - id: crl_1
    valid: 720h
`)
			},
			rule:       RuleIssuer,
			severity:   pkiconf.Error,
			message:    []string{`CRL "crl_1" has no issuer`},
			at:         `  - id: crl_1`,
			suggestion: `the id of a root`,
		},
		{
			name: "a CRL of a CA whose profile signs none",
			change: func(f *fixture) {
				f.edit(caFile, "      - cert sign\n      - crl sign\n    ca_constraint:\n      is_ca: true\n      max_path_len: -1", "      - cert sign\n    ca_constraint:\n      is_ca: true\n      max_path_len: -1")
				crls(f, `  - id: crl_1
    issuer: root # crl
    valid: 720h
`)
			},
			rule:       RuleIssuer,
			severity:   pkiconf.Error,
			message:    []string{`the profile "ROOT", which signs no CRL`},
			at:         `issuer: root # crl`,
			suggestion: `crl sign`,
		},
		{
			name: "two CRLs after the same one",
			change: func(f *fixture) {
				crls(f, `  - id: crl_1
    issuer: root
    valid: 720h
  - id: crl_2
    issuer: root
    valid: 720h
`)
			},
			rule:       RuleCRL,
			severity:   pkiconf.Error,
			message:    []string{`CRL "crl_1" and CRL "crl_2" follow the same CRL of root`},
			at:         `  - id: crl_2`,
			suggestion: `last: crl_1`,
		},
		{
			name: "a certificate the CRL before revokes",
			change: func(f *fixture) {
				crls(f, `  - id: crl_1
    issuer: root
    valid: 720h
    revoke:
      - serial: "31"
  - id: crl_2
    issuer: root
    last: crl_1
    valid: 720h
    revoke:
      - serial: "0x1f"
`)
			},
			rule:     RuleCRL,
			severity: pkiconf.Error,
			message:  []string{`CRL "crl_2" revokes "0x1f", which is revoked already`},
			at:       `serial: "0x1f"`,
		},
		{
			name: "a certificate that was revoked in the year 1",
			change: func(f *fixture) {
				crls(f, `  - id: crl_1
    issuer: root
    valid: 720h
    revoke:
      - serial: 31
        date: "0001-01-01"
`)
			},
			rule:       RuleCRL,
			severity:   pkiconf.Error,
			message:    []string{`"0001-01-01" is no date`},
			at:         `date: "0001-01-01"`,
			suggestion: `2026-12-31`,
		},
		{
			name: "a CRL of a CA whose key usage is an extension without crl sign",
			change: func(f *fixture) {
				f.edit(caFile, "  ROOT:\n", "  ROOT:\n    allowed_extensions: [2.5.29.15]\n    extensions:\n      - id: 2.5.29.15\n        value: hex:03020204\n")
				crls(f, `  - id: crl_1
    issuer: root # crl
    valid: 720h
`)
			},
			rule:       RuleIssuer,
			severity:   pkiconf.Error,
			message:    []string{`the profile "ROOT", which signs no CRL`},
			at:         `issuer: root # crl`,
			suggestion: `crl sign`,
		},
		{
			name: "a CRL of a CA whose request comes from elsewhere",
			change: func(f *fixture) {
				f.write("in/ext.csr", request(f.t, "one"))
				f.plan("bundles:\n", "  - id: ext\n    csr: in/ext.csr\n    issuer: root\n    profile: L1_CA\n\nbundles:\n")
				crls(f, `  - id: crl_1
    issuer: ext
    valid: 720h
`)
			},
			rule:       RuleIssuer,
			severity:   pkiconf.Error,
			message:    []string{`the key of "ext" was created elsewhere`},
			at:         `issuer: ext`,
			suggestion: `its cert and its key`,
		},
		{
			name: "an address with a variable",
			change: func(f *fixture) {
				f.plan("    profile: L1_CA\n", "    profile: L1_CA\n    addresses:\n      crl: http://pki.example.com/${ORG}/${ISSUER_ID}\n")
			},
			rule:       RuleAddress,
			severity:   pkiconf.Error,
			message:    []string{`has a variable that nothing replaces`},
			at:         `      crl: `,
			suggestion: `:ISSUER_ID`,
		},
		{
			name: "a last CRL that is a later one",
			change: func(f *fixture) {
				crls(f, `  - id: crl_1
    issuer: root
    last: crl_2
    valid: 720h
  - id: crl_2
    issuer: root
    valid: 720h
`)
			},
			rule:     RuleCRL,
			severity: pkiconf.Error,
			message:  []string{`"crl_2" is no earlier CRL of root`},
			at:       `last: crl_2`,
		},
		{
			name: "a last CRL of another CA",
			change: func(f *fixture) {
				crls(f, `  - id: crl_1
    issuer: root
    valid: 720h
  - id: crl_2
    issuer: l1_ca
    last: crl_1
    valid: 720h
`)
			},
			rule:     RuleCRL,
			severity: pkiconf.Error,
			message:  []string{`"crl_1" is no earlier CRL of l1_ca`},
			at:       `last: crl_1`,
		},
		{
			name: "the file of the last CRL of a CA of the plan",
			change: func(f *fixture) {
				crls(f, `  - id: crl_1
    issuer: root
    last: in/last.crl
    valid: 720h
`)
			},
			rule:     RuleCRL,
			severity: pkiconf.Error,
			message:  []string{`the last CRL is the file "in/last.crl"`, `is of the plan`},
			at:       `last: in/last.crl`,
		},
		{
			name: "a CRL without a time",
			change: func(f *fixture) {
				crls(f, `  - id: crl_1
    issuer: root
`)
			},
			rule:       RuleCRL,
			severity:   pkiconf.Error,
			message:    []string{`CRL "crl_1" has no valid`},
			at:         `  - id: crl_1`,
			suggestion: `4380h`,
		},
		{
			name: "a CRL with a time that is none",
			change: func(f *fixture) {
				crls(f, `  - id: crl_1
    issuer: root
    valid: 6 months
`)
			},
			rule:       RuleCRL,
			severity:   pkiconf.Error,
			message:    []string{`"6 months" is no time`},
			at:         `valid: 6 months`,
			suggestion: `4380h`,
		},
		{
			name: "a certificate of another CA",
			change: func(f *fixture) {
				crls(f, `  - id: crl_1
    issuer: root
    valid: 720h
    revoke:
      - cert: l2_ca
`)
			},
			rule:       RuleCRL,
			severity:   pkiconf.Error,
			message:    []string{`"l2_ca" is no signing of the plan with the issuer root`},
			at:         `- cert: l2_ca`,
			suggestion: `l1_ca`,
		},
		{
			name: "the file of a certificate of a CA of the plan",
			change: func(f *fixture) {
				crls(f, `  - id: crl_1
    issuer: root
    valid: 720h
    revoke:
      - cert: in/l1.pem
`)
			},
			rule:       RuleCRL,
			severity:   pkiconf.Error,
			message:    []string{`the certificate is the file "in/l1.pem"`},
			at:         `- cert: in/l1.pem`,
			suggestion: `serial`,
		},
		{
			name: "a certificate to revoke without a name",
			change: func(f *fixture) {
				crls(f, `  - id: crl_1
    issuer: root
    valid: 720h
    revoke:
      - reason: superseded
`)
			},
			rule:       RuleCRL,
			severity:   pkiconf.Error,
			message:    []string{`named by its cert or by its serial`},
			at:         `- reason: superseded`,
			suggestion: `one of the two`,
		},
		{
			name: "a serial number that is none",
			change: func(f *fixture) {
				crls(f, `  - id: crl_1
    issuer: root
    valid: 720h
    revoke:
      - serial: 12ab
`)
			},
			rule:     RuleCRL,
			severity: pkiconf.Error,
			message:  []string{`12ab`},
			at:       `- serial: 12ab`,
		},
		{
			name: "a reason that is none",
			change: func(f *fixture) {
				crls(f, `  - id: crl_1
    issuer: root
    valid: 720h
    revoke:
      - cert: l1_ca
        reason: lost
`)
			},
			rule:     RuleCRL,
			severity: pkiconf.Error,
			message:  []string{`lost`},
			at:       `reason: lost`,
		},
		{
			name: "a date that is none",
			change: func(f *fixture) {
				crls(f, `  - id: crl_1
    issuer: root
    valid: 720h
    revoke:
      - cert: l1_ca
        date: yesterday
`)
			},
			rule:       RuleCRL,
			severity:   pkiconf.Error,
			message:    []string{`"yesterday" is no date`},
			at:         `date: yesterday`,
			suggestion: `2026-12-31`,
		},
		{
			name: "a date that is not there yet",
			change: func(f *fixture) {
				crls(f, `  - id: crl_1
    issuer: root
    valid: 720h
    revoke:
      - cert: l1_ca
        date: 2026-12-11
`)
			},
			rule:     RuleCRL,
			severity: pkiconf.Error,
			message:  []string{`"2026-12-11" is not there yet`},
			at:       `date: 2026-12-11`,
		},
		{
			name: "a certificate twice in a CRL",
			change: func(f *fixture) {
				crls(f, `  - id: crl_1
    issuer: root
    valid: 720h
    revoke:
      - cert: l1_ca
      - cert: l1_ca # again
`)
			},
			rule:     RuleCRL,
			severity: pkiconf.Error,
			message:  []string{`revokes "l1_ca", which is revoked already`},
			at:       `l1_ca # again`,
		},
		{
			name: "a request with its key in the file",
			change: func(f *fixture) {
				f.write("in/ext.csr", request(f.t, "one")+"-----BEGIN EC PRIVATE KEY-----\n")
				f.plan("bundles:\n", "  - id: ext\n    csr: in/ext.csr\n    issuer: l2_ca\n    profile: server\n\nbundles:\n")
			},
			rule:     RuleFile,
			severity: pkiconf.Error,
			message:  []string{`"in/ext.csr" holds a private key`},
			at:       "csr: in/ext.csr",
		},
		// the addresses
		{
			name: "an address of a file",
			change: func(f *fixture) {
				f.plan("    profile: L1_CA\n", "    profile: L1_CA\n    addresses:\n      crl: file:///etc/ca.crl\n")
			},
			rule:       RuleAddress,
			severity:   pkiconf.Error,
			message:    []string{`signing "l1_ca"`, `is not an address`},
			at:         `      crl: `,
			suggestion: `:ISSUER_ID`,
		},
		{
			name: "an address with a port and no host",
			change: func(f *fixture) {
				f.plan("    profile: L1_CA\n", "    profile: L1_CA\n    addresses:\n      crl: http://:8080/ca.crl\n")
			},
			rule:       RuleAddress,
			severity:   pkiconf.Error,
			message:    []string{`signing "l1_ca"`, `is not an address`},
			at:         `      crl: `,
			suggestion: `:ISSUER_ID`,
		},
		{
			name: "an address of another scheme",
			change: func(f *fixture) {
				f.plan("    profile: L1_CA\n", "    profile: L1_CA\n    addresses:\n      crl: ldap://pki.example.com/ca\n")
			},
			rule:       RuleAddress,
			severity:   pkiconf.Error,
			message:    []string{`signing "l1_ca"`, `is not of http or https`},
			at:         `      crl: `,
			suggestion: `:ISSUER_ID`,
		},
		{
			name: "an address with an escape sequence",
			change: func(f *fixture) {
				f.plan("    profile: L1_CA\n", "    profile: L1_CA\n    addresses:\n      crl: \"http://pki.example.com/\\e[31m\"\n")
			},
			rule:       RuleAddress,
			severity:   pkiconf.Error,
			message:    []string{`signing "l1_ca"`, `has a character no address has`},
			at:         `      crl: `,
			suggestion: `:ISSUER_ID`,
		},
		{
			name: "an address with a user",
			change: func(f *fixture) {
				f.plan("    profile: L1_CA\n", "    profile: L1_CA\n    addresses:\n      crl: http://me@pki.example.com/ca\n")
			},
			rule:       RuleAddress,
			severity:   pkiconf.Error,
			message:    []string{`signing "l1_ca"`, `has a user`},
			at:         `      crl: `,
			suggestion: `:ISSUER_ID`,
		},
		{
			name: "an address the profile has too",
			change: func(f *fixture) {
				f.edit(caFile, "  L1_CA:\n", "  L1_CA:\n    allowed_extensions: [1.3.6.1.5.5.7.1.1]\n    extensions:\n      - id: 1.3.6.1.5.5.7.1.1\n        value: hex:3000\n")
				f.plan("    profile: L1_CA\n", "    profile: L1_CA\n    addresses:\n      issuer: http://pki.example.com/ca\n")
			},
			rule:       RuleAddress,
			severity:   pkiconf.Error,
			message:    []string{`signing "l1_ca"`, `has the extension 1.3.6.1.5.5.7.1.1, and the address is not used`},
			at:         `      issuer: `,
			suggestion: `remove the extension`,
		},
		{
			name: "a certificate twice in a bundle",
			change: func(f *fixture) {
				f.plan("certs: [l2_ca, l1_ca]", "certs: [l2_ca, l1_ca, l2_ca]")
			},
			rule:     RuleBundle,
			severity: pkiconf.Warning,
			message:  []string{`"l2_ca" twice`},
			at:       "certs: [l2_ca, l1_ca, l2_ca]",
		},

		// the names of a request and of a signing
		{
			name: "a name of a request the library refuses",
			change: func(f *fixture) {
				f.plan("    key_label: prod_trustyca_l1_ca*\n",
					"    key_label: prod_trustyca_l1_ca*\n    san:\n      - ca.example.com\n      - \"bad name with spaces\"\n")
			},
			rule:     pkiconf.RuleSAN,
			severity: pkiconf.Error,
			message:  []string{`request "l1_ca"`, `"bad name with spaces"`},
			at:       "bad name with spaces",
		},
		{
			name: "a name of a signing the library refuses",
			change: func(f *fixture) {
				f.plan("    profile: L2_CA\n", "    profile: L2_CA\n    san: [\"http://[::1\"]\n")
			},
			rule:     pkiconf.RuleSAN,
			severity: pkiconf.Error,
			message:  []string{`signing "l2_ca"`},
			at:       "san: [",
		},

		// the rules of the files a plan names
		{
			name: "a key in capitals in a CSR profile",
			change: func(f *fixture) {
				f.edit(l1Profile, "    o: TrustyCA", "    O: TrustyCA")
			},
			rule:       pkiconf.RuleUnknownKey,
			severity:   pkiconf.Error,
			message:    []string{`unknown key "O"`},
			file:       l1Profile,
			at:         "O: TrustyCA",
			suggestion: `write "o"`,
			// and the subject of this CA has no organization now
			more: []pkiconf.Rule{pkiconf.RuleSubject},
		},
		{
			name: "a CA configuration the library refuses",
			change: func(f *fixture) {
				f.edit(caFile, "  server:\n    expiry: 2190h", "  server:\n    expiry: 0")
			},
			rule:     pkiconf.RuleRejected,
			severity: pkiconf.Error,
			message:  []string{`profile "server"`},
			file:     caFile,
			at:       "  server:",
		},
		{
			name: "a token configuration without a region",
			change: func(f *fixture) {
				f.edit(awsFile, "attributes: Region=us-west-2\n", "")
			},
			rule:     pkiconf.RuleRegion,
			severity: pkiconf.Note,
			message:  []string{"region"},
			file:     awsFile,
		},
	}
	for _, r := range rules {
		t.Run(r.name, r.run)
	}
}

// forged returns a request with a signature its key did not make: the
// last byte of the request, which is one of its signature, is another.
func forged(t *testing.T, request string) string {
	t.Helper()
	block, _ := pem.Decode([]byte(request))
	require.NotNil(t, block)
	block.Bytes[len(block.Bytes)-1] ^= 1
	return string(pem.EncodeToMemory(block))
}

// TestValidityAlongTheChain: the library ends a validity with the one of
// the issuer, so what a CA can give is what the CAs above it leave. The
// Level 1 profile asks for ten years below a root of five; the Level 2
// profile asks for less than ten and more than five.
func TestValidityAlongTheChain(t *testing.T) {
	t.Parallel()
	f := newPlan(t)
	f.edit(caFile, "  L2_CA:\n    expiry: 43800h", "  L2_CA:\n    expiry: 50000h")
	report := f.lint()
	finding := only(t, report.Findings, pkiconf.RuleExpiry)
	assert.Contains(t, finding.Message, `signing "l2_ca"`)
	assert.Contains(t, finding.Message, "issuer l1_ca (2031-12-09)")

	f.edit(caFile, "  L1_CA:\n    expiry: 43800h", "  L1_CA:\n    expiry: 87600h")
	report = f.lint()
	expiry := report.Findings.Of(pkiconf.RuleExpiry)
	require.Len(t, expiry, 2, text(report.Findings))
	assert.Contains(t, expiry[0].Message, `signing "l1_ca"`)
	assert.Contains(t, expiry[0].Message, "issuer root (2031-12-09)")
	assert.Contains(t, expiry[1].Message, `signing "l2_ca"`)
	// the Level 1 CA ends with the root, not ten years from now
	assert.Contains(t, expiry[1].Message, "issuer l1_ca (2031-12-09)")
	assert.Equal(t, pkiconf.Warning, expiry[1].Severity)
	assert.False(t, report.BlocksSession())
}

// TestSiteRules: what is wrong with the machine and not with the plan
// stops a session and not a rehearsal.
func TestSiteRules(t *testing.T) {
	t.Parallel()
	f := newPlan(t)
	f.edit(softHSMFile, "libtoken.so", "libmissing.so")
	report := f.lint()
	finding := only(t, report.Findings, pkiconf.RuleModuleMissing)
	assert.Equal(t, pkiconf.Error, finding.Severity)
	assert.Equal(t, f.path(softHSMFile), finding.File)
	assert.Len(t, report.Findings, 1, text(report.Findings))
	assert.True(t, report.BlocksSession())
	assert.False(t, report.BlocksRehearsal())
	assert.NotEmpty(t, report.Digest, "a plan that is rehearsed has a digest")

	for _, r := range []pkiconf.Rule{
		pkiconf.RuleModuleMissing, pkiconf.RuleModuleWritable, pkiconf.RulePINFile, pkiconf.RulePINFileMode,
	} {
		assert.True(t, SiteRule(r), "%s", r)
	}
	for _, r := range []pkiconf.Rule{
		pkiconf.RuleUnknownKey, pkiconf.RuleManufacturer, pkiconf.RuleTokenSelector, RuleFile, RuleProvider,
	} {
		assert.False(t, SiteRule(r), "%s", r)
	}

	// a plan that was not read blocks both
	f = newPlan(t)
	f.write(f.name, "version: [")
	report = f.lint()
	assert.Nil(t, report.Plan)
	assert.True(t, report.BlocksSession())
	assert.True(t, report.BlocksRehearsal())
	assert.Empty(t, report.Digest)
}

// TestFindingsOrder: the findings of the plan come first, by line, then
// the ones of each file.
func TestFindingsOrder(t *testing.T) {
	t.Parallel()
	f := newPlan(t)
	f.edit(l1Profile, "    o: TrustyCA", "    O: TrustyCA")
	f.plan("certs: [l2_ca, l1_ca]", "certs: [l2_ca, nothing]")
	f.plan("profile: ROOT", "profile: MISSING")
	report := f.lint()

	require.Len(t, report.Findings, 4, text(report.Findings))
	assert.Equal(t, pkiconf.RuleNoProfile, report.Findings[0].Rule)
	assert.Equal(t, RuleBundle, report.Findings[1].Rule)
	assert.Less(t, report.Findings[0].Line, report.Findings[1].Line)
	assert.Equal(t, f.path(l1Profile), report.Findings[2].File)
	assert.Equal(t, f.path(l1Profile), report.Findings[3].File)
}

// TestFileOfTwoEntries: a file two entries name is checked for each, and
// what it says is said once.
func TestFileOfTwoEntries(t *testing.T) {
	t.Parallel()
	f := newPlan(t)
	f.plan("csr_profile: csr_profile/l2_ca.yaml", "csr_profile: csr_profile/l1_ca.yaml # too")
	f.edit(l1Profile, "    o: TrustyCA", "    O: TrustyCA")
	report := f.lint()
	only(t, report.Findings, pkiconf.RuleUnknownKey)
	only(t, report.Findings, pkiconf.RuleSubject)
	assert.Len(t, report.Findings, 2, text(report.Findings))
}

// TestRequestsOnly: a plan for a CA that is elsewhere has requests and no
// signing, and needs no CA configuration.
func TestRequestsOnly(t *testing.T) {
	t.Parallel()
	f := newPlan(t)
	f.write(f.name, `version: 1
name: for-an-external-ca
crypto: tokens/awskms.yaml
requests:
  - id: issuing
    provider: default
    csr_profile: csr_profile/l1_ca.yaml
    key_label: issuing*
`)
	report := f.lint()
	assert.Empty(t, report.Findings, text(report.Findings))
	paths := make([]string, len(report.Files))
	for i, file := range report.Files {
		paths[i] = file.Path
	}
	assert.Equal(t, []string{PlanFile, l1Profile, awsFile}, paths)
}

// TestExternalIssuer: a signing under a CA that is not in the plan, with
// a request that does not come from it.
func TestExternalIssuer(t *testing.T) {
	t.Parallel()
	const (
		certFile = "in/root.pem"
		keyFile  = "in/root.key"
		keyURI   = "pkcs11:manufacturer=SoftHSM;model=xpki_ceremony;serial=5d2c;id=0102;type=private\n"
	)
	external := func(t *testing.T) *fixture {
		f := newPlan(t)
		f.write(f.name, `version: 1
name: under-a-root
crypto: crypto.yaml
ca_config: ca-config.yaml
signings:
  - id: issuing
    csr: in/issuing.csr
    issuer:
      cert: in/root.pem
      key: in/root.key
    profile: L1_CA
`)
		f.write("in/issuing.csr", request(t, "Issuing CA"))
		f.write(certFile, certificate(t, "Outside Root", true, 1, f.now.AddDate(20, 0, 0)))
		f.write(keyFile, keyURI)
		return f
	}

	t.Run("as it should be", func(t *testing.T) {
		t.Parallel()
		f := external(t)
		report := f.lint()
		assert.Empty(t, report.Findings, text(report.Findings))
		require.NotNil(t, report.Plan)
		assert.Equal(t, Issuer{
			Cert: certFile,
			Key:  keyFile,
		}, report.Plan.Signings[0].Issuer)
		assert.Equal(t, "in/issuing.csr", report.Plan.Signings[0].CSR)
		assert.NotEmpty(t, report.Digest)
	})

	cases := []struct {
		name    string
		change  func(f *fixture)
		rule    pkiconf.Rule
		message []string
		at      string
	}{
		{
			name: "a certificate that is not of a CA",
			change: func(f *fixture) {
				f.write(certFile, certificate(f.t, "A server", false, 0, f.now.AddDate(1, 0, 0)))
			},
			rule:    RuleIssuer,
			message: []string{`signing "issuing"`, "is not the one of a CA"},
			at:      "cert: in/root.pem",
		},
		{
			name: "a certificate that expired",
			change: func(f *fixture) {
				f.write(certFile, certificate(f.t, "Old Root", true, 1, f.now.AddDate(0, 0, -1)))
			},
			rule:    RuleIssuer,
			message: []string{"expired on 2026-12-09"},
			at:      "cert: in/root.pem",
		},
		{
			name: "a certificate that is none",
			change: func(f *fixture) {
				f.write(certFile, request(f.t, "a request"))
			},
			rule:    RuleFile,
			message: []string{`"in/root.pem" is not a certificate in PEM`},
			at:      "cert: in/root.pem",
		},
		{
			name: "a CA that may sign no CA",
			change: func(f *fixture) {
				f.write(certFile, certificate(f.t, "Outside CA", true, 0, f.now.AddDate(20, 0, 0)))
			},
			rule:    pkiconf.RulePathLength,
			message: []string{"CN=Outside CA has the path length 0"},
			at:      "profile: L1_CA",
		},
		{
			name: "a key of the request the profile does not allow",
			change: func(f *fixture) {
				f.edit(caFile, "  L1_CA:\n", "  L1_CA:\n    allowed_key_algorithms: [ml-dsa]\n")
			},
			rule:    pkiconf.RuleKeyAlgorithm,
			message: []string{`profile "L1_CA" does not allow a key of ECDSA`},
			at:      "profile: L1_CA",
		},
		{
			name: "a key in plain",
			change: func(f *fixture) {
				f.write(keyFile, "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIJ+DYvh6SEqVTm50DFtMDoQikTmiCqirVv9mWG9qfSnF\n-----END PRIVATE KEY-----\n")
			},
			rule:    RuleIssuer,
			message: []string{`"in/root.key" holds a private key in plain`},
			at:      "key: in/root.key",
		},
		{
			name: "a key file without a URI",
			change: func(f *fixture) {
				f.write(keyFile, "the key is in the safe\n")
			},
			rule:    RuleIssuer,
			message: []string{"does not hold the pkcs11: URI"},
			at:      "key: in/root.key",
		},
		{
			name: "a URI that is not of a private key",
			change: func(f *fixture) {
				f.write(keyFile, "pkcs11:manufacturer=SoftHSM;model=xpki_ceremony;serial=5d2c;id=0102;type=public\n")
			},
			rule:    RuleIssuer,
			message: []string{"cannot be used", "type=private"},
			at:      "key: in/root.key",
		},
		{
			name: "a key of a provider that is not in the plan",
			change: func(f *fixture) {
				f.write(keyFile, "pkcs11:manufacturer=SoftHSM;model=elsewhere;serial=5d2c;id=0102;type=private\n")
			},
			rule:    RuleProvider,
			message: []string{`"SoftHSM" with the model "elsewhere"`, "not in the crypto configuration"},
			at:      "key: in/root.key",
		},
		{
			name: "no key",
			change: func(f *fixture) {
				f.plan("      key: in/root.key\n", "")
			},
			rule:    RuleFile,
			message: []string{"the key of the issuer names no file"},
			at:      "    issuer:",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			f := external(t)
			c.change(f)
			report := f.lint()
			finding := only(t, report.Findings, c.rule)
			assert.Len(t, report.Findings, 1, text(report.Findings))
			assert.Equal(t, pkiconf.Error, finding.Severity)
			for _, part := range c.message {
				assert.Contains(t, finding.Message, part)
			}
			assert.Equal(t, f.line(c.at), finding.Line, "%s", finding)
			// the URI of a key is in no finding
			assert.NotContains(t, finding.String(), "5d2c")
		})
	}
}

// TestKeyURIWithAPIN: the URI of the key of a CA that is not in the plan
// can have a PIN (pin-value). Such a file is a file of the plan, which a
// session copies: the plan has an error, no files and no digest, and the
// PIN is in no finding.
func TestKeyURIWithAPIN(t *testing.T) {
	t.Parallel()
	const uri = "pkcs11:manufacturer=SoftHSM;model=xpki_ceremony;serial=5d2c;id=0102;type=private"
	cases := map[string]struct {
		text string
		// redacted are the secrets the redactor gets.
		redacted []string
		// parsed says that the library takes the URI, so the PIN is the
		// only finding.
		parsed bool
	}{
		"in the query": {
			text:     uri + "?pin-value=" + literalPIN + "\n",
			redacted: []string{literalPIN},
			parsed:   true,
		},
		"in the path": {
			text:     "pkcs11:manufacturer=SoftHSM;model=xpki_ceremony;pin-value=" + literalPIN + ";serial=5d2c;id=0102;type=private\n",
			redacted: []string{literalPIN},
			parsed:   true,
		},
		"with other attributes of the query": {
			text:     uri + "?module-name=softhsm2&pin-value=" + literalPIN + "&x-vendor=1\n",
			redacted: []string{literalPIN},
			parsed:   true,
		},
		"with percent escapes": {
			text:     uri + "?pin-value=4711%2Dsecret%2Dpin\n",
			redacted: []string{"4711%2Dsecret%2Dpin", literalPIN},
			parsed:   true,
		},
		"with a separator of the path in a value of the query": {
			text:     uri + "?pin-value=" + literalPIN + ";more\n",
			redacted: []string{literalPIN + ";more"},
			parsed:   true,
		},
		"in a URI the library refuses": {
			text:     "pkcs11:manufacturer=SoftHSM;model=xpki_ceremony;type=public?pin-value=" + literalPIN + "\n",
			redacted: []string{literalPIN},
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newPlan(t)
			f.write(f.name, `version: 1
name: under-a-root
crypto: crypto.yaml
ca_config: ca-config.yaml
signings:
  - id: issuing
    csr: in/issuing.csr
    issuer:
      cert: in/root.pem
      key: in/root.key
    profile: L1_CA
`)
			f.write("in/issuing.csr", request(t, "Issuing CA"))
			f.write("in/root.pem", certificate(t, "Outside Root", true, 1, f.now.AddDate(20, 0, 0)))
			f.write("in/root.key", c.text)

			// lint asserts that no finding and no file has the PIN
			report := f.lint()
			var withPIN pkiconf.Findings
			for _, finding := range report.Findings.Of(RuleIssuer) {
				if strings.Contains(finding.Message, "has a PIN") {
					withPIN = append(withPIN, finding)
				}
			}
			require.Len(t, withPIN, 1, text(report.Findings))
			assert.Equal(t, pkiconf.Error, withPIN[0].Severity)
			assert.Equal(t, f.line("key: in/root.key"), withPIN[0].Line)
			assert.Contains(t, withPIN[0].Message, "pin-value")
			assert.Contains(t, withPIN[0].Suggestion, "remove pin-value")
			if c.parsed {
				assert.Len(t, report.Findings, 1, text(report.Findings))
			}
			for _, finding := range report.Findings {
				// the folder of the test is random, and can have the
				// digits of the PIN in its name
				said := strings.ReplaceAll(finding.String(), f.dir, "<dir>")
				assert.NotContains(t, said, "4711", "%s", finding)
				assert.NotContains(t, said, "5d2c", "%s", finding)
			}
			assert.Equal(t, c.redacted, f.redacted, "the redactor has the PIN as it is written and as it reads")

			assert.Empty(t, report.Files, "no file of a report has a PIN")
			assert.Empty(t, report.Digest)
			assert.True(t, report.BlocksSession())
			assert.True(t, report.BlocksRehearsal())
		})
	}

	t.Run("a URI without one", func(t *testing.T) {
		t.Parallel()
		for _, text := range []string{
			uri,
			uri + "?pin-source=file:/etc/pin",
			uri + "?pin-value=",
			uri + ";x-pin-value=1234",
			"",
			"pin-value=1234",
			"not a URI",
		} {
			if text == "pin-value=1234" {
				// what looks like the attribute is found in any text: more
				// is redacted, never less
				assert.Equal(t, []string{"1234"}, uriPINs(text))
				continue
			}
			assert.Empty(t, uriPINs(text), text)
		}
	})
}

// TestInMemoryPlan: a plan with crypto "inmem" is the development
// hierarchy. It runs, and every key of a CA is in a file, which the
// warnings say.
func TestInMemoryPlan(t *testing.T) {
	t.Parallel()
	f := newPlan(t)
	f.plan("crypto: crypto.yaml", "crypto: inmem")
	f.plan("provider: AWSKMS/trustyca", "provider: default")
	f.plan("provider: AWSKMS\n", "provider: inmem\n")
	report := f.lint()

	plain := report.Findings.Of(RulePlainKey)
	assert.Len(t, plain, 3, text(report.Findings))
	assert.Len(t, report.Findings, 3, text(report.Findings))
	for _, finding := range plain {
		assert.Equal(t, pkiconf.Warning, finding.Severity)
	}
	assert.False(t, report.BlocksSession())
	for _, file := range report.Files {
		assert.NotContains(t, file.Path, "tokens/", "a token configuration the plan does not name")
	}
}

// TestExamplePlan checks the plan of ceremony.md, section 4, with the
// profiles of trustyca that package ops makes its development hierarchy
// from (internal/ops/testdata/trustyca).
func TestExamplePlan(t *testing.T) {
	t.Parallel()
	const source = "../ops/testdata/trustyca"
	f := newPlan(t)
	for _, name := range []string{
		"ca-config.bootstrap.yaml",
		"csr_profile/trustyca_root.yaml",
		"csr_profile/trustyca_l1_ca.yaml",
		"csr_profile/trustyca_l2_ca.yaml",
	} {
		data, err := os.ReadFile(filepath.Join(source, filepath.FromSlash(name)))
		require.NoError(t, err)
		f.write(name, string(data))
	}
	f.write(f.name, `version: 1
name: trustyca-prod
description: Root, Level 1 and Level 2 CAs of TrustyCA
crypto: crypto.yaml
ca_config: ca-config.bootstrap.yaml
output:
  prefix: trustyca_
options:
  network: false
roots:
  - id: root
    provider: default
    csr_profile: csr_profile/trustyca_root.yaml
    key_label: prod_trustyca_root*
    profile: ROOT
requests:
  - id: l1_ca
    provider: AWSKMS/trustyca
    csr_profile: csr_profile/trustyca_l1_ca.yaml
    key_label: prod_trustyca_l1_ca*
  - id: l2_ca
    provider: AWSKMS/trustyca
    csr_profile: csr_profile/trustyca_l2_ca.yaml
    key_label: prod_trustyca_l2_ca*
signings:
  - id: l1_ca
    issuer: root
    profile: L1_CA
  - id: l2_ca
    issuer: l1_ca
    profile: L2_CA
bundles:
  - id: cabundle
    certs: [l2_ca, l1_ca]
`)
	report := f.lint()
	assert.Empty(t, report.Findings, text(report.Findings))
	assert.NotEmpty(t, report.Digest)

	// what the request of each entry is for, as a screen checks its CSR
	// profile: l2_ca signs nothing in the plan, and its profile makes a CA
	assert.Equal(t, pkiconf.UseRoot, report.RequestUse("root"))
	assert.Equal(t, pkiconf.UseCA, report.RequestUse("l1_ca"))
	assert.Equal(t, pkiconf.UseCA, report.RequestUse("l2_ca"))
	assert.Equal(t, pkiconf.UseUnknown, report.RequestUse("cabundle"))
	assert.Equal(t, pkiconf.UseUnknown, (*Report)(nil).RequestUse("root"))
}

func TestKeySupport(t *testing.T) {
	t.Parallel()
	cases := []struct {
		kind     cryptoprov.ProviderType
		algo     string
		size     int
		purpose  csr.KeyPurpose
		severity pkiconf.Severity
	}{
		// nothing is known about a token, and the provider in memory
		// makes every key the library takes
		{cryptoprov.ProviderTypePKCS11, "ECDSA", 521, csr.EncryptionKey, 0},
		{cryptoprov.ProviderTypeInMemory, "RSA", 2048, csr.EncryptionKey, 0},

		{cryptoprov.ProviderTypeAWS, "RSA", 2048, csr.SigningKey, 0},
		{cryptoprov.ProviderTypeAWS, "rsa", 3072, csr.Undefined, 0},
		{cryptoprov.ProviderTypeAWS, "RSA", 4096, csr.SigningKey, 0},
		{cryptoprov.ProviderTypeAWS, "RSA", 2560, csr.SigningKey, pkiconf.Error},
		{cryptoprov.ProviderTypeAWS, "RSA", 2048, csr.EncryptionKey, pkiconf.Error},
		{cryptoprov.ProviderTypeAWS, "ECDSA", 256, csr.SigningKey, 0},
		{cryptoprov.ProviderTypeAWS, "ECDSA", 384, csr.SigningKey, 0},
		{cryptoprov.ProviderTypeAWS, "ECDSA", 521, csr.SigningKey, 0},
		{cryptoprov.ProviderTypeAWS, "ML-DSA", 44, csr.SigningKey, 0},
		{cryptoprov.ProviderTypeAWS, "mldsa", 65, csr.SigningKey, 0},
		{cryptoprov.ProviderTypeAWS, "ML-DSA", 87, csr.SigningKey, 0},

		{cryptoprov.ProviderTypeGCP, "RSA", 2048, csr.SigningKey, 0},
		{cryptoprov.ProviderTypeGCP, "RSA", 3072, csr.SigningKey, 0},
		{cryptoprov.ProviderTypeGCP, "RSA", 4096, csr.SigningKey, 0},
		{cryptoprov.ProviderTypeGCP, "RSA", 4096, csr.EncryptionKey, pkiconf.Error},
		{cryptoprov.ProviderTypeGCP, "ECDSA", 256, csr.SigningKey, 0},
		{cryptoprov.ProviderTypeGCP, "ECDSA", 384, csr.SigningKey, 0},
		{cryptoprov.ProviderTypeGCP, "ECDSA", 521, csr.SigningKey, pkiconf.Error},
		{cryptoprov.ProviderTypeGCP, "ML-DSA", 44, csr.SigningKey, pkiconf.Warning},
		{cryptoprov.ProviderTypeGCP, " mldsa ", 65, csr.SigningKey, pkiconf.Warning},
		{cryptoprov.ProviderTypeGCP, "ML-DSA", 87, csr.SigningKey, pkiconf.Warning},
	}
	for _, c := range cases {
		severity, reason := keySupport(c.kind, c.algo, c.size, c.purpose)
		assert.Equal(t, c.severity, severity, "%s %s %d %d: %s", c.kind, c.algo, c.size, c.purpose, reason)
		assert.Equal(t, severity == 0, reason == "", "%s %s %d", c.kind, c.algo, c.size)
	}
}

// TestValidityIsOfTheCheck: the rules of the validity are worked out for
// the time of the check, which a caller gives.
func TestValidityIsOfTheCheck(t *testing.T) {
	t.Parallel()
	f := newPlan(t)
	f.plan("issuer: root", "issuer: {cert: in/root.pem, key: in/root.key}")
	f.write("in/root.pem", certificate(t, "Outside Root", true, 2, f.now.AddDate(6, 0, 0)))
	f.write("in/root.key", "pkcs11:manufacturer=SoftHSM;model=xpki_ceremony;serial=5d2c;id=0102;type=private\n")
	report := f.lint()
	assert.Empty(t, report.Findings.Of(pkiconf.RuleExpiry), text(report.Findings))

	// two years later five years no longer fit into what is left of the
	// root
	f.now = f.now.Add(2 * 365 * 24 * time.Hour)
	report = f.lint()
	expiry := report.Findings.Of(pkiconf.RuleExpiry)
	require.NotEmpty(t, expiry, text(report.Findings))
	assert.True(t, strings.HasPrefix(expiry[0].Message, `signing "l1_ca"`), expiry[0].Message)
}
