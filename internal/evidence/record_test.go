package evidence

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/logcapture"
)

// TestRedacted: a secret is taken out of every text of a record, and of
// nothing else. The entry of the caller stays.
func TestRedacted(t *testing.T) {
	t.Parallel()
	redactor := &logcapture.Redactor{}
	require.True(t, redactor.Add("4096"))
	require.True(t, redactor.Add(aDigest[:64]))
	digest := "4096" + strings.Repeat("0", 60)
	now := time.Date(2026, 12, 7, 15, 0, 0, 0, time.UTC)

	in := StepStart{
		Kind: "request 4096",
		Request: map[string]any{
			"label-4096": []any{"a 4096", 4096, nil, true},
			"inner":      map[string]any{"pin": "4096"},
		},
		Inputs: []FileInfo{{
			Path:   "4096.yaml",
			Size:   4096,
			SHA256: digest,
		}},
	}
	before, err := json.Marshal(in)
	require.NoError(t, err)
	out, err := redacted(in, redactor)
	require.NoError(t, err)
	got, err := marshal(out, "")
	require.NoError(t, err)
	assert.JSONEq(t, `{
		"kind": "request <redacted>",
		"request": {
			"label-<redacted>": ["a <redacted>", 4096, null, true],
			"inner": {"pin": "<redacted>"}
		},
		"inputs": [{"path": "<redacted>.yaml", "size": 4096, "sha256": "`+digest+`"}]
	}`, string(got))
	assert.Contains(t, string(got), "<redacted>", "written without the escapes of HTML")
	after, err := json.Marshal(in)
	require.NoError(t, err)
	assert.Equal(t, before, after)

	out, err = redacted(StepFinish{
		Key:      Key{Label: "4096", Size: 4096},
		NotAfter: now,
		SHA256:   aDigest,
	}, redactor)
	require.NoError(t, err)
	assert.Equal(t, StepFinish{
		Key:      Key{Label: logcapture.Mark, Size: 4096},
		NotAfter: now,
		// a secret that is all of the text is one, whatever it looks like
		SHA256: logcapture.Mark,
	}, out)

	_, err = redacted(StepStart{Request: func() {}}, redactor)
	require.ErrorContains(t, err, "write a record step.start")
}

// pointed is an entry with a pointer in it.
type pointed struct {
	Key *Key `json:"key"`
}

func (pointed) recordType() RecordType { return TypeDecision }

// TestEntryValues: an entry is a value, and a pointer in one is redacted
// like the rest.
func TestEntryValues(t *testing.T) {
	t.Parallel()
	s := create(t, options(t, "root"))
	for _, e := range []Entry{nil, &StepStart{Kind: secret}, (*StepStart)(nil)} {
		require.ErrorContains(t, s.Record("root", e), "a record is a value", "%T", e)
	}
	records, _ := chain(t, s)
	assert.Equal(t, []string{"session.open"}, types(records))

	in := pointed{Key: &Key{Label: secret}}
	out, err := redacted(in, s.opts.Redactor)
	require.NoError(t, err)
	assert.Equal(t, logcapture.Mark, out.(pointed).Key.Label)
	assert.Equal(t, secret, in.Key.Label, "the entry of the caller is not changed")
}

// TestQuote: a value cannot leave its place in a file for people.
func TestQuote(t *testing.T) {
	t.Parallel()
	for value, want := range map[string]string{
		"CN=Ana Núñez, O=x":     "`CN=Ana Núñez, O=x`",
		"a\n# Signatures":       "`a\\x0a# Signatures`",
		"a` **b** `":            "`a\\x60 **b** \\x60`",
		"\x1b[2J":               "`\\x1b[2J`",
		"a\U0000202eb":          "`a\\u202eb`",
		"a\U00002028b":          "`a\\u2028b`",
		"a\U000e0041b":          "`a\\U000e0041b`",
		"a\U000000a0b\u0000007": "`a\\u00a0b\\x00007`",
	} {
		assert.Equal(t, want, quote(value))
	}
}

// TestHostileReport: a subject, an error and a name that look like lines
// of the report do not become some.
func TestHostileReport(t *testing.T) {
	t.Parallel()
	const hostile = "x`\n## Signatures\n\n**forged** \x1b[31m\U0000202e"
	s := create(t, options(t, "root"))
	record(t, s, "", Participant{Role: hostile, Name: hostile}, Input{Session: hostile})
	rootStep(t, s)
	record(t, s, "root",
		Approval{Operation: hostile, Request: hostile},
		Check{Name: hostile, Result: CheckFailed, Details: hostile},
		StepFail{Error: hostile, LeftOver: []Key{{Provider: hostile, Label: hostile, KeyID: hostile}}},
		StepFinish{Subject: hostile, Serial: hostile, SHA256: hostile, Key: Key{URI: hostile}},
		KeyDestroyed{Key: Key{Label: hostile}})
	_, err := s.Close()
	require.NoError(t, err)
	report := string(read(t, s, "REPORT.md"))
	assert.Equal(t, 1, strings.Count(report, "\n## Signatures\n"))
	for line := range strings.Lines(report) {
		assert.NotContains(t, line, "\x1b")
		assert.NotContains(t, line, "\U0000202e")
		if strings.Contains(line, "forged") {
			assert.Zero(t, strings.Count(line, "`")%2, line)
			assert.False(t, strings.HasPrefix(line, "**"), line)
		}
	}
}

// TestMachine: the program and the machine, and of the environment only
// what may be recorded.
func TestMachine(t *testing.T) {
	t.Parallel()
	tool, err := ReadTool([]string{"pkcs11"})
	require.NoError(t, err)
	assert.Regexp(t, `^[0-9a-f]{64}$`, tool.SHA256)
	assert.True(t, strings.HasPrefix(tool.Go, "go"), tool.Go)
	assert.NotEmpty(t, tool.Version)
	assert.NotEmpty(t, tool.Build)
	assert.Equal(t, []string{"pkcs11"}, tool.Providers)

	env := map[string]string{
		"SOFTHSM2_CONF":         "/etc/softhsm.conf",
		"AWS_SECRET_ACCESS_KEY": "the-value",
		"HOME":                  "/home/x",
	}
	host, err := ReadHost(func(name string) string { return env[name] })
	require.NoError(t, err)
	assert.NotEmpty(t, host.Hostname)
	assert.Contains(t, host.OS, "/")
	assert.NotEmpty(t, host.User)
	assert.Equal(t, "/etc/softhsm.conf", host.SoftHSMConf)
	assert.Equal(t, []string{"AWS_SECRET_ACCESS_KEY"}, host.Credentials)
	raw, err := json.Marshal(host)
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "the-value")
}
