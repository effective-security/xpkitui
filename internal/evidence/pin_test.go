package evidence_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xlog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/ceremony"
	"github.com/effective-security/xpkitui/internal/evidence"
	"github.com/effective-security/xpkitui/internal/logcapture"
	"github.com/effective-security/xpkitui/internal/provider"
	"github.com/effective-security/xpkitui/internal/provider/providertest"
)

// TestNoPIN: the PIN of the token is in no file of a session, whether it
// is written in the configuration of the token or typed, and wherever a
// library or an error repeats it.
func TestNoPIN(t *testing.T) {
	t.Parallel()
	const (
		writtenPIN = "4711-written-pin"
		// JSON writes it in another way
		typedPIN = `81"5\<typed>`
	)
	redactor := &logcapture.Redactor{}
	add := func(secret string) { assert.True(t, redactor.Add(secret)) }

	// a plan with the configuration of the token, and the PIN in it
	site := t.TempDir()
	module, err := providertest.WriteModule(site)
	require.NoError(t, err)
	config, err := providertest.WriteConfig(site, module, "ceremony", "pin: "+writtenPIN)
	require.NoError(t, err)
	req, err := ceremony.NewPlan(ceremony.TemplateRoot)
	require.NoError(t, err)
	req.Folder, req.Name = t.TempDir(), "trustyca-prod"
	req.Organization, req.Crypto = "TrustyCA", config
	draft, err := ceremony.NewDraft(req, ceremony.LintOptions{Redact: add})
	require.NoError(t, err)
	plan, err := draft.Save()
	require.NoError(t, err)
	onDisk, err := os.ReadFile(filepath.Join(filepath.Dir(plan), "tokens", "ceremony.yaml"))
	require.NoError(t, err)
	require.Contains(t, string(onDisk), writtenPIN, "the plan itself has it")
	report, err := ceremony.Lint(plan, ceremony.LintOptions{Redact: add})
	require.NoError(t, err)
	require.NotEmpty(t, report.Files)

	s, err := evidence.Create(evidence.Options{
		Folder:   t.TempDir(),
		Type:     evidence.SessionRequest,
		Name:     report.Plan.Name,
		Steps:    []string{"root"},
		Plan:     report.Files,
		Redactor: redactor,
	})
	require.NoError(t, err)
	assert.Equal(t, report.Digest, s.PlanDigest())

	// the token of the plan is opened with the PIN that is written; the
	// other one is typed
	hsm := &providertest.HSM{PIN: writtenPIN}
	manager := provider.New(provider.Options{
		Redact:  func(secret string) { add(secret) },
		Loaders: hsm.Loaders(),
	})
	defer func() { _ = manager.Close() }()
	opening, err := manager.Inspect(context.Background(), provider.Source{
		Config: filepath.Join(filepath.Dir(plan), "tokens", "ceremony.yaml"),
	})
	require.NoError(t, err)
	_, err = manager.Open(context.Background(), opening, opening.Confirm())
	require.NoError(t, err)
	add(typedPIN)

	for _, pin := range []string{writtenPIN, typedPIN} {
		// a module of a vendor prints it, and its wrapper logs it
		stdout, stderr := s.Streams()
		_, err = stdout.WriteString("C_Login " + pin + pin + "\n")
		require.NoError(t, err)
		_, err = stderr.WriteString("panic: " + pin)
		require.NoError(t, err)
		log := xlog.NewJSONFormatter(s.Log())
		log.FormatKV("pkcs11", xlog.DEBUG, 1, "pin", pin, "api", "C_Login")
		log.Format("pkcs11", xlog.ERROR, 1, errors.Newf("login with %s", pin))
		log.Flush()

		for _, e := range []evidence.Entry{
			evidence.Participant{
				Role: "operator",
				Name: pin,
			},
			evidence.Decision{
				Prompt: "pin",
				Answer: pin,
			},
			evidence.StepStart{
				Kind:    "root",
				Request: map[string]any{"Label": pin, pin: []string{pin}},
			},
			evidence.Check{
				Name:    "provider",
				Result:  evidence.CheckFailed,
				Details: pin,
			},
			evidence.StepFail{Error: "CKR_PIN_INCORRECT: " + pin},
			evidence.StepFinish{Subject: "CN=" + pin},
		} {
			require.NoError(t, s.Record("root", e))
		}
	}
	_, err = s.Close()
	require.NoError(t, err)

	escaped, err := json.Marshal(typedPIN)
	require.NoError(t, err)
	marked := 0
	require.NoError(t, filepath.WalkDir(s.Dir(), func(path string, d fs.DirEntry, err error) error {
		require.NoError(t, err)
		if d.IsDir() {
			return nil
		}
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		for _, pin := range []string{writtenPIN, typedPIN, string(escaped[1 : len(escaped)-1]), `81\"5\\<typed>`} {
			assert.NotContains(t, string(data), pin, path)
		}
		if bytes.Contains(data, []byte(logcapture.Mark)) {
			marked++
		}
		return nil
	}))
	// the token configuration, the transcript, the log, the two streams,
	// the manifest and the report: each had it
	assert.Equal(t, 7, marked)
}
