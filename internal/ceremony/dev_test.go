package ceremony

import (
	"context"
	"crypto/x509"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/evidence"
	"github.com/effective-security/xpkitui/internal/pkiconf"
	"github.com/effective-security/xpkitui/internal/provider"
	"github.com/effective-security/xpkitui/internal/testenv"
)

// devDir is the folder of the examples of the development PKI, and
// devPlan the example of a plan in it (etc/dev/README.md).
const (
	devDir  = "../../etc/dev"
	devPlan = devDir + "/ceremony"
	// devLabel starts each key label of the example plan.
	devLabel = "key_label: dev_"
	// devKMS is the provider of the issuing CAs in the example plan.
	devKMS = "provider: AWSKMS/kms1"
	// devToken is the configuration of the token in the example plan,
	// which make hsmconfig copies there.
	devToken = "softhsm.json"
)

// devCeremony is the example plan on the providers of a test.
type devCeremony struct {
	// inMemory runs every key on the provider in memory, in the place of
	// the providers of the plan.
	inMemory bool
	// prefix replaces "dev_" in each key label, so that the keys of a run
	// are told from those of another.
	prefix string
	// files are more files of the plan, by their names in it.
	files map[string]string
}

// newDevCeremony copies the example plan into a folder of the test,
// changes its labels and its providers for the test, checks it and opens
// its providers with manager.
func newDevCeremony(t *testing.T, plan devCeremony, manager *provider.Manager) *engine {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	e := &engine{
		t:        t,
		ctx:      context.Background(),
		dir:      dir,
		planDir:  filepath.Join(dir, "plan"),
		sessions: filepath.Join(dir, "sessions"),
		now:      time.Now(),
		manager:  manager,
	}
	require.NoError(t, os.MkdirAll(e.sessions, 0o700))
	require.NoError(t, filepath.WalkDir(devPlan, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(devPlan, path)
		if err != nil || rel == devToken {
			// the token of the machine is the one of the test
			return err
		}
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(e.planDir, rel), 0o700)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(e.planDir, rel), data, 0o600)
	}))
	for name, content := range plan.files {
		e.write(name, content)
	}
	data, err := os.ReadFile(filepath.Join(devPlan, PlanFile))
	require.NoError(t, err)
	content := string(data)
	require.Equal(t, 3, strings.Count(content, devLabel))
	content = strings.ReplaceAll(content, devLabel, "key_label: "+plan.prefix)
	crypto := filepath.Join(e.planDir, "crypto.yaml")
	if plan.inMemory {
		require.Equal(t, 2, strings.Count(content, devKMS))
		content = strings.ReplaceAll(content, devKMS, "provider: "+ProviderDefault)
		content = strings.Replace(content, "crypto: crypto.yaml", "crypto: "+provider.InMemory, 1)
		crypto = provider.InMemory
	}
	e.write(PlanFile, content)

	e.report, err = Lint(filepath.Join(e.planDir, PlanFile), LintOptions{})
	require.NoError(t, err)
	require.False(t, e.report.BlocksSession(), text(e.report.Findings))

	t.Cleanup(func() { _ = manager.Close() })
	inspected, err := manager.Inspect(e.ctx, provider.Source{Config: crypto})
	require.NoError(t, err)
	_, err = manager.Open(e.ctx, inspected, inspected.Confirm())
	require.NoError(t, err)
	e.providers = manager.Session()
	return e
}

// runDevCeremony rehearses the example plan, runs its request
// session and its signing session with the rehearsal to their seals, and
// verifies both, with their links and with each key that has a URI read
// back from its provider. Each step is as rehearsed. It returns the
// verified sessions, and the certificates of the CAs: the root, l1 and l2.
func runDevCeremony(t *testing.T, e *engine) ([]*evidence.Verified, []*x509.Certificate) {
	t.Helper()
	e.rehearse()
	expect, err := ReadRehearsal(e.report)
	require.NoError(t, err)
	var rehearsed []string
	run := func(s stepper) {
		for {
			if _, ok := s.Current(); !ok {
				return
			}
			res := next(t, s)
			for _, c := range res.Checks {
				if c.Name == checkRehearsal {
					assert.Equal(t, evidence.CheckPassed, c.Result, "%s %s: %s", res.Step.Kind, res.Step.ID, c.Details)
					rehearsed = append(rehearsed, res.Step.Kind+" "+res.Step.ID)
				}
			}
		}
	}

	opts := e.options()
	opts.Rehearsal = expect
	req, err := NewRequestSession(opts)
	require.NoError(t, err)
	pass(t, req)
	run(req)
	_, err = req.Close(e.ctx)
	require.NoError(t, err)

	opts = e.options(req.Dir())
	opts.Rehearsal = expect
	sign, err := NewSigningSession(opts)
	require.NoError(t, err)
	pass(t, sign)
	run(sign)
	_, err = sign.Close(e.ctx)
	require.NoError(t, err)
	assert.Equal(t, []string{"root root", "request l1", "request l2", "signing l1", "signing l2"}, rehearsed)

	list := evidence.Verify(e.ctx, evidence.VerifyOptions{
		Dirs:           []string{req.Dir(), sign.Dir()},
		PublicKey:      PublicKeys(e.providers),
		ApprovalDigest: ApprovalDigest,
	})
	require.Len(t, list, 2)
	for _, v := range list {
		assert.Empty(t, v.Findings, v.Dir)
		assert.Equal(t, evidence.OutcomeClosed, v.Result, v.Dir)
	}

	root := cert(t, filepath.Join(req.Dir(), "out", "dev_root.pem"))
	l1 := cert(t, filepath.Join(sign.Dir(), "out", "dev_l1.pem"))
	l2 := cert(t, filepath.Join(sign.Dir(), "out", "dev_l2.pem"))
	require.Len(t, root, 1)
	require.Len(t, l1, 1)
	require.Len(t, l2, 2, "l2 and its chain")
	require.NoError(t, l1[0].CheckSignatureFrom(root[0]))
	require.NoError(t, l2[0].CheckSignatureFrom(l1[0]))
	assert.True(t, l2[1].Equal(l1[0]))
	bundle := cert(t, filepath.Join(sign.Dir(), "out", "dev_cabundle.pem"))
	require.Len(t, bundle, 2)
	assert.True(t, bundle[0].Equal(l2[0]))
	assert.True(t, bundle[1].Equal(l1[0]))
	for i, name := range []string{"XPKI TUI Dev Root CA", "XPKI TUI Dev Level 1 CA", "XPKI TUI Dev Level 2 CA"} {
		crt := []*x509.Certificate{root[0], l1[0], l2[0]}[i]
		assert.Equal(t, name, crt.Subject.CommonName)
		assert.Equal(t, x509.MLDSA, crt.PublicKeyAlgorithm, name)
	}
	return list, []*x509.Certificate{root[0], l1[0], l2[0]}
}

// TestDevCeremonyInMemory runs the example plan on the provider in
// memory: each key is in plain in its file, so no key is read back.
func TestDevCeremonyInMemory(t *testing.T) {
	t.Parallel()
	e := newDevCeremony(t, devCeremony{
		inMemory: true,
		prefix:   "mem_",
	}, provider.New(provider.Options{}))
	list, _ := runDevCeremony(t, e)
	assert.Equal(t, []string{
		"the key of the step root has no URI: it is not read back",
		"the key of the step l1 has no URI: it is not read back",
		"the key of the step l2 has no URI: it is not read back",
	}, list[0].Notes)
	// the keys of the certificates it signed
	assert.Equal(t, []string{
		"the key of the step l1 has no URI: it is not read back",
		"the key of the step l2 has no URI: it is not read back",
	}, list[1].Notes)
}

// TestDevFiles keeps the examples of etc/dev in step: the files of the
// plan that etc/dev/certs has too are the same, and the configurations of
// AWS KMS name the emulators of docker-compose.yml.
func TestDevFiles(t *testing.T) {
	t.Parallel()
	read := func(name string) string {
		data, err := os.ReadFile(filepath.Join(devDir, filepath.FromSlash(name)))
		require.NoError(t, err)
		return string(data)
	}
	for plan, certs := range map[string]string{
		"ceremony/ca-config.yaml": "certs/ca-config.yaml",
		"ceremony/csr/root.yaml":  "certs/csr_profile/root.yaml",
		"ceremony/csr/l1_ca.yaml": "certs/csr_profile/l1_ca.yaml",
		"ceremony/csr/l2_ca.yaml": "certs/csr_profile/l2_ca.yaml",
		"ceremony/aws-kms1.yaml":  "crypto/aws-kms1.yaml",
	} {
		assert.Equal(t, read(certs), read(plan), plan)
	}
	assert.Contains(t, read("crypto/aws-kms1.yaml"), "Endpoint=http://"+testenv.LocalKMS+",")
	assert.Contains(t, read("crypto/aws-kms2.yaml"), "Endpoint=http://"+testenv.LocalKMS2+",")

	// the profiles of certs have no finding
	ca, err := pkiconf.LintCAConfig(filepath.Join(devDir, "certs", "ca-config.yaml"), pkiconf.CAOptions{})
	require.NoError(t, err)
	assert.Empty(t, ca.Findings)
	list, err := filepath.Glob(filepath.Join(devDir, "certs", "csr_profile", "*.yaml"))
	require.NoError(t, err)
	require.Len(t, list, 5)
	for _, name := range list {
		report, err := pkiconf.LintCSRProfile(name, pkiconf.CSROptions{})
		require.NoError(t, err)
		assert.Empty(t, report.Findings, name)
	}
}
