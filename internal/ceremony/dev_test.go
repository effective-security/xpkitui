package ceremony

import (
	"bytes"
	"context"
	"crypto/x509"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/evidence"
	"github.com/effective-security/xpkitui/internal/ops"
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
	devLabel     = "key_label: dev_"
	devBootstrap = "ca-config.bootstrap.yaml"
	devCrypto    = "crypto.yaml"
	devKMS1File  = "aws-kms1.yaml"
	devKMS2File  = "aws-kms2.yaml"
	devKMS1      = "AWSKMS/kms1"
	devKMS2      = "AWSKMS/kms2"
	// devToken is the configuration of the token in the example plan,
	// which make hsmconfig copies there.
	devToken = "softhsm.json"
)

// devCeremony is the example plan on the providers of a test.
type devCeremony struct {
	// single replaces both KMS providers with one token or inmem.
	single string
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
		output:   filepath.Join(dir, "output"),
		now:      time.Now(),
		manager:  manager,
	}
	require.NoError(t, os.MkdirAll(e.sessions, 0o700))
	require.NoError(t, os.MkdirAll(e.output, 0o700))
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
	crypto := devCrypto
	if plan.single != "" {
		for _, name := range []string{devKMS1, devKMS2} {
			field := "provider: " + name
			require.Equal(t, 1, strings.Count(content, field))
			content = strings.Replace(content, field, "provider: "+ProviderDefault, 1)
		}
		crypto = plan.single
		content = strings.Replace(content, "crypto: "+devCrypto, "crypto: "+crypto, 1)
	}
	if crypto != provider.InMemory {
		crypto = filepath.Join(e.planDir, crypto)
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
	expect, err := ReadRehearsal(e.report, e.output)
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
	assert.Equal(t, []string{"root root", "request l1", "request l2", "signing l1", "signing l2", "crl root_crl"}, rehearsed)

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
	crl, err := readCRL(filepath.Join(sign.Dir(), "out", "dev_root_crl.crl"))
	require.NoError(t, err)
	require.NoError(t, ops.CheckCRL(crl, root[0]))
	assert.Equal(t, "1", crl.Number.String())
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
		single: provider.InMemory,
		prefix: "mem_",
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

// TestDevFiles checks the emulator copies and the boundary between
// bootstrap CAs and the end-entity profiles issued by L2.
func TestDevFiles(t *testing.T) {
	t.Parallel()
	read := func(dir, name string) string {
		data, err := os.ReadFile(filepath.Join(devDir, dir, name))
		require.NoError(t, err)
		return string(data)
	}
	for file, addr := range map[string]string{
		devKMS1File: testenv.LocalKMS,
		devKMS2File: testenv.LocalKMS2,
	} {
		config := read("crypto", file)
		assert.Equal(t, config, read("ceremony", file), file)
		assert.Contains(t, config, "Endpoint=http://"+addr+",")
	}
	for _, group := range []struct {
		dir, config, csrDir string
		profiles, files     []string
		ca                  bool
	}{
		{
			dir:      devPlan,
			config:   devBootstrap,
			csrDir:   "csr",
			profiles: []string{"ROOT", "L1_CA", "L2_CA"},
			files:    []string{"root.yaml", "l1_ca.yaml", "l2_ca.yaml"},
			ca:       true,
		},
		{
			dir:      filepath.Join(devDir, "certs"),
			config:   "ca-config.l2.yaml",
			csrDir:   "csr_profile",
			profiles: []string{"client", "server", "peer"},
			files:    []string{"client.yaml", "server.yaml", "peer.yaml"},
		},
	} {
		ca, err := pkiconf.LintCAConfig(filepath.Join(group.dir, group.config), pkiconf.CAOptions{})
		require.NoError(t, err)
		require.Empty(t, ca.Findings, group.config)
		require.Len(t, ca.Profiles, len(group.profiles))
		for _, name := range group.profiles {
			info, ok := ca.Profile(name)
			require.True(t, ok, name)
			assert.Equal(t, group.ca, info.Profile.CAConstraint.IsCA, name)
			if !group.ca {
				assert.Equal(t, "L2_CA", info.Profile.IssuerLabel, name)
			}
		}
		dir := filepath.Join(group.dir, group.csrDir)
		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		var files []string
		for _, entry := range entries {
			files = append(files, entry.Name())
			report, err := pkiconf.LintCSRProfile(filepath.Join(dir, entry.Name()), pkiconf.CSROptions{})
			require.NoError(t, err)
			assert.Empty(t, report.Findings, entry.Name())
		}
		assert.ElementsMatch(t, group.files, files)
	}
}

// runDevFixtures verifies which provider made each key and scans the
// rehearsal and both sealed sessions for secrets and incorrect file modes.
// It returns the request session folder and the issued L2 certificate.
func runDevFixtures(t *testing.T, plan devCeremony, root, l1, l2 provider.Ref, secrets ...string) (string, *x509.Certificate) {
	t.Helper()
	plan.prefix = "xpkitui_dev_" + uuid.NewV4().String()[:8] + "_"
	e := newDevCeremony(t, plan, provider.New(provider.Options{}))
	want := map[string]provider.Ref{
		"root": root,
		"l1":   l1,
		"l2":   l2,
	}
	counts := make(map[provider.Ref]int)
	for _, ref := range want {
		counts[ref]++
	}
	t.Cleanup(func() { destroyKeys(t, e, plan.prefix, counts) })

	list, chain := runDevCeremony(t, e)
	for _, v := range list {
		assert.Empty(t, v.Notes, "%s: every key is read back", v.Dir)
	}
	for step, ref := range want {
		data, err := os.ReadFile(filepath.Join(list[0].Dir, "out", "dev_"+step+ops.ExtKey))
		require.NoError(t, err, step)
		uri, err := cryptoprov.ParsePrivateKeyURI(string(data))
		require.NoError(t, err, step)
		assert.Equal(t, ref.Manufacturer, uri.Manufacturer(), step)
		assert.Equal(t, ref.Model, uri.Model(), step)
	}
	files := 0
	for _, dir := range []string{RehearsalPath(e.output, e.report), e.sessions} {
		files += scanOutputs(t, dir, secrets...)
	}
	assert.Greater(t, files, 30, "the rehearsal and the evidence of two sessions")
	return list[0].Dir, chain[2]
}

// scanOutputs checks each file under root: it has none of the secrets and
// no private key, and is 0600 in a folder 0700. It returns how many files
// it read.
func scanOutputs(t *testing.T, root string, secrets ...string) int {
	t.Helper()
	files := 0
	require.NoError(t, filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if d.IsDir() {
			assert.Equal(t, fs.FileMode(0o700), info.Mode().Perm(), "the folder %s", path)
			return nil
		}
		files++
		assert.Equal(t, fs.FileMode(0o600), info.Mode().Perm(), "the file %s", path)
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, secret := range secrets {
			assert.False(t, bytes.Contains(data, []byte(secret)), "%s has a secret", path)
		}
		assert.False(t, bytes.Contains(data, []byte("PRIVATE KEY")), "%s has a private key", path)
		return nil
	}))
	return files
}

// destroyKeys checks placement and removes only the keys of this run.
func destroyKeys(t *testing.T, e *engine, prefix string, counts map[provider.Ref]int) {
	t.Helper()
	ctx := context.Background()
	r := ops.New(e.manager, ops.Options{})
	for ref, want := range counts {
		left, err := r.ListKeys(ctx, &ops.ListKeysRequest{Provider: ref, Prefix: prefix})
		if !assert.NoError(t, err, ref) {
			continue
		}
		assert.Len(t, left.Keys, want, ref)
		for _, key := range left.Keys {
			_, err := r.DestroyKey(ctx, &ops.DestroyKeyRequest{
				Provider: ref,
				ID:       key.ID,
				Confirm:  ops.Confirmation(&key),
			})
			assert.NoError(t, err, key.Label)
		}
	}
}
