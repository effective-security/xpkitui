package pkiconf

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/provider"
	"github.com/effective-security/xpkitui/internal/provider/providertest"
)

func TestLevels(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "syntax", LevelSyntax.String())
	assert.Equal(t, "static", LevelStatic.String())
	assert.Equal(t, "live", LevelLive.String())

	for rule, level := range map[Rule]Level{
		RuleSyntax:        LevelSyntax,
		RuleUnknownKey:    LevelSyntax,
		RuleDuplicateKey:  LevelSyntax,
		RuleRejected:      LevelSyntax,
		RuleModuleMissing: LevelStatic,
		RulePINLiteral:    LevelStatic,
		RuleKeyring:       LevelStatic,
		RuleLiveTokens:    LevelLive,
		RuleLiveKeys:      LevelLive,
	} {
		assert.Equal(t, level, rule.Level(), string(rule))
	}

	findings := Findings{
		{Rule: RuleUnknownKey},
		{Rule: RuleTokenSelector},
		{Rule: RuleLiveKeys},
		{Rule: RuleSyntax},
	}
	assert.Len(t, findings.At(LevelSyntax), 2)
	assert.Len(t, findings.At(LevelStatic), 1)
	assert.Len(t, findings.At(LevelLive), 1)
	assert.Empty(t, Findings(nil).At(LevelStatic))
}

func TestFirstFolder(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	file := write(t, dir, "a-file", "x", 0o600)
	there := filepath.Join(dir, "lib")
	require.NoError(t, os.Mkdir(there, 0o700))
	assert.Equal(t, there, firstFolder([]string{filepath.Join(dir, "none"), file, there, dir}))
	assert.Empty(t, firstFolder([]string{filepath.Join(dir, "none"), file}))
	assert.Empty(t, firstFolder(nil))

	// the folder of this system, when it has one of the usual ones
	if got := ModuleFolder(); got != "" {
		assert.Contains(t, moduleFolders, got)
	}
}

// TestValidate checks a configuration at its three levels.
func TestValidate(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dir := t.TempDir()
	mod, err := providertest.WriteModule(dir)
	require.NoError(t, err)
	config, err := providertest.WriteConfig(dir, mod, "ceremony")
	require.NoError(t, err)
	src := provider.Source{Config: config}

	// without a session: the files only
	v, err := Validate(ctx, src, nil, Options{})
	require.NoError(t, err)
	assert.Equal(t, src, v.Source)
	require.Len(t, v.Reports, 1)
	assert.Equal(t, config, v.Reports[0].Path)
	assert.Empty(t, v.Findings, text(v.Findings))
	assert.Nil(t, v.Live)
	assert.Equal(t, "no provider is open", v.NotLive)

	// with the session of the configuration: the three levels
	hsm := &providertest.HSM{
		PIN: livePIN,
		Tokens: []cryptoprov.TokenInfo{
			{SlotID: 1, Label: "ceremony", Serial: "a1", Current: true},
		},
	}
	manager := provider.New(provider.Options{Loaders: hsm.Loaders()})
	t.Cleanup(func() { _ = manager.Close() })
	plan, err := manager.Inspect(ctx, src)
	require.NoError(t, err)
	answers := plan.Confirm()
	answers.PINs[0] = livePIN
	session, err := manager.Open(ctx, plan, answers)
	require.NoError(t, err)

	v, err = Validate(ctx, src, session, Options{})
	require.NoError(t, err)
	require.NotNil(t, v.Live)
	assert.Empty(t, v.NotLive)
	require.Len(t, v.Live.Providers, 1)
	assert.Len(t, v.Live.Providers[0].Tokens, 1)
	assert.Empty(t, v.Findings)
	assert.Equal(t, 1, hsm.Logins(), "the check logs in to nothing")

	// what a provider does not answer is with the findings of the files
	hsm.TokensErr = errors.New("the slot is gone")
	require.NoError(t, os.WriteFile(config, []byte("manufacturer: SoftHSM\nmodel: ceremony\npath: "+mod+"\nToken_label: x\ntoken_label: ceremony\n"), 0o600))
	v, err = Validate(ctx, src, session, Options{})
	require.NoError(t, err)
	assert.Len(t, v.Findings.At(LevelSyntax), 1)
	assert.Empty(t, v.Findings.At(LevelStatic))
	require.Len(t, v.Findings.At(LevelLive), 1)
	assert.Contains(t, v.Findings.At(LevelLive)[0].Message, "the slot is gone")

	// the session of another configuration is not asked
	other, err := providertest.WriteConfig(dir, mod, "other")
	require.NoError(t, err)
	v, err = Validate(ctx, provider.Source{Config: other}, session, Options{})
	require.NoError(t, err)
	assert.Nil(t, v.Live)
	assert.Equal(t, "the providers that are open are of another configuration", v.NotLive)

	// a session that was closed meanwhile answers nothing
	require.NoError(t, manager.Close())
	v, err = Validate(ctx, src, session, Options{})
	require.NoError(t, err)
	require.NotNil(t, v.Live)
	live := v.Findings.At(LevelLive)
	require.NotEmpty(t, live)
	assert.Contains(t, live[0].Message, "closed")

	ended, cancel := context.WithCancel(ctx)
	cancel()

	// a context that ended before a file is read
	_, err = Validate(ended, src, nil, Options{})
	require.ErrorIs(t, err, context.Canceled)
	_, err = Validate(ended, provider.Source{Additional: []string{config}}, nil, Options{})
	require.ErrorIs(t, err, context.Canceled)
}

// TestValidateFiles checks what is said of files that cannot be checked,
// and of the provider that has no file.
func TestValidateFiles(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dir := t.TempDir()
	notes := write(t, dir, "notes.yaml", "just: text\n", 0o600)
	large := write(t, dir, "large.yaml", string(make([]byte, MaxFile+1)), 0o600)
	token := write(t, dir, "token.yaml", "manufacturer: inmem\nmodel: a\n", 0o600)
	gone := filepath.Join(dir, "gone.yaml")

	v, err := Validate(ctx, provider.Source{
		Config:     notes,
		Additional: []string{token, gone, dir, large},
	}, nil, Options{})
	require.NoError(t, err)
	require.Len(t, v.Reports, 5)
	require.Len(t, v.Findings, 4, text(v.Findings))
	for i, want := range []struct {
		file string
		say  string
	}{
		{file: notes, say: "the file is neither a crypto configuration nor a token configuration"},
		{file: gone, say: "the file cannot be read: no such file or directory"},
		{file: dir, say: "not a regular file"},
		{file: large, say: "the file is too large for a configuration"},
	} {
		f := v.Findings[i]
		assert.Equal(t, Error, f.Severity)
		assert.Equal(t, RuleSyntax, f.Rule)
		assert.Equal(t, want.file, f.File)
		assert.Equal(t, want.say, f.Message)
		assert.NotContains(t, f.Message, dir, "the finding has the path already")
	}

	// the provider in memory has no file, with either of its names
	for _, config := range []string{"", provider.InMemory} {
		v, err := Validate(ctx, provider.Source{Config: config}, nil, Options{})
		require.NoError(t, err)
		assert.Empty(t, v.Reports)
		assert.Empty(t, v.Findings)
		assert.Equal(t, provider.InMemory, v.Source.Config)
	}

	// its session is asked
	manager := provider.New(provider.Options{})
	t.Cleanup(func() { _ = manager.Close() })
	plan, err := manager.Inspect(ctx, provider.Source{})
	require.NoError(t, err)
	session, err := manager.Open(ctx, plan, plan.Confirm())
	require.NoError(t, err)
	v, err = Validate(ctx, provider.Source{}, session, Options{})
	require.NoError(t, err)
	require.NotNil(t, v.Live)
	assert.Len(t, v.Live.Providers, 1)

	// a context that ended before the providers are asked
	ended, cancel := context.WithCancel(ctx)
	cancel()
	_, err = Validate(ended, provider.Source{}, session, Options{})
	require.ErrorIs(t, err, context.Canceled)
}

// TestPlanWithAPIN checks the PIN that is written into a configuration:
// it is in the file, behind a mask in what is shown, and in no finding.
func TestPlanWithAPIN(t *testing.T) {
	t.Parallel()
	const secret = "Zq7-literal-pin"
	dir := t.TempDir()
	spec := pkcs11Spec(module(t, dir))
	spec.PIN = secret

	for _, format := range []Format{YAML, JSON} {
		var redacted []string
		plan, err := PlanConfig(&NewConfigRequest{
			Token:  spec,
			Format: format,
			Folder: dir,
			Name:   "with-pin",
		}, Options{Redact: func(s string) { redacted = append(redacted, s) }})
		require.NoError(t, err)
		assert.Contains(t, redacted, secret)
		file := plan.Files[0]
		assert.True(t, file.Secret)
		assert.Contains(t, string(file.Content), secret)
		assert.NotContains(t, string(file.Shown), secret)
		assert.Contains(t, string(file.Shown), PINMask)
		only(t, plan.Report.Findings, RulePINLiteral)
		assert.NotContains(t, text(plan.Report.Findings), secret)

		written, err := plan.Save()
		require.NoError(t, err)
		cfg, err := cryptoprov.LoadTokenConfig(written[0])
		require.NoError(t, err)
		assert.Equal(t, secret, cfg.Pin())
	}

	// without a PIN what is shown is what is written
	spec.PIN = ""
	shown, err := spec.RenderShown(YAML)
	require.NoError(t, err)
	content, err := spec.Render(YAML)
	require.NoError(t, err)
	assert.Equal(t, string(content), string(shown))

	// a PIN and the file of one, a PIN that reads as a file, a PIN of
	// two lines: no reason has the PIN
	for name, change := range map[string]func(*TokenSpec){
		"both":      func(s *TokenSpec) { s.PIN, s.PINFile = secret, "/secure/pin" },
		"a file":    func(s *TokenSpec) { s.PIN = "file:" + secret },
		"two lines": func(s *TokenSpec) { s.PIN = secret + "\nmodel: x" },
	} {
		s := spec
		change(&s)
		err := s.Validate()
		require.Error(t, err, name)
		assert.NotContains(t, err.Error(), secret, name)
		_, err = s.RenderShown(YAML)
		require.Error(t, err, name)
	}
}
