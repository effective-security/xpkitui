//go:build !xpki_without_aws

package provider

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/awskmscrypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/testenv"
)

const (
	awsRegion = "us-west-2"
	// awsEndpoint is never called: the provider makes no request until a
	// key operation.
	awsEndpoint = "http://127.0.0.1:1"
	// localKMS is where the first emulator of docker-compose.yml listens.
	localKMS = "localhost:14555"
)

// The loader of AWS KMS is the one of the provider package. It is not
// parallel: the SDK reads its configuration from the environment, which
// points it at empty files here and not at the folders of the user.
func TestOpenAWS(t *testing.T) {
	dir := t.TempDir()
	for name, file := range map[string]string{
		"AWS_CONFIG_FILE":             "config",
		"AWS_SHARED_CREDENTIALS_FILE": "credentials",
	} {
		path := filepath.Join(dir, file)
		require.NoError(t, os.WriteFile(path, nil, 0o600))
		t.Setenv(name, path)
	}
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")

	config := filepath.Join(dir, "kms.yaml")
	require.NoError(t, os.WriteFile(config, []byte(
		"manufacturer: "+awskmscrypto.ProviderName+"\nmodel: unit\nattributes: Endpoint="+awsEndpoint+",Region="+awsRegion+"\n"), 0o600))

	m := New(Options{})
	ctx := context.Background()
	plan, err := m.Inspect(ctx, Source{Config: config, Additional: []string{InMemory}})
	require.NoError(t, err)
	require.Len(t, plan.Tokens, 2)
	assert.Equal(t, cryptoprov.ProviderTypeAWS, plan.Tokens[0].Type)
	assert.False(t, plan.Tokens[0].AsksPIN)
	assert.Empty(t, plan.Modules())

	session, err := m.Open(ctx, plan, Answers{})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, m.Close()) })

	assert.Equal(t, []Info{
		{
			Ref: Ref{
				Manufacturer: awskmscrypto.ProviderName,
				Model:        "unit",
			},
			Location: config,
			Type:     cryptoprov.ProviderTypeAWS,
			Region:   awsRegion,
			Default:  true,
			HasKeys:  true,
		},
		{
			Ref: Ref{
				Manufacturer: InMemory,
			},
			Location: InMemory,
			Type:     cryptoprov.ProviderTypeInMemory,
			Region:   cryptoprov.RegionLocal,
			HasKeys:  true,
		},
	}, session.Providers())

	p, err := session.Provider(Ref{Manufacturer: InMemory})
	require.NoError(t, err)
	assert.Equal(t, cryptoprov.ProviderTypeInMemory, p.Type())
}

// TestLocalKMS opens the local-kms emulator of the fixture
// (make start-local-kms) and asks it for a page of keys. It is not parallel:
// the SDK takes the credentials, which the emulator does not check, from the
// environment.
func TestLocalKMS(t *testing.T) {
	testenv.RequireTCP(t, "local-kms", localKMS)
	dir := t.TempDir()
	for name, file := range map[string]string{
		"AWS_CONFIG_FILE":             "config",
		"AWS_SHARED_CREDENTIALS_FILE": "credentials",
	} {
		path := filepath.Join(dir, file)
		require.NoError(t, os.WriteFile(path, nil, 0o600))
		t.Setenv(name, path)
	}
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	t.Setenv("AWS_ACCESS_KEY_ID", "notusedbyemulator")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "notusedbyemulator")

	config := filepath.Join(dir, "kms.yaml")
	require.NoError(t, os.WriteFile(config, []byte(
		"manufacturer: "+awskmscrypto.ProviderName+"\nmodel: local\nattributes: Endpoint=http://"+localKMS+",Region="+awsRegion+"\n"), 0o600))

	m := New(Options{})
	ctx := context.Background()
	plan, err := m.Inspect(ctx, Source{Config: config})
	require.NoError(t, err)
	session, err := m.Open(ctx, plan, plan.Confirm())
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, m.Close()) })

	p, err := session.Provider(Ref{})
	require.NoError(t, err)
	assert.Equal(t, awsRegion, p.Region())
	km, ok := p.(cryptoprov.KeyManager)
	require.True(t, ok)
	page, err := km.ListKeys(ctx, &cryptoprov.ListKeysRequest{PageSize: 1})
	require.NoError(t, err, "the emulator answers")
	assert.LessOrEqual(t, len(page.Keys), 1)
}
