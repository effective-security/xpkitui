//go:build cgo && !xpki_without_pkcs11 && !xpki_without_aws

package ceremony

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"uuid"

	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/awskmscrypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/provider"
	"github.com/effective-security/xpkitui/internal/testenv"
)

// TestDevCeremonyOnSoftHSMAndKMS runs the example plan on the fixtures:
// the root on the SoftHSM token and the issuing CAs in the first local-kms
// emulator, every key ML-DSA, which both have. Each key of the sessions is
// read back from its provider when they are verified. The keys have a
// label of this run and are destroyed at the end.
//
// It is not parallel: the SDK of AWS takes its configuration and the
// credentials, which the emulator does not check, from the environment.
func TestDevCeremonyOnSoftHSMAndKMS(t *testing.T) {
	token, err := os.ReadFile(testenv.RequireSoftHSM(t))
	require.NoError(t, err)
	testenv.RequireTCP(t, testenv.LocalKMSName, testenv.LocalKMS)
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

	prefix := "xpkitui_dev_" + uuid.NewV4().String()[:8] + "_"
	e := newDevCeremony(t, devCeremony{
		prefix: prefix,
		// what make hsmconfig copies into the plan
		files: map[string]string{devToken: string(token)},
	}, provider.New(provider.Options{}))
	t.Cleanup(func() {
		destroyKeys(t, e, prefix, provider.Ref{}, 1, provider.Ref{
			Manufacturer: awskmscrypto.ProviderName,
			Model:        "kms1",
		}, 2)
	})

	list, _ := runDevCeremony(t, e)
	for _, v := range list {
		assert.Empty(t, v.Notes, "%s: every key is read back", v.Dir)
	}
	// each key is in the provider of its step
	for step, manufacturer := range map[string]string{
		"root": "SoftHSM",
		"l1":   awskmscrypto.ProviderName,
		"l2":   awskmscrypto.ProviderName,
	} {
		data, err := os.ReadFile(filepath.Join(list[0].Dir, "out", "dev_"+step+ops.ExtKey))
		require.NoError(t, err, step)
		uri, err := cryptoprov.ParsePrivateKeyURI(string(data))
		require.NoError(t, err, step)
		assert.Equal(t, manufacturer, uri.Manufacturer(), step)
	}
}

// destroyKeys destroys the keys with the prefix of a test on two
// providers, and checks that each had as many as the test made.
func destroyKeys(t *testing.T, e *engine, prefix string, first provider.Ref, inFirst int, second provider.Ref, inSecond int) {
	t.Helper()
	ctx := context.Background()
	r := ops.New(e.manager, ops.Options{})
	for ref, want := range map[provider.Ref]int{
		first:  inFirst,
		second: inSecond,
	} {
		left, err := r.ListKeys(ctx, &ops.ListKeysRequest{Provider: ref, Prefix: prefix})
		if !assert.NoError(t, err, ref.Manufacturer) {
			continue
		}
		assert.Len(t, left.Keys, want, ref.Manufacturer)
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

// TestDevCrypto opens the providers of etc/dev/crypto, as etc/dev/README.md
// tells an operator to: the token of the fixture, with the copy of its
// configuration make hsmconfig writes there, and the two emulators, each of
// which answers a listing.
func TestDevCrypto(t *testing.T) {
	testenv.RequireSoftHSM(t)
	testenv.RequireFile(t, "the token configuration make hsmconfig copies into etc/dev", filepath.Join(devDir, "crypto", devToken))
	testenv.RequireTCP(t, testenv.LocalKMSName, testenv.LocalKMS)
	testenv.RequireTCP(t, testenv.LocalKMSName, testenv.LocalKMS2)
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

	ctx := context.Background()
	m := provider.New(provider.Options{})
	t.Cleanup(func() { assert.NoError(t, m.Close()) })
	plan, err := m.Inspect(ctx, provider.Source{Config: filepath.Join(devDir, "crypto", "crypto.yaml")})
	require.NoError(t, err)
	session, err := m.Open(ctx, plan, plan.Confirm())
	require.NoError(t, err)
	var refs []string
	for _, info := range session.Providers() {
		refs = append(refs, info.Ref.Manufacturer+"/"+info.Ref.Model)
	}
	assert.Equal(t, []string{"SoftHSM/", "AWSKMS/kms1", "AWSKMS/kms2"}, refs)
	r := ops.New(m, ops.Options{})
	for _, info := range session.Providers() {
		_, err := r.ListKeys(ctx, &ops.ListKeysRequest{Provider: info.Ref, PageSize: 1})
		assert.NoError(t, err, "%s answers", info.Ref.Manufacturer+"/"+info.Ref.Model)
	}
}
