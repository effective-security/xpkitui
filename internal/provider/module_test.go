package provider_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/provider"
	"github.com/effective-security/xpkitui/internal/provider/providertest"
)

// TestModuleTokens lists the tokens of a module the operator confirmed:
// the file that is loaded is the one that was shown.
func TestModuleTokens(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	path, err := providertest.WriteModule(dir)
	require.NoError(t, err)

	_, err = provider.DescribeModule(providertest.ModuleName)
	require.ErrorIs(t, err, provider.ErrModulePath)
	_, err = provider.DescribeModule(filepath.Join(dir, "none.so"))
	require.ErrorIs(t, err, os.ErrNotExist)
	module, err := provider.DescribeModule(path)
	require.NoError(t, err)
	assert.Equal(t, path, module.Path)
	assert.Len(t, module.SHA256, 64)

	hsm := &providertest.HSM{}
	m := provider.New(provider.Options{ListTokens: hsm.ModuleTokens})
	tokens, err := m.ModuleTokens(ctx, *module)
	require.NoError(t, err)
	require.Len(t, tokens, 1)
	assert.Equal(t, providertest.Label, tokens[0].Label)
	assert.Equal(t, providertest.Serial, tokens[0].Serial)
	assert.False(t, tokens[0].Current, "no token is logged in to")
	assert.Equal(t, 1, hsm.Listed())
	assert.Zero(t, hsm.Logins())
	assert.Nil(t, m.Session(), "no session is opened")

	// the tokens the module has, none of them the current one
	hsm.Tokens = []cryptoprov.TokenInfo{
		{SlotID: 1, Label: "a", Serial: "01", Current: true},
		{SlotID: 2, Label: "b", Serial: "02"},
	}
	tokens, err = m.ModuleTokens(ctx, *module)
	require.NoError(t, err)
	require.Len(t, tokens, 2)
	assert.False(t, tokens[0].Current)
	assert.True(t, hsm.Tokens[0].Current, "the list of the test is not changed")

	// what the module answers
	hsm.TokensErr = errors.New("CKR_DEVICE_ERROR")
	_, err = m.ModuleTokens(ctx, *module)
	require.ErrorIs(t, err, hsm.TokensErr)
	assert.ErrorContains(t, err, "list the tokens of PKCS#11 module "+path)
	hsm.TokensErr = nil

	// a context that is done loads nothing
	done, cancel := context.WithCancel(ctx)
	cancel()
	listed := hsm.Listed()
	_, err = m.ModuleTokens(done, *module)
	require.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, listed, hsm.Listed())

	// the file was replaced after it was shown, or is gone: it is not
	// loaded
	require.NoError(t, os.WriteFile(path, []byte("another module"), 0o600))
	_, err = m.ModuleTokens(ctx, *module)
	require.ErrorIs(t, err, provider.ErrModuleChanged)
	assert.ErrorContains(t, err, path)
	require.NoError(t, os.Remove(path))
	_, err = m.ModuleTokens(ctx, *module)
	require.ErrorIs(t, err, os.ErrNotExist)
	assert.Equal(t, listed, hsm.Listed())
}

// TestModuleTokensOfTheLibrary asks the library for the tokens of a file
// that is no module: the build with PKCS#11 fails to load it, the build
// without says that it has no such provider.
func TestModuleTokensOfTheLibrary(t *testing.T) {
	t.Parallel()
	path, err := providertest.WriteModule(t.TempDir())
	require.NoError(t, err)
	path, err = filepath.EvalSymlinks(path)
	require.NoError(t, err)
	module, err := provider.DescribeModule(path)
	require.NoError(t, err)

	_, err = provider.New(provider.Options{}).ModuleTokens(context.Background(), *module)
	require.Error(t, err)
	excluded := provider.Built()[0].Excluded != ""
	assert.Equal(t, excluded, errors.Is(err, cryptoprov.ErrProviderExcluded), err.Error())
}

// TestModuleIsLoadedAsItWasChecked changes what the path of a module leads
// to after its digest was checked and before it is loaded, as somebody who
// can write its folder would: what is loaded is the file that was checked.
func TestModuleIsLoadedAsItWasChecked(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	const confirmed, hostile = "the module the operator saw", "another module"
	found := []cryptoprov.TokenInfo{
		{SlotID: 1, Label: "a", Serial: "01"},
	}

	// swapping returns a manager whose loader first lets swap change the
	// path of the module, and then reads the file it was told to load
	swapping := func(swap func()) (*provider.Manager, *string) {
		var loaded string
		return provider.New(provider.Options{
			ListTokens: func(_ context.Context, path string) ([]cryptoprov.TokenInfo, error) {
				swap()
				data, err := os.ReadFile(path)
				loaded = string(data)
				return found, err
			},
		}), &loaded
	}
	write := func(path, content string) {
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	}

	t.Run("another file is renamed over it", func(t *testing.T) {
		t.Parallel()
		dir, err := filepath.EvalSymlinks(t.TempDir())
		require.NoError(t, err)
		path := filepath.Join(dir, "module.so")
		write(path, confirmed)
		other := filepath.Join(dir, "other.so")
		write(other, hostile)
		module, err := provider.DescribeModule(path)
		require.NoError(t, err)

		m, loaded := swapping(func() {
			require.NoError(t, os.Rename(other, path))
		})
		tokens, err := m.ModuleTokens(ctx, *module)
		require.NoError(t, err)
		assert.Len(t, tokens, 1)
		assert.Equal(t, confirmed, *loaded, "the file that was checked is the file that is loaded")
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		assert.Equal(t, hostile, string(data), "the path leads to the other file by then")

		// and the other file is not loaded the next time
		m, loaded = swapping(func() {})
		_, err = m.ModuleTokens(ctx, *module)
		require.ErrorIs(t, err, provider.ErrModuleChanged)
		assert.Empty(t, *loaded)
	})

	t.Run("a link is changed", func(t *testing.T) {
		t.Parallel()
		dir, err := filepath.EvalSymlinks(t.TempDir())
		require.NoError(t, err)
		real := filepath.Join(dir, "real.so")
		write(real, confirmed)
		other := filepath.Join(dir, "other.so")
		write(other, hostile)
		path := filepath.Join(dir, "module.so")
		require.NoError(t, os.Symlink(real, path))
		module, err := provider.DescribeModule(path)
		require.NoError(t, err)
		assert.Equal(t, real, module.Resolved)

		m, loaded := swapping(func() {
			require.NoError(t, os.Remove(path))
			require.NoError(t, os.Symlink(other, path))
		})
		tokens, err := m.ModuleTokens(ctx, *module)
		require.NoError(t, err)
		assert.Len(t, tokens, 1)
		assert.Equal(t, confirmed, *loaded)
	})

	t.Run("the file is removed", func(t *testing.T) {
		t.Parallel()
		dir, err := filepath.EvalSymlinks(t.TempDir())
		require.NoError(t, err)
		path := filepath.Join(dir, "module.so")
		write(path, confirmed)
		module, err := provider.DescribeModule(path)
		require.NoError(t, err)

		m, loaded := swapping(func() {
			require.NoError(t, os.Remove(path))
		})
		_, err = m.ModuleTokens(ctx, *module)
		require.NoError(t, err)
		assert.Equal(t, confirmed, *loaded)
	})

	t.Run("the file is written into", func(t *testing.T) {
		t.Parallel()
		dir, err := filepath.EvalSymlinks(t.TempDir())
		require.NoError(t, err)
		path := filepath.Join(dir, "module.so")
		write(path, confirmed)
		module, err := provider.DescribeModule(path)
		require.NoError(t, err)

		// the same file with another content: nothing holds it as it was,
		// so what it answered is not taken
		m, _ := swapping(func() {
			write(path, hostile)
		})
		tokens, err := m.ModuleTokens(ctx, *module)
		require.ErrorIs(t, err, provider.ErrModuleChanged)
		assert.ErrorContains(t, err, "was written while it was loaded")
		assert.Empty(t, tokens)

		// also when the content is put back: the time of the change tells
		write(path, confirmed)
		module, err = provider.DescribeModule(path)
		require.NoError(t, err)
		m, _ = swapping(func() {
			write(path, hostile)
			write(path, confirmed)
			later := time.Now().Add(time.Hour)
			require.NoError(t, os.Chtimes(path, later, later))
		})
		tokens, err = m.ModuleTokens(ctx, *module)
		require.ErrorIs(t, err, provider.ErrModuleChanged)
		assert.Empty(t, tokens)
	})
}
