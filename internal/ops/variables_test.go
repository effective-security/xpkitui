package ops

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCSRProfileVariables changes the environment: it is not parallel. A
// request is made of the values of the variables of its profile, and not
// with one that is not set.
func TestCSRProfileVariables(t *testing.T) {
	r, _ := memory(t)
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "profile.yaml")
	require.NoError(t, os.WriteFile(path,
		[]byte("common_name: ${XPKITUI_TEST_CN}\nkey:\n  algo: ECDSA\n  size: ${XPKITUI_TEST_SIZE}\n"), 0o600))
	req := &CreateCSRRequest{
		CSRProfile: path,
		KeyLabel:   "leaf",
		Output:     filepath.Join(dir, "leaf"),
	}

	t.Setenv("XPKITUI_TEST_SIZE", "384")
	_, err := r.ReviewCSR(ctx, req)
	require.ErrorContains(t, err, "XPKITUI_TEST_CN")

	t.Setenv("XPKITUI_TEST_CN", "leaf.example.com")
	review, err := r.ReviewCSR(ctx, req)
	require.NoError(t, err)
	assert.Equal(t, "CN=leaf.example.com", review.Subject)
	assert.Equal(t, 384, review.Key.Size)
}
