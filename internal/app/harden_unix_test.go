//go:build linux || darwin

package app

import (
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDisableCoreDumps(t *testing.T) {
	// not parallel: the limit belongs to the process
	require.NoError(t, disableCoreDumps())
	var limit syscall.Rlimit
	require.NoError(t, syscall.Getrlimit(syscall.RLIMIT_CORE, &limit))
	assert.Zero(t, limit.Cur)
	assert.Zero(t, limit.Max)
	require.NoError(t, disableCoreDumps(), "a second call changes nothing")
}
