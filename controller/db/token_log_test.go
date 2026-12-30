package db

import (
	"github.com/hanzozt/storage"
	"testing"

	"github.com/stretchr/testify/require"
)

// these errors are logged by their callers
func TestLoadByTokenErrorOmitsToken(t *testing.T) {
	ctx := NewTestContext(t)
	defer ctx.Cleanup()
	ctx.Init()

	const token = "secret-session-token"
	require.NoError(t, ctx.GetDb().View(func(tx storage.Tx) error {
		_, err := ctx.stores.ApiSession.LoadOneByToken(tx, token)
		require.Error(t, err)
		require.NotContains(t, err.Error(), token)

		_, err = ctx.stores.Session.LoadOneByToken(tx, token)
		require.Error(t, err)
		require.NotContains(t, err.Error(), token)
		return nil
	}))
}
