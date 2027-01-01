package run

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/hanzozt/storage"
	"github.com/hanzozt/zt/v2/controller/change"
	"github.com/hanzozt/zt/v2/controller/db"
	"github.com/hanzozt/zt/v2/controller/model"
	"github.com/hanzozt/zt/v2/controller/models"
	"github.com/hanzozt/zt/v2/controller/quasarha"
	"github.com/hanzozt/zt/v2/zt/constants"
	"github.com/stretchr/testify/require"
)

// The address is read from the environment on every boot, so moving the keys
// needs no sign-in, which is what may be broken at the time.
func TestFollowJwks(t *testing.T) {
	tc := model.NewTestContext(t)
	defer tc.Cleanup()
	signers := tc.GetManagers().ExternalJwtSigner
	ctx := change.New().SetSourceType("test").SetChangeAuthorType(change.AuthorTypeController)

	issuer, public, inside, claim := "https://hanzo.ai", "https://hanzo.id/v1/iam/.well-known/jwks", "https://iam.svc/v1/iam/.well-known/jwks", "sub"
	require.NoError(t, signers.Create(&model.ExternalJwtSigner{
		BaseEntity: models.BaseEntity{Id: iam}, Name: iam, Issuer: &issuer, JwksEndpoint: &public,
		ClaimsProperty: &claim, UseExternalId: true, Enabled: true,
	}, ctx))

	require.NoError(t, followJwks(signers, public, ctx))
	same, err := signers.Read(iam)
	require.NoError(t, err)
	require.Equal(t, public, *same.JwksEndpoint)

	require.NoError(t, followJwks(signers, inside, ctx))
	moved, err := signers.Read(iam)
	require.NoError(t, err)
	require.Equal(t, inside, *moved.JwksEndpoint)

	// Nothing else about the signer changes.
	require.Equal(t, issuer, *moved.Issuer)
	require.Equal(t, claim, *moved.ClaimsProperty)
	require.True(t, moved.UseExternalId)
	require.True(t, moved.Enabled)
	require.Nil(t, moved.Audience)

	for _, bad := range []string{"", "/v1/iam/.well-known/jwks", "iam.svc/v1/iam/.well-known/jwks", "//iam.svc/jwks",
		"http://iam.svc/jwks", "https://", "https:///jwks", "https://:443/jwks", "https:jwks", "not a url", "://"} {
		require.NoError(t, followJwks(signers, bad, ctx), bad)
		kept, err := signers.Read(iam)
		require.NoError(t, err)
		require.Equal(t, inside, *kept.JwksEndpoint, bad)
	}
}

// Every boot applies ZT_IAM_JWKS to the database the controller already has.
func TestSeedFollowsTheKeyAddress(t *testing.T) {
	firstBoot(t, "zt-api.example.test")
	home := os.Getenv(constants.HomeVarName)
	require.NoError(t, os.MkdirAll(filepath.Join(home, "db"), 0o700))
	cfg := filepath.Join(t.TempDir(), "ctrl.yaml")
	require.NoError(t, writeControllerConfig(cfg, "zt-api.example.test", "443"))

	stored := func() (address string) {
		path, err := quasarha.DBPathFromConfig(cfg)
		require.NoError(t, err)
		database, err := db.Open(path)
		require.NoError(t, err)
		defer func() { require.NoError(t, database.Close()) }()
		require.NoError(t, database.View(func(tx storage.Tx) error {
			signer := storage.Path(tx, db.RootBucket, db.EntityTypeExternalJwtSigners, iam)
			require.NotNil(t, signer)
			address = *signer.GetString(db.FieldExternalJwtSignerJwksEndpoint)
			return nil
		}))
		return address
	}

	// Nothing listens at these, so no key is ever fetched.
	for _, address := range []string{"https://127.0.0.1:1/old", "https://127.0.0.1:1/new"} {
		require.NoError(t, seed(cfg, "https://hanzo.id", address, "", []string{"admin/z"}, "", home))
		require.Equal(t, address, stored())
	}
}
