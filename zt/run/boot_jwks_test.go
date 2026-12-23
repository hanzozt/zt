package run

import (
	"testing"

	"github.com/hanzozt/zt/v2/controller/change"
	"github.com/hanzozt/zt/v2/controller/model"
	"github.com/hanzozt/zt/v2/controller/models"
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
}
