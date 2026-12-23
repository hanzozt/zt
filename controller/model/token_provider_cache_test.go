package model

import (
	"crypto/rand"
	"encoding/base64"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/hanzozt/jwks"

	"github.com/golang-jwt/jwt/v5"
	"github.com/hanzozt/zt/v2/controller/db"
	cmap "github.com/orcaman/concurrent-map/v2"
	"github.com/stretchr/testify/require"
)

func TestVerifyTokenByInspectionAudience(t *testing.T) {
	pk, sk, err := mldsa65.GenerateKey(rand.Reader)
	require.NoError(t, err)
	key := &jwks.Key{
		KeyType:   KeyTypeMLDSA,
		Algorithm: AlgMLDSA65,
		Use:       "sig",
		KeyId:     "cert-hanzo-mldsa65",
		X:         base64.RawURLEncoding.EncodeToString(pk.Bytes()),
	}
	resolver, err := newTestJwksResolver()
	require.NoError(t, err)
	resolver.AddKey(key, sk)

	issuer, endpoint, claim := "https://hanzo.id", "https://hanzo.id/v1/iam/.well-known/jwks", "sub"
	signer := &db.ExternalJwtSigner{Name: "iam", Issuer: &issuer, JwksEndpoint: &endpoint, IdentityIdClaimsSelector: &claim, Enabled: true}
	cache := &TokenIssuerCache{issuers: cmap.New[TokenIssuer]()}
	cache.issuers.Set(issuer, &TokenIssuerExtJwt{externalJwtSigner: signer, jwksResolver: resolver, kidToPubKey: map[string]IssuerPublicKey{}})

	token := jwt.NewWithClaims(SigningMethodMLDSA65, jwt.RegisteredClaims{
		Issuer:    issuer,
		Subject:   "admin/hanzo-cloud",
		Audience:  jwt.ClaimStrings{"hanzo-cloud"},
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute)),
	})
	token.Header["kid"] = key.KeyId
	signed, err := token.SignedString(sk)
	require.NoError(t, err)

	t.Run("a signer without an audience accepts any", func(t *testing.T) {
		result, err := cache.VerifyTokenByInspection(signed)
		require.NoError(t, err)
		require.Equal(t, "admin/hanzo-cloud", result.IdClaimValue)
	})

	t.Run("a signer with an audience requires it", func(t *testing.T) {
		audience := "hanzo-cli"
		signer.Audience = &audience
		_, err := cache.VerifyTokenByInspection(signed)
		require.Error(t, err)
	})
}
