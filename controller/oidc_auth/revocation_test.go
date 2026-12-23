package oidc_auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/hanzozt/zt/v2/common"
	"github.com/hanzozt/zt/v2/controller/jwtsigner"
	"github.com/hanzozt/zt/v2/controller/model"
	"github.com/stretchr/testify/require"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

// signingEnv is a model test context which can sign and verify tokens.
type signingEnv struct {
	*model.TestContext
	signer *jwtsigner.TlsJwtSigner
}

func (e *signingEnv) GetRootTlsJwtSigner() *jwtsigner.TlsJwtSigner {
	return e.signer
}

func (e *signingEnv) JwtSignerKeyFunc(*jwt.Token) (interface{}, error) {
	return e.signer.TlsCerts.Leaf.PublicKey, nil
}

func newRevocationStorage(t *testing.T) *HybridStorage {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)

	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	signer := &jwtsigner.TlsJwtSigner{}
	require.NoError(t, signer.Set(&tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}))

	ctx := model.NewTestContext(t)
	t.Cleanup(ctx.Cleanup)

	return &HybridStorage{
		env:    &signingEnv{TestContext: ctx, signer: signer},
		config: &Config{AccessTokenDuration: time.Hour, RefreshTokenDuration: time.Hour},
	}
}

func newRefreshToken(t *testing.T, s *HybridStorage, identityId string, issuedAt time.Time) (string, *common.RefreshClaims) {
	claims := &common.RefreshClaims{}
	claims.JWTID = uuid.NewString()
	claims.Subject = identityId
	claims.Type = common.TokenTypeRefresh
	claims.IssuedAt = oidc.Time(issuedAt.Unix())
	claims.NotBefore = oidc.Time(time.Now().Add(-time.Hour).Unix())
	claims.Expiration = oidc.Time(time.Now().Add(time.Hour).Unix())

	token, err := s.env.GetRootTlsJwtSigner().Generate(claims)
	require.NoError(t, err)

	return token, claims
}

func revoke(t *testing.T, s *HybridStorage, id string) {
	require.NoError(t, s.saveRevocation(NewRevocation(id, time.Now().Add(time.Hour))))
}

func TestRefreshRefusesRevokedTokenId(t *testing.T) {
	s := newRevocationStorage(t)
	token, claims := newRefreshToken(t, s, uuid.NewString(), time.Now())

	_, err := s.TokenRequestByRefreshToken(t.Context(), token)
	require.NoError(t, err)

	revoke(t, s, claims.JWTID)

	_, err = s.TokenRequestByRefreshToken(t.Context(), token)
	require.ErrorContains(t, err, "revoked by id")
}

func TestRefreshRefusesTokenIssuedBeforeIdentityRevocation(t *testing.T) {
	s := newRevocationStorage(t)
	identityId := uuid.NewString()
	before, _ := newRefreshToken(t, s, identityId, time.Now().Add(-time.Minute))

	revoke(t, s, identityId)

	_, err := s.TokenRequestByRefreshToken(t.Context(), before)
	require.ErrorContains(t, err, "revoked by identity")

	after, _ := newRefreshToken(t, s, identityId, time.Now().Add(time.Minute))
	_, err = s.TokenRequestByRefreshToken(t.Context(), after)
	require.NoError(t, err)
}

func TestRefreshRefusesRenewedToken(t *testing.T) {
	s := newRevocationStorage(t)
	token, _ := newRefreshToken(t, s, uuid.NewString(), time.Now())

	renewed, _, err := s.renewRefreshToken(token)
	require.NoError(t, err)

	_, err = s.TokenRequestByRefreshToken(t.Context(), token)
	require.ErrorContains(t, err, "revoked by id")

	_, err = s.TokenRequestByRefreshToken(t.Context(), renewed)
	require.NoError(t, err)
}

// exchangeRequest is a token exchange presenting subjectToken as an access token.
type exchangeRequest struct {
	op.TokenExchangeRequest
	subject      string
	subjectToken string
}

func (r exchangeRequest) GetSubject() string                            { return r.subject }
func (r exchangeRequest) GetAudience() []string                         { return nil }
func (r exchangeRequest) GetAMR() []string                              { return nil }
func (r exchangeRequest) GetClientID() string                           { return common.ClaimClientIdHanzoZT }
func (r exchangeRequest) GetScopes() []string                           { return nil }
func (r exchangeRequest) GetExchangeSubjectTokenClaims() map[string]any { return nil }
func (r exchangeRequest) GetExchangeSubjectTokenIDOrToken() string      { return r.subjectToken }

func TestTokenExchangeRefusesRevokedSubjectToken(t *testing.T) {
	s := newRevocationStorage(t)
	identityId := uuid.NewString()
	token, claims := newRefreshToken(t, s, identityId, time.Now())

	revoke(t, s, claims.JWTID)

	_, _, err := s.createAccessToken(t.Context(), exchangeRequest{subject: identityId, subjectToken: token})
	require.ErrorContains(t, err, "revoked by id")
}
