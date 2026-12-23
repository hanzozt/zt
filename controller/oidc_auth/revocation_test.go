package oidc_auth

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/hanzozt/zt/v2/common"
	"github.com/hanzozt/zt/v2/controller/change"
	"github.com/hanzozt/zt/v2/controller/db"
	"github.com/hanzozt/zt/v2/controller/env"
	"github.com/hanzozt/zt/v2/controller/event"
	"github.com/hanzozt/zt/v2/controller/jwtsigner"
	"github.com/hanzozt/zt/v2/controller/model"
	"github.com/hanzozt/zt/v2/controller/network"
	"github.com/stretchr/testify/require"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

const testIssuer = "https://localhost/oidc"

// signingEnv is a model test context which can sign and verify tokens.
type signingEnv struct {
	*model.TestContext
	signer *jwtsigner.TlsJwtSigner
	peers  []*x509.Certificate
}

func (e *signingEnv) GetRootTlsJwtSigner() *jwtsigner.TlsJwtSigner {
	return e.signer
}

func (e *signingEnv) JwtSignerKeyFunc(*jwt.Token) (interface{}, error) {
	return e.signer.TlsCerts.Leaf.PublicKey, nil
}

func (e *signingEnv) GetPeerSigners() []*x509.Certificate {
	return e.peers
}

func newTestTlsCert(t *testing.T) *tls.Certificate {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	require.NoError(t, err)

	template := &x509.Certificate{SerialNumber: serial, NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)

	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: crypto.PrivateKey(key), Leaf: leaf}
}

type fixture struct {
	t        *testing.T
	s        *HybridStorage
	env      *signingEnv
	provider op.OpenIDProvider
}

func newFixture(t *testing.T) *fixture {
	signer := &jwtsigner.TlsJwtSigner{}
	require.NoError(t, signer.Set(newTestTlsCert(t)))

	ctx := model.NewTestContext(t)
	t.Cleanup(ctx.Cleanup)

	testEnv := &signingEnv{TestContext: ctx, signer: signer}
	config := &Config{
		TokenSecret:          "test",
		AccessTokenDuration:  time.Hour,
		IdTokenDuration:      time.Hour,
		RefreshTokenDuration: 24 * time.Hour,
	}
	storage := NewStorage(signer, config, testEnv)
	storage.AddClient(NativeClient(common.ClaimLegacyNative, nil, nil))
	config.Storage = storage

	provider, err := newOidcProvider(context.Background(), testIssuer, *config)
	require.NoError(t, err)

	return &fixture{t: t, s: storage, env: testEnv, provider: provider}
}

// requestContext carries the values the provider's HTTP wrapper adds to every request.
func requestContext(r *http.Request) context.Context {
	ctx := context.WithValue(r.Context(), contextKeyHttpRequest, r)
	ctx = context.WithValue(ctx, contextKeyTokenState, &TokenState{})
	return op.ContextWithIssuer(ctx, testIssuer)
}

func (f *fixture) newIdentity() string {
	identity := &model.Identity{Name: uuid.NewString(), IdentityTypeId: db.DefaultIdentityType}
	require.NoError(f.t, f.env.GetManagers().Identity.Create(identity, change.New()))
	return identity.Id
}

// login issues the tokens of an authorization code login which happened at authTime.
func (f *fixture) login(identityId string, authTime time.Time) *oidc.AccessTokenResponse {
	ctx := requestContext(httptest.NewRequest(http.MethodPost, "/oauth/token", nil))
	client, err := f.s.GetClientByClientID(ctx, common.ClaimLegacyNative)
	require.NoError(f.t, err)

	request := &AuthRequest{
		AuthRequest: oidc.AuthRequest{
			ClientID:     common.ClaimLegacyNative,
			ResponseType: oidc.ResponseTypeCode,
			Scopes:       oidc.SpaceDelimitedArray{oidc.ScopeOpenID, oidc.ScopeOfflineAccess},
		},
		Id:           uuid.NewString(),
		IdentityId:   identityId,
		ApiSessionId: uuid.NewString(),
		AuthTime:     authTime,
	}

	response, err := op.CreateTokenResponse(ctx, request, client, f.provider, true, "code", "")
	require.NoError(f.t, err)

	return response
}

// exchange posts a token exchange the way the SDK does.
func (f *fixture) exchange(subjectToken string, subjectType, requestedType oidc.TokenType) (int, string, *oidc.TokenExchangeResponse) {
	form := url.Values{
		"grant_type":           {string(oidc.GrantTypeTokenExchange)},
		"subject_token":        {subjectToken},
		"subject_token_type":   {string(subjectType)},
		"requested_token_type": {string(requestedType)},
	}
	r := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetBasicAuth(common.ClaimLegacyNative, "")

	w := httptest.NewRecorder()
	f.provider.ServeHTTP(w, r.WithContext(requestContext(r)))

	response := &oidc.TokenExchangeResponse{}
	if w.Code == http.StatusOK {
		require.NoError(f.t, json.Unmarshal(w.Body.Bytes(), response))
	}

	return w.Code, w.Body.String(), response
}

func (f *fixture) refused(subjectToken string, subjectType, requestedType oidc.TokenType, reason string) {
	code, body, _ := f.exchange(subjectToken, subjectType, requestedType)
	require.NotEqual(f.t, http.StatusOK, code, body)
	require.Contains(f.t, body, reason)
}

func (f *fixture) claim(token string, name string) int64 {
	claims := jwt.MapClaims{}
	_, _, err := jwt.NewParser().ParseUnverified(token, claims)
	require.NoError(f.t, err)

	value, ok := claims[name].(float64)
	require.True(f.t, ok, "token has no %s", name)

	return int64(value)
}

func (f *fixture) newRefreshToken(identityId string, issuedAt, authTime time.Time) (string, *common.RefreshClaims) {
	claims := &common.RefreshClaims{}
	claims.JWTID = uuid.NewString()
	claims.Subject = identityId
	claims.Type = common.TokenTypeRefresh
	claims.IssuedAt = oidc.Time(issuedAt.Unix())
	claims.AuthTime = oidc.Time(authTime.Unix())
	claims.Expiration = oidc.Time(time.Now().Add(time.Hour).Unix())

	token, err := f.env.signer.Generate(claims)
	require.NoError(f.t, err)

	return token, claims
}

func (f *fixture) revoke(id string) {
	require.NoError(f.t, f.s.saveRevocation(NewRevocation(id, time.Now().Add(time.Hour))))
}

func (f *fixture) refresh(token string) error {
	_, err := f.s.TokenRequestByRefreshToken(f.t.Context(), token)
	return err
}

func TestRefreshRefusesRevokedTokenId(t *testing.T) {
	f := newFixture(t)
	token, claims := f.newRefreshToken(uuid.NewString(), time.Now(), time.Now())
	require.NoError(t, f.refresh(token))

	f.revoke(claims.JWTID)

	require.ErrorContains(t, f.refresh(token), "revoked by id")
}

func TestRefreshRefusesTokenIssuedBeforeIdentityRevocation(t *testing.T) {
	f := newFixture(t)
	identityId := uuid.NewString()
	before, _ := f.newRefreshToken(identityId, time.Now().Add(-time.Minute), time.Now())

	f.revoke(identityId)

	require.ErrorContains(t, f.refresh(before), "revoked by identity")

	after, _ := f.newRefreshToken(identityId, time.Now().Add(time.Minute), time.Now())
	require.NoError(t, f.refresh(after))
}

func TestRefreshRefusesRenewedToken(t *testing.T) {
	f := newFixture(t)
	token, _ := f.newRefreshToken(uuid.NewString(), time.Now(), time.Now())

	renewed, _, err := f.s.renewRefreshToken(token)
	require.NoError(t, err)

	require.ErrorContains(t, f.refresh(token), "revoked by id")
	require.NoError(t, f.refresh(renewed))
}

func TestRefreshUnderMaxSessionDuration(t *testing.T) {
	f := newFixture(t)
	recent, _ := f.newRefreshToken(uuid.NewString(), time.Now(), time.Now().Add(-23*time.Hour))
	old, _ := f.newRefreshToken(uuid.NewString(), time.Now(), time.Now().Add(-25*time.Hour))

	// off by default
	require.NoError(t, f.refresh(recent))
	require.NoError(t, f.refresh(old))

	f.s.config.MaxSessionDuration = 24 * time.Hour
	require.NoError(t, f.refresh(recent))
	require.ErrorContains(t, f.refresh(old), "session has expired")
}

func TestTokenExpiryUnderMaxSessionDuration(t *testing.T) {
	f := newFixture(t)
	authTime := time.Now().Add(-23*time.Hour - 30*time.Minute)
	end := authTime.Add(24 * time.Hour).Unix()

	unlimited := f.login(f.newIdentity(), authTime)
	require.Greater(t, f.claim(unlimited.AccessToken, "exp"), end)
	require.Greater(t, f.claim(unlimited.RefreshToken, "exp"), end)

	f.s.config.MaxSessionDuration = 24 * time.Hour
	limited := f.login(f.newIdentity(), authTime)
	require.Equal(t, end, f.claim(limited.AccessToken, "exp"))
	require.Equal(t, end, f.claim(limited.RefreshToken, "exp"))
}

func TestSdkRefreshByTokenExchange(t *testing.T) {
	f := newFixture(t)
	tokens := f.login(f.newIdentity(), time.Now())

	code, body, refreshed := f.exchange(tokens.RefreshToken, oidc.RefreshTokenType, oidc.RefreshTokenType)
	require.Equal(t, http.StatusOK, code, body)
	require.NotEmpty(t, refreshed.AccessToken)
	require.NotEmpty(t, refreshed.RefreshToken)

	code, body, id := f.exchange(tokens.RefreshToken, oidc.RefreshTokenType, oidc.IDTokenType)
	require.Equal(t, http.StatusOK, code, body)
	require.NotEmpty(t, id.AccessToken)

	code, body, _ = f.exchange(refreshed.RefreshToken, oidc.RefreshTokenType, oidc.RefreshTokenType)
	require.Equal(t, http.StatusOK, code, body)
}

func TestTokenExchangeKeepsTheLoginTime(t *testing.T) {
	f := newFixture(t)
	authTime := time.Now().Add(-29 * time.Minute)
	tokens := f.login(f.newIdentity(), authTime)

	code, body, access := f.exchange(tokens.AccessToken, oidc.AccessTokenType, oidc.AccessTokenType)
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, authTime.Unix(), f.claim(access.AccessToken, "auth_time"))

	code, body, refreshed := f.exchange(tokens.RefreshToken, oidc.RefreshTokenType, oidc.RefreshTokenType)
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, authTime.Unix(), f.claim(refreshed.RefreshToken, "auth_time"))

	// the same tokens once the login is older than the limit
	f.s.config.MaxSessionDuration = 20 * time.Minute
	f.refused(access.AccessToken, oidc.AccessTokenType, oidc.AccessTokenType, "session has expired")
	require.ErrorContains(t, f.refresh(refreshed.RefreshToken), "session has expired")
}

func TestTokenExchangeRefusesSubjects(t *testing.T) {
	f := newFixture(t)
	tokens := f.login(f.newIdentity(), time.Now())

	f.refused(tokens.AccessToken, oidc.AccessTokenType, oidc.RefreshTokenType, "is not supported")
	f.refused(tokens.RefreshToken, oidc.AccessTokenType, oidc.AccessTokenType, "subject token is not a")
	f.refused(tokens.IDToken, oidc.AccessTokenType, oidc.AccessTokenType, "subject token is not a")
	f.refused(tokens.IDToken, oidc.IDTokenType, oidc.AccessTokenType, "")
}

func TestTokenExchangeRefusesRevokedSubjectToken(t *testing.T) {
	f := newFixture(t)
	tokens := f.login(f.newIdentity(), time.Now())

	claims := jwt.MapClaims{}
	_, _, err := jwt.NewParser().ParseUnverified(tokens.AccessToken, claims)
	require.NoError(t, err)
	f.revoke(claims["jti"].(string))

	f.refused(tokens.AccessToken, oidc.AccessTokenType, oidc.AccessTokenType, "revoked by id")
}

func TestDisabledIdentityCannotRefresh(t *testing.T) {
	f := newFixture(t)
	identityId := f.newIdentity()
	tokens := f.login(identityId, time.Now())

	require.NoError(t, f.env.GetManagers().Identity.Disable(identityId, 0, change.New()))

	f.refused(tokens.RefreshToken, oidc.RefreshTokenType, oidc.RefreshTokenType, "disabled")
}

// keyStrategy gives the controller's token validation a single signing key.
type keyStrategy struct {
	env.RouterSyncStrategy
	keys map[string]crypto.PublicKey
}

func (s keyStrategy) GetPublicKeys() map[string]crypto.PublicKey { return s.keys }
func (s keyStrategy) SessionDeleted(*db.Session)                 {}
func (s keyStrategy) ApiSessionDeleted(*db.ApiSession)           {}

type brokerHost struct {
	env.HostController
}

func (brokerHost) GetNetwork() *network.Network         { return &network.Network{} }
func (brokerHost) GetEventDispatcher() event.Dispatcher { return event.DispatcherMock{} }

// appEnv is the controller's token validation over the fixture's store.
func (f *fixture) appEnv() *env.AppEnv {
	ae := &env.AppEnv{Stores: f.env.GetStores(), Managers: f.env.GetManagers(), HostController: brokerHost{}}
	ae.Broker = env.NewBroker(ae, keyStrategy{keys: map[string]crypto.PublicKey{
		f.env.signer.KeyId(): f.env.signer.TlsCerts.Leaf.PublicKey,
	}})

	return ae
}

// revokeRequest posts a token revocation.
func (f *fixture) revokeRequest(token, hint string) {
	form := url.Values{"token": {token}}
	if hint != "" {
		form.Set("token_type_hint", hint)
	}
	r := httptest.NewRequest(http.MethodPost, f.provider.RevocationEndpoint().Relative(), strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetBasicAuth(common.ClaimLegacyNative, "")

	w := httptest.NewRecorder()
	f.provider.ServeHTTP(w, r.WithContext(requestContext(r)))

	require.Equal(f.t, http.StatusOK, w.Code, w.Body.String())
}

func TestTokenExchangeRotatesTheRefreshToken(t *testing.T) {
	f := newFixture(t)
	tokens := f.login(f.newIdentity(), time.Now())

	code, body, refreshed := f.exchange(tokens.RefreshToken, oidc.RefreshTokenType, oidc.RefreshTokenType)
	require.Equal(t, http.StatusOK, code, body)

	f.refused(tokens.RefreshToken, oidc.RefreshTokenType, oidc.RefreshTokenType, "")
	f.refused(tokens.RefreshToken, oidc.RefreshTokenType, oidc.AccessTokenType, "")
	require.ErrorContains(t, f.refresh(tokens.RefreshToken), "revoked by id")
	require.NoError(t, f.refresh(refreshed.RefreshToken))
}

func TestReplacedRefreshTokenGivesNoIdTokenAfterTheGrace(t *testing.T) {
	grace := rotationGrace
	t.Cleanup(func() { rotationGrace = grace })
	rotationGrace = 0

	f := newFixture(t)
	tokens := f.login(f.newIdentity(), time.Now())

	code, body, _ := f.exchange(tokens.RefreshToken, oidc.RefreshTokenType, oidc.RefreshTokenType)
	require.Equal(t, http.StatusOK, code, body)

	f.refused(tokens.RefreshToken, oidc.RefreshTokenType, oidc.IDTokenType, "")
}

func TestRevokeRefreshToken(t *testing.T) {
	f := newFixture(t)
	tokens := f.login(f.newIdentity(), time.Now())

	f.revokeRequest(tokens.RefreshToken, "refresh_token")

	require.ErrorContains(t, f.refresh(tokens.RefreshToken), "revoked by id")
	f.refused(tokens.RefreshToken, oidc.RefreshTokenType, oidc.RefreshTokenType, "")
	f.refused(tokens.RefreshToken, oidc.RefreshTokenType, oidc.IDTokenType, "")
}

func TestRevokeAccessToken(t *testing.T) {
	f := newFixture(t)
	ae := f.appEnv()

	for _, hint := range []string{"", "access_token"} {
		tokens := f.login(f.newIdentity(), time.Now())
		_, err := ae.ValidateAccessToken(tokens.AccessToken)
		require.NoError(t, err)

		f.revokeRequest(tokens.AccessToken, hint)
		f.revokeRequest(tokens.AccessToken, hint)

		_, err = ae.ValidateAccessToken(tokens.AccessToken)
		require.ErrorContains(t, err, "revoked by id")
	}
}

func TestRevokeIgnoresBareIds(t *testing.T) {
	f := newFixture(t)
	identityId := f.newIdentity()
	tokens := f.login(identityId, time.Now().Add(-time.Minute))

	f.revokeRequest(identityId, "")
	f.revokeRequest(f.s.signingKey.id, "")

	require.False(t, f.s.IsTokenRevoked(identityId))
	require.False(t, f.s.IsTokenRevoked(f.s.signingKey.id))
	require.NoError(t, f.refresh(tokens.RefreshToken))
}

func TestIsTokenRevokedFailsClosed(t *testing.T) {
	f := newFixture(t)
	id := uuid.NewString()
	require.False(t, f.s.IsTokenRevoked(id))

	require.NoError(t, f.env.GetDb().Close())

	require.True(t, f.s.IsTokenRevoked(id))
}

// logout calls the end session endpoint with the ID token.
func (f *fixture) logout(idToken string) {
	r := httptest.NewRequest(http.MethodGet, "/end_session?"+url.Values{"id_token_hint": {idToken}}.Encode(), nil)

	w := httptest.NewRecorder()
	f.provider.ServeHTTP(w, r.WithContext(requestContext(r)))

	require.Equal(f.t, http.StatusFound, w.Code, w.Body.String())
}

func TestLogoutRevokesTheSessionItEnds(t *testing.T) {
	f := newFixture(t)
	identityId := f.newIdentity()
	ended := f.login(identityId, time.Now())
	kept := f.login(identityId, time.Now())

	ae := f.appEnv()

	// the SDK's refresh: new tokens and then a new ID token, each by exchange
	code, body, refreshed := f.exchange(ended.RefreshToken, oidc.RefreshTokenType, oidc.RefreshTokenType)
	require.Equal(t, http.StatusOK, code, body)

	code, body, id := f.exchange(ended.RefreshToken, oidc.RefreshTokenType, oidc.IDTokenType)
	require.Equal(t, http.StatusOK, code, body)

	f.logout(id.AccessToken)

	require.ErrorContains(t, f.refresh(refreshed.RefreshToken), "logged out")
	_, err := ae.ValidateAccessToken(refreshed.AccessToken)
	require.ErrorContains(t, err, "logged out")

	// the pair replaced by the refresh stays refused
	require.Error(t, f.refresh(ended.RefreshToken))
	_, err = ae.ValidateAccessToken(ended.AccessToken)
	require.Error(t, err)

	require.NoError(t, f.refresh(kept.RefreshToken))
	_, err = ae.ValidateAccessToken(kept.AccessToken)
	require.NoError(t, err)
}

func TestKeySetFollowsPeerCertificates(t *testing.T) {
	f := newFixture(t)
	previous, current := newTestTlsCert(t).Leaf, newTestTlsCert(t).Leaf

	ids := func() []string {
		keys, err := f.s.KeySet(t.Context())
		require.NoError(t, err)

		var result []string
		for _, key := range keys {
			result = append(result, key.ID())
		}
		return result
	}
	kid := func(cert *x509.Certificate) string { return fmt.Sprintf("%x", sha1.Sum(cert.Raw)) }

	f.env.peers = []*x509.Certificate{previous}
	require.Contains(t, ids(), kid(previous))

	f.env.peers = []*x509.Certificate{current}
	require.Contains(t, ids(), kid(current))
	require.NotContains(t, ids(), kid(previous))
}
