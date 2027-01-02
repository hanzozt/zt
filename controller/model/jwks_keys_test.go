package model

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/hanzozt/jwks"
	"github.com/hanzozt/storage"
	"github.com/hanzozt/zt/v2/controller/db"
	cmap "github.com/orcaman/concurrent-map/v2"
	"github.com/stretchr/testify/require"
)

func jwksWith(t *testing.T) (jwks.Key, []byte) {
	ca := newRootCa()
	leaf := ca.NewLeafWithAKID()
	key, err := newKey(leaf.cert, []*x509.Certificate{leaf.cert, ca.cert})
	require.NoError(t, err)
	raw, err := json.Marshal(&jwks.Response{Keys: []jwks.Key{*key}})
	require.NoError(t, err)
	return *key, raw
}

func jwksSigner(endpoint string) *db.ExternalJwtSigner {
	issuer := "https://hanzo.id"
	return &db.ExternalJwtSigner{
		BaseExtEntity: storage.BaseExtEntity{Id: "iam"},
		Name:          "iam",
		Issuer:        &issuer,
		JwksEndpoint:  &endpoint,
		Enabled:       true,
	}
}

func shortJwksTimes(t *testing.T, refetch time.Duration) {
	r, c := JwksRefetchAfter, JwksCacheFor
	JwksRefetchAfter, JwksCacheFor = refetch, refetch
	t.Cleanup(func() { JwksRefetchAfter, JwksCacheFor = r, c })
}

// jwksServer is an issuer that answers what is stored, and is down while that is nil.
func jwksServer(t *testing.T) (*atomic.Pointer[[]byte], *httptest.Server) {
	answer := &atomic.Pointer[[]byte]{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		body := answer.Load()
		if body == nil {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(*body)
	}))
	t.Cleanup(srv.Close)
	return answer, srv
}

type jwksFunc func(string) (*jwks.Response, []byte, error)

func (f jwksFunc) Get(url string) (*jwks.Response, []byte, error) { return f(url) }

func TestJwksFetchRefusals(t *testing.T) {
	_, raw := jwksWith(t)
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/keys":
			_, _ = w.Write(raw)
		case "/away":
			http.Redirect(w, r, "/keys", http.StatusFound)
		case "/big":
			_, _ = w.Write([]byte(`{"keys":[],"pad":"` + strings.Repeat("x", jwksMaxBytes) + `"}`))
		case "/other":
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		default:
			http.Error(w, "down", http.StatusBadGateway)
		}
	}))
	defer plain.Close()

	for _, path := range []string{"/keys", "/away"} {
		set, body, err := jwksFetcher{}.Get(plain.URL + path)
		require.NoError(t, err, path)
		require.Len(t, set.Keys, 1)
		require.Equal(t, raw, body)
	}
	for _, path := range []string{"/big", "/other", "/down"} {
		_, _, err := jwksFetcher{}.Get(plain.URL + path)
		require.Error(t, err, path)
	}

	secure := httptest.NewTLSServer(http.RedirectHandler(plain.URL+"/keys", http.StatusFound))
	defer secure.Close()
	_, _, err := jwksFetcher{}.Get(secure.URL)
	require.Error(t, err, "a certificate nobody trusts")

	old := http.DefaultTransport
	http.DefaultTransport = secure.Client().Transport
	defer func() { http.DefaultTransport = old }()
	_, _, err = jwksFetcher{}.Get(secure.URL)
	require.ErrorContains(t, err, "refused a redirect")
}

// A fetch that hangs must hold up only those who need what it brings.
func TestJwksSlowFetchHoldsUpNobodyWithTheKey(t *testing.T) {
	shortJwksTimes(t, time.Millisecond)
	key, raw := jwksWith(t)
	set := &jwks.Response{}
	require.NoError(t, json.Unmarshal(raw, set))

	var calls atomic.Int32
	entered, release := make(chan struct{}, 8), make(chan struct{})
	issuer := &TokenIssuerExtJwt{
		externalJwtSigner: jwksSigner("https://hanzo.id/keys"),
		kidToPubKey:       map[string]IssuerPublicKey{},
		jwksResolver: jwksFunc(func(string) (*jwks.Response, []byte, error) {
			if calls.Add(1) == 1 {
				return set, raw, nil
			}
			entered <- struct{}{}
			<-release
			return nil, nil, errors.New("down")
		}),
	}
	require.NoError(t, issuer.Resolve(false))
	time.Sleep(5 * time.Millisecond)

	first := make(chan error, 1)
	go func() { first <- issuer.Resolve(false) }()
	<-entered

	quick := make(chan bool, 1)
	go func() {
		_ = issuer.Resolve(false)
		_, ok := issuer.PubKeyByKid(key.KeyId)
		quick <- ok
	}()
	select {
	case ok := <-quick:
		require.True(t, ok)
	case <-time.After(2 * time.Second):
		t.Fatal("a caller that has the key waited for a fetch in progress")
	}

	forced := make(chan error, 1)
	go func() { forced <- issuer.Resolve(true) }()
	select {
	case <-forced:
		t.Fatal("a caller that needs a new key did not wait for the fetch in progress")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	require.Error(t, <-first)
	require.Error(t, <-forced)
	require.Equal(t, int32(2), calls.Load(), "callers share one fetch")

	_, ok := issuer.PubKeyByKid(key.KeyId)
	require.True(t, ok, "a failed fetch keeps the last good set")
}

// A panic in the fetch must not leave later sign-ins waiting for it.
func TestJwksFetchPanicReleasesWaiters(t *testing.T) {
	shortJwksTimes(t, time.Millisecond)
	issuer := &TokenIssuerExtJwt{
		externalJwtSigner: jwksSigner("https://hanzo.id/keys"),
		kidToPubKey:       map[string]IssuerPublicKey{},
		jwksResolver:      jwksFunc(func(string) (*jwks.Response, []byte, error) { panic("boom") }),
	}
	require.Panics(t, func() { _ = issuer.Resolve(false) })
	require.Nil(t, issuer.fetch)
}

func TestJwksSavedKeysOutliveARestart(t *testing.T) {
	ctx := NewTestContext(t)
	defer ctx.Cleanup()
	shortJwksTimes(t, time.Millisecond)

	key, raw := jwksWith(t)
	answer, srv := jwksServer(t)

	// boot is a controller starting on this database.
	boot := func(signer *db.ExternalJwtSigner) *TokenIssuerExtJwt {
		cache := &TokenIssuerCache{env: ctx, issuers: cmap.New[TokenIssuer](), saved: &savedJwks{db: ctx.GetDb()}}
		cache.onExtJwtCreate(signer)
		return cache.GetByIssuerString(*signer.Issuer).(*TokenIssuerExtJwt)
	}
	has := func(issuer *TokenIssuerExtJwt) bool {
		_ = issuer.Resolve(false)
		_, ok := issuer.PubKeyByKid(key.KeyId)
		return ok
	}
	saved := func() bool {
		set, _, err := (&savedJwks{db: ctx.GetDb()}).load(jwksSigner(srv.URL))
		require.NoError(t, err)
		return set != nil
	}

	require.False(t, has(boot(jwksSigner(srv.URL))), "nothing was ever fetched")

	answer.Store(&raw)
	require.True(t, has(boot(jwksSigner(srv.URL))))
	require.Eventually(t, saved, 5*time.Second, 10*time.Millisecond)

	answer.Store(nil)
	require.True(t, has(boot(jwksSigner(srv.URL))), "the saved keys serve while the issuer is down")

	t.Run("not for another address or issuer", func(t *testing.T) {
		require.False(t, has(boot(jwksSigner(srv.URL+"/moved"))))
		other := jwksSigner(srv.URL)
		name := "https://other.example"
		other.Issuer = &name
		require.False(t, has(boot(other)))
	})

	t.Run("not a key the issuer has withdrawn since", func(t *testing.T) {
		_, newer := jwksWith(t)
		answer.Store(&newer)
		require.False(t, has(boot(jwksSigner(srv.URL))), "a fresh set replaces the saved one before the first token")
		require.Eventually(t, func() bool {
			set, _, err := (&savedJwks{db: ctx.GetDb()}).load(jwksSigner(srv.URL))
			return err == nil && set != nil && set.Keys[0].KeyId != key.KeyId
		}, 5*time.Second, 10*time.Millisecond)
		answer.Store(nil)
		require.False(t, has(boot(jwksSigner(srv.URL))))
		(&savedJwks{db: ctx.GetDb()}).save(jwksSigner(srv.URL), raw)
		require.True(t, has(boot(jwksSigner(srv.URL))))
	})

	age := func(at time.Time) {
		require.NoError(t, ctx.GetDb().Update(nil, func(mctx storage.MutateContext) error {
			b := storage.Path(mctx.Tx(), db.RootBucket, jwksSavedBucket, "iam")
			b.SetTime(jwksSavedAt, at, nil)
			return b.GetError()
		}))
	}
	t.Run("not when it is too old or from the future", func(t *testing.T) {
		age(time.Now().Add(-JwksSavedFor - time.Minute))
		require.False(t, has(boot(jwksSigner(srv.URL))))
		age(time.Now().Add(time.Hour))
		require.False(t, has(boot(jwksSigner(srv.URL))))
		age(time.Now())
		require.True(t, has(boot(jwksSigner(srv.URL))))
	})

	t.Run("not after the signer is deleted", func(t *testing.T) {
		cache := &TokenIssuerCache{env: ctx, issuers: cmap.New[TokenIssuer](), saved: &savedJwks{db: ctx.GetDb()}}
		cache.onExtJwtDelete(jwksSigner(srv.URL))
		cache.onExtJwtDelete(jwksSigner(srv.URL))
		require.False(t, saved())
	})
}

// An unchanged set is not written again on every fetch: each write is a
// snapshot the controller then replicates.
func TestJwksSavedKeysAreNotRewritten(t *testing.T) {
	ctx := NewTestContext(t)
	defer ctx.Cleanup()
	_, raw := jwksWith(t)
	saved, signer := &savedJwks{db: ctx.GetDb()}, jwksSigner("https://hanzo.id/keys")

	at := func() (at time.Time) {
		require.NoError(t, ctx.GetDb().View(func(tx storage.Tx) error {
			at = *storage.Path(tx, db.RootBucket, jwksSavedBucket, "iam").GetTime(jwksSavedAt)
			return nil
		}))
		return at
	}
	saved.save(signer, raw)
	first := at()
	saved.save(signer, raw)
	require.Equal(t, first, at())
	saved.save(signer, append([]byte(" "), raw...))
	require.NotEqual(t, first, at())
}

// gatedResolver holds each fetch until the test answers it.
type gatedResolver struct {
	entered chan struct{}
	answer  chan []byte // nil fails the fetch
}

func newGatedResolver() *gatedResolver {
	return &gatedResolver{entered: make(chan struct{}, 8), answer: make(chan []byte)}
}

func (g *gatedResolver) Get(string) (*jwks.Response, []byte, error) {
	g.entered <- struct{}{}
	raw := <-g.answer
	if raw == nil {
		return nil, nil, errors.New("down")
	}
	set := &jwks.Response{}
	if err := json.Unmarshal(raw, set); err != nil {
		return nil, nil, err
	}
	return set, raw, nil
}

// onSavedKeys is a signer just restarted on a saved set.
func onSavedKeys(t *testing.T, ctx *TestContext, raw []byte, resolver jwks.Resolver) *TokenIssuerExtJwt {
	issuer := &TokenIssuerExtJwt{
		externalJwtSigner: jwksSigner("https://hanzo.id/keys"),
		kidToPubKey:       map[string]IssuerPublicKey{},
		jwksResolver:      resolver,
		saved:             &savedJwks{db: ctx.GetDb()},
	}
	issuer.saved.save(issuer.externalJwtSigner, raw)
	require.True(t, issuer.useSaved())
	return issuer
}

// waits starts a routine resolve and requires that it does not return yet.
func waits(t *testing.T, issuer *TokenIssuerExtJwt) chan error {
	done := make(chan error, 1)
	go func() { done <- issuer.Resolve(false) }()
	select {
	case <-done:
		t.Fatal("the caller did not wait for the fetch in progress")
	case <-time.After(50 * time.Millisecond):
	}
	return done
}

// While the first fetch runs, no caller goes on with the saved keys: the fetch
// may be about to withdraw them.
func TestJwksFirstFetchIsWaitedFor(t *testing.T) {
	ctx := NewTestContext(t)
	defer ctx.Cleanup()
	key, raw := jwksWith(t)
	_, replaced := jwksWith(t)
	resolver := newGatedResolver()
	issuer := onSavedKeys(t, ctx, raw, resolver)

	first := make(chan error, 1)
	go func() { first <- issuer.Resolve(false) }()
	<-resolver.entered
	second := waits(t, issuer)

	resolver.answer <- replaced
	require.NoError(t, <-first)
	require.NoError(t, <-second)
	_, ok := issuer.PubKeyByKid(key.KeyId)
	require.False(t, ok)
	require.Eventually(t, func() bool {
		set, _, err := issuer.saved.load(issuer.externalJwtSigner)
		return err == nil && set != nil && set.Keys[0].KeyId != key.KeyId
	}, 5*time.Second, 10*time.Millisecond)
}

// Saved keys end JwksSavedFor after they were saved, also in a controller that
// loaded them in time. A fetch that succeeds ends that.
func TestJwksSavedKeysEndAfterLoad(t *testing.T) {
	ctx := NewTestContext(t)
	defer ctx.Cleanup()
	shortJwksTimes(t, time.Millisecond)
	savedFor := JwksSavedFor
	// Wide enough that saving, loading and one failed fetch fit well inside it.
	JwksSavedFor = 5 * time.Second
	t.Cleanup(func() { JwksSavedFor = savedFor })

	key, raw := jwksWith(t)
	resolver := newGatedResolver()
	issuer := onSavedKeys(t, ctx, raw, resolver)
	has := func() bool {
		_, ok := issuer.PubKeyByKid(key.KeyId)
		return ok
	}

	first := make(chan error, 1)
	go func() { first <- issuer.Resolve(false) }()
	<-resolver.entered
	resolver.answer <- nil
	require.Error(t, <-first)
	require.True(t, has(), "the saved keys serve until their end")

	time.Sleep(JwksSavedFor)
	require.False(t, has(), "no key from a saved set past its end")

	next := make(chan error, 1)
	go func() { next <- issuer.Resolve(false) }()
	<-resolver.entered
	other := waits(t, issuer)

	resolver.answer <- raw
	require.NoError(t, <-next)
	require.NoError(t, <-other)
	require.True(t, has(), "a fetched set has no end")
}

// failOnce is a database whose first write fails.
type failOnce struct {
	storage.Db
	failed atomic.Bool
}

func (d *failOnce) Update(ctx storage.MutateContext, fn func(storage.MutateContext) error) error {
	if d.failed.CompareAndSwap(false, true) {
		return errors.New("the write failed")
	}
	return d.Db.Update(ctx, fn)
}

func TestJwksFailedSaveIsMadeByTheNextFetch(t *testing.T) {
	ctx := NewTestContext(t)
	defer ctx.Cleanup()
	shortJwksTimes(t, time.Millisecond)
	key, raw := jwksWith(t)
	newer, replaced := jwksWith(t)
	signer := jwksSigner("https://hanzo.id/keys")
	(&savedJwks{db: ctx.GetDb()}).save(signer, raw)

	database := &failOnce{Db: ctx.GetDb()}
	issuer := &TokenIssuerExtJwt{
		externalJwtSigner: signer,
		kidToPubKey:       map[string]IssuerPublicKey{},
		saved:             &savedJwks{db: database},
		jwksResolver: jwksFunc(func(string) (*jwks.Response, []byte, error) {
			set := &jwks.Response{}
			err := json.Unmarshal(replaced, set)
			return set, replaced, err
		}),
	}
	savedKid := func() string {
		set, _, err := (&savedJwks{db: ctx.GetDb()}).load(signer)
		if err != nil || set == nil || len(set.Keys) == 0 {
			return ""
		}
		return set.Keys[0].KeyId
	}

	require.NoError(t, issuer.Resolve(false))
	require.Eventually(t, database.failed.Load, 5*time.Second, 10*time.Millisecond)
	require.Equal(t, key.KeyId, savedKid())

	time.Sleep(2 * JwksRefetchAfter)
	require.NoError(t, issuer.Resolve(true))
	require.Eventually(t, func() bool { return savedKid() == newer.KeyId }, 5*time.Second, 10*time.Millisecond)
}

// An issuer that answers an empty set has withdrawn every key, here and after a
// restart with the issuer down.
func TestJwksEmptySetWithdrawsEveryKey(t *testing.T) {
	ctx := NewTestContext(t)
	defer ctx.Cleanup()
	shortJwksTimes(t, time.Millisecond)
	key, raw := jwksWith(t)
	empty := []byte(`{"keys":[]}`)
	answer, srv := jwksServer(t)
	signer := jwksSigner(srv.URL)
	(&savedJwks{db: ctx.GetDb()}).save(signer, raw)

	boot := func() *TokenIssuerExtJwt {
		cache := &TokenIssuerCache{env: ctx, issuers: cmap.New[TokenIssuer](), saved: &savedJwks{db: ctx.GetDb()}}
		cache.onExtJwtCreate(signer)
		return cache.GetByIssuerString(*signer.Issuer).(*TokenIssuerExtJwt)
	}
	has := func(issuer *TokenIssuerExtJwt) bool {
		_ = issuer.Resolve(false)
		_, ok := issuer.PubKeyByKid(key.KeyId)
		return ok
	}

	running := boot()
	_, ok := running.PubKeyByKid(key.KeyId)
	require.True(t, ok)

	answer.Store(&empty)
	require.False(t, has(running))
	require.Eventually(t, func() bool {
		set, _, err := running.saved.load(signer)
		return err == nil && set != nil && len(set.Keys) == 0
	}, 5*time.Second, 10*time.Millisecond)

	answer.Store(nil)
	require.False(t, has(boot()))
}

// The whole path of a sign-in: a real token against a controller that has just
// restarted, with the issuer down, back up, and after it withdrew the key.
func TestJwksSignInAcrossARestart(t *testing.T) {
	ctx := NewTestContext(t)
	defer ctx.Cleanup()
	shortJwksTimes(t, time.Millisecond)

	ca := newRootCa()
	leaf := ca.NewLeafWithAKID()
	key, err := newKey(leaf.cert, []*x509.Certificate{leaf.cert, ca.cert})
	require.NoError(t, err)
	published, err := json.Marshal(&jwks.Response{Keys: []jwks.Key{*key}})
	require.NoError(t, err)
	_, replaced := jwksWith(t)

	answer, srv := jwksServer(t)

	claim := "sub"
	signer := jwksSigner(srv.URL)
	signer.IdentityIdClaimsSelector = &claim
	require.NoError(t, ctx.GetDb().Update(nil, func(mctx storage.MutateContext) error {
		return ctx.GetStores().ExternalJwtSigner.Create(mctx, signer)
	}))

	token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.RegisteredClaims{
		Issuer: *signer.Issuer, Subject: "admin/service", ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
	})
	token.Header["kid"] = key.KeyId
	signed, err := token.SignedString(leaf.key)
	require.NoError(t, err)
	signIn := func(controller *TokenIssuerCache) error {
		time.Sleep(2 * JwksRefetchAfter)
		result, err := controller.VerifyTokenByInspection(signed)
		if err == nil {
			require.Equal(t, "admin/service", result.IdClaimValue)
		}
		return err
	}
	savedKid := func() string {
		set, _, err := (&savedJwks{db: ctx.GetDb()}).load(signer)
		require.NoError(t, err)
		if set == nil || len(set.Keys) == 0 {
			return ""
		}
		return set.Keys[0].KeyId
	}

	require.Error(t, signIn(NewTokenIssuerCache(ctx)), "no keys were ever fetched")

	answer.Store(&published)
	require.NoError(t, signIn(NewTokenIssuerCache(ctx)))
	require.Eventually(t, func() bool { return savedKid() == key.KeyId }, 5*time.Second, 10*time.Millisecond)

	answer.Store(nil)
	restarted := NewTokenIssuerCache(ctx)
	require.NoError(t, signIn(restarted), "a restart while the issuer is down")

	answer.Store(&replaced)
	require.Error(t, signIn(restarted), "the key was withdrawn and a fetch has succeeded since")
	require.Eventually(t, func() bool { return savedKid() != key.KeyId }, 5*time.Second, 10*time.Millisecond)

	answer.Store(nil)
	require.Error(t, signIn(restarted), "still withdrawn when the issuer goes down again")
	require.Error(t, signIn(NewTokenIssuerCache(ctx)), "and after another restart")
}
