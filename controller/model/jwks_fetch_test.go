package model

import (
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/hanzozt/zt/v2/controller/db"
	cmap "github.com/orcaman/concurrent-map/v2"
	"github.com/stretchr/testify/require"
)

// An issuer that accepts the connection and never answers must not hold up the
// controller: the issuer is known at once and the fetch ends on its own.
func TestSilentIssuerDoesNotBlockLoading(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	issuer, endpoint := "https://hanzo.id", "http://"+ln.Addr().String()+"/jwks"
	cache := &TokenIssuerCache{issuers: cmap.New[TokenIssuer]()}
	loaded := make(chan struct{})
	go func() {
		cache.onExtJwtCreate(&db.ExternalJwtSigner{Name: "iam", Issuer: &issuer, JwksEndpoint: &endpoint, Enabled: true})
		close(loaded)
	}()
	select {
	case <-loaded:
	case <-time.After(time.Second):
		t.Fatal("loading waited for the issuer")
	}
	require.NotNil(t, cache.GetByIssuerString(issuer))

	start := time.Now()
	_, _, err = jwksFetcher{}.Get(endpoint)
	require.Error(t, err)
	require.Less(t, time.Since(start), jwksTimeout+2*time.Second)
}

func TestJwksFetcherReadsKeys(t *testing.T) {
	kind, code := "application/json; charset=utf-8", http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", kind)
		w.WriteHeader(code)
		_, _ = w.Write([]byte(`{"keys":[{"kid":"a","kty":"RSA"}]}`))
	}))
	defer srv.Close()

	set, _, err := jwksFetcher{}.Get(srv.URL)
	require.NoError(t, err)
	require.Len(t, set.Keys, 1)
	require.Equal(t, "a", set.Keys[0].KeyId)

	kind = "text/html"
	_, _, err = jwksFetcher{}.Get(srv.URL)
	require.Error(t, err)
	kind, code = "application/json", http.StatusBadGateway
	_, _, err = jwksFetcher{}.Get(srv.URL)
	require.Error(t, err)
}
