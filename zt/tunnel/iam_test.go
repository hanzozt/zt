package tunnel

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fullsailor/pkcs7"
	"github.com/golang-jwt/jwt/v5"
	apis "github.com/hanzozt/sdk-golang/edge-apis"
	"github.com/hanzozt/zt/v2/common/pqtls"
	"github.com/sirupsen/logrus"
	"github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/require"
)

// controller is a fake edge client API: it answers ext-jwt logins, refusing
// the bearers in refuse with a 401, and records every bearer it was shown.
type controller struct {
	*httptest.Server
	refuse map[string]bool

	mu     sync.Mutex
	logins []string
	curves []tls.CurveID
}

func newController(t *testing.T, refuse ...string) *controller {
	return newControllerWithTLS(t, nil, refuse...)
}

func newControllerWithTLS(t *testing.T, tlsCfg *tls.Config, refuse ...string) *controller {
	c := &controller{refuse: map[string]bool{}}
	for _, r := range refuse {
		c.refuse[r] = true
	}
	c.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			c.mu.Lock()
			c.curves = append(c.curves, r.TLS.CurveID)
			c.mu.Unlock()
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/edge/client/v1/version":
			_, _ = fmt.Fprint(w, `{"data":{"version":"v0","capabilities":[]},"meta":{}}`)
		case "/edge/client/v1/authenticate":
			bearer := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			c.mu.Lock()
			c.logins = append(c.logins, r.URL.Query().Get("method")+" "+bearer)
			c.mu.Unlock()
			if c.refuse[bearer] {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = fmt.Fprint(w, `{"error":{"code":"UNAUTHORIZED","message":"refused"},"meta":{}}`)
				return
			}
			_, _ = fmt.Fprint(w, `{"data":{"id":"s1","token":"session","identity":{"id":"i1","name":"sub"}},"meta":{}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	if tlsCfg != nil {
		c.Server.TLS = tlsCfg
	}
	c.Server.StartTLS()
	t.Cleanup(c.Close)
	return c
}

func (c *controller) negotiatedCurves() []tls.CurveID {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]tls.CurveID(nil), c.curves...)
}

func (c *controller) seen() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.logins...)
}

func (c *controller) ca() *x509.CertPool {
	return c.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
}

// login is one ext-jwt login through the SDK client the tunnel's context uses.
func (c *controller) login(creds apis.Credentials) error {
	u, _ := url.Parse(c.URL + "/edge/client/v1")
	client := apis.NewClientApiClient([]*url.URL{u}, creds.GetCaPool(), nil)
	// The client reads the controller version in the background, and a login
	// rewrites the TLS config that read dials with; let the read finish.
	client.API.ControllerSupportsOidc()
	_, err := client.Authenticate(creds, nil)
	return err
}

// tokens writes a command that prints one token per run, in order, and
// fails once they run out; runs reports how many times it ran.
func tokens(t *testing.T, ttl ...time.Duration) (command string, jwts []string, runs func() int) {
	dir := t.TempDir()
	for i, d := range ttl {
		claims := jwt.RegisteredClaims{Subject: "sub", ID: fmt.Sprint(i + 1), ExpiresAt: jwt.NewNumericDate(time.Now().Add(d))}
		s, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte("k"))
		require.NoError(t, err)
		jwts = append(jwts, s)
		require.NoError(t, os.WriteFile(filepath.Join(dir, fmt.Sprint(i+1)), []byte(s+"\n"), 0o600))
	}
	script := filepath.Join(dir, "next")
	body := fmt.Sprintf("n=$(( $(cat %[1]s/n 2>/dev/null || echo 0) + 1 )); echo $n > %[1]s/n; cat %[1]s/$n\n", dir)
	require.NoError(t, os.WriteFile(script, []byte(body), 0o600))
	runs = func() int {
		b, _ := os.ReadFile(filepath.Join(dir, "n"))
		var n int
		_, _ = fmt.Sscan(string(b), &n)
		return n
	}
	return "sh " + script, jwts, runs
}

func TestLoginByExtJwt(t *testing.T) {
	ctrl := newController(t)
	command, jwts, runs := tokens(t, time.Hour)

	creds, err := newIAM(command)
	require.NoError(t, err)
	t.Cleanup(creds.Close)
	creds.CaPool = ctrl.ca()
	require.NoError(t, ctrl.login(creds))

	require.Equal(t, []string{"ext-jwt " + jwts[0]}, ctrl.seen())
	require.Equal(t, 1, runs())
}

func TestRefreshBeforeExpiry(t *testing.T) {
	ctrl := newController(t)
	// Seventy seconds out: due a minute early, so ten seconds from now.
	command, jwts, _ := tokens(t, 70*time.Second, time.Hour)

	creds, err := newIAM(command)
	require.NoError(t, err)
	t.Cleanup(creds.Close)
	creds.CaPool = ctrl.ca()
	require.Eventually(t, func() bool {
		creds.mu.Lock()
		defer creds.mu.Unlock()
		return creds.token == jwts[1]
	}, 15*time.Second, 100*time.Millisecond)
	require.NoError(t, ctrl.login(creds))

	require.Equal(t, []string{"ext-jwt " + jwts[1]}, ctrl.seen())
}

func TestRefreshOn401(t *testing.T) {
	command, jwts, runs := tokens(t, time.Hour, time.Hour)
	ctrl := newController(t, jwts[0])

	creds, err := newIAM(command)
	require.NoError(t, err)
	t.Cleanup(creds.Close)
	creds.CaPool = ctrl.ca()
	require.Error(t, ctrl.login(creds))
	require.NoError(t, ctrl.login(creds))

	require.Equal(t, []string{"ext-jwt " + jwts[0], "ext-jwt " + jwts[1]}, ctrl.seen())
	require.Equal(t, 2, runs())
}

func TestTransientCommandFailureRetriesWithBackoff(t *testing.T) {
	_, err := newIAM("")
	require.EqualError(t, err, "token command is empty")
	_, err = newIAM("   ")
	require.EqualError(t, err, "token command is empty")

	hook := test.NewGlobal()
	exit := logrus.StandardLogger().ExitFunc
	t.Cleanup(func() { logrus.StandardLogger().ExitFunc = exit })
	code := 0
	logrus.StandardLogger().ExitFunc = func(c int) { code = c }

	// 1. Startup transient failure (e.g. non-JWT HTML 502 from IAM during cloud restart)
	// does NOT exit fatally; keep() retries with backoff and recovers.
	dir := t.TempDir()
	claims := jwt.RegisteredClaims{Subject: "sub", ID: "recover-1", ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour))}
	validJWT, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte("k"))
	require.NoError(t, err)

	script := filepath.Join(dir, "flaky")
	body := fmt.Sprintf(`#!/bin/sh
n=$(( $(cat %[1]s/n 2>/dev/null || echo 0) + 1 ))
echo $n > %[1]s/n
if [ "$n" -eq 1 ]; then
  echo "<html>502 Bad Gateway</html>"
  exit 0
fi
if [ "$n" -eq 2 ]; then
  exit 1
fi
echo '%[2]s'
`, dir, validJWT)
	require.NoError(t, os.WriteFile(script, []byte(body), 0o700))

	ctrl := newController(t)
	creds, err := newIAMWithBackoff("sh "+script, 20*time.Millisecond, 60*time.Millisecond)
	require.NoError(t, err)
	t.Cleanup(creds.Close)
	creds.CaPool = ctrl.ca()

	// Before recovery finishes, login fails gracefully without calling Fatal.
	require.Eventually(t, func() bool {
		return ctrl.login(creds) == nil
	}, 30*time.Second, 20*time.Millisecond)
	require.Equal(t, []string{"ext-jwt " + validJWT}, ctrl.seen())

	// 2. Runtime re-login failure after 401 also avoids Fatal and recovers cleanly.
	command, jwts, _ := tokens(t, time.Hour)
	ctrl2 := newController(t, jwts[0])
	creds2, err := newIAMWithBackoff(command, 20*time.Millisecond, 60*time.Millisecond)
	require.NoError(t, err)
	t.Cleanup(creds2.Close)
	creds2.CaPool = ctrl2.ca()

	require.Error(t, ctrl2.login(creds2)) // 401 on jwts[0]
	require.Error(t, ctrl2.login(creds2)) // token #2 fails: returns error instead of Fatal

	// No Fatal calls recorded across both startup and runtime failures.
	require.Equal(t, 0, code)
	for _, e := range hook.AllEntries() {
		require.NotEqual(t, logrus.FatalLevel, e.Level)
	}
}

func TestRetryTrustBackoffAndPurePQMLKEM1024(t *testing.T) {
	// 1. retryTrust backs off through transient controller outages and succeeds.
	var attempts atomic.Int32
	expectedPool := x509.NewCertPool()
	pool, err := retryTrust(context.Background(), func(string) (*x509.CertPool, error) {
		if attempts.Add(1) < 3 {
			return nil, errors.New("connection refused")
		}
		return expectedPool, nil
	}, "https://zt-api.hanzo.ai", 10*time.Millisecond, 30*time.Millisecond)
	require.NoError(t, err)
	require.Same(t, expectedPool, pool)
	require.Equal(t, int32(3), attempts.Load())

	// 2. trust() and sdk-golang login both succeed against a strict MLKEM1024-only server.
	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "zt-ctrl.hanzo.internal"},
		DNSNames:              []string{"localhost", "127.0.0.1"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(cert)

	p7Bytes, err := pkcs7.DegenerateCertificate(der)
	require.NoError(t, err)
	p7B64 := base64.StdEncoding.EncodeToString(p7Bytes)

	strictSrvTLS := pqtls.EnforceStrictPQ(&tls.Config{
		NextProtos:   []string{"h2", "http/1.1"},
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
	})

	var estCurves []tls.CurveID
	var estMu sync.Mutex
	estSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			estMu.Lock()
			estCurves = append(estCurves, r.TLS.CurveID)
			estMu.Unlock()
		}
		if r.URL.Path != "/.well-known/est/cacerts" {
			http.NotFound(w, r)
			return
		}
		_, _ = fmt.Fprint(w, p7B64)
	}))
	estSrv.TLS = strictSrvTLS
	estSrv.StartTLS()
	defer estSrv.Close()

	trustedPool, err := trustWithRoots(estSrv.URL, roots.Clone())
	require.NoError(t, err)
	require.NotNil(t, trustedPool)
	estMu.Lock()
	require.Equal(t, []tls.CurveID{tls.MLKEM1024}, estCurves)
	estMu.Unlock()

	// 3. login against controller/controller.go-compatible xweb TLS config succeeds,
	// and a strict MLKEM1024-only server succeeds when TlsAwareTransport offers MLKEM1024
	// (matching sdk-golang@v1.6.6 NewTlsAwareHttpTransport).
	xwebTLS := pqtls.EnforceHybridPQInterop(&tls.Config{
		NextProtos:   []string{"h2", "http/1.1"},
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
	})
	ctrl := newControllerWithTLS(t, xwebTLS)
	command, jwts, _ := tokens(t, time.Hour, time.Hour)
	creds, err := newIAM(command)
	require.NoError(t, err)
	t.Cleanup(creds.Close)
	creds.CaPool = roots
	require.NoError(t, ctrl.login(creds))
	require.Equal(t, []string{"ext-jwt " + jwts[0]}, ctrl.seen())

	// Explicit MLKEM1024-only edge controller using sdk-golang@v1.6.6's transport curve order.
	strictCtrl := newControllerWithTLS(t, strictSrvTLS.Clone())
	u, err := url.Parse(strictCtrl.URL + "/edge/client/v1")
	require.NoError(t, err)
	pqComp := apis.NewComponentsWithConfig(nil)
	pqTLS := pqComp.TlsAwareTransport.GetTlsClientConfig().Clone()
	pqTLS.RootCAs = roots
	pqTLS.MinVersion = tls.VersionTLS13
	pqTLS.CurvePreferences = []tls.CurveID{tls.MLKEM1024, tls.X25519MLKEM768}
	pqComp.TlsAwareTransport.SetTlsClientConfig(pqTLS)
	strictClient := apis.NewClientApiClientWithConfig(&apis.ApiClientConfig{
		ApiUrls:    []*url.URL{u},
		CaPool:     roots,
		Components: pqComp,
	})
	strictClient.API.ControllerSupportsOidc()
	_, err = strictClient.Authenticate(creds, nil)
	require.NoError(t, err)
	curves := strictCtrl.negotiatedCurves()
	require.NotEmpty(t, curves)
	for _, cid := range curves {
		require.Equal(t, tls.MLKEM1024, cid)
	}
}

func TestLoginByMLDSA65ExtJwt(t *testing.T) {
	ctrl := newController(t)
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"MLDSA65","kid":"cert-hanzo-mldsa65","typ":"JWT"}`))
	payBytes, err := json.Marshal(map[string]any{
		"sub": "2d4d67ab-30f1-474e-b81f-f60461852259",
		"exp": time.Now().Add(time.Hour).Unix(),
	})
	require.NoError(t, err)
	pay := base64.RawURLEncoding.EncodeToString(payBytes)
	sig := base64.RawURLEncoding.EncodeToString([]byte("mldsa65-signature-bytes"))
	tok := hdr + "." + pay + "." + sig

	dir := t.TempDir()
	script := filepath.Join(dir, "tok")
	require.NoError(t, os.WriteFile(script, []byte("#!/bin/sh\necho '"+tok+"'\n"), 0o700))

	creds, err := newIAM(script)
	require.NoError(t, err)
	t.Cleanup(creds.Close)
	creds.CaPool = ctrl.ca()
	require.NoError(t, ctrl.login(creds))
	require.Equal(t, []string{"ext-jwt " + tok}, ctrl.seen())
}
