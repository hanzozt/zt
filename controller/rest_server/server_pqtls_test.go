package rest_server

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/hanzozt/zt/v2/common/pqtls"
	"github.com/stretchr/testify/require"
)

func TestRestServerHybridPQInterop(t *testing.T) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "zt-fabric.hanzo.internal"},
		DNSNames:              []string{"localhost", "zt-fabric.hanzo.internal"},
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
	parsed, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(parsed)

	srvCfg := &tls.Config{
		NextProtos:   []string{"h2", "http/1.1"},
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
	}
	configureTLS(srvCfg)
	pqtls.EnforceHybridPQInterop(srvCfg)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}),
	}
	go func() { _ = srv.Serve(tls.NewListener(ln, srvCfg)) }()
	t.Cleanup(func() { _ = srv.Close() })

	// Both pure ML-KEM-1024 and hybrid X25519MLKEM768 TLS 1.3 succeed.
	for _, tc := range []struct {
		name  string
		curve tls.CurveID
	}{
		{"MLKEM1024", tls.MLKEM1024},
		{"X25519MLKEM768", tls.X25519MLKEM768},
	} {
		t.Run("accept_"+tc.name, func(t *testing.T) {
			okConn, dialErr := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
				ServerName:       "zt-fabric.hanzo.internal",
				RootCAs:          pool,
				MinVersion:       tls.VersionTLS13,
				MaxVersion:       tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{tc.curve},
			})
			require.NoError(t, dialErr)
			require.Equal(t, tc.curve, okConn.ConnectionState().CurveID)
			_ = okConn.Close()
		})
	}

	// Classical groups and TLS 1.2 are rejected fail-closed.
	for _, tc := range []struct {
		name  string
		minV  uint16
		maxV  uint16
		curve tls.CurveID
	}{
		{"X25519", tls.VersionTLS13, tls.VersionTLS13, tls.X25519},
		{"CurveP256", tls.VersionTLS13, tls.VersionTLS13, tls.CurveP256},
		{"TLS12", tls.VersionTLS12, tls.VersionTLS12, tls.X25519},
	} {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			_, badErr := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
				ServerName:       "zt-fabric.hanzo.internal",
				RootCAs:          pool,
				MinVersion:       tc.minV,
				MaxVersion:       tc.maxV,
				CurvePreferences: []tls.CurveID{tc.curve},
			})
			require.Error(t, badErr)
		})
	}
}
