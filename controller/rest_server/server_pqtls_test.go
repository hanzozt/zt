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

func TestRestServerPureMLKEM1024(t *testing.T) {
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
		NextProtos:             []string{"h2", "http/1.1"},
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
		CurvePreferences:       []tls.CurveID{tls.MLKEM1024},
		Certificates:           []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
	}
	configureTLS(srvCfg)
	pqtls.EnforceStrictPQ(srvCfg)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}),
	}
	go func() { _ = srv.Serve(tls.NewListener(ln, srvCfg)) }()
	t.Cleanup(func() { _ = srv.Close() })

	// Pure ML-KEM-1024 TLS 1.3 succeeds.
	okConn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		ServerName:       "zt-fabric.hanzo.internal",
		RootCAs:          pool,
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.MLKEM1024},
	})
	require.NoError(t, err)
	require.Equal(t, tls.MLKEM1024, okConn.ConnectionState().CurveID)
	_ = okConn.Close()

	// Classical and hybrid-only clients are rejected fail-closed.
	for _, tc := range []struct {
		name  string
		minV  uint16
		maxV  uint16
		curve tls.CurveID
	}{
		{"X25519MLKEM768", tls.VersionTLS13, tls.VersionTLS13, tls.X25519MLKEM768},
		{"X25519", tls.VersionTLS13, tls.VersionTLS13, tls.X25519},
		{"CurveP256", tls.VersionTLS13, tls.VersionTLS13, tls.CurveP256},
		{"TLS12", tls.VersionTLS12, tls.VersionTLS12, tls.X25519},
	} {
		t.Run(tc.name, func(t *testing.T) {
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
