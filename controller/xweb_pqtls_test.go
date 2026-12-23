package controller

import (
	"crypto/mldsa"
	"crypto/rand"
	cryptoTls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestEnforceXwebTLSConfigPureMLKEM1024Only(t *testing.T) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "zt-api.hanzo.ai"},
		DNSNames:              []string{"localhost", "zt-api.hanzo.ai"},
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

	// Simulate xweb legacy TLS 1.2 config with GetConfigForClient returning a non-PQ config.
	srvCfg := &cryptoTls.Config{
		Certificates: []cryptoTls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
		MinVersion:   cryptoTls.VersionTLS12,
		MaxVersion:   cryptoTls.VersionTLS13,
	}
	srvCfg.GetConfigForClient = func(*cryptoTls.ClientHelloInfo) (*cryptoTls.Config, error) {
		return &cryptoTls.Config{
			Certificates: []cryptoTls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
			MinVersion:   cryptoTls.VersionTLS12,
			MaxVersion:   cryptoTls.VersionTLS13,
		}, nil
	}

	enforceXwebTLSConfig(srvCfg, func() *x509.CertPool { return pool })

	ln, err := cryptoTls.Listen("tcp", "127.0.0.1:0", srvCfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.(*cryptoTls.Conn).Handshake()
			}(c)
		}
	}()

	// Pure ML-KEM-1024 TLS 1.3 must succeed.
	okConn, err := cryptoTls.Dial("tcp", ln.Addr().String(), &cryptoTls.Config{
		ServerName:       "zt-api.hanzo.ai",
		RootCAs:          pool,
		MinVersion:       cryptoTls.VersionTLS13,
		MaxVersion:       cryptoTls.VersionTLS13,
		CurvePreferences: []cryptoTls.CurveID{cryptoTls.MLKEM1024},
	})
	require.NoError(t, err)
	require.Equal(t, cryptoTls.MLKEM1024, okConn.ConnectionState().CurveID)
	_ = okConn.Close()

	// Classical, hybrid 768, and TLS 1.2 must all be rejected fail-closed.
	for _, tc := range []struct {
		name  string
		minV  uint16
		maxV  uint16
		curve cryptoTls.CurveID
	}{
		{"X25519", cryptoTls.VersionTLS13, cryptoTls.VersionTLS13, cryptoTls.X25519},
		{"CurveP256", cryptoTls.VersionTLS13, cryptoTls.VersionTLS13, cryptoTls.CurveP256},
		{"X25519MLKEM768", cryptoTls.VersionTLS13, cryptoTls.VersionTLS13, cryptoTls.X25519MLKEM768},
		{"TLS12", cryptoTls.VersionTLS12, cryptoTls.VersionTLS12, cryptoTls.X25519},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, badErr := cryptoTls.Dial("tcp", ln.Addr().String(), &cryptoTls.Config{
				ServerName:       "zt-api.hanzo.ai",
				RootCAs:          pool,
				MinVersion:       tc.minV,
				MaxVersion:       tc.maxV,
				CurvePreferences: []cryptoTls.CurveID{tc.curve},
			})
			require.Error(t, badErr)
		})
	}
}
