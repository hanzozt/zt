package run

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// An embedded router whose controller never answers keeps waiting past the
// configured startup timeout: exiting would end every service in the process.
func TestEmbeddedRouterOutlivesStartupTimeout(t *testing.T) {
	dir := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "router"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, DNSNames: []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	require.NoError(t, err)
	keyDer, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)

	cert, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	require.NoError(t, os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600))
	require.NoError(t, os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDer}), 0600))

	cfg := filepath.Join(dir, "router.yaml")
	require.NoError(t, os.WriteFile(cfg, []byte(fmt.Sprintf(`v: 3
identity: {cert: %q, server_cert: %q, key: %q, server_key: %q, ca: %q}
ctrl:
  endpoint: tls:127.0.0.1:1
  startupTimeout: 100ms
link: {dialers: [{binding: transport}]}
listeners:
  - {binding: edge, address: "tls:127.0.0.1:0", options: {advertise: "localhost:1"}}
edge:
  csr:
    sans:
      dns: [localhost]
`, cert, cert, keyFile, keyFile, cert)), 0600))

	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	start := time.Now()
	err = (&RouterAction{Embedded: true}).RunWithContext(ctx, cfg)
	require.GreaterOrEqual(t, time.Since(start), 1400*time.Millisecond, "router returned early: %v", err)
}
