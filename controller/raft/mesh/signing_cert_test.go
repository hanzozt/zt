package mesh

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func newCert(t *testing.T, template, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template.NotBefore = time.Now().Add(-time.Hour)
	template.NotAfter = time.Now().Add(time.Hour)
	if parent == nil {
		parent, parentKey = template, key
	}

	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, parentKey)
	require.NoError(t, err)

	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	return cert, key
}

func newCa(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	return newCert(t, &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ca"},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}, nil, nil)
}

func newControllerCert(t *testing.T, id string, ca *x509.Certificate, caKey *ecdsa.PrivateKey) *x509.Certificate {
	cert, _ := newCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: id},
		URIs:         []*url.URL{{Scheme: "spiffe", Host: "test", Path: "/controller/" + id}},
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}, ca, caKey)
	return cert
}

func pool(certs ...*x509.Certificate) *x509.CertPool {
	result := x509.NewCertPool()
	for _, cert := range certs {
		result.AddCert(cert)
	}
	return result
}

func Test_PeerSigningCerts(t *testing.T) {
	ca, caKey := newCa(t)
	foreignCa, foreignKey := newCa(t)

	server := newControllerCert(t, "ctrl2", ca, caKey)

	require.Equal(t, []*x509.Certificate{server}, peerSigningCerts(pool(ca), nil, server.Raw, "ctrl2"))
	require.Empty(t, peerSigningCerts(pool(ca), nil, server.Raw, "ctrl3"))
	require.Empty(t, peerSigningCerts(pool(ca), nil, newControllerCert(t, "ctrl2", foreignCa, foreignKey).Raw, "ctrl2"))
	require.Empty(t, peerSigningCerts(pool(ca), nil, nil, "ctrl2"))
}

func Test_PeerSigningCertsThroughIntermediates(t *testing.T) {
	root, rootKey := newCa(t)
	intermediate, intermediateKey := newCert(t, &x509.Certificate{
		SerialNumber:          big.NewInt(3),
		Subject:               pkix.Name{CommonName: "intermediate"},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}, root, rootKey)

	server := newControllerCert(t, "ctrl2", intermediate, intermediateKey)
	client := newControllerCert(t, "ctrl2", intermediate, intermediateKey)

	// a bundle holding only the intermediate
	require.Len(t, peerSigningCerts(pool(intermediate), nil, server.Raw, "ctrl2"), 1)

	// an intermediate only the peer presents
	require.Len(t, peerSigningCerts(pool(root), []*x509.Certificate{client, intermediate}, server.Raw, "ctrl2"), 1)
}
