package wss

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/url"
	"testing"
	"time"

	"github.com/hanzozt/identity"
	"github.com/hanzozt/transport/v2"
)

func selfSignedIdentity(t *testing.T, cn string, isCA bool, parentCert *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey, tls.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  isCA,
		DNSNames:              []string{"localhost", cn},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	if isCA {
		tmpl.KeyUsage |= x509.KeyUsageCertSign
	}
	signerCert := tmpl
	signerKey := key
	if parentCert != nil {
		signerCert = parentCert
		signerKey = parentKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: cert}
}

type staticIdentity struct {
	identity.Identity
	server *tls.Config
	client *tls.Config
}

func (s *staticIdentity) CA() *x509.CertPool           { return s.server.RootCAs }
func (s *staticIdentity) ServerTLSConfig() *tls.Config { return s.server.Clone() }
func (s *staticIdentity) ClientTLSConfig() *tls.Config { return s.client.Clone() }
func (s *staticIdentity) GetConfig() *identity.Config  { return &identity.Config{} }

func TestWSSEndToEndHTTP11SeparateOuterCAAndChunkedRead(t *testing.T) {
	ztCA, ztCAKey, _ := selfSignedIdentity(t, "zt-ca", true, nil, nil)
	_, _, ztServerCert := selfSignedIdentity(t, "zt-server", false, ztCA, ztCAKey)
	_, _, ztClientCert := selfSignedIdentity(t, "zt-client", false, ztCA, ztCAKey)
	ztPool := x509.NewCertPool()
	ztPool.AddCert(ztCA)

	serverID := &identity.TokenId{
		Token: "srv",
		Identity: &staticIdentity{
			server: &tls.Config{
				Certificates: []tls.Certificate{ztServerCert},
				RootCAs:      ztPool,
				ClientCAs:    ztPool,
				MinVersion:   tls.VersionTLS13,
			},
			client: &tls.Config{
				Certificates: []tls.Certificate{ztServerCert},
				RootCAs:      ztPool,
				MinVersion:   tls.VersionTLS13,
			},
		},
	}
	clientID := &identity.TokenId{
		Token: "cli",
		Identity: &staticIdentity{
			server: &tls.Config{RootCAs: ztPool, MinVersion: tls.VersionTLS13},
			client: &tls.Config{
				Certificates: []tls.Certificate{ztClientCert},
				RootCAs:      ztPool,
				ServerName:   "zt-server",
				MinVersion:   tls.VersionTLS13,
			},
		},
	}

	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := probe.Addr().String()
	_ = probe.Close()

	accepted := make(chan transport.Conn, 1)
	closer, err := Listen(addr, "test-wss", serverID, func(c transport.Conn) {
		accepted <- c
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = closer.Close() }()

	// Verify server advertises http/1.1 ONLY (never h2) for RFC 6455 Upgrade.
	rawTLS, err := tls.Dial("tcp", addr, &tls.Config{
		RootCAs:    ztPool,
		ServerName: "localhost",
		NextProtos: []string{"h2", "http/1.1"},
		MinVersion: tls.VersionTLS13,
	})
	if err != nil {
		t.Fatalf("ALPN probe dial: %v", err)
	}
	if got := rawTLS.ConnectionState().NegotiatedProtocol; got != "http/1.1" {
		_ = rawTLS.Close()
		t.Fatalf("negotiated ALPN = %q, want http/1.1", got)
	}
	_ = rawTLS.Close()

	// Exercise dialWithOuterTLS using an outer CA pool separate from the inner ZT mTLS config.
	u := url.URL{Scheme: "wss", Host: addr, Path: "/ws"}
	outerTLS := &tls.Config{
		RootCAs:    ztPool,
		ServerName: "localhost",
		NextProtos: []string{"http/1.1"},
		MinVersion: tls.VersionTLS13,
	}
	cliConn, err := dialWithOuterTLS("test-cli", u, clientID, 5*time.Second, outerTLS, nil)
	if err != nil {
		t.Fatalf("dialWithOuterTLS: %v", err)
	}
	defer func() { _ = cliConn.Close() }()

	payload := bytes.Repeat([]byte("hanzo-zt-wss-frame-"), 200)
	writeDone := make(chan error, 1)
	go func() {
		_, err := cliConn.Write(payload)
		writeDone <- err
	}()

	var srvConn transport.Conn
	select {
	case srvConn = <-accepted:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for server accept")
	}
	defer func() { _ = srvConn.Close() }()

	if err := <-writeDone; err != nil {
		t.Fatalf("client write: %v", err)
	}

	// Read in tiny chunks to exercise connImpl.leftover (regression for copy(buf, leftover)).
	got := make([]byte, 0, len(payload))
	small := make([]byte, 17)
	_ = srvConn.SetDeadline(time.Now().Add(5 * time.Second))
	for len(got) < len(payload) {
		n, err := srvConn.Read(small)
		if n > 0 {
			got = append(got, small[:n]...)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("server chunked read after %d bytes: %v", len(got), err)
		}
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("echo mismatch: got %d bytes, want %d bytes", len(got), len(payload))
	}
}
