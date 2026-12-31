// Copyright 2026 Hanzo AI Inc. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package quasarha

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writePurePQTestCertDir(t *testing.T) (dir string, srvTLS *tls.Config) {
	t.Helper()
	dir = t.TempDir()

	caKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	now := time.Now().Add(-time.Minute)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "zt-pq-test-ca"},
		NotBefore:             now,
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	if err := os.WriteFile(filepath.Join(dir, "ca.crt"), caPEM, 0o644); err != nil {
		t.Fatal(err)
	}

	makeLeaf := func(cn string, serial int64) (tls.Certificate, []byte, []byte) {
		k, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatalf("generate leaf key: %v", err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			DNSNames:     []string{"localhost", "hanzo-pq-zap.internal"},
			IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
			NotBefore:    now,
			NotAfter:     now.Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, k.Public(), caKey)
		if err != nil {
			t.Fatalf("create leaf cert: %v", err)
		}
		pkcs8, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			t.Fatalf("marshal key: %v", err)
		}
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
		return tls.Certificate{Certificate: [][]byte{der, caDER}, PrivateKey: k}, certPEM, keyPEM
	}

	srvCert, _, _ := makeLeaf("hanzo-pq-zap.internal", 2)
	_, cliCertPEM, cliKeyPEM := makeLeaf("zt-controller", 3)
	if err := os.WriteFile(filepath.Join(dir, "tls.crt"), cliCertPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tls.key"), cliKeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	srvTLS = &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.MLKEM1024},
		Certificates:     []tls.Certificate{srvCert},
		ClientCAs:        roots,
		ClientAuth:       tls.RequireAndVerifyClientCert,
	}
	return dir, srvTLS
}

func TestHanzodLeaseClientPurePQMTLS(t *testing.T) {
	// HTTPS endpoint without TLS dir MUST fail closed.
	if _, err := NewHanzodLeaseClient(Config{
		Endpoints:    []string{"https://127.0.0.1:9183"},
		QuasarTLSDir: filepath.Join(t.TempDir(), "missing"),
	}); err == nil {
		t.Fatal("expected fail-closed error when QuasarTLSDir is missing for https endpoint")
	}

	tlsDir, srvTLS := writePurePQTestCertDir(t)
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/ha/leases", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"exists":  true,
			"mod_rev": 7,
			"key":     DefaultLeaseKey,
			"value": WriterLease{
				Key:   DefaultLeaseKey,
				Node:  "node-a",
				Addr:  "192.0.2.1:1280",
				Epoch: 4,
			},
		})
	})

	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = srvTLS
	srv.StartTLS()
	defer srv.Close()

	client, err := NewHanzodLeaseClient(Config{
		Endpoints:        []string{srv.URL},
		QuasarTLSDir:     tlsDir,
		QuasarServerName: "hanzo-pq-zap.internal",
		RPCTimeout:       2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewHanzodLeaseClient: %v", err)
	}

	rec, err := client.Get(context.Background(), DefaultLeaseKey)
	if err != nil {
		t.Fatalf("Get over Pure-PQ mTLS: %v", err)
	}
	if !rec.Exists || rec.ModRev != 7 || rec.Lease.Addr != "192.0.2.1:1280" {
		t.Fatalf("unexpected record: %+v", rec)
	}
}
