// Copyright 2026 Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package pqtls

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/hanzozt/identity"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type legacyIdentity struct {
	identity.Identity
	cert tls.Certificate
	pool *x509.CertPool
}

// Simulates github.com/hanzozt/identity's upstream classical defaults (TLS 1.2 + nil CurvePreferences).
func (l *legacyIdentity) ServerTLSConfig() *tls.Config {
	base := &tls.Config{
		Certificates: []tls.Certificate{l.cert},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS13,
		CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
	}
	base.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		return base, nil
	}
	return base
}

func (l *legacyIdentity) ClientTLSConfig() *tls.Config {
	return &tls.Config{
		RootCAs: l.pool,
	}
}

func generateMLDSA65TestCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "zt-pq-test"},
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	require.NoError(t, err)
	parsed, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, pool
}

func startTLSServer(t *testing.T, srvCfg *tls.Config) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvCfg)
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
				_ = conn.(*tls.Conn).Handshake()
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestWrapIdentityEnforcesPureMLKEM1024MLDSA65Default(t *testing.T) {
	cert, pool := generateMLDSA65TestCert(t)
	wrapped := WrapIdentity(&legacyIdentity{cert: cert, pool: pool})

	srvCfg := wrapped.ServerTLSConfig()
	require.NotNil(t, srvCfg)
	assert.Equal(t, uint16(tls.VersionTLS13), srvCfg.MinVersion)
	assert.Equal(t, uint16(tls.VersionTLS13), srvCfg.MaxVersion)
	assert.True(t, srvCfg.SessionTicketsDisabled)
	assert.Nil(t, srvCfg.CipherSuites)
	assert.Equal(t, []tls.CurveID{tls.MLKEM1024}, srvCfg.CurvePreferences)

	cliCfg := wrapped.ClientTLSConfig()
	require.NotNil(t, cliCfg)
	assert.Equal(t, uint16(tls.VersionTLS13), cliCfg.MinVersion)
	assert.Equal(t, uint16(tls.VersionTLS13), cliCfg.MaxVersion)
	assert.True(t, cliCfg.SessionTicketsDisabled)
	assert.Equal(t, []tls.CurveID{tls.MLKEM1024}, cliCfg.CurvePreferences)

	addr := startTLSServer(t, srvCfg)

	t.Run("default wrapped client negotiates pure MLKEM1024 over TLS 1.3", func(t *testing.T) {
		c := cliCfg.Clone()
		c.ServerName = "localhost"
		conn, err := tls.Dial("tcp", addr, c)
		require.NoError(t, err)
		defer conn.Close()
		state := conn.ConnectionState()
		assert.Equal(t, uint16(tls.VersionTLS13), state.Version)
		assert.Equal(t, tls.MLKEM1024, state.CurveID)
	})

	t.Run("hybrid X25519MLKEM768-only client fails closed under strict default", func(t *testing.T) {
		conn, err := tls.Dial("tcp", addr, &tls.Config{
			RootCAs:          pool,
			ServerName:       "localhost",
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		})
		if conn != nil {
			_ = conn.Close()
		}
		require.Error(t, err)
	})

	t.Run("classical X25519/P256 client fails closed under strict default", func(t *testing.T) {
		conn, err := tls.Dial("tcp", addr, &tls.Config{
			RootCAs:          pool,
			ServerName:       "localhost",
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
		})
		if conn != nil {
			_ = conn.Close()
		}
		require.Error(t, err)
	})

	t.Run("TLS 1.2 client fails closed under strict default", func(t *testing.T) {
		conn, err := tls.Dial("tcp", addr, &tls.Config{
			RootCAs:    pool,
			ServerName: "localhost",
			MinVersion: tls.VersionTLS12,
			MaxVersion: tls.VersionTLS12,
		})
		if conn != nil {
			_ = conn.Close()
		}
		require.Error(t, err)
	})
}

func TestExplicitHybridPQInteropOptOut(t *testing.T) {
	cert, pool := generateMLDSA65TestCert(t)
	wrapped := WrapIdentityWithHybridPQInterop(&legacyIdentity{cert: cert, pool: pool})
	srvCfg := wrapped.ServerTLSConfig()
	assert.Equal(t, []tls.CurveID{tls.MLKEM1024, tls.X25519MLKEM768}, srvCfg.CurvePreferences)
	addr := startTLSServer(t, srvCfg)

	t.Run("hybrid X25519MLKEM768 client succeeds under explicit opt-out", func(t *testing.T) {
		conn, err := tls.Dial("tcp", addr, &tls.Config{
			RootCAs:          pool,
			ServerName:       "localhost",
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		})
		require.NoError(t, err)
		defer conn.Close()
		assert.Equal(t, tls.X25519MLKEM768, conn.ConnectionState().CurveID)
	})

	t.Run("classical X25519/P256 client still fails closed even under hybrid opt-out", func(t *testing.T) {
		conn, err := tls.Dial("tcp", addr, &tls.Config{
			RootCAs:          pool,
			ServerName:       "localhost",
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
		})
		if conn != nil {
			_ = conn.Close()
		}
		require.Error(t, err)
	})
}
