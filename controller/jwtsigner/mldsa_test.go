/*
Copyright Hanzo AI, Inc.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

https://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package jwtsigner

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
)

func makeMLDSATestCert(t *testing.T, params mldsa.Parameters) tls.Certificate {
	t.Helper()
	priv, err := mldsa.GenerateKey(params)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "zt-api.hanzo.ai"},
		DNSNames:     []string{"zt-api.hanzo.ai"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
		Leaf:        leaf,
	}
}

func TestGetJwtSigningMethod_MLDSA(t *testing.T) {
	cases := []struct {
		name   string
		params mldsa.Parameters
		want   string
	}{
		{"MLDSA44", mldsa.MLDSA44(), AlgMLDSA44},
		{"MLDSA65", mldsa.MLDSA65(), AlgMLDSA65},
		{"MLDSA87", mldsa.MLDSA87(), AlgMLDSA87},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cert := makeMLDSATestCert(t, tc.params)
			sm, err := GetJwtSigningMethod(&cert)
			require.NoError(t, err)
			require.Equal(t, tc.want, sm.Alg())

			// Sign via TlsJwtSigner and verify via standard jwt.ParseWithClaims (same path as zt router enroll).
			var signer TlsJwtSigner
			require.NoError(t, signer.Set(&cert))
			tokStr, err := signer.Generate(jwt.RegisteredClaims{
				Issuer:  "https://zt-api.hanzo.ai:443",
				Subject: "router-123",
			})
			require.NoError(t, err)

			parsed := &jwt.RegisteredClaims{}
			tok, err := jwt.NewParser().ParseWithClaims(tokStr, parsed, func(tok *jwt.Token) (any, error) {
				return cert.Leaf.PublicKey, nil
			})
			require.NoError(t, err)
			require.True(t, tok.Valid)
			require.Equal(t, "router-123", parsed.Subject)

			// Reject wrong key.
			other := makeMLDSATestCert(t, tc.params)
			_, err = jwt.NewParser().ParseWithClaims(tokStr, &jwt.RegisteredClaims{}, func(tok *jwt.Token) (any, error) {
				return other.Leaf.PublicKey, nil
			})
			require.Error(t, err)
		})
	}
}

func TestMLDSA_CirclInterop(t *testing.T) {
	pk, sk, err := mldsa65.GenerateKey(rand.Reader)
	require.NoError(t, err)
	tok := jwt.NewWithClaims(SigningMethodMLDSA65, jwt.RegisteredClaims{Subject: "circl-user"})
	tokStr, err := tok.SignedString(sk)
	require.NoError(t, err)

	parsed := &jwt.RegisteredClaims{}
	res, err := jwt.NewParser().ParseWithClaims(tokStr, parsed, func(t *jwt.Token) (any, error) {
		return pk, nil
	})
	require.NoError(t, err)
	require.True(t, res.Valid)
	require.Equal(t, "circl-user", parsed.Subject)
}
