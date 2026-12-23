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

package model

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/golang-jwt/jwt/v5"
	"github.com/hanzozt/jwks"
	"github.com/hanzozt/zt/v2/controller/db"
	cmap "github.com/orcaman/concurrent-map/v2"
	"github.com/stretchr/testify/require"
)

// Real public JWK vector published by https://hanzo.id/v1/iam/.well-known/jwks
const hanzoIDMLDSA65JWK = `{"alg":"MLDSA65","kid":"cert-hanzo-mldsa65","kty":"MLDSA","use":"sig","x":"ZHwqqIb7LoqnM_qO1oR-_F6R-P8PCSUTzdQdNohGLGV69ultPgTzR131x8bvoSLzv-THx7zJRrROUay7Gf9Bwx9SseK1bGSRSDJJj7jxT5zZVvSbXplLaI-UAgOZNosLSoJrZ5LCkdgf1tJupUbeeOayZMFF_Hz2_CtmssaDkv3XGJKnqSNidLqH2nWgygrhClHn0-s1OhFJ4IuqVGBSRo-AkFfWb27TV_P98VhUrfoVpGiiLlZvO1mvKo0-euldhH0HcO88h5q1uwyKFY_dSPsoFZbF3GFpLKLppe_ZnOuzIY74eSsdiB_ZtR8ThIVs0KT3cOmD12SCeIjSX7fCcaO1VFzhgY3G_sP8lOaeDBb_1sNYYL_MHVEyHIoSI0UGJmYlxm_XBuM1-ToZh08Sl4UgYfVz5cODcX34uFpdxuL3jNeD145jau3UigtAkXyidlsucc3YnDDQosz_v1w6Txf2c-lXe-9woQts5EJfA7p-89vamB5ehBOrXUuCH0e-W4qUKILynhiGiiNnV5LqVzvAocmVcEBWLeGuUKT4h259AYLInGuvC_Iqy4ayVAdTU2342r9SE8swmQEKfW9jNeE_NIghEKceQ8vTy73FpAZkFVFVHTGm1hcodUgzy0400HvlNfIEfzsdaKbQtANV-ABf6aruLjcsDkPHm7hlvrZeA4SiCRitH68_YBWxNoKxOywz8IVGRrKzUIA1z_SZ4tsvShrgSl4PdeivHYMSCLAuUAX11B3BT8fcpgf_DsS8gQLBGABWwHaExaKEfMe3cp4jEstWDIqEP9mxb5Iv5xkhMOAd8vJ5MIO0cy3Pp_jeBPvFEmOxMAIuwL-l2VJ8no5EIV3IeDol-4TIu9NA5jwpageHi7SIJzuBXc6nVDPIgrtXe7Tk9aaqJMmEH2cBXWxdD2NGDKDpdZ0MqzLin_CRh841ye9PULEv9jdYZFZOxR-E158dW93GTujsZ3QDTbvpCwamQ5bvUki2aEXhbGuAqY7lo6XpR5SecOADOxTqRQoZqnmhttybyhf66OA1PKDX3mBWBhynsdjq7ISP4WoLr5o9x8zBuuv_05Amwj4ETmZ_2EZL2N5KrudcmD02_Bo4wYt4aO7Pn-erOWVKQTIQ1ynRFdEskKpKDzA2TFdJBVNh3QwF58y7m8XZB4jXl84gT6bGzOKMaKD7deWFHAxl6WlmlwbQIMrHfryrulSp1zX9VMP824PE2i9_3cF4pA7WfgilIsLYpKdSTbe0Q5tT-zoulBGmNu7Ue-yd38tUmQJHwk6wh2g-XhxvHqS9ap8pVD61vRfVAKzzbYJ6DCwZGIlgKv0nRknrqihPRfdiV6Rl9lwZPcZaiod8sHiyu5qERtqvn5di5wj2_BWbCWJ2vyrVsLhtdYH_ZpqV9RZEp06x_wbzJzCRv6apR1gCP--QInEjyLHbFMQ9uRr-0-9kZPxehsJMdZi-pSXUjIEM-wk2NK9alwmgCMGVhPuFNY_Xlvu5gN0YEotcsIKUJ0G5L_yDz-XXCbRsWlWJRiR8vQWh8cQ7bGX_lQw411bgVmJiLS3N2nmY2P0aXfk4EFQ3_69T7MnlBrV8PawhM1DINFjv4N7gCOqFJc9VpJGhIiftOW8ZYThdMHOreXqvCFuC-UAb0lWqItytS1gs0Fs7osskfN182AJP-1qsZtHI6hww04BbpA9FF_vBu_mc9CGNRUnEWzWM1SGyCFRAAa_2B46BXAWc-4swAHV1KhfpnKoml1923iY_gyZGC2gXw1c9yx5eoZfA_sDjeKqerpzSzQimNA_aB4Uo1FEQFTbbSP1Rr-2Xq_kWYB4Zbc7mctDe6cUDbSl0RhPjZ84eI44ZBqB2_F9F-X2KE3RUsQFgPJbSTc46g78Uwqdg7jBlwalZn-G4SO4ELklGu9LZDtGkkTkC99pbxei34z3Vi1jXkyyn4lTuZQE2JIXejjh0J9GYEdhRcxdnTATOksuAk5H0qxeTViDYGYzBTiMimYU6LxkX8WrkCe3PdAbTUcw5FnVerEF3ljwP1QCfqljlJ1hZnn-i53g2x8JxALgRr31XUytgoHwfjndfm-46nf9zmsTlVSnLv9Xh5H4gWyMT3_FdMoAG6slgx9GcRTXsvIzpeojtttWriKAansXpBj8SVIenfW0uo66w8ksPRRG4Fhxnk3I4ianvrqPmqpsazvPhY3ZML4EWDeLSmHe7bnVXMg8K6AnXwrPS7uwDBLo00HEtuTpTI06MgwNbn0zAG5UIIJednH4jUbjTv4TIEtkQSlkvxfz3H8Yiad_CoqBHCFeMGyGwM40PjequYCYW_9GMIpwtgYXIhwiyDc4oZjt8mwiOSnNkPqEO8BxT9qe5MrzqL7yLTxQD31fQ4SYMtv6FKs-GHYlxHev7_rgun00pLc2VV1vz_ODHE_BVWK7UklhMa8nux_dnzSf7cYUG_ZJnenHMVGCXI2hXBPKsb_OclqN50icboFG6j0ZPkTktl3gFDHxVO08LvaFfuA0SAccDuHjRw9kiyD3-wy4fdT1S4fJTWY5SmmrfN9CFEAlBBWbc3u5_7jtBqFt_TZTLre701q4GSD8kcl2fDtKF8j2q3H0"}`

func TestMLDSAJWK_HanzoIDVector(t *testing.T) {
	req := require.New(t)

	var key jwks.Key
	req.NoError(json.Unmarshal([]byte(hanzoIDMLDSA65JWK), &key))
	req.Equal(KeyTypeMLDSA, key.KeyType)
	req.Equal(AlgMLDSA65, key.Algorithm)
	req.Equal("cert-hanzo-mldsa65", key.KeyId)

	pub, err := jwkToPublicKey(key)
	req.NoError(err)

	pk, ok := pub.(*mldsa65.PublicKey)
	req.True(ok, "expected *mldsa65.PublicKey, got %T", pub)
	req.Len(pk.Bytes(), mldsa65.PublicKeySize)
}

func TestMLDSA_JWKSResolveAndVerifyAllParameterSets(t *testing.T) {
	pk44, sk44, err := mldsa44.GenerateKey(rand.Reader)
	require.NoError(t, err)
	pk65, sk65, err := mldsa65.GenerateKey(rand.Reader)
	require.NoError(t, err)
	pk87, sk87, err := mldsa87.GenerateKey(rand.Reader)
	require.NoError(t, err)

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	var hanzoRealKey jwks.Key
	require.NoError(t, json.Unmarshal([]byte(hanzoIDMLDSA65JWK), &hanzoRealKey))

	resolver, err := newTestJwksResolver()
	require.NoError(t, err)

	resolver.AddKey(&jwks.Key{
		KeyType:   KeyTypeMLDSA,
		Algorithm: AlgMLDSA44,
		Use:       "sig",
		KeyId:     "cert-mldsa44",
		X:         base64.RawURLEncoding.EncodeToString(pk44.Bytes()),
	}, sk44)
	resolver.AddKey(&jwks.Key{
		KeyType:   KeyTypeMLDSA,
		Algorithm: AlgMLDSA65,
		Use:       "sig",
		KeyId:     "cert-mldsa65",
		X:         base64.RawURLEncoding.EncodeToString(pk65.Bytes()),
	}, sk65)
	resolver.AddKey(&jwks.Key{
		KeyType:   KeyTypeMLDSA,
		Algorithm: AlgMLDSA87,
		Use:       "sig",
		KeyId:     "cert-mldsa87",
		X:         base64.RawURLEncoding.EncodeToString(pk87.Bytes()),
	}, sk87)
	resolver.AddKey(&hanzoRealKey, nil)
	resolver.AddKey(&jwks.Key{
		KeyType:   jwks.KeyTypeRsa,
		Algorithm: "RS256",
		Use:       "sig",
		KeyId:     "cert-hanzo",
		N:         base64.RawURLEncoding.EncodeToString(rsaKey.PublicKey.N.Bytes()),
		E:         base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaKey.PublicKey.E)).Bytes()),
	}, rsaKey)

	issuer := "https://hanzo.ai"
	endpoint := "https://hanzo.id/v1/iam/.well-known/jwks"
	claim := "sub"
	signer := &db.ExternalJwtSigner{
		Name:                     "iam",
		Issuer:                   &issuer,
		JwksEndpoint:             &endpoint,
		IdentityIdClaimsSelector: &claim,
		Enabled:                  true,
	}
	extIssuer := &TokenIssuerExtJwt{
		externalJwtSigner: signer,
		jwksResolver:      resolver,
		kidToPubKey:       map[string]IssuerPublicKey{},
	}
	cache := &TokenIssuerCache{issuers: cmap.New[TokenIssuer]()}
	cache.issuers.Set(issuer, extIssuer)

	require.NoError(t, extIssuer.Resolve(true))
	require.Len(t, extIssuer.kidToPubKey, 5)

	cases := []struct {
		name   string
		kid    string
		method jwt.SigningMethod
		key    any
		ok     bool
	}{
		{"MLDSA44 refused", "cert-mldsa44", SigningMethodMLDSA44, sk44, false},
		{"MLDSA65", "cert-mldsa65", SigningMethodMLDSA65, sk65, true},
		{"MLDSA87 refused", "cert-mldsa87", SigningMethodMLDSA87, sk87, false},
		{"ML-DSA-65 alias", "cert-mldsa65", jwt.GetSigningMethod("ML-DSA-65"), sk65, true},
		{"RS256 refused", "cert-hanzo", jwt.SigningMethodRS256, rsaKey, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := require.New(t)
			tok := jwt.NewWithClaims(tc.method, jwt.RegisteredClaims{
				Issuer:    issuer,
				Subject:   "admin/hanzo-cloud",
				Audience:  jwt.ClaimStrings{"hanzo-cloud"},
				ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute)),
			})
			tok.Header["kid"] = tc.kid
			signed, err := tok.SignedString(tc.key)
			req.NoError(err)

			if !tc.ok {
				_, err = cache.VerifyTokenByInspection(signed)
				req.Error(err)
				_, err = extIssuer.VerifyToken(signed)
				req.Error(err)
				return
			}

			// Verify via TokenIssuerCache.VerifyTokenByInspection
			res, err := cache.VerifyTokenByInspection(signed)
			req.NoError(err)
			req.Equal("admin/hanzo-cloud", res.IdClaimValue)

			// Verify via TokenIssuerExtJwt.VerifyToken
			res2, err := extIssuer.VerifyToken(signed)
			req.NoError(err)
			req.Equal("admin/hanzo-cloud", res2.IdClaimValue)

			// Tampered signature must fail
			parts := strings.Split(signed, ".")
			req.Len(parts, 3)
			sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
			req.NoError(err)
			sigBytes[0] ^= 0xff
			tamperedSig := parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(sigBytes)
			_, err = cache.VerifyTokenByInspection(tamperedSig)
			req.Error(err, "tampered signature must be rejected")

			// Tampered payload must fail
			payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
			req.NoError(err)
			tamperedPayload := strings.Replace(string(payloadBytes), "hanzo-cloud", "hanzo-other", 1)
			tamperedTok := parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(tamperedPayload)) + "." + parts[2]
			_, err = cache.VerifyTokenByInspection(tamperedTok)
			req.Error(err, "tampered payload must be rejected")
		})
	}

	t.Run("MLDSA65 token verified against wrong MLDSA65 kid fails", func(t *testing.T) {
		tok := jwt.NewWithClaims(SigningMethodMLDSA65, jwt.RegisteredClaims{
			Issuer:    issuer,
			Subject:   "admin/hanzo-cloud",
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute)),
		})
		// Signed with sk65 but claiming hanzoRealKey's kid
		tok.Header["kid"] = "cert-hanzo-mldsa65"
		signed, err := tok.SignedString(sk65)
		require.NoError(t, err)

		_, err = cache.VerifyTokenByInspection(signed)
		require.Error(t, err)
	})

	t.Run("algorithm and key type mismatch fails", func(t *testing.T) {
		tok := jwt.NewWithClaims(SigningMethodMLDSA65, jwt.RegisteredClaims{
			Issuer:    issuer,
			Subject:   "admin/hanzo-cloud",
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute)),
		})
		tok.Header["kid"] = "cert-mldsa44" // MLDSA44 public key for MLDSA65 token
		signed, err := tok.SignedString(sk65)
		require.NoError(t, err)

		_, err = cache.VerifyTokenByInspection(signed)
		require.Error(t, err)
	})
}

func TestRejectP256(t *testing.T) {
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	t.Run("raw P-256 JWK is rejected", func(t *testing.T) {
		jwk := jwks.Key{
			KeyType:   jwks.KeyTypeEc,
			Algorithm: "ES256",
			Curve:     "P-256",
			KeyId:     "cert-p256",
			X:         base64.RawURLEncoding.EncodeToString(p256Key.PublicKey.X.Bytes()),
			Y:         base64.RawURLEncoding.EncodeToString(p256Key.PublicKey.Y.Bytes()),
		}
		_, err := jwkToPublicKey(jwk)
		require.ErrorIs(t, err, ErrUnsupportedP256)
	})

	t.Run("P-256 cert PEM signer is rejected on Resolve", func(t *testing.T) {
		certDER := createTestP256Cert(t, p256Key)
		certPem := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}))
		kid := "cert-p256-pem"
		issuer := "https://p256.example.com"
		extIssuer := &TokenIssuerExtJwt{
			externalJwtSigner: &db.ExternalJwtSigner{
				Name:    "p256-pem",
				Issuer:  &issuer,
				CertPem: &certPem,
				Kid:     &kid,
				Enabled: true,
			},
			kidToPubKey: map[string]IssuerPublicKey{},
		}
		err := extIssuer.Resolve(true)
		require.ErrorIs(t, err, ErrUnsupportedP256)
	})

	t.Run("ES256 token rejected even when JWKS also has valid MLDSA65 key", func(t *testing.T) {
		pk65, sk65, err := mldsa65.GenerateKey(rand.Reader)
		require.NoError(t, err)

		resolver, err := newTestJwksResolver()
		require.NoError(t, err)

		// Add P-256 key (with x5c) AND valid MLDSA65 key
		certDER := createTestP256Cert(t, p256Key)
		resolver.AddKey(&jwks.Key{
			KeyType:   jwks.KeyTypeEc,
			Algorithm: "ES256",
			Curve:     "P-256",
			KeyId:     "cert-p256",
			X509Chain: []string{base64.StdEncoding.EncodeToString(certDER)},
		}, p256Key)
		resolver.AddKey(&jwks.Key{
			KeyType:   KeyTypeMLDSA,
			Algorithm: AlgMLDSA65,
			Use:       "sig",
			KeyId:     "cert-mldsa65",
			X:         base64.RawURLEncoding.EncodeToString(pk65.Bytes()),
		}, sk65)

		issuer := "https://hanzo.ai"
		endpoint := "https://hanzo.id/v1/iam/.well-known/jwks"
		claim := "sub"
		extIssuer := &TokenIssuerExtJwt{
			externalJwtSigner: &db.ExternalJwtSigner{
				Name:                     "iam",
				Issuer:                   &issuer,
				JwksEndpoint:             &endpoint,
				IdentityIdClaimsSelector: &claim,
				Enabled:                  true,
			},
			jwksResolver: resolver,
			kidToPubKey:  map[string]IssuerPublicKey{},
		}
		cache := &TokenIssuerCache{issuers: cmap.New[TokenIssuer]()}
		cache.issuers.Set(issuer, extIssuer)

		// Resolve succeeds for the MLDSA65 key and skips the rejected P-256 key
		require.NoError(t, extIssuer.Resolve(true))
		_, hasP256 := extIssuer.PubKeyByKid("cert-p256")
		require.False(t, hasP256, "P-256 key must not be cached")
		_, hasMLDSA := extIssuer.PubKeyByKid("cert-mldsa65")
		require.True(t, hasMLDSA, "MLDSA65 key must be cached")

		// ES256 token fails verification
		esTok := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.RegisteredClaims{
			Issuer:    issuer,
			Subject:   "admin/hanzo-cloud",
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute)),
		})
		esTok.Header["kid"] = "cert-p256"
		esSigned, err := esTok.SignedString(p256Key)
		require.NoError(t, err)
		_, err = cache.VerifyTokenByInspection(esSigned)
		require.Error(t, err, "ES256 token must be rejected")

		// MLDSA65 token succeeds
		pqTok := jwt.NewWithClaims(SigningMethodMLDSA65, jwt.RegisteredClaims{
			Issuer:    issuer,
			Subject:   "admin/hanzo-cloud",
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute)),
		})
		pqTok.Header["kid"] = "cert-mldsa65"
		pqSigned, err := pqTok.SignedString(sk65)
		require.NoError(t, err)
		res, err := cache.VerifyTokenByInspection(pqSigned)
		require.NoError(t, err)
		require.Equal(t, "admin/hanzo-cloud", res.IdClaimValue)
	})
}

func TestMLDSA_ConcurrentVerifyRace(t *testing.T) {
	pk65, sk65, err := mldsa65.GenerateKey(rand.Reader)
	require.NoError(t, err)

	resolver, err := newTestJwksResolver()
	require.NoError(t, err)
	resolver.AddKey(&jwks.Key{
		KeyType:   KeyTypeMLDSA,
		Algorithm: AlgMLDSA65,
		Use:       "sig",
		KeyId:     "cert-hanzo-mldsa65",
		X:         base64.RawURLEncoding.EncodeToString(pk65.Bytes()),
	}, sk65)

	issuer := "https://hanzo.ai"
	endpoint := "https://hanzo.id/v1/iam/.well-known/jwks"
	claim := "sub"
	extIssuer := &TokenIssuerExtJwt{
		externalJwtSigner: &db.ExternalJwtSigner{
			Name:                     "iam",
			Issuer:                   &issuer,
			JwksEndpoint:             &endpoint,
			IdentityIdClaimsSelector: &claim,
			Enabled:                  true,
		},
		jwksResolver: resolver,
		kidToPubKey:  map[string]IssuerPublicKey{},
	}
	cache := &TokenIssuerCache{issuers: cmap.New[TokenIssuer]()}
	cache.issuers.Set(issuer, extIssuer)

	tok := jwt.NewWithClaims(SigningMethodMLDSA65, jwt.RegisteredClaims{
		Issuer:    issuer,
		Subject:   "admin/hanzo-cloud",
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute)),
	})
	tok.Header["kid"] = "cert-hanzo-mldsa65"
	signed, err := tok.SignedString(sk65)
	require.NoError(t, err)

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				res, err := cache.VerifyTokenByInspection(signed)
				require.NoError(t, err)
				require.Equal(t, "admin/hanzo-cloud", res.IdClaimValue)
			}
		}()
	}
	wg.Wait()
}

func createTestP256Cert(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "p256-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return der
}
