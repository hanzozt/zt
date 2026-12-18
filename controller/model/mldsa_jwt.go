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
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/golang-jwt/jwt/v5"
	"github.com/hanzozt/jwks"
)

const (
	// KeyTypeMLDSA is the JWK `kty` value for FIPS 204 ML-DSA keys published by Hanzo IAM.
	KeyTypeMLDSA = "MLDSA"

	// AlgMLDSA44, AlgMLDSA65, and AlgMLDSA87 are the canonical JOSE `alg` values for FIPS 204 ML-DSA.
	AlgMLDSA44 = "MLDSA44"
	AlgMLDSA65 = "MLDSA65"
	AlgMLDSA87 = "MLDSA87"
)

// ErrUnsupportedP256 is returned when a P-256 / ES256 key or token is encountered.
var ErrUnsupportedP256 = errors.New("unsupported elliptic curve: P-256 is rejected")

// extJwtValidMethods is the explicit allowlist of JWT signing algorithms accepted
// from external JWT signers: FIPS 204 ML-DSA (44/65/87), classical RSA (RS*/PS*),
// higher-strength ECDSA (ES384/ES512), and EdDSA. ES256 (P-256), HMAC, and none are rejected.
var extJwtValidMethods = []string{
	AlgMLDSA44, AlgMLDSA65, AlgMLDSA87,
	"ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
	"RS256", "RS384", "RS512",
	"PS256", "PS384", "PS512",
	"ES384", "ES512",
	"EdDSA",
}

type signingMethodMLDSA44 struct{ alg string }
type signingMethodMLDSA65 struct{ alg string }
type signingMethodMLDSA87 struct{ alg string }

// SigningMethodMLDSA44, SigningMethodMLDSA65, and SigningMethodMLDSA87 implement
// jwt.SigningMethod for FIPS 204 ML-DSA parameter sets (pure ML-DSA, empty context).
var (
	SigningMethodMLDSA44 jwt.SigningMethod = signingMethodMLDSA44{alg: AlgMLDSA44}
	SigningMethodMLDSA65 jwt.SigningMethod = signingMethodMLDSA65{alg: AlgMLDSA65}
	SigningMethodMLDSA87 jwt.SigningMethod = signingMethodMLDSA87{alg: AlgMLDSA87}
)

func init() {
	jwt.RegisterSigningMethod(AlgMLDSA44, func() jwt.SigningMethod { return SigningMethodMLDSA44 })
	jwt.RegisterSigningMethod(AlgMLDSA65, func() jwt.SigningMethod { return SigningMethodMLDSA65 })
	jwt.RegisterSigningMethod(AlgMLDSA87, func() jwt.SigningMethod { return SigningMethodMLDSA87 })
	jwt.RegisterSigningMethod("ML-DSA-44", func() jwt.SigningMethod { return signingMethodMLDSA44{alg: "ML-DSA-44"} })
	jwt.RegisterSigningMethod("ML-DSA-65", func() jwt.SigningMethod { return signingMethodMLDSA65{alg: "ML-DSA-65"} })
	jwt.RegisterSigningMethod("ML-DSA-87", func() jwt.SigningMethod { return signingMethodMLDSA87{alg: "ML-DSA-87"} })
}

func (m signingMethodMLDSA44) Alg() string { return m.alg }

func (signingMethodMLDSA44) Sign(signingString string, key any) ([]byte, error) {
	sk, ok := key.(*mldsa44.PrivateKey)
	if !ok {
		return nil, jwt.ErrInvalidKeyType
	}
	sig := make([]byte, mldsa44.SignatureSize)
	if err := mldsa44.SignTo(sk, []byte(signingString), nil, false, sig); err != nil {
		return nil, err
	}
	return sig, nil
}

func (signingMethodMLDSA44) Verify(signingString string, sig []byte, key any) error {
	pk, ok := key.(*mldsa44.PublicKey)
	if !ok {
		return jwt.ErrInvalidKeyType
	}
	if len(sig) != mldsa44.SignatureSize {
		return jwt.ErrSignatureInvalid
	}
	if !mldsa44.Verify(pk, []byte(signingString), nil, sig) {
		return jwt.ErrSignatureInvalid
	}
	return nil
}

func (m signingMethodMLDSA65) Alg() string { return m.alg }

func (signingMethodMLDSA65) Sign(signingString string, key any) ([]byte, error) {
	sk, ok := key.(*mldsa65.PrivateKey)
	if !ok {
		return nil, jwt.ErrInvalidKeyType
	}
	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(sk, []byte(signingString), nil, false, sig); err != nil {
		return nil, err
	}
	return sig, nil
}

func (signingMethodMLDSA65) Verify(signingString string, sig []byte, key any) error {
	pk, ok := key.(*mldsa65.PublicKey)
	if !ok {
		return jwt.ErrInvalidKeyType
	}
	if len(sig) != mldsa65.SignatureSize {
		return jwt.ErrSignatureInvalid
	}
	if !mldsa65.Verify(pk, []byte(signingString), nil, sig) {
		return jwt.ErrSignatureInvalid
	}
	return nil
}

func (m signingMethodMLDSA87) Alg() string { return m.alg }

func (signingMethodMLDSA87) Sign(signingString string, key any) ([]byte, error) {
	sk, ok := key.(*mldsa87.PrivateKey)
	if !ok {
		return nil, jwt.ErrInvalidKeyType
	}
	sig := make([]byte, mldsa87.SignatureSize)
	if err := mldsa87.SignTo(sk, []byte(signingString), nil, false, sig); err != nil {
		return nil, err
	}
	return sig, nil
}

func (signingMethodMLDSA87) Verify(signingString string, sig []byte, key any) error {
	pk, ok := key.(*mldsa87.PublicKey)
	if !ok {
		return jwt.ErrInvalidKeyType
	}
	if len(sig) != mldsa87.SignatureSize {
		return jwt.ErrSignatureInvalid
	}
	if !mldsa87.Verify(pk, []byte(signingString), nil, sig) {
		return jwt.ErrSignatureInvalid
	}
	return nil
}

// jwkToPublicKey converts a JWK into a Go public key for JWT signature verification.
// Supports FIPS 204 ML-DSA (kty="MLDSA", alg=MLDSA44/MLDSA65/MLDSA87), RSA, and
// non-P-256 EC keys. P-256 / ES256 keys are explicitly rejected.
func jwkToPublicKey(key jwks.Key) (any, error) {
	switch strings.ToUpper(strings.TrimSpace(key.KeyType)) {
	case KeyTypeMLDSA:
		return parseMLDSAJwk(key)
	case jwks.KeyTypeEc:
		if isP256CurveName(key.Curve) || strings.EqualFold(strings.TrimSpace(key.Algorithm), "ES256") {
			return nil, ErrUnsupportedP256
		}
		pub, err := jwks.KeyToPublicKey(key)
		if err != nil {
			return nil, err
		}
		if err := rejectP256PublicKey(pub); err != nil {
			return nil, err
		}
		return pub, nil
	case jwks.KeyTypeRsa:
		return jwks.KeyToPublicKey(key)
	default:
		return nil, fmt.Errorf("unsupported key type: %s", key.KeyType)
	}
}

func parseMLDSAJwk(key jwks.Key) (any, error) {
	raw, err := decodeJwkBase64(key.X)
	if err != nil {
		return nil, fmt.Errorf("error base64 decoding MLDSA key %q x: %w", key.KeyId, err)
	}

	alg := normalizeMLDSAAlg(key.Algorithm)
	if alg == "" {
		alg = normalizeMLDSAAlg(key.Curve)
	}
	if alg == "" {
		switch len(raw) {
		case mldsa44.PublicKeySize:
			alg = AlgMLDSA44
		case mldsa65.PublicKeySize:
			alg = AlgMLDSA65
		case mldsa87.PublicKeySize:
			alg = AlgMLDSA87
		default:
			return nil, fmt.Errorf("cannot determine MLDSA parameter set for key %q: unexpected public key length %d", key.KeyId, len(raw))
		}
	}

	switch alg {
	case AlgMLDSA44:
		if len(raw) != mldsa44.PublicKeySize {
			return nil, fmt.Errorf("invalid MLDSA44 public key length %d (want %d) for key %q", len(raw), mldsa44.PublicKeySize, key.KeyId)
		}
		pk := new(mldsa44.PublicKey)
		if err := pk.UnmarshalBinary(raw); err != nil {
			return nil, fmt.Errorf("invalid MLDSA44 public key %q: %w", key.KeyId, err)
		}
		return pk, nil
	case AlgMLDSA65:
		if len(raw) != mldsa65.PublicKeySize {
			return nil, fmt.Errorf("invalid MLDSA65 public key length %d (want %d) for key %q", len(raw), mldsa65.PublicKeySize, key.KeyId)
		}
		pk := new(mldsa65.PublicKey)
		if err := pk.UnmarshalBinary(raw); err != nil {
			return nil, fmt.Errorf("invalid MLDSA65 public key %q: %w", key.KeyId, err)
		}
		return pk, nil
	case AlgMLDSA87:
		if len(raw) != mldsa87.PublicKeySize {
			return nil, fmt.Errorf("invalid MLDSA87 public key length %d (want %d) for key %q", len(raw), mldsa87.PublicKeySize, key.KeyId)
		}
		pk := new(mldsa87.PublicKey)
		if err := pk.UnmarshalBinary(raw); err != nil {
			return nil, fmt.Errorf("invalid MLDSA87 public key %q: %w", key.KeyId, err)
		}
		return pk, nil
	default:
		return nil, fmt.Errorf("unsupported MLDSA algorithm %q for key %q", key.Algorithm, key.KeyId)
	}
}

func normalizeMLDSAAlg(s string) string {
	return strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(s), "-", ""))
}

func decodeJwkBase64(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("empty key material")
	}
	if raw, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return raw, nil
	}
	if raw, err := base64.URLEncoding.DecodeString(s); err == nil {
		return raw, nil
	}
	if raw, err := base64.StdEncoding.DecodeString(s); err == nil {
		return raw, nil
	}
	return nil, errors.New("invalid base64url encoding")
}

func isP256CurveName(crv string) bool {
	switch strings.ToLower(strings.TrimSpace(crv)) {
	case "p-256", "p256", "secp256r1", "prime256v1":
		return true
	default:
		return false
	}
}

func rejectP256PublicKey(pub any) error {
	if ec, ok := pub.(*ecdsa.PublicKey); ok && ec != nil && ec.Curve == elliptic.P256() {
		return ErrUnsupportedP256
	}
	return nil
}
