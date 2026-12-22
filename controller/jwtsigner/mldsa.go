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

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/golang-jwt/jwt/v5"
)

const (
	// AlgMLDSA44, AlgMLDSA65, and AlgMLDSA87 are the canonical JOSE `alg` values for FIPS 204 ML-DSA.
	AlgMLDSA44 = "MLDSA44"
	AlgMLDSA65 = "MLDSA65"
	AlgMLDSA87 = "MLDSA87"
)

type signingMethodMLDSA struct {
	alg    string
	params mldsa.Parameters
}

// SigningMethodMLDSA44, SigningMethodMLDSA65, and SigningMethodMLDSA87 implement
// jwt.SigningMethod for FIPS 204 ML-DSA parameter sets (pure ML-DSA, empty context),
// supporting both Go stdlib crypto/mldsa and cloudflare/circl key types.
var (
	SigningMethodMLDSA44 jwt.SigningMethod = signingMethodMLDSA{alg: AlgMLDSA44, params: mldsa.MLDSA44()}
	SigningMethodMLDSA65 jwt.SigningMethod = signingMethodMLDSA{alg: AlgMLDSA65, params: mldsa.MLDSA65()}
	SigningMethodMLDSA87 jwt.SigningMethod = signingMethodMLDSA{alg: AlgMLDSA87, params: mldsa.MLDSA87()}
)

func init() {
	jwt.RegisterSigningMethod(AlgMLDSA44, func() jwt.SigningMethod { return SigningMethodMLDSA44 })
	jwt.RegisterSigningMethod(AlgMLDSA65, func() jwt.SigningMethod { return SigningMethodMLDSA65 })
	jwt.RegisterSigningMethod(AlgMLDSA87, func() jwt.SigningMethod { return SigningMethodMLDSA87 })
	jwt.RegisterSigningMethod("ML-DSA-44", func() jwt.SigningMethod { return signingMethodMLDSA{alg: "ML-DSA-44", params: mldsa.MLDSA44()} })
	jwt.RegisterSigningMethod("ML-DSA-65", func() jwt.SigningMethod { return signingMethodMLDSA{alg: "ML-DSA-65", params: mldsa.MLDSA65()} })
	jwt.RegisterSigningMethod("ML-DSA-87", func() jwt.SigningMethod { return signingMethodMLDSA{alg: "ML-DSA-87", params: mldsa.MLDSA87()} })
}

func (m signingMethodMLDSA) Alg() string { return m.alg }

func (m signingMethodMLDSA) Sign(signingString string, key any) ([]byte, error) {
	msg := []byte(signingString)
	if sk, ok := key.(*mldsa.PrivateKey); ok {
		if sk.PublicKey().Parameters() != m.params {
			return nil, jwt.ErrInvalidKeyType
		}
		return sk.Sign(rand.Reader, msg, nil)
	}

	switch m.params {
	case mldsa.MLDSA44():
		sk, ok := key.(*mldsa44.PrivateKey)
		if !ok {
			return nil, jwt.ErrInvalidKeyType
		}
		sig := make([]byte, mldsa44.SignatureSize)
		if err := mldsa44.SignTo(sk, msg, nil, false, sig); err != nil {
			return nil, err
		}
		return sig, nil
	case mldsa.MLDSA65():
		sk, ok := key.(*mldsa65.PrivateKey)
		if !ok {
			return nil, jwt.ErrInvalidKeyType
		}
		sig := make([]byte, mldsa65.SignatureSize)
		if err := mldsa65.SignTo(sk, msg, nil, false, sig); err != nil {
			return nil, err
		}
		return sig, nil
	case mldsa.MLDSA87():
		sk, ok := key.(*mldsa87.PrivateKey)
		if !ok {
			return nil, jwt.ErrInvalidKeyType
		}
		sig := make([]byte, mldsa87.SignatureSize)
		if err := mldsa87.SignTo(sk, msg, nil, false, sig); err != nil {
			return nil, err
		}
		return sig, nil
	default:
		return nil, jwt.ErrInvalidKeyType
	}
}

func (m signingMethodMLDSA) Verify(signingString string, sig []byte, key any) error {
	msg := []byte(signingString)
	if pk, ok := key.(*mldsa.PublicKey); ok {
		if pk.Parameters() != m.params {
			return jwt.ErrInvalidKeyType
		}
		if err := mldsa.Verify(pk, msg, sig, nil); err != nil {
			return jwt.ErrSignatureInvalid
		}
		return nil
	}

	switch m.params {
	case mldsa.MLDSA44():
		pk, ok := key.(*mldsa44.PublicKey)
		if !ok {
			return jwt.ErrInvalidKeyType
		}
		if len(sig) != mldsa44.SignatureSize || !mldsa44.Verify(pk, msg, nil, sig) {
			return jwt.ErrSignatureInvalid
		}
		return nil
	case mldsa.MLDSA65():
		pk, ok := key.(*mldsa65.PublicKey)
		if !ok {
			return jwt.ErrInvalidKeyType
		}
		if len(sig) != mldsa65.SignatureSize || !mldsa65.Verify(pk, msg, nil, sig) {
			return jwt.ErrSignatureInvalid
		}
		return nil
	case mldsa.MLDSA87():
		pk, ok := key.(*mldsa87.PublicKey)
		if !ok {
			return jwt.ErrInvalidKeyType
		}
		if len(sig) != mldsa87.SignatureSize || !mldsa87.Verify(pk, msg, nil, sig) {
			return jwt.ErrSignatureInvalid
		}
		return nil
	default:
		return jwt.ErrInvalidKeyType
	}
}
