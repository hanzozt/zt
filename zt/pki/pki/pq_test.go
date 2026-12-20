package pki

import (
	"crypto/mldsa"
	"crypto/x509"
	"testing"
)

func TestMlDsaPrivateKeyOptionsDefaultAnd87(t *testing.T) {
	k65, err := (&MlDsaPrivateKeyOptions{}).GenerateKey()
	if err != nil {
		t.Fatalf("default GenerateKey failed: %v", err)
	}
	pk65, ok := k65.(*mldsa.PrivateKey)
	if !ok {
		t.Fatalf("expected *mldsa.PrivateKey, got %T", k65)
	}
	if pk65.PublicKey().Parameters() != mldsa.MLDSA65() {
		t.Fatalf("expected ML-DSA-65 default, got %v", pk65.PublicKey().Parameters())
	}
	if _, err := x509.MarshalPKCS8PrivateKey(pk65); err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey(ML-DSA-65) failed: %v", err)
	}
	if _, err := publicKeyFromPrivate(pk65); err != nil {
		t.Fatalf("publicKeyFromPrivate(ML-DSA-65) failed: %v", err)
	}

	k87, err := (&MlDsaPrivateKeyOptions{Params: mldsa.MLDSA87()}).GenerateKey()
	if err != nil {
		t.Fatalf("ML-DSA-87 GenerateKey failed: %v", err)
	}
	pk87, ok := k87.(*mldsa.PrivateKey)
	if !ok || pk87.PublicKey().Parameters() != mldsa.MLDSA87() {
		t.Fatalf("expected ML-DSA-87 key, got %T", k87)
	}
}
