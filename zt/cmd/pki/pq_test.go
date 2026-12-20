package pki

import (
	"testing"

	"github.com/hanzozt/zt/v2/zt/pki/pki"
)

func TestObtainPrivateKeyOptionsRefusesECAndDefaultsToMlDsa(t *testing.T) {
	opts := &PKICreateOptions{}
	pkOpts, err := opts.ObtainPrivateKeyOptions()
	if err != nil {
		t.Fatalf("default ObtainPrivateKeyOptions failed: %v", err)
	}
	if _, ok := pkOpts.(*pki.MlDsaPrivateKeyOptions); !ok {
		t.Fatalf("expected *pki.MlDsaPrivateKeyOptions, got %T", pkOpts)
	}

	for _, allowed := range []string{"mldsa65", "ML-DSA-65", "mldsa87", "ML-DSA-87"} {
		opts.Flags.EcCurve = allowed
		if _, err := opts.ObtainPrivateKeyOptions(); err != nil {
			t.Fatalf("expected %s to succeed, got %v", allowed, err)
		}
	}

	for _, banned := range []string{"P224", "P256", "P-256", "P384", "P521"} {
		opts.Flags.EcCurve = banned
		if _, err := opts.ObtainPrivateKeyOptions(); err == nil {
			t.Fatalf("expected EC curve %s to be refused, but succeeded", banned)
		}
	}
}
