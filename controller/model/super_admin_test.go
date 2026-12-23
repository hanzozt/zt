package model

import (
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/hanzozt/storage/boltz"
	"github.com/hanzozt/zt/v2/controller/db"
)

func pin(t *testing.T) {
	t.Helper()
	PinSuperAdmin(&SuperAdminPin{SignerId: "iam", Issuer: "https://hanzo.ai", Jwks: "https://hanzo.id/jwks", Kids: []string{"cert-hanzo-mldsa65"}})
	t.Cleanup(func() { PinSuperAdmin(nil) })
}

func verified(signer, kid string, claims map[string]any) *TokenVerificationResult {
	return published(signer, "https://hanzo.ai", "https://hanzo.id/jwks", kid, claims)
}

func published(signer, issuer, jwks, kid string, claims map[string]any) *TokenVerificationResult {
	return &TokenVerificationResult{
		TokenIssuer: &TokenIssuerExtJwt{externalJwtSigner: &db.ExternalJwtSigner{BaseExtEntity: boltz.BaseExtEntity{Id: signer},
			Issuer: &issuer, JwksEndpoint: &jwks}},
		Token:  &jwt.Token{Header: map[string]any{"kid": kid}},
		Claims: claims,
	}
}

func TestSuperAdminIsTheAdminOwnerSignedByThePinnedKey(t *testing.T) {
	pin(t)
	exp := time.Now().Add(time.Hour).Unix()
	claims := func(owner any) map[string]any { return map[string]any{"owner": owner, "exp": float64(exp)} }

	if got := superAdminUntil(verified("iam", "cert-hanzo-mldsa65", claims("admin"))); got.Unix() != exp {
		t.Fatalf("admin owner under the pinned key is not SuperAdmin: %v", got)
	}
	for name, r := range map[string]*TokenVerificationResult{
		"lux key":                   verified("iam", "cert-lux-mldsa65", claims("admin")),
		"zoo key":                   verified("iam", "cert-zoo-mldsa65", claims("admin")),
		"no kid":                    verified("iam", "", claims("admin")),
		"brand org":                 verified("iam", "cert-hanzo-mldsa65", claims("hanzo")),
		"case":                      verified("iam", "cert-hanzo-mldsa65", claims("Admin")),
		"no owner":                  verified("iam", "cert-hanzo-mldsa65", map[string]any{"exp": float64(exp)}),
		"owner list":                verified("iam", "cert-hanzo-mldsa65", claims([]any{"admin"})),
		"organization":              verified("iam", "cert-hanzo-mldsa65", map[string]any{"organization": "admin", "exp": float64(exp)}),
		"no expiry":                 verified("iam", "cert-hanzo-mldsa65", map[string]any{"owner": "admin"}),
		"other signer":              verified("other", "cert-hanzo-mldsa65", claims("admin")),
		"same kid, another key set": published("iam", "https://hanzo.ai", "https://evil.example/jwks", "cert-hanzo-mldsa65", claims("admin")),
		"same kid, another issuer":  published("iam", "https://hanzo.id", "https://hanzo.id/jwks", "cert-hanzo-mldsa65", claims("admin")),
	} {
		if got := superAdminUntil(r); !got.IsZero() {
			t.Errorf("%s: granted until %v", name, got)
		}
	}

	PinSuperAdmin(nil)
	if got := superAdminUntil(verified("iam", "cert-hanzo-mldsa65", claims("admin"))); !got.IsZero() {
		t.Error("an unpinned controller has no token SuperAdmin")
	}
}

func TestAdminNeedsTheFlagAndALiveSuperAdminSession(t *testing.T) {
	admin := &Identity{IsAdmin: true}
	live, past := time.Now().Add(time.Minute), time.Now().Add(-time.Second)

	if !IsAdmin(admin, time.Time{}) || !IsAdmin(&Identity{IsDefaultAdmin: true}, time.Time{}) {
		t.Fatal("unpinned, the identity's flags decide")
	}
	pin(t)
	if !IsAdmin(admin, live) {
		t.Fatal("a SuperAdmin session is admin")
	}
	for name, ok := range map[string]bool{
		"no token":            IsAdmin(admin, time.Time{}),
		"expired token":       IsAdmin(admin, past),
		"demoted identity":    IsAdmin(&Identity{}, live),
		"default admin flag":  IsAdmin(&Identity{IsDefaultAdmin: true}, live),
		"default, no session": IsAdmin(&Identity{IsDefaultAdmin: true, IsAdmin: true}, time.Time{}),
	} {
		if ok {
			t.Errorf("%s: granted admin", name)
		}
	}
}
