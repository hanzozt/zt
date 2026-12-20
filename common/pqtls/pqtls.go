// Copyright 2026 Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package pqtls

import (
	"crypto/tls"
	"slices"

	"github.com/hanzozt/identity"
)

// DefaultCurves are the unconditional strict post-quantum TLS 1.3 key exchange
// groups enforced across Hanzo ZT listeners and dialers (pure ML-KEM-1024 only;
// zero hybrid fallback, zero classical EC/P-256/X25519, zero TLS 1.2, zero env vars).
var DefaultCurves = []tls.CurveID{
	tls.MLKEM1024,
}

// HybridPQInteropCurves may be enabled ONLY through an explicit typed opt-out
// ([EnforceHybridPQInterop] / [WrapIdentityWithHybridPQInterop]) when
// interoperating with peers that support X25519MLKEM768 but not pure ML-KEM-1024.
// Classical X25519/P-256 and TLS 1.2 remain unconditionally rejected.
var HybridPQInteropCurves = []tls.CurveID{
	tls.MLKEM1024,
	tls.X25519MLKEM768,
}

// NewConfig returns a new strict pure post-quantum TLS 1.3 *tls.Config
// enforcing ML-KEM-1024 only.
func NewConfig() *tls.Config {
	return EnforceStrictPQ(&tls.Config{})
}

// EnforceStrictPQ pins cfg to TLS 1.3 and pure ML-KEM-1024 key exchange,
// disables session tickets, clears any legacy TLS 1.2 cipher suites, and wraps
// GetConfigForClient so dynamic reloads cannot downgrade to hybrid or classical TLS.
func EnforceStrictPQ(cfg *tls.Config) *tls.Config {
	return enforceCurves(cfg, DefaultCurves)
}

// EnforceHybridPQInterop is an explicit typed opt-out that allows hybrid
// X25519MLKEM768 alongside ML-KEM-1024 on TLS 1.3 (still zero classical
// X25519/P-256 fallback and zero TLS 1.2).
//
// Security warning: Hanzo ZT defaults to pure ML-KEM-1024 everywhere. Call this
// ONLY at explicit interop boundaries with peers that do not yet support pure
// ML-KEM-1024; never enable via environment variables.
func EnforceHybridPQInterop(cfg *tls.Config) *tls.Config {
	return enforceCurves(cfg, HybridPQInteropCurves)
}

func enforceCurves(cfg *tls.Config, curves []tls.CurveID) *tls.Config {
	if cfg == nil {
		return nil
	}
	applyPQ(cfg, curves)
	if orig := cfg.GetConfigForClient; orig != nil {
		cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			resolved, err := orig(hello)
			if err != nil || resolved == nil {
				return resolved, err
			}
			applyPQ(resolved, curves)
			return resolved, nil
		}
	}
	return cfg
}

func applyPQ(cfg *tls.Config, curves []tls.CurveID) {
	cfg.MinVersion = tls.VersionTLS13
	cfg.MaxVersion = tls.VersionTLS13
	cfg.SessionTicketsDisabled = true
	cfg.CipherSuites = nil
	cfg.CurvePreferences = slices.Clone(curves)
}

type pqIdentity struct {
	identity.Identity
	curves []tls.CurveID
}

// WrapIdentity wraps an identity.Identity so ServerTLSConfig and ClientTLSConfig
// unconditionally enforce strict pure ML-KEM-1024 TLS 1.3 out of the box.
func WrapIdentity(id identity.Identity) identity.Identity {
	if id == nil {
		return nil
	}
	if w, ok := id.(*pqIdentity); ok && slices.Equal(w.curves, DefaultCurves) {
		return id
	}
	return &pqIdentity{Identity: id, curves: DefaultCurves}
}

// WrapIdentityWithHybridPQInterop is an explicit typed opt-out wrapping an
// identity.Identity with [EnforceHybridPQInterop] for peers that require
// X25519MLKEM768 hybrid interop alongside ML-KEM-1024.
func WrapIdentityWithHybridPQInterop(id identity.Identity) identity.Identity {
	if id == nil {
		return nil
	}
	return &pqIdentity{Identity: id, curves: HybridPQInteropCurves}
}

func (s *pqIdentity) ServerTLSConfig() *tls.Config {
	return enforceCurves(s.Identity.ServerTLSConfig(), s.curves)
}

func (s *pqIdentity) ClientTLSConfig() *tls.Config {
	return enforceCurves(s.Identity.ClientTLSConfig(), s.curves)
}
