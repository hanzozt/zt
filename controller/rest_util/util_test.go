package rest_util

import (
	"crypto/tls"
	"testing"
)

func TestNewTlsConfigEnforcesPurePQ(t *testing.T) {
	cfg, err := NewTlsConfig()
	if err != nil {
		t.Fatalf("NewTlsConfig failed: %v", err)
	}
	if cfg.MinVersion != tls.VersionTLS13 || cfg.MaxVersion != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3 only, got min=%#x max=%#x", cfg.MinVersion, cfg.MaxVersion)
	}
	if len(cfg.CurvePreferences) != 1 || cfg.CurvePreferences[0] != tls.MLKEM1024 {
		t.Fatalf("expected pure MLKEM1024 curve preferences, got %v", cfg.CurvePreferences)
	}
	if !cfg.SessionTicketsDisabled {
		t.Fatal("expected SessionTicketsDisabled=true")
	}
}
