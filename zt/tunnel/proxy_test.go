package tunnel

import (
	"net"
	"testing"
)

func TestProxyBindDefaultsToEveryInterface(t *testing.T) {
	f := NewProxyCmd().Flag(bindFlag)
	if f == nil || f.DefValue != "0.0.0.0" {
		t.Fatalf("--bind default = %v, want 0.0.0.0", f)
	}
}

func TestProxyBindTakesIPv4Only(t *testing.T) {
	for in, want := range map[string]net.IP{"127.0.0.1": net.IPv4(127, 0, 0, 1).To4(), "0.0.0.0": net.IPv4zero.To4()} {
		got, err := proxyBind(in)
		if err != nil || !got.Equal(want) {
			t.Fatalf("proxyBind(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, in := range []string{"", "::1", "localhost", "127.0.0.1:22"} {
		if _, err := proxyBind(in); err == nil {
			t.Fatalf("proxyBind(%q) accepted", in)
		}
	}
}

func TestProxyDialOnlyFlagDefaultsFalse(t *testing.T) {
	f := NewProxyCmd().Flag(dialOnlyFlag)
	if f == nil || f.DefValue != "false" {
		t.Fatalf("--%s default = %v, want false", dialOnlyFlag, f)
	}
	if NewHostCmd().Flag(dialOnlyFlag) != nil {
		t.Fatalf("host subcommand must not expose --%s", dialOnlyFlag)
	}
}
