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

func TestProxySocksFlagDefaultsEmptyAndRequiresLoopback(t *testing.T) {
	f := NewProxyCmd().Flag(socksFlag)
	if f == nil || f.DefValue != "" {
		t.Fatalf("--%s default = %v, want empty", socksFlag, f)
	}
	if NewHostCmd().Flag(socksFlag) != nil {
		t.Fatalf("host subcommand must not expose --%s", socksFlag)
	}

	for _, valid := range []string{"", "127.0.0.1:1085", "127.0.0.2:0", "[::1]:1085"} {
		got, err := proxySocks(valid)
		if err != nil || got != valid {
			t.Fatalf("proxySocks(%q) = %q, %v; want %q, nil", valid, got, err, valid)
		}
	}
	for _, invalid := range []string{"0.0.0.0:1085", "[::]:1085", ":1085", "localhost:1085", "192.168.1.1:1085", "127.0.0.1"} {
		if _, err := proxySocks(invalid); err == nil {
			t.Fatalf("proxySocks(%q) accepted non-loopback/invalid addr", invalid)
		}
	}
}

func TestProxyKeepsServicePollingEnabled(t *testing.T) {
	root := NewTunnelCmd(false)
	proxyCmd, _, err := root.Find([]string{"proxy"})
	if err != nil {
		t.Fatalf("find proxy cmd: %v", err)
	}
	if err := proxyCmd.ParseFlags([]string{"--bind", "127.0.0.1"}); err != nil {
		t.Fatalf("ParseFlags: %v", err)
	}

	prev := interceptor
	t.Cleanup(func() {
		if interceptor != nil && interceptor != prev {
			interceptor.Stop()
		}
		interceptor = prev
	})

	if err := runProxy(proxyCmd, nil); err != nil {
		t.Fatalf("runProxy: %v", err)
	}

	got, err := proxyCmd.Flags().GetUint(svcPollRateFlag)
	if err != nil {
		t.Fatalf("get --%s: %v", svcPollRateFlag, err)
	}
	if got != 15 {
		t.Fatalf("--%s after runProxy = %d, want 15", svcPollRateFlag, got)
	}
	if resolver := proxyCmd.Flag(resolverCfgFlag).Value.String(); resolver != "" {
		t.Fatalf("--%s after runProxy = %q, want empty", resolverCfgFlag, resolver)
	}
}
