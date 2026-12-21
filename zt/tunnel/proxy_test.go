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

func TestDialOnlyProxyOptions(t *testing.T) {
	for _, tc := range []struct {
		flags []string
		ok    bool
	}{
		{[]string{"git.hanzo:33222"}, true},
		{[]string{"--bind", "127.0.0.1", "git.hanzo:33222:tcp", "ssh.hanzo:33223"}, true},
		{nil, false},
		{[]string{"--bind", "0.0.0.0", "git.hanzo:33222"}, false},
		{[]string{"--bind", "192.0.2.1", "git.hanzo:33222"}, false},
		{[]string{"--bind", "::ffff:127.0.0.1", "git.hanzo:33222"}, false},
		{[]string{"git.hanzo:0"}, false},
		{[]string{"git.hanzo:65536"}, false},
		{[]string{"git.hanzo:22:udp"}, false},
		{[]string{"git.hanzo:22:tcp:foo"}, false},
		{[]string{"git.hanzo:22", "git.hanzo:23"}, false},
		{[]string{"git.hanzo:22", "ssh.hanzo:22"}, false},
		{[]string{"git.hanzo:22", "ssh.hanzo:022"}, false},
		{[]string{"git.hanzo"}, false},
		{[]string{":22"}, false},
		{[]string{" git.hanzo:22"}, false},
		{[]string{"*:22"}, false},
	} {
		cmd := NewProxyCmd()
		if err := cmd.ParseFlags(append([]string{"--dial-only"}, tc.flags...)); err != nil {
			t.Fatal(err)
		}
		ip, names, err := proxyOptions(cmd, cmd.Flags().Args())
		if (err == nil) != tc.ok {
			t.Errorf("%v: got %v", tc.flags, err)
		}
		if tc.ok && (!ip.IsLoopback() || len(names) != cmd.Flags().NArg() || names[0] != "git.hanzo") {
			t.Errorf("%v: unsafe mapping %v %v", tc.flags, ip, names)
		}
	}
}

func TestNormalProxyPreservesDynamicMode(t *testing.T) {
	ip, names, err := proxyOptions(NewProxyCmd(), nil)
	if err != nil || names != nil || !ip.IsUnspecified() {
		t.Fatalf("got %v %v %v", ip, names, err)
	}
}
