/*
	Copyright NetFoundry Inc.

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

package proxy

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/hanzozt/edge-api/rest_model"
	"github.com/hanzozt/zt/v2/tunnel"
	"github.com/hanzozt/zt/v2/tunnel/entities"
)

type socksStubProvider struct {
	mu          sync.Mutex
	lastService string
	lastAppInfo map[string]string
}

func (s *socksStubProvider) PrepForUse(string) {}
func (s *socksStubProvider) GetCurrentIdentity() (*rest_model.IdentityDetail, error) {
	return &rest_model.IdentityDetail{}, nil
}
func (s *socksStubProvider) GetCurrentIdentityWithBackoff() (*rest_model.IdentityDetail, error) {
	return s.GetCurrentIdentity()
}
func (s *socksStubProvider) HostService(tunnel.HostingContext) (tunnel.HostControl, error) {
	return nil, nil
}
func (s *socksStubProvider) TunnelService(service tunnel.Service, _ string, conn net.Conn, _ bool, appInfo []byte) error {
	defer func() { _ = conn.Close() }()

	info := map[string]string{}
	if len(appInfo) > 0 {
		_ = json.Unmarshal(appInfo, &info)
	}
	s.mu.Lock()
	s.lastService = service.GetName()
	s.lastAppInfo = info
	s.mu.Unlock()

	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return err
	}
	_, err := conn.Write([]byte("pong:" + service.GetName()))
	return err
}

func newTestService(provider tunnel.FabricProvider, name string, interceptCfg *entities.InterceptV1Config) *entities.Service {
	id := "id-" + name
	svcName := name
	return &entities.Service{
		FabricProvider: provider,
		ServiceDetail: rest_model.ServiceDetail{
			BaseEntity: rest_model.BaseEntity{ID: &id},
			Name:       &svcName,
		},
		InterceptV1Config: interceptCfg,
	}
}

func TestValidateSocksAddr(t *testing.T) {
	for _, valid := range []string{"127.0.0.1:1085", "127.0.0.1:0", "127.0.0.2:9000", "[::1]:1085"} {
		if err := ValidateSocksAddr(valid); err != nil {
			t.Fatalf("ValidateSocksAddr(%q) failed: %v", valid, err)
		}
	}
	for _, invalid := range []string{
		"",
		"127.0.0.1",
		":1085",
		"0.0.0.0:1085",
		"[::]:1085",
		"localhost:1085",
		"192.168.1.10:1085",
		"10.0.0.1:1085",
		"127.0.0.1:70000",
		"127.0.0.1:-1",
		"127.0.0.1:ssh",
	} {
		if err := ValidateSocksAddr(invalid); err == nil {
			t.Fatalf("ValidateSocksAddr(%q) succeeded, want error", invalid)
		}
	}

	ic, err := New(DefaultAlerter{}, net.IPv4(127, 0, 0, 1), nil)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	p := ic.(*interceptor)
	if err := p.EnableSocks("0.0.0.0:1085"); err == nil {
		t.Fatal("EnableSocks accepted non-loopback address 0.0.0.0:1085")
	}
	if p.SocksAddr() != nil {
		t.Fatalf("SocksAddr() = %v, want nil after rejected EnableSocks", p.SocksAddr())
	}
}

func TestResolveService(t *testing.T) {
	ic, err := New(DefaultAlerter{}, net.IPv4(127, 0, 0, 1), nil)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	p := ic.(*interceptor)
	provider := &socksStubProvider{}

	svcs := []*entities.Service{
		newTestService(provider, "git.hanzo", nil),
		newTestService(provider, "ssh.dgx.hanzo", nil),
		newTestService(provider, "ssh.evo.lux", nil),
		newTestService(provider, "ssh.ambig.lux", nil),
		newTestService(provider, "ssh.ambig.zoo", nil),
		newTestService(provider, "api.lux", nil),
		newTestService(provider, "db.lux", nil),
		newTestService(provider, "db.zoo", nil),
		newTestService(provider, "custom.app", &entities.InterceptV1Config{
			Addresses:  []string{"internal.example.com", "10.99.0.1"},
			PortRanges: []*entities.PortRange{{Low: 443, High: 443}},
		}),
		newTestService(provider, "anyport.app", &entities.InterceptV1Config{
			Addresses: []string{"anyport.internal"},
		}),
	}
	for _, svc := range svcs {
		if err := p.Intercept(svc, nil, nil); err != nil {
			t.Fatalf("Intercept(%s) failed: %v", svc.GetName(), err)
		}
	}

	cases := []struct {
		host string
		port uint16
		want string
	}{
		{"git.hanzo", 22, "git.hanzo"},
		{"GIT.HANZO.", 22, "git.hanzo"},
		{"git.hanzo.zt", 22, "git.hanzo"},
		{"git.zt", 22, "git.hanzo"},
		{"git.zt", 443, "git.hanzo"},
		{"dgx.zt", 22, "ssh.dgx.hanzo"},
		{"dgx.zt", 80, ""},
		{"ssh.dgx.zt", 22, "ssh.dgx.hanzo"},
		{"ssh.dgx.hanzo", 22, "ssh.dgx.hanzo"},
		{"ssh.dgx.hanzo.zt", 22, "ssh.dgx.hanzo"},
		{"evo.zt", 22, "ssh.evo.lux"},
		{"ssh.evo.zt", 22, "ssh.evo.lux"},
		{"ambig.zt", 22, ""},
		{"ssh.ambig.zt", 22, ""},
		{"api.zt", 443, "api.lux"},
		{"db.zt", 5432, ""},
		{"internal.example.com", 443, "custom.app"},
		{"internal.example.com", 80, ""},
		{"10.99.0.1", 443, "custom.app"},
		{"anyport.internal", 8080, "anyport.app"},
		{"unknown.zt", 22, ""},
		{"", 22, ""},
	}

	for _, tc := range cases {
		got := p.resolveService(tc.host, tc.port)
		gotName := ""
		if got != nil {
			gotName = got.GetName()
		}
		if gotName != tc.want {
			t.Errorf("resolveService(%q, %d) = %q, want %q", tc.host, tc.port, gotName, tc.want)
		}
	}

	if err := p.StopIntercepting("git.hanzo", nil); err != nil {
		t.Fatalf("StopIntercepting failed: %v", err)
	}
	if got := p.resolveService("git.zt", 22); got != nil {
		t.Fatalf("resolveService(git.zt, 22) after StopIntercepting = %q, want nil", got.GetName())
	}
}

func dialSocksDomain(t *testing.T, addr, host string, port uint16) (net.Conn, [10]byte) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

	if _, err := conn.Write([]byte{socks5Version, 1, socks5AuthNone}); err != nil {
		_ = conn.Close()
		t.Fatalf("write greeting: %v", err)
	}
	var methodReply [2]byte
	if _, err := io.ReadFull(conn, methodReply[:]); err != nil {
		_ = conn.Close()
		t.Fatalf("read greeting reply: %v", err)
	}
	if methodReply != [2]byte{socks5Version, socks5AuthNone} {
		_ = conn.Close()
		t.Fatalf("method reply = %v, want [5 0]", methodReply)
	}

	req := make([]byte, 0, 4+1+len(host)+2)
	req = append(req, socks5Version, socks5CmdConnect, 0x00, socks5AtypDomain, byte(len(host)))
	req = append(req, []byte(host)...)
	req = binary.BigEndian.AppendUint16(req, port)
	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		t.Fatalf("write connect req: %v", err)
	}

	var reply [10]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		_ = conn.Close()
		t.Fatalf("read connect reply: %v", err)
	}
	return conn, reply
}

func TestSocks5HandshakeAndRouting(t *testing.T) {
	ic, err := NewWithSocks(DefaultAlerter{}, net.IPv4(127, 0, 0, 1), nil, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("NewWithSocks failed: %v", err)
	}
	defer ic.Stop()
	p := ic.(*interceptor)

	provider := &socksStubProvider{}
	for _, svc := range []*entities.Service{
		newTestService(provider, "git.hanzo", nil),
		newTestService(provider, "ssh.dgx.hanzo", nil),
		newTestService(provider, "custom.app", &entities.InterceptV1Config{
			Addresses:  []string{"10.99.0.1"},
			PortRanges: []*entities.PortRange{{Low: 443, High: 443}},
		}),
	} {
		if err := p.Intercept(svc, nil, nil); err != nil {
			t.Fatalf("Intercept(%s): %v", svc.GetName(), err)
		}
	}

	addr := p.SocksAddr().String()

	t.Run("domain git.zt resolves to git.hanzo", func(t *testing.T) {
		conn, reply := dialSocksDomain(t, addr, "git.zt", 22)
		defer func() { _ = conn.Close() }()

		wantReply := [10]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
		if reply != wantReply {
			t.Fatalf("reply = %v, want %v", reply, wantReply)
		}
		if _, err := conn.Write([]byte("ping")); err != nil {
			t.Fatalf("write payload: %v", err)
		}
		got, err := io.ReadAll(conn)
		if err != nil {
			t.Fatalf("read payload: %v", err)
		}
		if !bytes.Equal(got, []byte("pong:git.hanzo")) {
			t.Fatalf("payload = %q, want %q", got, "pong:git.hanzo")
		}
		provider.mu.Lock()
		defer provider.mu.Unlock()
		if provider.lastAppInfo[tunnel.DestinationHostname] != "git.zt" || provider.lastAppInfo[tunnel.DestinationPortKey] != "22" {
			t.Fatalf("appInfo = %v, want dst_hostname=git.zt dst_port=22", provider.lastAppInfo)
		}
	})

	t.Run("domain dgx.zt:22 resolves to ssh.dgx.hanzo", func(t *testing.T) {
		conn, reply := dialSocksDomain(t, addr, "dgx.zt", 22)
		defer func() { _ = conn.Close() }()
		if reply[1] != socks5RepSucceeded {
			t.Fatalf("reply code = %d, want %d", reply[1], socks5RepSucceeded)
		}
		if _, err := conn.Write([]byte("ping")); err != nil {
			t.Fatalf("write payload: %v", err)
		}
		got, err := io.ReadAll(conn)
		if err != nil {
			t.Fatalf("read payload: %v", err)
		}
		if !bytes.Equal(got, []byte("pong:ssh.dgx.hanzo")) {
			t.Fatalf("payload = %q, want %q", got, "pong:ssh.dgx.hanzo")
		}
	})

	t.Run("ipv4 ATYP=0x01 resolves via InterceptV1Config", func(t *testing.T) {
		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial %s: %v", addr, err)
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

		if _, err := conn.Write([]byte{socks5Version, 1, socks5AuthNone}); err != nil {
			t.Fatalf("write greeting: %v", err)
		}
		var methodReply [2]byte
		if _, err := io.ReadFull(conn, methodReply[:]); err != nil {
			t.Fatalf("read method reply: %v", err)
		}
		req := []byte{socks5Version, socks5CmdConnect, 0x00, socks5AtypIPv4, 10, 99, 0, 1, 0x01, 0xBB}
		if _, err := conn.Write(req); err != nil {
			t.Fatalf("write ipv4 req: %v", err)
		}
		var reply [10]byte
		if _, err := io.ReadFull(conn, reply[:]); err != nil {
			t.Fatalf("read reply: %v", err)
		}
		if reply[1] != socks5RepSucceeded {
			t.Fatalf("reply code = %d, want %d", reply[1], socks5RepSucceeded)
		}
		if _, err := conn.Write([]byte("ping")); err != nil {
			t.Fatalf("write payload: %v", err)
		}
		got, err := io.ReadAll(conn)
		if err != nil {
			t.Fatalf("read payload: %v", err)
		}
		if !bytes.Equal(got, []byte("pong:custom.app")) {
			t.Fatalf("payload = %q, want %q", got, "pong:custom.app")
		}
	})

	t.Run("unknown service returns host unreachable 0x04", func(t *testing.T) {
		conn, reply := dialSocksDomain(t, addr, "doesnotexist.zt", 22)
		defer func() { _ = conn.Close() }()
		wantReply := [10]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
		if reply != wantReply {
			t.Fatalf("reply = %v, want %v", reply, wantReply)
		}
	})

	t.Run("unsupported auth returns 0xFF", func(t *testing.T) {
		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial %s: %v", addr, err)
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

		if _, err := conn.Write([]byte{socks5Version, 1, 0x02}); err != nil {
			t.Fatalf("write greeting: %v", err)
		}
		var reply [2]byte
		if _, err := io.ReadFull(conn, reply[:]); err != nil {
			t.Fatalf("read reply: %v", err)
		}
		if reply != [2]byte{socks5Version, socks5AuthNoAccept} {
			t.Fatalf("reply = %v, want [5 255]", reply)
		}
	})

	t.Run("unsupported command returns 0x07", func(t *testing.T) {
		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial %s: %v", addr, err)
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

		if _, err := conn.Write([]byte{socks5Version, 1, socks5AuthNone}); err != nil {
			t.Fatalf("write greeting: %v", err)
		}
		var methodReply [2]byte
		if _, err := io.ReadFull(conn, methodReply[:]); err != nil {
			t.Fatalf("read method reply: %v", err)
		}
		if _, err := conn.Write([]byte{socks5Version, 0x02, 0x00, socks5AtypIPv4, 127, 0, 0, 1, 0, 80}); err != nil {
			t.Fatalf("write req: %v", err)
		}
		var reply [10]byte
		if _, err := io.ReadFull(conn, reply[:]); err != nil {
			t.Fatalf("read reply: %v", err)
		}
		if reply[1] != socks5RepCommandNotSupported {
			t.Fatalf("reply code = %d, want %d", reply[1], socks5RepCommandNotSupported)
		}
	})

	t.Run("unsupported atyp returns 0x08", func(t *testing.T) {
		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial %s: %v", addr, err)
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

		if _, err := conn.Write([]byte{socks5Version, 1, socks5AuthNone}); err != nil {
			t.Fatalf("write greeting: %v", err)
		}
		var methodReply [2]byte
		if _, err := io.ReadFull(conn, methodReply[:]); err != nil {
			t.Fatalf("read method reply: %v", err)
		}
		req := append([]byte{socks5Version, socks5CmdConnect, 0x00, 0x04}, make([]byte, 18)...)
		if _, err := conn.Write(req); err != nil {
			t.Fatalf("write req: %v", err)
		}
		var reply [10]byte
		if _, err := io.ReadFull(conn, reply[:]); err != nil {
			t.Fatalf("read reply: %v", err)
		}
		if reply[1] != socks5RepAddrTypeNotSupported {
			t.Fatalf("reply code = %d, want %d", reply[1], socks5RepAddrTypeNotSupported)
		}
	})
}

type socksFailProvider struct {
	err error
}

func (f *socksFailProvider) PrepForUse(string) {}
func (f *socksFailProvider) GetCurrentIdentity() (*rest_model.IdentityDetail, error) {
	return nil, f.err
}
func (f *socksFailProvider) GetCurrentIdentityWithBackoff() (*rest_model.IdentityDetail, error) {
	return nil, f.err
}
func (f *socksFailProvider) HostService(tunnel.HostingContext) (tunnel.HostControl, error) {
	return nil, f.err
}
func (f *socksFailProvider) TunnelService(tunnel.Service, string, net.Conn, bool, []byte) error {
	return f.err
}

func TestSocks5DialFailureClosesClient(t *testing.T) {
	ic, err := NewWithSocks(DefaultAlerter{}, net.IPv4(127, 0, 0, 1), nil, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("NewWithSocks failed: %v", err)
	}
	defer ic.Stop()
	p := ic.(*interceptor)

	provider := &socksFailProvider{err: errors.New("dial failed")}
	if err := p.Intercept(newTestService(provider, "git.hanzo", nil), nil, nil); err != nil {
		t.Fatalf("Intercept: %v", err)
	}

	conn, reply := dialSocksDomain(t, p.SocksAddr().String(), "git.zt", 22)
	defer func() { _ = conn.Close() }()
	if reply[1] != socks5RepSucceeded {
		t.Fatalf("reply code = %d, want %d", reply[1], socks5RepSucceeded)
	}
	requireClosed(t, conn)
}

func TestSocks5ServiceUnavailableClosesConnsAndReturns(t *testing.T) {
	ic, err := NewWithSocks(DefaultAlerter{}, net.IPv4(127, 0, 0, 1), nil, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("NewWithSocks failed: %v", err)
	}
	defer ic.Stop()
	p := ic.(*interceptor)

	provider := &silentProvider{conns: make(chan net.Conn, 4)}
	if err := p.Intercept(newTestService(provider, "git.hanzo", nil), nil, nil); err != nil {
		t.Fatalf("Intercept: %v", err)
	}

	addr := p.SocksAddr().String()
	conn, reply := dialSocksDomain(t, addr, "git.zt", 22)
	defer func() { _ = conn.Close() }()
	if reply[1] != socks5RepSucceeded {
		t.Fatalf("reply code = %d, want %d", reply[1], socks5RepSucceeded)
	}
	select {
	case <-provider.conns:
	case <-time.After(time.Second):
		t.Fatal("socks5 did not hand the conn to the fabric")
	}

	// Service drops out: active SOCKS5 client conn gets EOF right away.
	if err := p.StopIntercepting("git.hanzo", nil); err != nil {
		t.Fatalf("StopIntercepting: %v", err)
	}
	requireClosed(t, conn)

	// New dials while unavailable get host unreachable.
	c2, r2 := dialSocksDomain(t, addr, "git.zt", 22)
	_ = c2.Close()
	if r2[1] != socks5RepHostUnreachable {
		t.Fatalf("reply code while unavailable = %d, want %d", r2[1], socks5RepHostUnreachable)
	}

	// Service returns: SOCKS5 dials work again, and Stop() closes active conns.
	if err := p.Intercept(newTestService(provider, "git.hanzo", nil), nil, nil); err != nil {
		t.Fatalf("re-Intercept: %v", err)
	}
	c3, r3 := dialSocksDomain(t, addr, "git.zt", 22)
	defer func() { _ = c3.Close() }()
	if r3[1] != socks5RepSucceeded {
		t.Fatalf("reply code after return = %d, want %d", r3[1], socks5RepSucceeded)
	}
	select {
	case <-provider.conns:
	case <-time.After(time.Second):
		t.Fatal("socks5 did not hand the conn to the fabric after service return")
	}

	ic.Stop()
	requireClosed(t, c3)
}
