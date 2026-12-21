package proxy

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/hanzozt/zt/v2/tunnel"
	"github.com/hanzozt/zt/v2/tunnel/entities"
	"github.com/stretchr/testify/require"
)

// The provider owns the server side until the connection is shut down.
type testDialer struct {
	tunnel.FabricProvider
	accepted chan net.Conn
	done     chan struct{}
}

func (d *testDialer) PrepForUse(string) {}

func (d *testDialer) TunnelService(_ tunnel.Service, _ string, conn net.Conn, _ bool, _ []byte) error {
	d.accepted <- conn
	defer close(d.done)
	_, _ = io.Copy(io.Discard, conn)
	return conn.Close()
}

func TestRevokeClosesEstablishedClient(t *testing.T) {
	// Port zero is chosen by the OS for this isolated proxy test.
	name, id := "example.local", "1"
	p, err := New(DefaultAlerter{}, net.IPv4(127, 0, 0, 1), []string{name + ":0"})
	require.NoError(t, err)
	t.Cleanup(p.Stop)
	for range 2 {
		provider := &testDialer{accepted: make(chan net.Conn, 1), done: make(chan struct{})}
		service := &entities.Service{FabricProvider: provider}
		service.Name, service.ID = &name, &id
		require.NoError(t, p.Intercept(service, nil, nil))
		proxy := p.(*interceptor).services[name]
		listener := proxy.Closers["tcp"].(net.Listener)
		address := listener.Addr().(*net.TCPAddr)
		require.True(t, address.IP.IsLoopback())
		client, err := net.DialTimeout("tcp4", address.String(), 2*time.Second)
		require.NoError(t, err)
		t.Cleanup(func() { _ = client.Close() })
		select {
		case <-provider.accepted:
		case <-time.After(2 * time.Second):
			t.Fatal("local dial did not reach the test provider")
		}

		require.NoError(t, p.StopIntercepting(name, nil))
		require.NoError(t, p.StopIntercepting(name, nil))
		require.NoError(t, client.SetReadDeadline(time.Now().Add(time.Second)))
		var buf [1]byte
		_, err = client.Read(buf[:])
		require.True(t, errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed), "client survived revocation: %v", err)
		select {
		case <-provider.done:
		case <-time.After(2 * time.Second):
			t.Fatal("revoked session remained open")
		}
	}
}
