package proxy

import (
	"errors"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/hanzozt/edge-api/rest_model"
	"github.com/hanzozt/zt/v2/tunnel"
	"github.com/hanzozt/zt/v2/tunnel/entities"
	"github.com/stretchr/testify/require"
)

// silentProvider accepts every tunnel and then never answers, like a circuit
// whose far end is gone. It hands each client conn to the test.
type silentProvider struct {
	conns chan net.Conn
}

func (self *silentProvider) PrepForUse(string) {}
func (self *silentProvider) GetCurrentIdentity() (*rest_model.IdentityDetail, error) {
	return nil, errors.New("unused")
}
func (self *silentProvider) GetCurrentIdentityWithBackoff() (*rest_model.IdentityDetail, error) {
	return nil, errors.New("unused")
}
func (self *silentProvider) TunnelService(_ tunnel.Service, _ string, conn net.Conn, _ bool, _ []byte) error {
	self.conns <- conn
	_, err := io.Copy(io.Discard, conn) // blocks until the conn is closed
	return err
}
func (self *silentProvider) HostService(tunnel.HostingContext) (tunnel.HostControl, error) {
	return nil, errors.New("unused")
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	port := l.Addr().(*net.TCPAddr).Port
	require.NoError(t, l.Close())
	return port
}

func newTunnelService(provider tunnel.FabricProvider) *entities.Service {
	name, id := "git.hanzo", "svc-id"
	return &entities.Service{
		FabricProvider: provider,
		ServiceDetail: rest_model.ServiceDetail{
			BaseEntity: rest_model.BaseEntity{ID: &id},
			Name:       &name,
		},
		DialTimeout: time.Second,
	}
}

func dialAndWait(t *testing.T, addr string, provider *silentProvider) net.Conn {
	t.Helper()
	client, err := net.Dial("tcp4", addr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	select {
	case <-provider.conns:
	case <-time.After(time.Second):
		t.Fatal("listener did not hand the conn to the fabric")
	}
	return client
}

func requireClosed(t *testing.T, conn net.Conn) {
	t.Helper()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(time.Second)))
	_, err := conn.Read(make([]byte, 1))
	require.Error(t, err)
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		t.Fatal("client conn left silent after service stopped")
	}
}

func TestServiceUnavailableClosesConnsAndListenerReturns(t *testing.T) {
	port := freePort(t)
	addr := fmt.Sprintf("127.0.0.1:%d", port)

	interceptor, err := New(DefaultAlerter{}, net.IPv4(127, 0, 0, 1), []string{fmt.Sprintf("git.hanzo:%d", port)})
	require.NoError(t, err)
	defer interceptor.Stop()

	provider := &silentProvider{conns: make(chan net.Conn, 4)}
	require.NoError(t, interceptor.Intercept(newTunnelService(provider), nil, nil))

	client := dialAndWait(t, addr, provider)

	// the service drops out of the service list
	require.NoError(t, interceptor.StopIntercepting("git.hanzo", nil))
	requireClosed(t, client)

	_, err = net.DialTimeout("tcp4", addr, time.Second)
	require.Error(t, err, "listener must be closed while the service is unavailable")

	// the service comes back: same port, working listener
	require.NoError(t, interceptor.Intercept(newTunnelService(provider), nil, nil))
	client = dialAndWait(t, addr, provider)

	interceptor.Stop()
	requireClosed(t, client)
}

func TestConnSetClosedRejectsNewConns(t *testing.T) {
	set := newConnSet()
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	require.True(t, set.add(a))
	require.NoError(t, set.Close())

	_, err := a.Write([]byte{1})
	require.ErrorIs(t, err, io.ErrClosedPipe)

	c, d := net.Pipe()
	defer func() { _ = c.Close(); _ = d.Close() }()
	require.False(t, set.add(c))
}
