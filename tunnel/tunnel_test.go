package tunnel

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/hanzozt/edge-api/rest_model"
	"github.com/hanzozt/sdk-golang/zt/edge"
	"github.com/stretchr/testify/require"
)

// pipeZtConn is an edge.Conn backed by one end of a net.Pipe. Closing it
// locally makes Read fail with io.ErrClosedPipe, which is what a dead edge
// underlay looks like to the tunnel: an error, not a clean EOF.
type pipeZtConn struct {
	edge.Conn
	pipe net.Conn
}

func (self *pipeZtConn) Read(b []byte) (int, error)         { return self.pipe.Read(b) }
func (self *pipeZtConn) Write(b []byte) (int, error)        { return self.pipe.Write(b) }
func (self *pipeZtConn) Close() error                       { return self.pipe.Close() }
func (self *pipeZtConn) CloseWrite() error                  { return self.pipe.Close() }
func (self *pipeZtConn) LocalAddr() net.Addr                { return self.pipe.LocalAddr() }
func (self *pipeZtConn) RemoteAddr() net.Addr               { return self.pipe.RemoteAddr() }
func (self *pipeZtConn) SetDeadline(t time.Time) error      { return self.pipe.SetDeadline(t) }
func (self *pipeZtConn) SetReadDeadline(t time.Time) error  { return self.pipe.SetReadDeadline(t) }
func (self *pipeZtConn) SetWriteDeadline(t time.Time) error { return self.pipe.SetWriteDeadline(t) }
func (self *pipeZtConn) GetCircuitId() string               { return "circuit" }
func (self *pipeZtConn) GetRouterId() string                { return "router" }

// tcpPair returns both ends of a loopback TCP connection.
func tcpPair(t *testing.T) (client net.Conn, server net.Conn) {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = l.Close() }()

	accepted := make(chan net.Conn, 1)
	go func() {
		c, _ := l.Accept()
		accepted <- c
	}()
	client, err = net.Dial("tcp4", l.Addr().String())
	require.NoError(t, err)
	server = <-accepted
	require.NotNil(t, server)
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	return client, server
}

// requireEOF asserts that conn yields EOF (or a close error) within a second.
func requireEOF(t *testing.T, conn net.Conn) {
	t.Helper()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(time.Second)))
	_, err := conn.Read(make([]byte, 16))
	require.Error(t, err)
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		t.Fatalf("client conn left silent: %v", err)
	}
}

func TestRunClosesClientWhenUnderlayFails(t *testing.T) {
	for _, halfClose := range []bool{true, false} {
		client, local := tcpPair(t)
		ztLocal, ztRemote := net.Pipe()
		t.Cleanup(func() { _ = ztRemote.Close() })
		zt := &pipeZtConn{pipe: ztLocal}

		done := make(chan struct{})
		go func() {
			Run(zt, local, halfClose)
			close(done)
		}()

		// the edge underlay dies while the client is idle and never closes
		_ = ztLocal.Close()

		requireEOF(t, client)
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatalf("Run did not return after underlay failure (halfClose=%v)", halfClose)
		}
	}
}

func TestRunHalfClosePropagatesCleanEOF(t *testing.T) {
	client, local := tcpPair(t)
	ztLocal, ztRemote := net.Pipe()
	zt := &pipeZtConn{pipe: ztLocal}

	done := make(chan struct{})
	go func() {
		Run(zt, local, true)
		close(done)
	}()

	go func() {
		_, _ = ztRemote.Write([]byte("SSH-2.0-test\r\n"))
		_ = ztRemote.Close() // clean EOF from the far side
	}()

	got, err := io.ReadAll(client)
	require.NoError(t, err)
	require.Equal(t, "SSH-2.0-test\r\n", string(got))

	_ = client.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Run did not return after both sides closed")
	}
}

type failingProvider struct {
	err error
}

func (self *failingProvider) PrepForUse(string) {}
func (self *failingProvider) GetCurrentIdentity() (*rest_model.IdentityDetail, error) {
	return nil, self.err
}
func (self *failingProvider) GetCurrentIdentityWithBackoff() (*rest_model.IdentityDetail, error) {
	return nil, self.err
}
func (self *failingProvider) TunnelService(Service, string, net.Conn, bool, []byte) error {
	return self.err
}
func (self *failingProvider) HostService(HostingContext) (HostControl, error) {
	return nil, self.err
}

type testService struct{}

func (testService) GetName() string               { return "svc" }
func (testService) GetId() string                 { return "svc-id" }
func (testService) GetDialTimeout() time.Duration { return time.Second }
func (testService) IsEncryptionRequired() bool    { return true }

func TestDialAndRunClosesClientOnDialFailure(t *testing.T) {
	client, local := tcpPair(t)
	provider := &failingProvider{err: errors.New("service unavailable")}

	done := make(chan struct{})
	go func() {
		DialAndRun(provider, testService{}, "", local, map[string]string{}, true)
		close(done)
	}()

	requireEOF(t, client)
	<-done
}
