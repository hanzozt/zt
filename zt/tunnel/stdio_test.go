package tunnel

import (
	"bytes"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hanzozt/edge-api/rest_model"
	"github.com/hanzozt/sdk-golang/zt"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

func parseStdio(t *testing.T, flags ...string) (*cobra.Command, []string) {
	t.Helper()
	cmd := NewTunnelCmd(false)
	cmd.SetArgs(append([]string{"proxy"}, flags...))
	proxy, _, err := cmd.Find([]string{"proxy"})
	require.NoError(t, err)
	require.NoError(t, proxy.ParseFlags(flags))
	return proxy, proxy.Flags().Args()
}

func TestStdioAcceptsOnlyExplicitFactoryServices(t *testing.T) {
	flags := []string{"--stdio", "--dial-only", "--cli-agent=false", "--controller", "https://zt-api.hanzo.ai", "--token-command", "test-helper", "--expect-identity", "123"}
	for _, name := range []string{"git.hanzo", "ssh.hanzo"} {
		cmd, args := parseStdio(t, append(flags, name)...)
		target, err := stdioOptions(cmd, args)
		require.NoError(t, err)
		require.Equal(t, name, target.service)
		require.Equal(t, "123", target.identityID)
	}
	for _, bad := range [][]string{
		{}, {"other.hanzo"}, {"git.zt"}, {"git.hanzo:22"}, {"git.hanzo", "ssh.hanzo"},
		{"git.hanzo", "--bind", "127.0.0.1"}, {"git.hanzo", "--resolver", "udp://127.0.0.1:53"},
		{"git.hanzo", "--controller", "https://other.example"},
		{"git.hanzo", "--cli-agent=true"}, {"ssh.hanzo", "--dnsUpstream", "127.0.0.1:53"},
		{"git.hanzo", "--token-command", ""}, {"git.hanzo", "--dial-only=false"},
		{"ssh.hanzo", "--expect-identity", ""}, {"ssh.hanzo", "--identity-dir", "example"},
	} {
		cmd, args := parseStdio(t, append(flags, bad...)...)
		_, err := stdioOptions(cmd, args)
		require.Error(t, err)
	}
	require.True(t, tlsRouter("tls:router.example:1"))
	require.False(t, tlsRouter("tcp:router.example:1"))
}

func TestStdioUsesLiteralHelperArguments(t *testing.T) {
	for _, exe := range []string{"/Applications/Hanzo App/hanzo", "C:\\Program Files\\Hanzo\\hanzo.exe"} {
		cmd, args := parseStdio(t, "--stdio", "--dial-only", "git.hanzo",
			"--controller", "https://zt-api.hanzo.ai", "--expect-identity", "123",
			"--token-command", exe, "--token-arg=--as", "--token-arg=one, two", "--token-arg=auth", "--token-arg=token")
		target, err := stdioOptions(cmd, args)
		require.NoError(t, err)
		require.Equal(t, []string{exe, "--as", "one, two", "auth", "token"}, target.command)
	}
	cmd, args := parseStdio(t, "--token-arg=auth")
	require.ErrorContains(t, runProxy(cmd, args), "require --stdio")
}

func streamService(id, name string, permissions ...string) rest_model.ServiceDetail {
	var s rest_model.ServiceDetail
	s.ID, s.Name = &id, &name
	for _, p := range permissions {
		s.Permissions = append(s.Permissions, rest_model.DialBind(p))
	}
	return s
}

func TestStdioChecksChildIdentityAndAllPermissions(t *testing.T) {
	target := stdioTarget{identityID: "a", service: "git.hanzo"}
	id := "a"
	identity := &rest_model.IdentityDetail{}
	identity.ID = &id
	git := streamService("1", "git.hanzo", "Dial")
	shell := streamService("2", "ssh.hanzo", "Dial")
	allowed := []rest_model.ServiceDetail{git, shell}
	got, err := target.authorize(identity, allowed)
	require.NoError(t, err)
	require.Equal(t, "1", got)
	for _, bad := range [][]rest_model.ServiceDetail{
		nil, {shell}, {git, git}, {git, {}},
		{git, streamService("other", "different", "Bind")},
		{streamService("1", "git.hanzo", "Dial", "Bind")},
		{streamService("1", "git.hanzo")},
	} {
		_, err := target.authorize(identity, bad)
		require.Error(t, err)
	}
	id = "b"
	_, err = target.authorize(identity, allowed)
	require.Error(t, err)
}

func TestStdioGatesRevocationAndRename(t *testing.T) {
	git := streamService("1", "git.hanzo", "Dial")
	shell := streamService("2", "ssh.hanzo", "Dial")
	for _, change := range []rest_model.ServiceDetail{
		streamService("1", "different.hanzo", "Dial"),
		streamService("3", "git.hanzo", "Dial"),
		streamService("2", "ssh.hanzo", "Bind"),
		streamService("1", "git.hanzo", "Bind"),
		{},
	} {
		watch := &dialWatch{service: "git.hanzo", revoked: make(chan struct{})}
		watch.update(zt.ServiceAdded, &git)
		watch.update(zt.ServiceRemoved, &shell)
		require.NoError(t, watch.pin("1"))
		watch.update(zt.ServiceChanged, &change)
		watch.update(zt.ServiceRemoved, &git)
		require.Error(t, watch.pin("1"))
	}
	watch := &dialWatch{service: "git.hanzo", revoked: make(chan struct{})}
	watch.update(zt.ServiceAdded, &git)
	require.Error(t, watch.pin("2"))
}

type pipeStream struct {
	net.Conn
	once sync.Once
	end  chan struct{}
}

func (p *pipeStream) CloseWrite() error {
	p.once.Do(func() { close(p.end) })
	return nil
}

func TestStdioForwardsBytesAndDrainsAfterHalfClose(t *testing.T) {
	client, peer := net.Pipe()
	defer peer.Close()
	require.NoError(t, peer.SetDeadline(time.Now().Add(3*time.Second)))
	stream := &pipeStream{Conn: client, end: make(chan struct{})}
	result := make(chan error, 1)
	var out bytes.Buffer
	go func() {
		result <- copyStdio(strings.NewReader("abc\x00"), &out, stream, make(chan struct{}))
	}()
	msg := make([]byte, 4)
	_, err := io.ReadFull(peer, msg)
	require.NoError(t, err)
	require.Equal(t, "abc\x00", string(msg))
	select {
	case <-stream.end:
	case <-time.After(2 * time.Second):
		t.Fatal("missing half-close")
	}
	_, err = io.WriteString(peer, "\x00reply")
	require.NoError(t, err)
	require.NoError(t, peer.Close())
	select {
	case err := <-result:
		require.NoError(t, err)
		require.Equal(t, "\x00reply", out.String())
	case <-time.After(2 * time.Second):
		t.Fatal("reader did not return")
	}
}

func TestStdioRevocationClosesCircuit(t *testing.T) {
	client, peer := net.Pipe()
	defer peer.Close()
	require.NoError(t, peer.SetDeadline(time.Now().Add(3*time.Second)))
	stream := &pipeStream{Conn: client, end: make(chan struct{})}
	watch := &dialWatch{service: "git.hanzo", revoked: make(chan struct{})}
	require.NoError(t, watch.pin("1"))
	input, writer := io.Pipe()
	defer input.Close()
	defer writer.Close()
	result := make(chan error, 1)
	go func() {
		result <- copyStdio(input, io.Discard, stream, watch.revoked)
	}()
	_, err := writer.Write([]byte("a"))
	require.NoError(t, err)
	_, err = io.ReadFull(peer, make([]byte, 1))
	require.NoError(t, err)
	service := streamService("1", "git.hanzo", "Dial")
	watch.update(zt.ServiceRemoved, &service)
	select {
	case err := <-result:
		require.ErrorContains(t, err, "revoked")
	case <-time.After(2 * time.Second):
		t.Fatal("revocation did not end the circuit")
	}
	_, err = peer.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.EOF)
	// A blocked stdin reader must not outlive the single circuit.
	_, err = writer.Write([]byte("b"))
	require.ErrorIs(t, err, io.ErrClosedPipe)
}
