package xgress_common

import (
	"io"
	"net"
	"testing"
	"time"

	"github.com/hanzozt/sdk-golang/xgress"
	"github.com/stretchr/testify/require"
)

// The end of a circuit, with or without a FIN before it, closes the side we write to.
func TestEndOfCircuitClosesTheWriteSide(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = l.Close() }()
	dialed, err := net.Dial("tcp", l.Addr().String())
	require.NoError(t, err)
	defer func() { _ = dialed.Close() }()
	server, err := l.Accept()
	require.NoError(t, err)
	defer func() { _ = server.Close() }()
	require.NoError(t, server.SetDeadline(time.Now().Add(5*time.Second)))
	require.NoError(t, dialed.SetDeadline(time.Now().Add(5*time.Second)))

	signal, ok := any(NewXgressConn(dialed, true, false)).(xgress.SignalConnection)
	require.True(t, ok, "the xgress cannot tell the connection that the circuit ended")
	signal.FlowFromFabricToXgressClosed()
	signal.FlowFromFabricToXgressClosed()

	_, err = server.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.EOF)

	// what the server still has to say arrives
	_, err = server.Write([]byte("x"))
	require.NoError(t, err)
	_, err = io.ReadFull(dialed, make([]byte, 1))
	require.NoError(t, err)
}
