package xgress_edge

import (
	"crypto/x509"
	"testing"
	"time"

	"github.com/hanzozt/channel/v4"
	"github.com/hanzozt/metrics"
	edgeSdk "github.com/hanzozt/sdk-golang/zt/edge"
	"github.com/hanzozt/zt/v2/router/state"
	"github.com/stretchr/testify/require"
)

type noSessionManager struct{ state.Manager }

func (noSessionManager) GetApiSessionTokenWithTimeout(string, time.Duration) *state.ApiSessionToken {
	return nil
}

func (noSessionManager) IsSyncInProgress() bool { return false }

type tokenChannel struct {
	channel.Channel
	token string
}

func (c tokenChannel) Headers() map[int32][]byte {
	return map[int32][]byte{edgeSdk.SessionTokenHeader: []byte(c.token)}
}

func (c tokenChannel) Certificates() []*x509.Certificate { return []*x509.Certificate{{}} }
func (c tokenChannel) Close() error                      { return nil }

type tokenBinding struct {
	channel.Binding
	ch channel.Channel
}

func (b tokenBinding) GetChannel() channel.Channel          { return b.ch }
func (b tokenBinding) AddCloseHandler(channel.CloseHandler) {}

func TestRejectedApiSessionErrorOmitsToken(t *testing.T) {
	const token = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ4In0.signature"
	handler := newSessionConnectHandler(noSessionManager{}, &Options{}, metrics.NewRegistry("test", nil))

	err := handler.validateApiSession(tokenBinding{ch: tokenChannel{token: token}}, &edgeClientConn{})

	require.ErrorContains(t, err, "no api session found")
	require.NotContains(t, err.Error(), token)
}
