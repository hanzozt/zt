package handler_edge_ctrl

import (
	"errors"
	"testing"

	"github.com/hanzozt/channel/v4"
	"github.com/hanzozt/zt/v2/common/pb/edge_ctrl_pb"
	"github.com/sirupsen/logrus"
	"github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/require"
)

type logTestChannel struct{ channel.Channel }

func (logTestChannel) Id() string                  { return "router" }
func (logTestChannel) Label() string               { return "router" }
func (logTestChannel) Send(channel.Sendable) error { return errors.New("closed") }

func TestRequestLoggingOmitsSessionToken(t *testing.T) {
	const token = "secret-session-token"
	hook := test.NewGlobal()
	level := logrus.GetLevel()
	logrus.SetLevel(logrus.DebugLevel)
	defer logrus.SetLevel(level)

	handler := &createCircuitHandler{baseRequestHandler: baseRequestHandler{ch: logTestChannel{}}}
	ctx := &CreateCircuitRequestContext{
		baseSessionRequestContext: baseSessionRequestContext{
			handler: handler,
			msg:     channel.NewMessage(0, nil),
		},
		req: &edge_ctrl_pb.CreateCircuitRequest{SessionToken: token},
	}

	handler.logResult(ctx, errors.New("failed"))
	handler.logResult(ctx, nil)
	handler.returnError(ctx, internalError(errors.New("failed")))

	entries := hook.AllEntries()
	require.NotEmpty(t, entries)
	for _, entry := range entries {
		line, err := entry.String()
		require.NoError(t, err)
		require.NotContains(t, line, token)
	}
}
