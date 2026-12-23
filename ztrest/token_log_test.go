package ztrest

import (
	"bytes"
	"testing"

	"github.com/go-openapi/runtime"
	"github.com/hanzozt/edge-api/rest_management_api_client"
	"github.com/hanzozt/edge-api/rest_management_api_client/authentication"
	"github.com/hanzozt/edge-api/rest_model"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
)

type issues struct{ token string }

func (s issues) Submit(*runtime.ClientOperation) (any, error) {
	return &authentication.AuthenticateOK{Payload: &rest_model.CurrentAPISessionDetailEnvelope{
		Data: &rest_model.CurrentAPISessionDetail{APISessionDetail: rest_model.APISessionDetail{Token: &s.token}},
	}}, nil
}

func TestAuthenticateDoesNotLogTheSessionToken(t *testing.T) {
	const token = "secret-api-session-token"
	out := &bytes.Buffer{}
	log := logrus.StandardLogger()
	was, level := log.Out, log.Level
	log.SetOutput(out)
	log.SetLevel(logrus.TraceLevel)
	t.Cleanup(func() { log.SetOutput(was); log.SetLevel(level) })

	clients := &Clients{Edge: rest_management_api_client.New(issues{token}, nil)}
	require.NoError(t, clients.Authenticate("user", "password"))
	require.NotContains(t, out.String(), token)
}
