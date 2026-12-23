package network

import (
	"testing"

	"github.com/hanzozt/transport/v2/tls"
	"github.com/hanzozt/zt/v2/controller/change"
	"github.com/hanzozt/zt/v2/controller/model"
	"github.com/stretchr/testify/require"
)

// A link dialer proves possession of its TLS leaf only. A chain that carries
// the victim router's certificate after the attacker's own leaf must not
// verify as the victim.
func TestVerifyRouterLeafOnly(t *testing.T) {
	ctx := model.NewTestContext(t)
	defer ctx.Cleanup()
	config := newTestConfig(ctx)
	defer close(config.closeNotify)
	network, err := NewNetwork(config, ctx)
	require.NoError(t, err)

	addr, err := tls.AddressParser{}.Parse("tls:127.0.0.1:0")
	require.NoError(t, err)
	victim := model.NewRouterForTest("victim", "victim-fp", addr, nil, 0, false)
	require.NoError(t, network.Router.Create(victim, change.New()))

	require.NoError(t, network.VerifyRouter("victim", []string{"victim-fp"}))
	require.NoError(t, network.VerifyRouter("victim", []string{"victim-fp", "intermediate-fp"}))
	require.Error(t, network.VerifyRouter("victim", []string{"attacker-fp", "victim-fp"}))
	require.Error(t, network.VerifyRouter("victim", nil))
	require.Error(t, network.VerifyRouter("victim", []string{"attacker-fp"}))
}
