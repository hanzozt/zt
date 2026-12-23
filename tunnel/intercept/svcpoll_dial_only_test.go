package intercept

import (
	"net"
	"sync/atomic"
	"testing"

	"github.com/hanzozt/edge-api/rest_model"
	"github.com/hanzozt/sdk-golang/zt"
	"github.com/hanzozt/sdk-golang/zt/edge"
	"github.com/hanzozt/zt/v2/tunnel"
	"github.com/hanzozt/zt/v2/tunnel/dns"
	"github.com/hanzozt/zt/v2/tunnel/entities"
)

type stubInterceptor struct{}

func (stubInterceptor) Start(tunnel.FabricProvider) {}
func (stubInterceptor) Intercept(*entities.Service, dns.Resolver, AddressTracker) error {
	return nil
}
func (stubInterceptor) Stop()                                       {}
func (stubInterceptor) StopIntercepting(string, AddressTracker) error { return nil }

type stubHostControl struct{}

func (stubHostControl) Close() error                                          { return nil }
func (stubHostControl) UpdateCost(uint16) error                               { return nil }
func (stubHostControl) UpdatePrecedence(edge.Precedence) error                { return nil }
func (stubHostControl) UpdateCostAndPrecedence(uint16, edge.Precedence) error { return nil }
func (stubHostControl) SendHealthEvent(bool) error                            { return nil }

type stubProvider struct {
	hosted atomic.Int32
}

func (p *stubProvider) PrepForUse(string) {}
func (p *stubProvider) GetCurrentIdentity() (*rest_model.IdentityDetail, error) {
	name := "test-id"
	cost := rest_model.TerminatorCost(0)
	return &rest_model.IdentityDetail{
		Name:                     &name,
		DefaultHostingCost:       &cost,
		DefaultHostingPrecedence: rest_model.TerminatorPrecedenceDefault,
	}, nil
}
func (p *stubProvider) GetCurrentIdentityWithBackoff() (*rest_model.IdentityDetail, error) {
	return p.GetCurrentIdentity()
}
func (p *stubProvider) TunnelService(tunnel.Service, string, net.Conn, bool, []byte) error {
	return nil
}
func (p *stubProvider) HostService(tunnel.HostingContext) (tunnel.HostControl, error) {
	p.hosted.Add(1)
	return stubHostControl{}, nil
}

func bindableService() *rest_model.ServiceDetail {
	id := "svc-1"
	name := "git.hanzo"
	return &rest_model.ServiceDetail{
		BaseEntity:  rest_model.BaseEntity{ID: &id},
		Name:        &name,
		Permissions: rest_model.DialBindArray{rest_model.DialBindBind},
		Config: map[string]map[string]interface{}{
			entities.HostConfigV1: {
				"protocol": "tcp",
				"address":  "127.0.0.1",
				"port":     float64(2222),
			},
		},
	}
}

func TestServiceListenerDialOnlySkipsHosting(t *testing.T) {
	group := NewServiceListenerGroup(stubInterceptor{}, nil)
	group.SetDialOnly(true)
	listener := group.NewServiceListener()
	provider := &stubProvider{}
	listener.HandleProviderReady(provider)
	listener.HandleServicesChange(zt.ServiceAdded, bindableService())
	if got := provider.hosted.Load(); got != 0 {
		t.Fatalf("dialOnly=true hosted %d services, want 0", got)
	}

	group2 := NewServiceListenerGroup(stubInterceptor{}, nil)
	listener2 := group2.NewServiceListener()
	provider2 := &stubProvider{}
	listener2.HandleProviderReady(provider2)
	listener2.HandleServicesChange(zt.ServiceAdded, bindableService())
	if got := provider2.hosted.Load(); got != 1 {
		t.Fatalf("dialOnly=false hosted %d services, want 1", got)
	}
}
