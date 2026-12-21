package intercept

import (
	"testing"

	"github.com/hanzozt/edge-api/rest_model"
	"github.com/hanzozt/sdk-golang/zt"
	"github.com/hanzozt/zt/v2/tunnel/dns"
	"github.com/hanzozt/zt/v2/tunnel/entities"
	"github.com/stretchr/testify/require"
)

type dialRecorder struct {
	opened  []string
	closed  []string
	dynamic bool
}

func (d *dialRecorder) Stop() {}
func (d *dialRecorder) StopIntercepting(name string, _ AddressTracker) error {
	d.closed = append(d.closed, name)
	return nil
}
func (d *dialRecorder) Intercept(s *entities.Service, _ dns.Resolver, _ AddressTracker) error {
	d.opened = append(d.opened, *s.Name)
	if _, found := s.Config[entities.ProxyV1]; found {
		d.dynamic = true
	}
	return nil
}

func dialFixture(id, name string, perms rest_model.DialBindArray) *rest_model.ServiceDetail {
	s := &rest_model.ServiceDetail{}
	s.ID, s.Name, s.Permissions = &id, &name, perms
	s.Config = map[string]map[string]any{
		entities.ProxyV1:      {"binding": "0.0.0.0", "port": 15349, "protocols": []string{"tcp"}},
		entities.HostConfigV1: {"address": "127.0.0.1", "port": 22, "protocol": "tcp"},
	}
	return s
}

func TestDialOnlyRejectsBindAndUnrequestedServices(t *testing.T) {
	recorder := &dialRecorder{}
	group := NewDialOnlyServiceListenerGroup(recorder, nil, []string{"git.hanzo"})
	listener := group.NewServiceListener()
	// This provider panics on HostService. A client must never reach it.
	listener.HandleProviderReady(&testProvider{})
	both := rest_model.DialBindArray{"Bind", "Dial"}
	listener.HandleServicesChange(zt.ServiceAdded, dialFixture("1", "git.hanzo", rest_model.DialBindArray{"Bind"}))
	listener.HandleServicesChange(zt.ServiceAdded, dialFixture("2", "other.hanzo", both))
	require.Empty(t, recorder.opened)
	service := dialFixture("1", "git.hanzo", both)
	listener.HandleServicesChange(zt.ServiceChanged, service)
	require.Equal(t, []string{"git.hanzo"}, recorder.opened)
	require.False(t, recorder.dynamic, "proxy.v1 must not widen the local address or port")
	require.Contains(t, service.Config, entities.ProxyV1, "preserve the controller object")
	require.Equal(t, both, service.Permissions)
	listener.HandleServicesChange(zt.ServiceChanged, dialFixture("1", "git.hanzo", rest_model.DialBindArray{"Bind"}))
	require.Equal(t, []string{"git.hanzo"}, recorder.closed)
	require.Len(t, recorder.opened, 1)
	listener.HandleServicesChange(zt.ServiceAdded, service)
	listener.HandleServicesChange(zt.ServiceChanged, dialFixture("1", "other.hanzo", both))
	require.Equal(t, []string{"git.hanzo", "git.hanzo"}, recorder.closed)
	require.Len(t, recorder.opened, 2)
	listener.HandleServicesChange(zt.ServiceAdded, service)
	listener.Reset()
	require.Len(t, recorder.closed, 3)
	listener.HandleServicesChange(zt.ServiceRemoved, service)
	require.Len(t, recorder.closed, 3)
}

func TestDialOnlyRevokesOriginalServiceOnInPlaceRename(t *testing.T) {
	recorder := &dialRecorder{}
	listener := NewDialOnlyServiceListenerGroup(recorder, nil, []string{"ssh.hanzo"}).NewServiceListener()
	listener.HandleProviderReady(&testProvider{})
	service := dialFixture("1", "ssh.hanzo", rest_model.DialBindArray{"Dial"})
	listener.HandleServicesChange(zt.ServiceAdded, service)
	*service.Name = "different.hanzo"
	listener.HandleServicesChange(zt.ServiceChanged, service)
	require.Equal(t, []string{"ssh.hanzo"}, recorder.closed)
	require.Equal(t, []string{"ssh.hanzo"}, recorder.opened)
}

func TestDialOnlyEmptyListFailsClosed(t *testing.T) {
	recorder := &dialRecorder{}
	listener := NewDialOnlyServiceListenerGroup(recorder, nil, nil).NewServiceListener()
	listener.HandleProviderReady(&testProvider{})
	listener.HandleServicesChange(zt.ServiceAdded, dialFixture("1", "git.hanzo", rest_model.DialBindArray{"Dial"}))
	require.Empty(t, recorder.opened)
}
