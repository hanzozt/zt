package handler_ctrl

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"testing"
	"time"

	"github.com/hanzozt/channel/v4"
	"github.com/hanzozt/foundation/v2/versions"
	"github.com/hanzozt/identity"
	"github.com/hanzozt/metrics"
	"github.com/hanzozt/storage/boltz"
	"github.com/hanzozt/zt/v2/common/ctrlchan"
	"github.com/hanzozt/zt/v2/common/pb/ctrl_pb"
	"github.com/hanzozt/zt/v2/controller/change"
	"github.com/hanzozt/zt/v2/controller/command"
	"github.com/hanzozt/zt/v2/controller/config"
	"github.com/hanzozt/zt/v2/controller/event"
	"github.com/hanzozt/zt/v2/controller/model"
	"github.com/hanzozt/zt/v2/controller/models"
	"github.com/hanzozt/zt/v2/controller/network"
	"github.com/hanzozt/zt/v2/controller/raft/mesh"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

type testNetworkConfig struct {
	ctx         *model.TestContext
	options     *config.NetworkConfig
	registry    metrics.Registry
	closeNotify chan struct{}
}

func (c *testNetworkConfig) GetEventDispatcher() event.Dispatcher         { return event.DispatcherMock{} }
func (c *testNetworkConfig) GetId() *identity.TokenId                     { return &identity.TokenId{Token: "test"} }
func (c *testNetworkConfig) GetMetricsRegistry() metrics.Registry         { return c.registry }
func (c *testNetworkConfig) GetOptions() *config.NetworkConfig            { return c.options }
func (c *testNetworkConfig) GetDb() boltz.Db                              { return c.ctx.GetDb() }
func (c *testNetworkConfig) GetVersionProvider() versions.VersionProvider { return nil }
func (c *testNetworkConfig) GetCloseNotify() <-chan struct{}              { return c.closeNotify }
func (c *testNetworkConfig) GetCommandDispatcher() command.Dispatcher {
	return &command.LocalDispatcher{Limiter: command.NoOpRateLimiter{}}
}

func newTestNetwork(t *testing.T) (*model.TestContext, *network.Network) {
	ctx := model.NewTestContext(t)
	cfg := &testNetworkConfig{
		ctx:         ctx,
		options:     config.DefaultNetworkConfig(),
		registry:    metrics.NewRegistry("test", nil),
		closeNotify: make(chan struct{}),
	}
	t.Cleanup(func() {
		close(cfg.closeNotify)
		ctx.Cleanup()
	})
	n, err := network.NewNetwork(cfg, ctx)
	require.NoError(t, err)
	return ctx, n
}

type testCa struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newCert(t *testing.T, tmpl *x509.Certificate, ca *testCa) (*x509.Certificate, *ecdsa.PrivateKey) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl.SerialNumber, err = rand.Int(rand.Reader, big.NewInt(1<<62))
	require.NoError(t, err)
	tmpl.NotBefore = time.Now().Add(-time.Hour)
	tmpl.NotAfter = time.Now().Add(time.Hour)

	parent, signer := tmpl, key
	if ca != nil {
		parent, signer = ca.cert, ca.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, signer)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert, key
}

func newCa(t *testing.T) *testCa {
	cert, key := newCert(t, &x509.Certificate{
		Subject:               pkix.Name{CommonName: "ca"},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}, nil)
	return &testCa{cert: cert, key: key}
}

func (ca *testCa) leaf(t *testing.T, cn string, uris ...*url.URL) *x509.Certificate {
	cert, _ := newCert(t, &x509.Certificate{Subject: pkix.Name{CommonName: cn}, URIs: uris}, ca)
	return cert
}

func fingerprintOf(cert *x509.Certificate) string {
	return fmt.Sprintf("%x", sha1.Sum(cert.Raw))
}

type testIdentity struct {
	identity.Identity
	roots *x509.CertPool
}

func (i testIdentity) ServerTLSConfig() *tls.Config { return &tls.Config{RootCAs: i.roots} }

func createRouter(t *testing.T, n *network.Network, id, fingerprint string, tags map[string]interface{}) *model.Router {
	router := &model.Router{
		BaseEntity:  models.BaseEntity{Id: id, Tags: tags},
		Name:        id,
		Fingerprint: &fingerprint,
	}
	require.NoError(t, n.Router.Create(router, change.New()))
	return router
}

func hello(id string, headers map[int32][]byte) *channel.Hello {
	if headers == nil {
		headers = map[int32][]byte{}
	}
	return &channel.Hello{IdToken: id, Headers: headers}
}

// ctrlHello is what a router sends on its first dial, see router/env/ctrls.go
func ctrlHello(id string, first bool) *channel.Hello {
	headers := channel.Headers{}
	headers.PutBoolHeader(channel.IsGroupedHeader, true)
	headers.PutStringHeader(channel.TypeHeader, ctrlchan.ChannelTypeDefault)
	if first {
		headers.PutBoolHeader(channel.IsFirstGroupConnection, true)
	} else {
		headers[channel.GroupSecretHeader] = []byte("secret")
	}
	return hello(id, headers)
}

func TestConnectHandler(t *testing.T) {
	_, n := newTestNetwork(t)
	ca := newCa(t)
	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)

	routerCert := ca.leaf(t, "router")
	createRouter(t, n, "router", fingerprintOf(routerCert), nil)

	handler := NewConnectHandler(testIdentity{roots: roots}, n, false)
	connect := func(h *channel.Hello, certs ...*x509.Certificate) error {
		return handler.HandleConnection(h, certs)
	}

	t.Run("self signed certificate is refused", func(t *testing.T) {
		selfSigned, _ := newCert(t, &x509.Certificate{Subject: pkix.Name{CommonName: "router"}}, nil)
		require.Error(t, connect(ctrlHello("router", true), selfSigned))
		require.Error(t, connect(ctrlHello("router", true), selfSigned, routerCert))
		require.Error(t, connect(ctrlHello("router", false), selfSigned))
	})

	t.Run("wrong fingerprint is refused", func(t *testing.T) {
		other := ca.leaf(t, "router")
		require.Error(t, connect(ctrlHello("router", true), other))
		require.Error(t, connect(ctrlHello("router", true), other, routerCert))
		require.Error(t, connect(ctrlHello("router", false), other))
	})

	t.Run("enrolled certificate is accepted", func(t *testing.T) {
		require.NoError(t, connect(ctrlHello("router", true), routerCert))
		require.NoError(t, connect(hello("router", nil), routerCert))
	})

	t.Run("additional underlay is not churn", func(t *testing.T) {
		n.Router.MarkConnected(&model.Router{BaseEntity: models.BaseEntity{Id: "router"}, Name: "router", ConnectTime: time.Now()})
		require.ErrorContains(t, connect(ctrlHello("router", true), routerCert), "already connected")
		require.NoError(t, connect(ctrlHello("router", false), routerCert))
	})

	meshHello := func(id string) *channel.Hello {
		return hello(id, map[int32][]byte{channel.TypeHeader: []byte(mesh.ChannelTypeMesh)})
	}
	spiffe, err := url.Parse("spiffe://trust/controller/ctrl2")
	require.NoError(t, err)
	controllerCert := ca.leaf(t, "ctrl2", spiffe)

	t.Run("mesh type without a mesh gets router checks", func(t *testing.T) {
		require.Error(t, connect(meshHello("ctrl2"), controllerCert))
		require.Error(t, connect(meshHello("unknown"), ca.leaf(t, "unknown")))
	})

	t.Run("mesh peers need a controller certificate", func(t *testing.T) {
		meshHandler := NewConnectHandler(testIdentity{roots: roots}, n, true)
		require.NoError(t, meshHandler.HandleConnection(meshHello("ctrl2"), []*x509.Certificate{controllerCert}))

		// an enrolled router must not be able to reach the mesh acceptor
		require.Error(t, meshHandler.HandleConnection(meshHello("router"), []*x509.Certificate{routerCert}))

		forged, _ := newCert(t, &x509.Certificate{URIs: []*url.URL{spiffe}}, nil)
		require.Error(t, meshHandler.HandleConnection(meshHello("ctrl2"), []*x509.Certificate{forged}))
	})
}

type testAddr struct{ net.Addr }

func (testAddr) String() string { return "127.0.0.1:1" }

type testUnderlay struct {
	channel.Underlay
	certs []*x509.Certificate
}

func (u testUnderlay) Certificates() []*x509.Certificate { return u.certs }
func (u testUnderlay) GetLocalAddr() net.Addr            { return testAddr{} }
func (u testUnderlay) GetRemoteAddr() net.Addr           { return testAddr{} }

type testChannel struct {
	channel.Channel
	id      string
	certs   []*x509.Certificate
	replies chan *channel.Message
}

func newTestChannel(id string, certs ...*x509.Certificate) *testChannel {
	return &testChannel{id: id, certs: certs, replies: make(chan *channel.Message, 4)}
}

func (c *testChannel) Id() string                 { return c.id }
func (c *testChannel) Label() string              { return c.id }
func (c *testChannel) LogicalName() string        { return c.id }
func (c *testChannel) Underlay() channel.Underlay { return testUnderlay{certs: c.certs} }

// CloseNotify is read while waiting for a reply to reach the wire; a nil channel never closes.
func (c *testChannel) CloseNotify() <-chan struct{} { return nil }
func (c *testChannel) Send(s channel.Sendable) error {
	c.replies <- s.Msg()
	s.SendListener().NotifyAfterWrite()
	return nil
}

func (c *testChannel) requireResult(t *testing.T, success bool) {
	select {
	case msg := <-c.replies:
		result := channel.UnmarshalResult(msg)
		require.Equal(t, success, result.Success, result.Message)
	case <-time.After(5 * time.Second):
		t.Fatal("no reply")
	}
}

func request(t *testing.T, contentType ctrl_pb.ContentType, body proto.Message) *channel.Message {
	b, err := proto.Marshal(body)
	require.NoError(t, err)
	return channel.NewMessage(int32(contentType), b)
}

func TestDecommissionRouter(t *testing.T) {
	ctx, n := newTestNetwork(t)
	ca := newCa(t)
	cert := ca.leaf(t, "router")
	approved := map[string]interface{}{"hanzo.ai/decommission": "approved"}

	exists := func(id string) bool {
		found, err := n.Router.Exists(id)
		require.NoError(t, err)
		return found
	}

	decommission := func(router *model.Router) *testChannel {
		ch := newTestChannel(router.Id, cert)
		msg := channel.NewMessage(int32(ctrl_pb.ContentType_DecommissionRouterRequestType), nil)
		newDecommissionRouterHandler(router, n).HandleReceive(msg, ch)
		return ch
	}

	untagged := createRouter(t, n, "untagged", fingerprintOf(cert), nil)
	decommission(untagged).requireResult(t, false)
	require.True(t, exists("untagged"))

	rotated := createRouter(t, n, "rotated", fingerprintOf(ca.leaf(t, "router")), approved)
	decommission(rotated).requireResult(t, false)
	require.True(t, exists("rotated"))

	tagged := createRouter(t, n, "tagged", fingerprintOf(cert), approved)
	decommission(tagged)
	require.Eventually(t, func() bool { return !exists("tagged") }, 5*time.Second, 10*time.Millisecond)

	// edge routers are tagged through their own store; the fabric router must see the tag
	edgeRouter := &model.EdgeRouter{
		BaseEntity: models.BaseEntity{Id: "edge", Tags: approved},
		Name:       "edge",
	}
	require.NoError(t, ctx.GetManagers().EdgeRouter.Create(edgeRouter, change.New()))
	reloaded, err := n.GetReloadedRouter("edge")
	require.NoError(t, err)
	require.Equal(t, "approved", reloaded.Tags["hanzo.ai/decommission"])
}

func TestTerminatorOwnership(t *testing.T) {
	_, n := newTestNetwork(t)
	owner := createRouter(t, n, "owner", "a", nil)
	other := createRouter(t, n, "other", "b", nil)
	require.NoError(t, n.Service.Create(&model.Service{BaseEntity: models.BaseEntity{Id: "svc"}, Name: "svc"}, change.New()))

	newTerminator := func(id, routerId string) {
		require.NoError(t, n.Terminator.Create(&model.Terminator{
			BaseEntity: models.BaseEntity{Id: id},
			Service:    "svc",
			Router:     routerId,
			Binding:    "transport",
			Address:    "tcp:localhost:1",
		}, change.New()))
	}
	newTerminator("victim", owner.Id)
	newTerminator("own", other.Id)

	present := func(id string) bool {
		found, err := n.Terminator.IsEntityPresent(id)
		require.NoError(t, err)
		return found
	}

	t.Run("fabric create terminator is refused", func(t *testing.T) {
		ch := newTestChannel(other.Id)
		msg := request(t, ctrl_pb.ContentType_CreateTerminatorRequestType,
			&ctrl_pb.CreateTerminatorRequest{ServiceId: "svc", Binding: "transport", Address: "tcp:localhost:2"})
		newCreateTerminatorHandler(n, other).HandleReceive(msg, ch)
		ch.requireResult(t, false)
		result, err := n.Terminator.BaseList(`service = "svc"`)
		require.NoError(t, err)
		require.Len(t, result.Entities, 2)
	})

	t.Run("remove of another router's terminator is refused", func(t *testing.T) {
		ch := newTestChannel(other.Id)
		msg := request(t, ctrl_pb.ContentType_RemoveTerminatorRequestType,
			&ctrl_pb.RemoveTerminatorRequest{TerminatorId: "victim"})
		newRemoveTerminatorHandler(n, other).HandleReceive(msg, ch)
		ch.requireResult(t, false)
		require.True(t, present("victim"))
	})

	t.Run("batch containing another router's terminator is refused", func(t *testing.T) {
		ch := newTestChannel(other.Id)
		msg := request(t, ctrl_pb.ContentType_RemoveTerminatorsRequestType,
			&ctrl_pb.RemoveTerminatorsRequest{TerminatorIds: []string{"own", "victim"}})
		newRemoveTerminatorsHandler(n, other).HandleReceive(msg, ch)
		ch.requireResult(t, false)
		require.True(t, present("victim"))
		require.True(t, present("own"))
	})

	t.Run("update of another router's terminator is refused", func(t *testing.T) {
		ch := newTestChannel(other.Id)
		msg := request(t, ctrl_pb.ContentType_UpdateTerminatorRequestType,
			&ctrl_pb.UpdateTerminatorRequest{TerminatorId: "victim", UpdateCost: true, Cost: 999})
		newUpdateTerminatorHandler(n, other).HandleReceive(msg, ch)
		ch.requireResult(t, false)
		victim, err := n.Terminator.Read("victim")
		require.NoError(t, err)
		require.Zero(t, victim.Cost)
	})

	t.Run("own terminator is removed", func(t *testing.T) {
		ch := newTestChannel(other.Id)
		msg := request(t, ctrl_pb.ContentType_RemoveTerminatorsRequestType,
			&ctrl_pb.RemoveTerminatorsRequest{TerminatorIds: []string{"own", "gone"}})
		newRemoveTerminatorsHandler(n, other).HandleReceive(msg, ch)
		ch.requireResult(t, true)
		require.False(t, present("own"))
	})
}
