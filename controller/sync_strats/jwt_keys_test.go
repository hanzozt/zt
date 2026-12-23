package sync_strats_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/hanzozt/identity"
	"github.com/hanzozt/storage/boltz"
	"github.com/hanzozt/zt/v2/controller/change"
	"github.com/hanzozt/zt/v2/controller/config"
	"github.com/hanzozt/zt/v2/controller/db"
	"github.com/hanzozt/zt/v2/controller/env"
	"github.com/hanzozt/zt/v2/controller/event"
	"github.com/hanzozt/zt/v2/controller/network"
	"github.com/hanzozt/zt/v2/controller/sync_strats"
	"github.com/stretchr/testify/require"
	"go.etcd.io/bbolt"
)

type testCert struct {
	key *ecdsa.PrivateKey
	der []byte
}

func newTestCert(t *testing.T) testCert {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: uuid.NewString()},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)

	return testCert{key: key, der: der}
}

func (c testCert) pem() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.der}))
}

func (c testCert) kid() string {
	return fmt.Sprintf("%x", sha1.Sum(c.der))
}

type testIdentity struct {
	identity.Identity
	serverCert *tls.Certificate
}

func (i testIdentity) ServerCert() []*tls.Certificate {
	return []*tls.Certificate{i.serverCert}
}

// testHost provides the parts of env.HostController the instant sync strategy uses.
type testHost struct {
	env.HostController
	db          boltz.Db
	config      *config.Config
	identity    identity.Identity
	network     *network.Network
	closeNotify chan struct{}
}

func (h *testHost) GetDb() boltz.Db                        { return h.db }
func (h *testHost) GetConfig() *config.Config              { return h.config }
func (h *testHost) Identity() identity.Identity            { return h.identity }
func (h *testHost) GetNetwork() *network.Network           { return h.network }
func (h *testHost) GetCloseNotifyChannel() <-chan struct{} { return h.closeNotify }
func (h *testHost) IsRaftEnabled() bool                    { return false }
func (h *testHost) GetEventDispatcher() event.Dispatcher   { return event.DispatcherMock{} }

// failingDb is a store whose reads return an error.
type failingDb struct {
	boltz.Db
}

func (failingDb) View(func(tx *bbolt.Tx) error) error {
	return errors.New("read failed")
}

type fixture struct {
	host     *testHost
	strategy *sync_strats.InstantStrategy
	t        *testing.T
	db       *db.TestContext
	ae       *env.AppEnv
	server   testCert
	ca       testCert
}

// newFixture starts the strategy on a real database. The server certificate and a root CA are both
// in the edge CA bundle.
func newFixture(t *testing.T) *fixture {
	result := &fixture{t: t, db: db.NewTestContext(t), server: newTestCert(t), ca: newTestCert(t)}

	edge := config.NewEdgeConfig()
	edge.AddCaPems([]byte(result.server.pem() + result.ca.pem()))

	host := &testHost{
		db:     result.db.GetDb(),
		config: &config.Config{Edge: edge},
		identity: testIdentity{serverCert: &tls.Certificate{
			Certificate: [][]byte{result.server.der},
			PrivateKey:  result.server.key,
		}},
		network:     &network.Network{},
		closeNotify: make(chan struct{}),
	}

	result.ae = &env.AppEnv{Stores: result.db.GetStores(), HostController: host}

	result.host = host

	strategy := sync_strats.NewInstantStrategy(result.ae, sync_strats.InstantStrategyOptions{
		MaxQueuedRouterConnects:  1,
		MaxQueuedClientHellos:    1,
		RouterConnectWorkerCount: 1,
		SyncWorkerCount:          1,
		SessionChunkSize:         1,
	})
	require.NoError(t, strategy.Initialize(10, 10))
	result.strategy = strategy
	result.ae.Broker = env.NewBroker(result.ae, strategy)

	t.Cleanup(func() {
		close(host.closeNotify)
		result.db.Cleanup()
	})

	return result
}

func (f *fixture) update(fn func(ctx boltz.MutateContext) error) {
	require.NoError(f.t, f.db.GetDb().Update(change.New().NewMutateContext(), fn))
}

// verify signs a token with the certificate's key and parses it with the controller's key lookup.
func (f *fixture) verify(c testCert) error {
	token := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.RegisteredClaims{Subject: "test"})
	token.Header["kid"] = c.kid()

	signed, err := token.SignedString(c.key)
	require.NoError(f.t, err)

	_, err = jwt.Parse(signed, f.ae.JwtSignerKeyFunc)
	return err
}

func (f *fixture) newController(c testCert) *db.Controller {
	return &db.Controller{
		BaseExtEntity: boltz.BaseExtEntity{Id: uuid.NewString()},
		Name:          uuid.NewString(),
		CertPem:       c.pem(),
		Fingerprint:   c.kid(),
	}
}

func TestJwtSignerKeyFuncRefusesCaKeys(t *testing.T) {
	f := newFixture(t)

	thirdPartyCa := newTestCert(t)
	f.update(func(ctx boltz.MutateContext) error {
		return f.db.GetStores().Ca.Create(ctx, &db.Ca{
			BaseExtEntity: boltz.BaseExtEntity{Id: uuid.NewString()},
			Name:          uuid.NewString(),
			CertPem:       thirdPartyCa.pem(),
			Fingerprint:   thirdPartyCa.kid(),
		})
	})

	require.ErrorContains(t, f.verify(f.ca), "invalid kid")
	require.ErrorContains(t, f.verify(thirdPartyCa), "invalid kid")
	require.NoError(t, f.verify(f.server))
}

func TestControllerCertChangeRemovesPreviousKey(t *testing.T) {
	f := newFixture(t)
	previous, current := newTestCert(t), newTestCert(t)
	controller := f.newController(previous)

	f.update(func(ctx boltz.MutateContext) error {
		return f.db.GetStores().Controller.Create(ctx, controller)
	})
	require.NoError(t, f.verify(previous))

	controller.CertPem = current.pem()
	controller.Fingerprint = current.kid()
	f.update(func(ctx boltz.MutateContext) error {
		return f.db.GetStores().Controller.Update(ctx, controller, nil)
	})

	require.ErrorContains(t, f.verify(previous), "invalid kid")
	require.NoError(t, f.verify(current))
}

func TestControllerDeleteRemovesKey(t *testing.T) {
	f := newFixture(t)
	cert := newTestCert(t)
	controller := f.newController(cert)

	f.update(func(ctx boltz.MutateContext) error {
		return f.db.GetStores().Controller.Create(ctx, controller)
	})
	require.NoError(t, f.verify(cert))

	f.update(func(ctx boltz.MutateContext) error {
		return f.db.GetStores().Controller.DeleteById(ctx, controller.Id)
	})

	require.ErrorContains(t, f.verify(cert), "invalid kid")
}

func TestSharedControllerCertKeepsItsKey(t *testing.T) {
	f := newFixture(t)
	shared := newTestCert(t)
	first, second := f.newController(shared), f.newController(shared)
	own := f.newController(f.server)

	f.update(func(ctx boltz.MutateContext) error {
		for _, controller := range []*db.Controller{first, second, own} {
			if err := f.db.GetStores().Controller.Create(ctx, controller); err != nil {
				return err
			}
		}
		return nil
	})

	f.update(func(ctx boltz.MutateContext) error {
		if err := f.db.GetStores().Controller.DeleteById(ctx, first.Id); err != nil {
			return err
		}
		return f.db.GetStores().Controller.DeleteById(ctx, own.Id)
	})

	require.NoError(t, f.verify(shared))
	require.NoError(t, f.verify(f.server))
}

func TestControllerKeyStaysWhenControllersCannotBeRead(t *testing.T) {
	f := newFixture(t)
	cert := newTestCert(t)
	controller := f.newController(cert)

	f.strategy.ControllerCreate(100, controller)
	require.NoError(t, f.verify(cert))

	working := f.host.db
	f.host.db = failingDb{Db: working}
	f.strategy.ControllerDelete(101, controller)
	f.host.db = working
	require.NoError(t, f.verify(cert))

	f.strategy.ControllerDelete(102, controller)
	require.ErrorContains(t, f.verify(cert), "invalid kid")
}

func TestJwtSignerKeyFuncRefusesMissingKid(t *testing.T) {
	f := newFixture(t)

	for _, header := range []map[string]interface{}{{}, {"kid": 7}} {
		key, err := f.ae.JwtSignerKeyFunc(&jwt.Token{Header: header})
		require.ErrorContains(t, err, "missing kid")
		require.Nil(t, key)
	}
}
