package run

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/hanzozt/sdk-golang/zt"
	"github.com/hanzozt/storage/boltz"
	"github.com/hanzozt/zt/v2/common/version"
	"github.com/hanzozt/zt/v2/controller"
	"github.com/hanzozt/zt/v2/controller/change"
	"github.com/hanzozt/zt/v2/controller/config"
	"github.com/hanzozt/zt/v2/controller/db"
	"github.com/hanzozt/zt/v2/controller/fields"
	"github.com/hanzozt/zt/v2/controller/model"
	"github.com/hanzozt/zt/v2/controller/models"
	"github.com/hanzozt/zt/v2/controller/quasarha"
	"github.com/hanzozt/zt/v2/controller/server"
	"github.com/hanzozt/zt/v2/router/enroll"
	"github.com/hanzozt/zt/v2/router/env"
	"github.com/hanzozt/zt/v2/zt/cmd/create"
	"github.com/hanzozt/zt/v2/zt/constants"
	"github.com/hanzozt/zt/v2/zt/run/certnames"
	"github.com/hanzozt/zt/v2/zt/run/listener"
	"github.com/michaelquigley/pfxlog"
	"github.com/spf13/cobra"
)

// The roles share one pod: the API listens on apiPort behind whatever address
// it advertises, and the control plane listens on loopback only, for the
// router beside it.
const (
	loopback = "127.0.0.1"
	apiPort  = constants.DefaultCtrlEdgeAdvertisedPort
	ctrlPort = constants.DefaultCtrlAdvertisedPort

	iamIssuer   = "ZT_IAM_ISSUER"
	iamJwks     = "ZT_IAM_JWKS"
	iamAudience = "ZT_IAM_AUDIENCE"
	iamKids     = "ZT_IAM_ADMIN_KIDS"
	edgeConfig  = "ZT_EDGE_CONFIG"

	// iam names the ext-jwt signer and the auth policy that admits only it.
	iam = "iam"
)

// Controller runs the controller role from the environment. An empty ZT_HOME
// gets its PKI and config first; every boot then converges the database on
// Hanzo IAM as the only way in before the controller runs.
func Controller(cmd *cobra.Command, opts Options) error {
	home, err := need(constants.HomeVarName)
	if err != nil {
		return err
	}
	addr, err := need(constants.CtrlAdvertisedAddressVarName)
	if err != nil {
		return err
	}
	port := os.Getenv(constants.CtrlAdvertisedPortVarName)
	if port == "" {
		port = apiPort
	}
	issuer, jwks, kids, err := iamTrust()
	if err != nil {
		return err
	}
	// SuperAdmins of this IAM signer are the only administrators.
	model.PinSuperAdmin(&model.SuperAdminPin{SignerId: iam, Issuer: issuer, Jwks: jwks, Kids: kids})

	cfg := filepath.Join(home, "ctrl.yaml")
	pki := &QuickstartOpts{Home: home, TrustDomain: "zt", InstanceID: "ctrl", out: os.Stdout, errOut: os.Stderr}
	pki.pkiEnv()
	if _, err := os.Stat(cfg); errors.Is(err, fs.ErrNotExist) {
		if err := os.MkdirAll(filepath.Join(home, "db"), 0o700); err != nil {
			return err
		}
		pki.CreateMinimalPki()
		if err := writeControllerConfig(cfg, addr, port); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}

	if err := nameAlternatives(); err != nil {
		return err
	}
	if err := clientListener(cfg); err != nil {
		return err
	}

	edgeCfg := strings.TrimSpace(os.Getenv(edgeConfig))

	if quasarha.Enabled() {
		haCfg, err := quasarha.ConfigFromEnv()
		if err != nil {
			return err
		}
		dbPath, err := quasarha.DBPathFromConfig(cfg)
		if err != nil {
			return err
		}
		sup, err := quasarha.NewSupervisor(haCfg, dbPath)
		if err != nil {
			return err
		}
		sigCtx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
		defer stop()

		ctrlOpts := opts
		if edgeCfg != "" {
			// Always-on in-process edge router owns the CLI agent socket so both
			// standby and leader nodes answer `zt agent stats --pid 1` without collision.
			ctrlOpts.CliAgentEnabled = false
		}
		ctrlFn := func(ctx context.Context) error {
			return sup.Run(ctx, func(leaderCtx context.Context, onDBReady func(db boltz.Db)) error {
				if err := seed(cfg, issuer, jwks, os.Getenv(iamAudience), os.Getenv(constants.RouterNameVarName), home); err != nil {
					return err
				}
				return (&ControllerAction{Options: ctrlOpts}).RunWithContext(leaderCtx, cfg, onDBReady)
			})
		}
		if edgeCfg == "" {
			return ctrlFn(sigCtx)
		}
		routerFn := func(ctx context.Context) error {
			return runInProcessEdgeRouter(ctx, edgeCfg, opts)
		}
		return runUnifiedControllerAndRouter(sigCtx, ctrlFn, routerFn)
	}

	if edgeCfg != "" {
		sigCtx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		ctrlOpts := opts
		ctrlOpts.CliAgentEnabled = false
		ctrlFn := func(ctx context.Context) error {
			if err := seed(cfg, issuer, jwks, os.Getenv(iamAudience), os.Getenv(constants.RouterNameVarName), home); err != nil {
				return err
			}
			return (&ControllerAction{Options: ctrlOpts}).RunWithContext(ctx, cfg, nil)
		}
		routerFn := func(ctx context.Context) error {
			return runInProcessEdgeRouter(ctx, edgeCfg, opts)
		}
		return runUnifiedControllerAndRouter(sigCtx, ctrlFn, routerFn)
	}

	if err := seed(cfg, issuer, jwks, os.Getenv(iamAudience), os.Getenv(constants.RouterNameVarName), home); err != nil {
		return err
	}

	(&ControllerAction{Options: opts}).Run(cmd, []string{cfg})
	return nil
}

// runInProcessEdgeRouter keeps the node-local edge router running continuously
// alongside the active-standby controller supervisor until ctx is cancelled.
func runInProcessEdgeRouter(ctx context.Context, cfgPath string, opts Options) error {
	for {
		if ctx.Err() != nil {
			return nil
		}
		err := (&RouterAction{Options: opts}).RunWithContext(ctx, cfgPath)
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			pfxlog.Logger().WithError(err).WithField("config", cfgPath).Warn("in-process edge router exited; restarting in 2s")
		}
		t := time.NewTimer(2 * time.Second)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil
		case <-t.C:
		}
	}
}

// runUnifiedControllerAndRouter supervises both the in-process edge router and
// controller concurrently under one shared cancellation context.
func runUnifiedControllerAndRouter(ctx context.Context, ctrlFn, routerFn func(context.Context) error) error {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		wg      sync.WaitGroup
		errMu   sync.Mutex
		firstEr error
	)
	recordErr := func(err error) {
		if err == nil {
			return
		}
		errMu.Lock()
		if firstEr == nil {
			firstEr = err
		}
		errMu.Unlock()
	}

	wg.Add(2)
	go func() {
		defer wg.Done()
		if err := routerFn(runCtx); err != nil && runCtx.Err() == nil {
			recordErr(err)
			cancel()
		}
	}()
	go func() {
		defer wg.Done()
		if err := ctrlFn(runCtx); err != nil && runCtx.Err() == nil {
			recordErr(err)
			cancel()
		}
	}()

	wg.Wait()
	return firstEr
}

// Router runs the router role beside its controller. Until the router holds a
// certificate it waits for the enrollment token the controller writes into
// ZT_HOME, enrolls over loopback and deletes the token.
func Router(cmd *cobra.Command, opts Options) error {
	home, err := need(constants.HomeVarName)
	if err != nil {
		return err
	}
	name, err := need(constants.RouterNameVarName)
	if err != nil {
		return err
	}
	cfg := filepath.Join(home, name+".yaml")

	data := &create.ConfigTemplateValues{}
	data.PopulateConfigValues()
	create.SetRouterIdentity(&data.Router, name)
	if _, err := os.Stat(data.Router.IdentityCert); errors.Is(err, fs.ErrNotExist) {
		if err := enrollRouter(cfg, filepath.Join(home, name+".jwt"), name, data); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}

	(&RouterAction{Options: opts}).Run(cmd, []string{cfg})
	return nil
}

// nameAlternatives puts every name in ZT_CTRL_EDGE_ALT_ADVERTISED_ADDRESS on the
// server certificate pkiEnv points at. The PKI is made once, for the address
// advertised at first boot, so this runs on every boot: a name added later
// needs no new PKI. TLS then verifies there, and the controller answers as an
// OIDC issuer there, as it does for every name its server certificate carries.
func nameAlternatives() error {
	alt := os.Getenv(constants.CtrlEdgeAltAdvertisedAddressVarName)
	if alt == "" {
		return nil
	}
	changed, err := certnames.Ensure(os.Getenv(constants.PkiCtrlServerCertVarName),
		os.Getenv(constants.PkiSignerCertVarName), os.Getenv(constants.PkiSignerKeyVarName), strings.Split(alt, ","))
	if err != nil {
		return fmt.Errorf("%s: %w", constants.CtrlEdgeAltAdvertisedAddressVarName, err)
	}
	if changed {
		pfxlog.Logger().Infof("server certificate re-issued to name %s as well", alt)
	}
	return nil
}

// clientListener serves the APIs an identity signs in with on
// ZT_CTRL_EDGE_CLIENT_PORT, at the first name in
// ZT_CTRL_EDGE_ALT_ADVERTISED_ADDRESS. That is the listener a name with no
// TLS-terminating proxy in front of it reaches, so it carries nothing of the
// management API. Unset, the
// controller has the one listener it was first booted with.
func clientListener(cfg string) error {
	port := os.Getenv(constants.CtrlEdgeClientPortVarName)
	if port == "" {
		return nil
	}
	var host string
	for _, n := range strings.Split(os.Getenv(constants.CtrlEdgeAltAdvertisedAddressVarName), ",") {
		if host = strings.TrimSpace(n); host != "" {
			break
		}
	}
	if host == "" {
		return fmt.Errorf("%s needs a name in %s to advertise", constants.CtrlEdgeClientPortVarName,
			constants.CtrlEdgeAltAdvertisedAddressVarName)
	}
	changed, err := listener.Ensure(cfg, port, host)
	if err != nil {
		return fmt.Errorf("%s: %w", constants.CtrlEdgeClientPortVarName, err)
	}
	if changed {
		pfxlog.Logger().Infof("serving the sign-in APIs alone at %s on port %s", host, port)
	}
	return nil
}

func need(name string) (string, error) {
	if v := os.Getenv(name); v != "" {
		return v, nil
	}
	return "", fmt.Errorf("%s is required", name)
}

func writeControllerConfig(cfg, addr, port string) error {
	c := create.NewCmdCreateConfigController()
	populate := c.PreRun
	c.PreRun = func(cc *cobra.Command, args []string) {
		populate(cc, args)
		d := &c.ConfigData.Controller
		d.Ctrl.BindAddress, d.Ctrl.AdvertisedAddress, d.Ctrl.AdvertisedPort = loopback, loopback, ctrlPort
		d.EdgeApi.Address, d.EdgeApi.Port = addr, port
		d.Web.BindPoints.InterfacePort = apiPort
		d.Web.BindPoints.AddressAddress, d.Web.BindPoints.AddressPort = addr, port
	}
	c.SetArgs([]string{"--output=" + cfg})
	return c.Execute()
}

// iamTrust reads what the controller trusts IAM by: one issuer, its key set,
// and the ids of the keys whose SuperAdmin tokens administer the network.
func iamTrust() (issuer, jwks string, kids []string, err error) {
	if issuer, err = need(iamIssuer); err != nil {
		return
	}
	if strings.ContainsAny(issuer, ", \t\n") {
		err = fmt.Errorf("%s takes exactly one issuer", iamIssuer)
		return
	}
	if jwks, err = need(iamJwks); err != nil {
		return
	}
	for _, k := range strings.Split(os.Getenv(iamKids), ",") {
		if k = strings.TrimSpace(k); k != "" {
			kids = append(kids, k)
		}
	}
	if len(kids) == 0 {
		err = fmt.Errorf("%s names no key, so nobody could administer the network", iamKids)
	}
	return
}

// seed converges the database on IAM being the only way in: the IAM signer, the
// auth policy that admits only it, no default admin, and the edge router with
// its enrollment token. Admin identities are made at login, from the token.
func seed(cfg, issuer, jwks, audience, router, home string) error {
	c, err := config.LoadConfig(cfg)
	if err != nil {
		return err
	}
	host, err := controller.NewController(c, version.GetCmdBuildInfo())
	if err != nil {
		return err
	}
	edge, err := server.NewController(host)
	if err != nil {
		return err
	}
	edge.Initialize()
	defer edge.Shutdown()

	m := edge.AppEnv.Managers
	ctx := change.New().SetSourceType("boot").SetChangeAuthorType(change.AuthorTypeController)

	// A password account is a back door beside IAM, so none is made and one an
	// earlier release made is removed, on every boot.
	if err := m.Identity.DeleteDefaultAdmin(ctx); err != nil {
		return fmt.Errorf("could not remove the default admin: %w", err)
	}

	// Passwords are never a way in.
	policy, err := m.AuthPolicy.Read(db.DefaultAuthPolicyId)
	if err != nil {
		return err
	}
	if policy.Primary.Updb.Allowed {
		policy.Primary.Updb.Allowed = false
		if err := m.AuthPolicy.Update(policy, fields.UpdatedFieldsMap{db.FieldAuthPolicyPrimaryUpdbAllowed: struct{}{}}, ctx); err != nil {
			return err
		}
	}

	claim := "sub"
	signer := &model.ExternalJwtSigner{
		BaseEntity:     models.BaseEntity{Id: iam},
		Name:           iam,
		Issuer:         &issuer,
		JwksEndpoint:   &jwks,
		ClaimsProperty: &claim,
		UseExternalId:  true,
		Enabled:        true,
	}
	if audience != "" {
		signer.Audience = &audience
	}
	if err := convergeSigner(m, signer, ctx); err != nil {
		return err
	}
	if err := ensure(m.AuthPolicy.IsEntityPresent, iam, func() error {
		return m.AuthPolicy.Create(&model.AuthPolicy{
			BaseEntity: models.BaseEntity{Id: iam},
			Name:       iam,
			Primary: model.AuthPolicyPrimary{
				ExtJwt: model.AuthPolicyExtJwt{Allowed: true, AllowedExtJwtSigners: []string{iam}},
			},
		}, ctx)
	}); err != nil {
		return err
	}

	if router == "" {
		return nil
	}

	// Every identity may use every router and every service is reachable
	// through them; service policies alone decide who dials what.
	if err := ensure(m.EdgeRouterPolicy.IsEntityPresent, "all", func() error {
		return m.EdgeRouterPolicy.Create(&model.EdgeRouterPolicy{BaseEntity: models.BaseEntity{Id: "all"}, Name: "all",
			Semantic: db.SemanticAnyOf, IdentityRoles: []string{"#all"}, EdgeRouterRoles: []string{"#all"}}, ctx)
	}); err != nil {
		return err
	}
	if err := ensure(m.ServiceEdgeRouterPolicy.IsEntityPresent, "all", func() error {
		return m.ServiceEdgeRouterPolicy.Create(&model.ServiceEdgeRouterPolicy{BaseEntity: models.BaseEntity{Id: "all"}, Name: "all",
			Semantic: db.SemanticAnyOf, ServiceRoles: []string{"#all"}, EdgeRouterRoles: []string{"#all"}}, ctx)
	}); err != nil {
		return err
	}

	found, err := m.EdgeRouter.BaseList(fmt.Sprintf("name = %q limit 1", router))
	if err != nil {
		return err
	}
	if len(found.Entities) > 0 {
		return nil
	}
	er := &model.EdgeRouter{Name: router}
	if err := m.EdgeRouter.Create(er, ctx); err != nil {
		return err
	}
	var token string
	if err := m.EdgeRouter.CollectEnrollments(er.Id, func(e *model.Enrollment) error {
		token = e.Jwt
		return nil
	}); err != nil {
		return err
	}
	path := filepath.Join(home, router+".jwt")
	if err := os.WriteFile(path+".tmp", []byte(token), 0o600); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}

// convergeSigner creates the IAM signer, or brings the one an earlier boot made
// to the configured issuer, keys and audience.
func convergeSigner(m *model.Managers, want *model.ExternalJwtSigner, ctx *change.Context) error {
	present, err := m.ExternalJwtSigner.IsEntityPresent(want.Id)
	if err != nil {
		return err
	}
	if !present {
		return m.ExternalJwtSigner.Create(want, ctx)
	}
	have, err := m.ExternalJwtSigner.Read(want.Id)
	if err != nil {
		return err
	}
	have.Issuer, have.JwksEndpoint, have.Audience, have.CertPem = want.Issuer, want.JwksEndpoint, want.Audience, nil
	have.ClaimsProperty, have.UseExternalId, have.Enabled = want.ClaimsProperty, true, true
	return m.ExternalJwtSigner.Update(have, nil, ctx)
}

// ensure creates the entity named id unless it is already present.
func ensure(present func(string) (bool, error), id string, create func() error) error {
	if ok, err := present(id); err != nil || ok {
		return err
	}
	return create()
}

func enrollRouter(cfg, token, name string, data *create.ConfigTemplateValues) error {
	await("enrollment token "+token, func() bool {
		_, err := os.Stat(token)
		return err == nil
	})

	data.Controller.Ctrl.AdvertisedAddress, data.Controller.Ctrl.AdvertisedPort = loopback, ctrlPort
	c := create.NewCmdCreateConfigRouterEdge(&create.CreateConfigRouterOptions{}, data)
	c.SetArgs([]string{"--routerName=" + name, "--output=" + cfg, "--private", "--tunnelerMode=none"})
	if err := c.Execute(); err != nil {
		return err
	}

	api := net.JoinHostPort(loopback, apiPort)
	await("controller at "+api, func() bool {
		conn, err := net.DialTimeout("tcp", api, time.Second)
		if err == nil {
			_ = conn.Close()
		}
		return err == nil
	})

	jwt, err := os.ReadFile(token)
	if err != nil {
		return err
	}
	conf, err := env.LoadConfigWithOptions(cfg, false)
	if err != nil {
		return err
	}
	e := enroll.NewRestEnroller(conf)
	e.Issuer = "https://" + api
	if err := e.Enroll(jwt, true, "", zt.KeyAlgVar("EC")); err != nil {
		return err
	}
	return os.Remove(token)
}

func await(what string, ready func() bool) {
	for i := 0; !ready(); i++ {
		if i%30 == 0 {
			pfxlog.Logger().Infof("waiting for %s", what)
		}
		time.Sleep(time.Second)
	}
}
