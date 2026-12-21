package tunnel

import (
	"errors"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/hanzozt/edge-api/rest_model"
	"github.com/hanzozt/sdk-golang/zt"
	"github.com/spf13/cobra"
)

// A single SSH ProxyCommand circuit. It never binds a TCP port, starts a
// resolver, advertises a service, or selects a destination from DNS.
type stdioTarget struct {
	service    string
	identityID string
	controller string
	command    []string
}

func stdioOptions(cmd *cobra.Command, args []string) (stdioTarget, error) {
	var target stdioTarget
	client, _ := cmd.Flags().GetBool(dialOnlyFlag)
	if !client || len(args) != 1 || (args[0] != "git.hanzo" && args[0] != "ssh.hanzo") {
		return target, errors.New("--stdio requires --dial-only and one Factory service")
	}
	if f := cmd.Flag("cli-agent"); f != nil && f.Changed && f.Value.String() != "false" {
		return target, errors.New("--stdio cannot start a CLI agent")
	}
	for _, name := range []string{bindFlag, resolverCfgFlag, dnsUpstreamFlag, dnsUnanswerableFlag, dnsSvcIpRangeFlag, "identity", "identity-dir", "cli-agent-addr", "cli-agent-alias"} {
		if f := cmd.Flag(name); f != nil && f.Changed {
			return target, errors.New("local listeners and identity files cannot be used with --stdio")
		}
	}
	id, _ := cmd.Flags().GetString("expect-identity")
	origin, _ := cmd.Flags().GetString("controller")
	controller, err := controllerOrigin(origin)
	command, _ := cmd.Flags().GetString("token-command")
	if err != nil || controller != "https://zt-api.hanzo.ai" || strings.TrimSpace(command) == "" || strings.TrimSpace(id) == "" {
		return target, errors.New("--stdio requires the Hanzo controller, IAM token command and expected identity")
	}
	argv, err := cmd.Flags().GetStringArray("token-arg")
	if err != nil {
		return target, errors.New("invalid token command arguments")
	}
	return stdioTarget{service: args[0], identityID: id, controller: controller, command: append([]string{command}, argv...)}, nil
}

func dialGrant(s *rest_model.ServiceDetail) bool {
	return s != nil && s.ID != nil && *s.ID != "" && s.Name != nil && *s.Name != "" &&
		len(s.Permissions) == 1 && s.Permissions[0] == "Dial"
}

// Recheck inside the child. The active IAM profile may have changed after
// the parent inspected the controller. A host grant anywhere disqualifies it.
func (t stdioTarget) authorize(identity *rest_model.IdentityDetail, services []rest_model.ServiceDetail) (string, error) {
	if identity == nil || identity.ID == nil || *identity.ID != t.identityID {
		return "", errors.New("ZT identity changed during sign-in")
	}
	var id string
	for i := range services {
		s := &services[i]
		if !dialGrant(s) {
			return "", errors.New("ZT requires an identity with dial permissions only")
		}
		if *s.Name == t.service {
			if id != "" {
				return "", errors.New("ambiguous ZT service grant")
			}
			id = *s.ID
		}
	}
	if id == "" {
		return "", errors.New("no dial grant for the requested ZT service")
	}
	return id, nil
}

type dialWatch struct {
	service string
	mu      sync.Mutex
	id      string
	revoked chan struct{}
}

func (w *dialWatch) update(event zt.ServiceEventType, s *rest_model.ServiceDetail) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if s != nil && s.ID != nil && s.Name != nil {
		if event == zt.ServiceRemoved {
			if *s.Name != w.service && (w.id == "" || *s.ID != w.id) {
				return
			}
		} else if (event == zt.ServiceAdded || event == zt.ServiceChanged) && dialGrant(s) {
			if *s.Name != w.service && (w.id == "" || *s.ID != w.id) {
				return
			}
			if *s.Name == w.service && (w.id == "" || *s.ID == w.id) {
				w.id = *s.ID
				return
			}
		}
	}
	select {
	case <-w.revoked:
	default:
		close(w.revoked)
	}
}

func (w *dialWatch) pin(id string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	select {
	case <-w.revoked:
		return errors.New("ZT grant revoked before dialing")
	default:
	}
	if id == "" || (w.id != "" && w.id != id) {
		return errors.New("ZT service changed during sign-in")
	}
	w.id = id
	return nil
}

func runStdio(cmd *cobra.Command, target stdioTarget) error {
	cfg, err := iamTunnelConfig(target.controller, target.command)
	if err != nil {
		return err
	}
	watch := &dialWatch{service: target.service, revoked: make(chan struct{})}
	ctx, err := zt.NewContextWithOpts(cfg, &zt.Options{
		RefreshInterval:     15 * time.Second,
		OnServiceUpdate:     watch.update,
		EdgeRouterUrlFilter: tlsRouter,
	})
	if err != nil {
		return errors.New("could not initialize the ZT client")
	}
	defer ctx.Close()
	if err = ctx.Authenticate(); err != nil {
		return errors.New("ZT authentication refused")
	}
	identity, err := ctx.GetCurrentIdentity()
	if err != nil {
		return errors.New("ZT identity unavailable")
	}
	services, err := ctx.GetServices()
	if err != nil {
		return errors.New("ZT service grants unavailable")
	}
	id, err := target.authorize(identity, services)
	if err != nil {
		return err
	}
	if err = watch.pin(id); err != nil {
		return err
	}
	conn, err := ctx.DialWithOptions(target.service, &zt.DialOptions{ConnectTimeout: 25 * time.Second})
	if err != nil {
		return errors.New("ZT circuit refused")
	}
	return copyStdio(cmd.InOrStdin(), cmd.OutOrStdout(), conn, watch.revoked)
}

type streamConn interface {
	io.ReadWriteCloser
	CloseWrite() error
}

func copyStdio(in io.Reader, out io.Writer, conn streamConn, revoked <-chan struct{}) error {
	// This command owns stdin for one circuit. A blocked read on the SSH
	// input pipe would otherwise survive a peer close or grant revocation.
	if source, ok := in.(io.Closer); ok {
		defer source.Close()
	}
	defer conn.Close()
	select {
	case <-revoked:
		return errors.New("ZT grant revoked while dialing")
	default:
	}
	// An input half-close still permits the peer's final response.
	sent, received := make(chan error, 1), make(chan error, 1)
	go func() {
		_, err := io.Copy(conn, in)
		if err == nil {
			err = conn.CloseWrite()
		}
		sent <- err
	}()
	go func() {
		_, err := io.Copy(out, conn)
		received <- err
	}()
	for {
		select {
		case <-revoked:
			return errors.New("ZT grant revoked")
		case err := <-sent:
			if err != nil {
				return errors.New("ZT input stream failed")
			}
		case err := <-received:
			if err != nil {
				return errors.New("ZT output stream failed")
			}
			return nil
		}
	}
}
