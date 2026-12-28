package tunnel

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-openapi/runtime"
	"github.com/go-openapi/strfmt"
	"github.com/golang-jwt/jwt/v5"
	"github.com/hanzozt/edge-api/rest_model"
	"github.com/hanzozt/edge-api/rest_util"
	apis "github.com/hanzozt/sdk-golang/edge-apis"
	"github.com/hanzozt/zt/v2/common/pqtls"
	"github.com/michaelquigley/pfxlog"
)

const (
	iamRetryMin = 2 * time.Second
	iamRetryMax = 60 * time.Second
)

// iam logs the tunnel in by ext-jwt with a Hanzo IAM access token: the
// trimmed stdout of command, which the controller matches to the identity
// whose externalId is the token's sub. The command runs at start, a minute
// before each token's exp, and before every login after the first, because
// the SDK logs in again only once the controller has refused its session or
// its last login with a 401. Transient token command failures retry with
// exponential backoff rather than crashing the tunnel process.
type iam struct {
	apis.BaseCredentials
	command []string

	retryMin time.Duration
	retryMax time.Duration

	refreshMu  sync.Mutex
	mu         sync.Mutex
	token      string
	exp        time.Time
	logins     int
	refreshErr error

	stopOnce sync.Once
	stopCh   chan struct{}
}

var _ apis.Credentials = (*iam)(nil)

// newIAM initializes IAM token credentials and keeps the token fresh with
// exponential backoff on transient failures. Only an empty token command
// fails synchronously; transient runtime/startup failures are retried cleanly.
func newIAM(command string) (*iam, error) {
	return newIAMWithBackoff(command, iamRetryMin, iamRetryMax)
}

func newIAMWithBackoff(command string, retryMin, retryMax time.Duration) (*iam, error) {
	fields := strings.Fields(command)
	if len(fields) == 0 {
		return nil, fmt.Errorf("token command is empty")
	}
	if retryMin <= 0 {
		retryMin = iamRetryMin
	}
	if retryMax < retryMin {
		retryMax = retryMin
	}
	c := &iam{
		command:  fields,
		retryMin: retryMin,
		retryMax: retryMax,
		stopCh:   make(chan struct{}),
	}
	if err := c.refresh(); err != nil {
		pfxlog.Logger().WithError(err).Warn("initial IAM token fetch failed, retrying with backoff")
		c.mu.Lock()
		c.refreshErr = err
		c.mu.Unlock()
	}
	go c.keep()
	return c, nil
}

func (c *iam) Close() {
	c.stopOnce.Do(func() {
		close(c.stopCh)
	})
}

func (c *iam) Method() apis.AuthMethod { return apis.AuthMethodJwtExt }

// Payload opens every login, so a login without a valid token yet or after a
// refusal refreshes the token first without crashing on transient errors.
func (c *iam) Payload() *rest_model.Authenticate {
	c.mu.Lock()
	c.logins++
	needRefresh := c.logins > 1 || c.token == ""
	c.mu.Unlock()
	if needRefresh {
		if err := c.refresh(); err != nil {
			pfxlog.Logger().WithError(err).Warn("IAM token refresh before login failed; authenticate will retry")
			c.mu.Lock()
			c.refreshErr = err
			c.mu.Unlock()
		}
	}
	return c.BaseCredentials.Payload()
}

func (c *iam) AuthenticateRequest(r runtime.ClientRequest, reg strfmt.Registry) error {
	if err := c.BaseCredentials.AuthenticateRequest(r, reg); err != nil {
		return err
	}
	c.mu.Lock()
	token := c.token
	refreshErr := c.refreshErr
	c.mu.Unlock()
	if refreshErr != nil {
		return refreshErr
	}
	if token == "" {
		return fmt.Errorf("no IAM access token available yet")
	}
	return r.SetHeaderParam("Authorization", "Bearer "+token)
}

// keep refreshes a minute before exp (minimum 10s), and backs off cleanly on
// transient failures until a valid token is fetched again.
func (c *iam) keep() {
	attempt := 0
	for {
		c.mu.Lock()
		haveToken := c.token != ""
		exp := c.exp
		c.mu.Unlock()

		var wait time.Duration
		if !haveToken || attempt > 0 {
			wait = backoffDelay(attempt, c.retryMin, c.retryMax)
		} else {
			wait = max(time.Until(exp.Add(-time.Minute)), 10*time.Second)
		}

		timer := time.NewTimer(wait)
		select {
		case <-c.stopCh:
			timer.Stop()
			return
		case <-timer.C:
		}

		if err := c.refresh(); err != nil {
			pfxlog.Logger().WithError(err).WithField("attempt", attempt+1).Warn("IAM token background refresh failed, retrying with backoff")
			attempt++
			continue
		}
		attempt = 0
	}
}

func backoffDelay(attempt int, minD, maxD time.Duration) time.Duration {
	if minD <= 0 {
		minD = iamRetryMin
	}
	if maxD < minD {
		maxD = minD
	}
	shift := min(max(attempt, 0), 10)
	base := minD
	for range shift {
		if base >= maxD/2 {
			base = maxD
			break
		}
		base *= 2
	}
	if base > maxD {
		base = maxD
	}
	jitterBound := min(base/4+1, 2*time.Second)
	delay := base + rand.N(jitterBound)
	if delay > maxD {
		return maxD
	}
	return delay
}

// refresh runs the command and reads exp without verifying the token: the
// controller verifies it, the tunnel only schedules around it.
func (c *iam) refresh() error {
	c.refreshMu.Lock()
	defer c.refreshMu.Unlock()

	name := strings.Join(c.command, " ")
	if len(c.command) == 0 {
		return fmt.Errorf("token command is empty")
	}
	cmd := exec.Command(c.command[0], c.command[1:]...)
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("token command %q failed: %w", name, err)
	}
	token := strings.TrimSpace(string(out))
	exp, err := parseJWTExpiry(token)
	if err != nil {
		return fmt.Errorf("token command %q %v", name, err)
	}
	c.mu.Lock()
	c.token, c.exp, c.refreshErr = token, exp, nil
	c.mu.Unlock()
	return nil
}

// parseJWTExpiry extracts exp from a compact JWS without consulting
// golang-jwt's classical signing-method registry so post-quantum algorithms
// such as FIPS 204 MLDSA65/MLDSA87 work seamlessly (the controller verifies
// the signature against IAM JWKS).
func parseJWTExpiry(token string) (time.Time, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return time.Time{}, fmt.Errorf("printed no JWT: expected 3 JWS segments")
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return time.Time{}, fmt.Errorf("printed no JWT: decode header: %w", err)
	}
	var hdr struct {
		Alg string `json:"alg"`
	}
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil || hdr.Alg == "" {
		return time.Time{}, fmt.Errorf("printed no JWT: invalid header")
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return time.Time{}, fmt.Errorf("printed no JWT: decode payload: %w", err)
	}
	var claims jwt.RegisteredClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return time.Time{}, fmt.Errorf("printed no JWT: decode claims: %w", err)
	}
	if claims.ExpiresAt == nil {
		return time.Time{}, fmt.Errorf("printed a JWT without exp")
	}
	return claims.ExpiresAt.Time, nil
}

// trust is the system roots, which verify the controller behind its public
// certificate, plus the network's own CAs, which verify the routers. The CAs
// are read from the controller over a Pure-PQ TLS 1.3 connection preferring
// ML-KEM-1024 (with X25519MLKEM768 interop if behind a hybrid edge proxy).
func trust(controller string) (*x509.CertPool, error) {
	pool, err := x509.SystemCertPool()
	if err != nil {
		return nil, err
	}
	return trustWithRoots(controller, pool)
}

func trustWithRoots(controller string, pool *x509.CertPool) (*x509.CertPool, error) {
	if pool == nil {
		pool = x509.NewCertPool()
	}
	cas, err := rest_util.GetControllerWellKnownCasWithTlsConfig(controller, &tls.Config{
		RootCAs:                pool,
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
		CurvePreferences:       slices.Clone(pqtls.HybridPQInteropCurves),
	})
	if err != nil {
		return nil, fmt.Errorf("reading the network CAs from %s: %w", controller, err)
	}
	for _, ca := range cas {
		pool.AddCert(ca)
	}
	return pool, nil
}

func retryTrust(ctx context.Context, fetch func(string) (*x509.CertPool, error), controller string, minD, maxD time.Duration) (*x509.CertPool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	for attempt := 0; ; attempt++ {
		pool, err := fetch(controller)
		if err == nil {
			return pool, nil
		}
		wait := backoffDelay(attempt, minD, maxD)
		pfxlog.Logger().WithError(err).WithFields(map[string]any{
			"controller": controller,
			"attempt":    attempt + 1,
			"retryIn":    wait,
		}).Warn("failed to read controller CA pool, retrying with backoff")
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}
