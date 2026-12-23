package run

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/golang-jwt/jwt/v5"
	"github.com/gorilla/websocket"
	"github.com/hanzozt/zt/v2/common/version"
	"github.com/hanzozt/zt/v2/controller"
	"github.com/hanzozt/zt/v2/controller/config"
	"github.com/hanzozt/zt/v2/controller/jwtsigner"
	"github.com/hanzozt/zt/v2/controller/model"
	"github.com/hanzozt/zt/v2/controller/server"
	"github.com/hanzozt/zt/v2/zt/constants"
	"github.com/sirupsen/logrus"
)

const (
	testIssuer = "https://hanzo.ai"
	hanzoKid   = "cert-hanzo-mldsa65"
	luxKid     = "cert-lux-mldsa65"
	zooKid     = "cert-zoo-mldsa65"
)

// fakeIam publishes the three brand keys under one issuer and signs with them.
type fakeIam struct {
	keys map[string]*mldsa65.PrivateKey
	url  string
}

func newFakeIam(t *testing.T) *fakeIam {
	t.Helper()
	iam := &fakeIam{keys: map[string]*mldsa65.PrivateKey{}}
	var set []map[string]string
	for _, kid := range []string{hanzoKid, luxKid, zooKid} {
		pub, key, err := mldsa65.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		iam.keys[kid] = key
		set = append(set, map[string]string{"kty": "MLDSA", "alg": "MLDSA65", "kid": kid, "use": "sig",
			"x": base64.RawURLEncoding.EncodeToString(pub.Bytes())})
	}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": set})
	}))
	t.Cleanup(s.Close)
	iam.url = s.URL
	return iam
}

type claim struct {
	kid, issuer, owner, name, sub string
	ttl                           time.Duration
}

func (f *fakeIam) token(t *testing.T, c claim) string {
	t.Helper()
	if c.kid == "" {
		c.kid = hanzoKid
	}
	if c.issuer == "" {
		c.issuer = testIssuer
	}
	claims := jwt.MapClaims{"iss": c.issuer, "sub": c.sub, "owner": c.owner, "name": c.name, "aud": "hanzo-cli",
		"iat": time.Now().Unix()}
	if c.ttl == 0 {
		c.ttl = time.Hour
	}
	claims["exp"] = time.Now().Add(c.ttl).Unix()
	tok := jwt.NewWithClaims(jwtsigner.SigningMethodMLDSA65, claims)
	tok.Header["kid"] = c.kid
	s, err := tok.SignedString(f.keys[c.kid])
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// logs keeps every log line the controller writes.
type logs struct {
	sync.Mutex
	entries []string
}

func (l *logs) Levels() []logrus.Level { return logrus.AllLevels }

func (l *logs) Fire(e *logrus.Entry) error {
	l.Lock()
	defer l.Unlock()
	l.entries = append(l.entries, fmt.Sprintf("%s %v", e.Message, map[string]any(e.Data)))
	return nil
}

func (l *logs) find(parts ...string) bool {
	l.Lock()
	defer l.Unlock()
next:
	for _, e := range l.entries {
		for _, p := range parts {
			if !strings.Contains(e, p) {
				continue next
			}
		}
		return true
	}
	return false
}

// seen renders the kept lines holding part, on one line, for a failure message.
func (l *logs) seen(part string) string {
	l.Lock()
	defer l.Unlock()
	var out []string
	for _, e := range l.entries {
		if strings.Contains(e, part) && len(out) < 6 {
			out = append(out, strings.ReplaceAll(e, "\n", " "))
		}
	}
	return strings.Join(out, " || ")
}

func freePort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	return strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
}

// newHome lays down the PKI and config of a first boot on free ports, pinned as
// the controller role pins itself.
func newHome(t *testing.T, jwks string) (cfg, port string) {
	t.Helper()
	port = freePort(t)
	firstBoot(t, "localhost")
	home := os.Getenv(constants.HomeVarName)
	if err := os.MkdirAll(filepath.Join(home, "db"), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg = filepath.Join(home, "ctrl.yaml")
	if err := writeControllerConfig(cfg, "localhost", port); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	raw = bytes.ReplaceAll(raw, []byte(":"+apiPort), []byte(":"+port))
	raw = bytes.ReplaceAll(raw, []byte(ctrlPort), []byte(freePort(t)))
	raw = rsaServer(t, home, raw)
	if err := os.WriteFile(cfg, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	model.PinSuperAdmin(testPin(jwks))
	t.Cleanup(func() { model.PinSuperAdmin(nil) })
	return cfg, port
}

// rsaServer gives the controller an RSA server key, as the live one has: it signs its tokens with that
// key, and it cannot sign an OIDC token with the ML-DSA key a new install makes.
func rsaServer(t *testing.T, home string, cfg []byte) []byte {
	t.Helper()
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	line := regexp.MustCompile(`(?m)^( +)server_cert: +"([^"]+)"$`)
	found := line.FindSubmatch(cfg)
	ca := regexp.MustCompile(`(?m)^ +ca: +"([^"]+)"$`).FindSubmatch(cfg)
	if found == nil || ca == nil {
		t.Fatal("no server identity in the config")
	}
	chain, err := os.ReadFile(string(found[2]))
	must(err)
	block, _ := pem.Decode(chain)
	old, err := x509.ParseCertificate(block.Bytes)
	must(err)
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	must(err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: old.Subject, NotBefore: old.NotBefore, NotAfter: old.NotAfter,
		DNSNames: old.DNSNames, IPAddresses: old.IPAddresses, URIs: old.URIs, ExtKeyUsage: old.ExtKeyUsage,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	must(err)
	private, err := x509.MarshalPKCS8PrivateKey(key)
	must(err)
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	certFile, keyFile := filepath.Join(home, "rsa.cert"), filepath.Join(home, "rsa.key")
	must(os.WriteFile(certFile, cert, 0o600))
	must(os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}), 0o600))
	bundle, err := os.ReadFile(string(ca[1]))
	must(err)
	must(os.WriteFile(string(ca[1]), append(bundle, cert...), 0o600))
	return line.ReplaceAll(cfg, []byte(fmt.Sprintf("${1}server_cert: %q\n${1}server_key: %q", certFile, keyFile)))
}

func testPin(jwks string) *model.SuperAdminPin {
	return &model.SuperAdminPin{SignerId: iam, Issuer: testIssuer, Jwks: jwks, Kids: []string{hanzoKid}}
}

// withManagers opens the database between boots.
func withManagers(t *testing.T, cfg string, f func(m *model.Managers)) {
	t.Helper()
	c, err := config.LoadConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	host, err := controller.NewController(c, version.GetCmdBuildInfo())
	if err != nil {
		t.Fatal(err)
	}
	edge, err := server.NewController(host)
	if err != nil {
		t.Fatal(err)
	}
	edge.Initialize()
	defer edge.Shutdown()
	f(edge.AppEnv.Managers)
}

type mgmt struct {
	// idToken is that of the latest OIDC login.
	idToken string
	// issued holds the session secrets handed out, which no log may carry.
	issued []string
	t      *testing.T
	base   string
	c      *http.Client
}

func (a *mgmt) do(method, path string, header map[string]string, body string) (int, map[string]any, http.Header) {
	a.t.Helper()
	req, err := http.NewRequest(method, a.base+path, strings.NewReader(body))
	if err != nil {
		a.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := a.c.Do(req)
	if err != nil {
		a.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	out := map[string]any{}
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out, resp.Header
}

type session struct {
	token, identityId string
	expiresAt         time.Time
}

func (a *mgmt) login(token string) (int, session) {
	a.t.Helper()
	status, out, _ := a.do("POST", "/edge/management/v1/authenticate?method=ext-jwt",
		map[string]string{"Authorization": "Bearer " + token}, "{}")
	var s session
	if data, ok := out["data"].(map[string]any); ok {
		s.token, _ = data["token"].(string)
		s.identityId, _ = data["identityId"].(string)
		if at, ok := data["expiresAt"].(string); ok {
			s.expiresAt, _ = time.Parse(time.RFC3339, at)
		}
		if s.token != "" {
			a.issued = append(a.issued, s.token)
		}
	}
	return status, s
}

var probe int

// administer makes an admin-only write with the given credential and returns
// the status: 201 for an administrator.
func (a *mgmt) administer(header map[string]string) int {
	a.t.Helper()
	probe++
	status, _, _ := a.do("POST", "/edge/management/v1/config-types", header, fmt.Sprintf(`{"name":"probe-%d"}`, probe))
	return status
}

func zs(s session) map[string]string { return map[string]string{"zt-session": s.token} }

func (a *mgmt) identity(admin session, id string) map[string]any {
	a.t.Helper()
	status, out, _ := a.do("GET", "/edge/management/v1/identities/"+id, zs(admin), "")
	if status != http.StatusOK {
		a.t.Fatalf("read identity %s: %d", id, status)
	}
	return out["data"].(map[string]any)
}

// oidc signs in the way an SDK or `zt edge login` does when the controller
// offers OIDC.
func (a *mgmt) oidc(iamToken string) (access, refresh string, status int) {
	a.t.Helper()
	const redirect = "http://localhost:8080/auth/callback"
	verifier := strings.Repeat("v", 64)
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{"client_id": {"hanzozt"}, "redirect_uri": {redirect}, "response_type": {"code"}, "state": {"s"},
		"scope": {"openid offline_access"}, "code_challenge_method": {"S256"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}}
	code, _, h := a.do("GET", "/oidc/authorize?"+q.Encode(), nil, "")
	login, err := url.Parse(h.Get("Location"))
	if err != nil || login.Query().Get("authRequestID") == "" {
		a.t.Fatalf("authorize: %d %q", code, h.Get("Location"))
	}
	id := login.Query().Get("authRequestID")
	code, _, h = a.do("POST", "/oidc/login/ext-jwt?authRequestID="+id, map[string]string{"Authorization": "Bearer " + iamToken,
		"Accept": "application/json"}, `{"id":"`+id+`"}`)
	if code >= 400 {
		return "", "", code
	}
	for h.Get("Location") != "" {
		next, err := url.Parse(h.Get("Location"))
		if err != nil {
			a.t.Fatal(err)
		}
		if c := next.Query().Get("code"); c != "" {
			status, out := a.tokens(url.Values{"grant_type": {"authorization_code"}, "code": {c}, "client_id": {"hanzozt"},
				"redirect_uri": {redirect}, "code_verifier": {verifier}})
			access, _ = out["access_token"].(string)
			refresh, _ = out["refresh_token"].(string)
			a.idToken, _ = out["id_token"].(string)
			for _, t := range []string{access, refresh, a.idToken} {
				if t != "" {
					a.issued = append(a.issued, t)
				}
			}
			return access, refresh, status
		}
		_, _, h = a.do("GET", next.RequestURI(), nil, "")
	}
	a.t.Fatalf("login gave no code: %d", code)
	return "", "", 0
}

func (a *mgmt) tokens(form url.Values) (int, map[string]any) {
	a.t.Helper()
	status, out, _ := a.do("POST", "/oidc/oauth/token", map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, form.Encode())
	return status, out
}

func expOf(t *testing.T, token string) int64 {
	t.Helper()
	claims := jwt.MapClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(token, claims); err != nil {
		t.Fatal(err)
	}
	exp, _ := claims["exp"].(float64)
	return int64(exp)
}

func bearer(token string) map[string]string {
	return map[string]string{"Authorization": "Bearer " + token}
}

// serve runs the controller role's process until the test ends.
func serve(t *testing.T, cfg, port string) *mgmt {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- (&ControllerAction{}).RunWithContext(ctx, cfg, nil) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(30 * time.Second):
		}
	})

	a := &mgmt{t: t, base: "https://localhost:" + port, c: &http.Client{
		Timeout:       30 * time.Second,
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	await("test controller", func() bool {
		resp, err := a.c.Get(a.base + "/edge/management/v1/version")
		if err == nil {
			_ = resp.Body.Close()
		}
		return err == nil && resp.StatusCode == http.StatusOK
	})

	return a
}

// A controller booted on an empty database, with Hanzo IAM and nothing else: who
// administers it, for how long, and what is recorded.
func TestIamSuperAdminsAdministerTheController(t *testing.T) {
	fake := newFakeIam(t)
	cfg, port := newHome(t, fake.url)
	record := &logs{}
	logrus.StandardLogger().AddHook(record)
	logrus.SetLevel(logrus.TraceLevel)
	t.Cleanup(func() { logrus.SetLevel(logrus.InfoLevel) })

	if err := seed(cfg, testIssuer, fake.url, "", "", os.Getenv(constants.HomeVarName)); err != nil {
		t.Fatal(err)
	}
	withManagers(t, cfg, func(m *model.Managers) {
		if admin, err := m.Identity.ReadDefaultAdmin(); err != nil || admin != nil {
			t.Fatalf("a fresh database holds a default admin: %v %v", admin, err)
		}
		if err := m.Identity.InitializeDefaultAdmin("admin", "password", "Default Admin"); err == nil {
			t.Fatal("a pinned controller still makes a password admin")
		}
	})

	a := serve(t, cfg, port)

	z := claim{owner: "admin", name: "z", sub: "cc88c42a-98e5-4ded-8dc8-2ce7b801eb47"}
	brand := claim{owner: "hanzo", name: "z", sub: "2d4d67ab-0000-4000-8000-000000000000"}
	with := func(c claim, change func(*claim)) string {
		change(&c)
		return fake.token(t, c)
	}

	var admin session
	t.Run("a SuperAdmin logs in to an empty database and administers it", func(t *testing.T) {
		a.t = t
		var status int
		status, admin = a.login(fake.token(t, z))
		if status != http.StatusOK {
			t.Fatalf("login: %d logs: %s", status, record.seen("error"))
		}
		if got := a.administer(zs(admin)); got != http.StatusCreated {
			t.Fatalf("administer: %d", got)
		}
		id := a.identity(admin, admin.identityId)
		if id["externalId"] != z.sub || id["authPolicyId"] != iam || id["isAdmin"] != true || id["isDefaultAdmin"] != false {
			t.Fatalf("provisioned identity: externalId=%v authPolicyId=%v isAdmin=%v", id["externalId"], id["authPolicyId"], id["isAdmin"])
		}
		if !record.find("provisioned SuperAdmin identity", z.sub) {
			t.Error("provisioning is not audited")
		}
		if !record.find("admin request", "sub:"+z.sub, "method:POST", "path:/edge/management/v1/config-types", "remoteAddr:") {
			t.Error("the admin write is not audited with the caller's sub")
		}
	})

	t.Run("passwords are not a way in", func(t *testing.T) {
		a.t = t
		status, _, _ := a.do("POST", "/edge/management/v1/authenticate?method=password", nil, `{"username":"admin","password":"admin"}`)
		if status != http.StatusUnauthorized {
			t.Fatalf("password login: %d", status)
		}
	})

	t.Run("an admin owner under another brand's key is nobody", func(t *testing.T) {
		a.t = t
		for _, kid := range []string{luxKid, zooKid} {
			if status, _ := a.login(with(z, func(c *claim) { c.kid, c.sub = kid, "other-"+kid })); status != http.StatusUnauthorized {
				t.Fatalf("%s: %d", kid, status)
			}
		}
	})

	t.Run("a brand user with no identity is refused and logged with its address", func(t *testing.T) {
		a.t = t
		token := fake.token(t, brand)
		status, _, _ := a.do("POST", "/edge/management/v1/authenticate?method=ext-jwt",
			map[string]string{"Authorization": "Bearer " + token, "X-Forwarded-For": "203.0.113.7"}, "{}")
		if status != http.StatusUnauthorized {
			t.Fatalf("login: %d", status)
		}
		if !record.find("failed to validate candidate JWT", "remoteAddr:127.0.0.1", "X-Forwarded-For:[203.0.113.7]", "error:") &&
			!record.find("failed to validate candidate JWT", "remoteAddr:[::1]", "203.0.113.7", "error:") {
			t.Errorf("the refusal is not logged with its address and reason: %s", record.seen("candidate JWT"))
		}
	})

	t.Run("an untrusted issuer is refused with the reason", func(t *testing.T) {
		a.t = t
		if status, _ := a.login(with(z, func(c *claim) { c.issuer = "https://hanzo.id" })); status != http.StatusUnauthorized {
			t.Fatalf("login: %d", status)
		}
		if !record.find("failed to validate candidate JWT", "remoteAddr:", `issuer "https://hanzo.id" is not the trusted issuer`) {
			t.Error("the refusal does not say why, or from where")
		}
	})

	t.Run("a brand user with an identity is never admin, even if flagged", func(t *testing.T) {
		a.t = t
		status, out, _ := a.do("POST", "/edge/management/v1/identities", zs(admin),
			fmt.Sprintf(`{"name":"brand","type":"User","isAdmin":true,"externalId":%q,"authPolicyId":"iam"}`, brand.sub))
		if status != http.StatusCreated {
			t.Fatalf("create: %d %v", status, out)
		}
		status, user := a.login(fake.token(t, brand))
		if status != http.StatusOK {
			t.Fatalf("login: %d", status)
		}
		if got := a.administer(zs(user)); got != http.StatusUnauthorized {
			t.Fatalf("administer: %d", got)
		}
		if a.identity(admin, user.identityId)["isAdmin"] != false {
			t.Fatal("the flag survived a login whose token says otherwise")
		}
	})

	// The cloud signs in with a machine token: sub "admin/hanzo-cloud", owner the
	// org of its application. An earlier release seeded it as an admin. It still
	// signs in and is refused what it administered, until the owner grants it
	// scoped permissions.
	t.Run("the cloud's machine identity is not an administrator", func(t *testing.T) {
		a.t = t
		cloud := claim{owner: "hanzo", name: "hanzo-cloud", sub: "admin/hanzo-cloud"}
		status, out, _ := a.do("POST", "/edge/management/v1/identities", zs(admin),
			fmt.Sprintf(`{"name":%q,"type":"User","isAdmin":true,"externalId":%q,"authPolicyId":"iam"}`, cloud.sub, cloud.sub))
		if status != http.StatusCreated {
			t.Fatalf("create: %d %v", status, out)
		}
		status, s := a.login(fake.token(t, cloud))
		if status != http.StatusOK {
			t.Fatalf("login: %d", status)
		}
		// What cloud's /v1/network reads and writes.
		for _, path := range []string{"/services", "/edge-routers", "/identities"} {
			status, out, _ := a.do("GET", "/edge/management/v1"+path, zs(s), "")
			if status != http.StatusUnauthorized {
				t.Errorf("GET %s: %d %v", path, status, out["data"])
			}
		}
		for path, body := range map[string]string{
			"/services":   `{"name":"cloud-svc","encryptionRequired":true}`,
			"/identities": `{"name":"cloud-made","type":"User","isAdmin":false}`,
		} {
			if status, _, _ := a.do("POST", "/edge/management/v1"+path, zs(s), body); status != http.StatusUnauthorized {
				t.Errorf("POST %s: %d", path, status)
			}
		}
		if a.identity(admin, s.identityId)["isAdmin"] != false {
			t.Error("the seeded admin flag survived")
		}
	})

	t.Run("leaving the admin org takes effect at the next token, on every session", func(t *testing.T) {
		a.t = t
		_, second := a.login(fake.token(t, z))
		status, left := a.login(with(z, func(c *claim) { c.owner = "hanzo" }))
		if status != http.StatusOK {
			t.Fatalf("login: %d", status)
		}
		for name, s := range map[string]session{"older": second, "new": left} {
			if got := a.administer(zs(s)); got != http.StatusUnauthorized {
				t.Fatalf("%s session administers: %d", name, got)
			}
		}
		if !record.find("set admin flag from token", z.sub, "isAdmin:false") {
			t.Error("demotion is not audited")
		}
		// Back in the admin org: new SuperAdmin sessions work, and the session
		// opened as a brand user does not inherit the flag.
		status, admin = a.login(fake.token(t, z))
		if status != http.StatusOK || a.administer(zs(admin)) != http.StatusCreated {
			t.Fatalf("readmitted: %d", status)
		}
		if got := a.administer(zs(left)); got != http.StatusUnauthorized {
			t.Fatalf("a non-SuperAdmin session inherited admin: %d", got)
		}
	})

	t.Run("another brand's key cannot ride the admin's identity", func(t *testing.T) {
		a.t = t
		status, rider := a.login(with(z, func(c *claim) { c.kid = luxKid }))
		if status != http.StatusOK {
			t.Fatalf("login: %d", status)
		}
		_, admin = a.login(fake.token(t, z))
		if got := a.administer(zs(rider)); got != http.StatusUnauthorized {
			t.Fatalf("a lux-signed session administers: %d", got)
		}
	})

	t.Run("an admin session ends with its token", func(t *testing.T) {
		a.t = t
		const ttl = 6 * time.Second
		status, short := a.login(with(z, func(c *claim) { c.ttl = ttl }))
		if status != http.StatusOK {
			t.Fatalf("login: %d", status)
		}
		if short.expiresAt.After(time.Now().Add(ttl)) {
			t.Fatalf("session reports it expires at %v, after its token", short.expiresAt)
		}
		if got := a.administer(zs(short)); got != http.StatusCreated {
			t.Fatalf("administer: %d", got)
		}

		access, refresh, status := a.oidc(with(z, func(c *claim) { c.ttl = ttl }))
		if status != http.StatusOK {
			t.Fatalf("oidc: %d", status)
		}
		limit := time.Now().Add(ttl).Unix()
		if expOf(t, access) > limit || expOf(t, refresh) > limit {
			t.Fatalf("oidc tokens outlive the IAM token: access +%ds refresh +%ds",
				expOf(t, access)-time.Now().Unix(), expOf(t, refresh)-time.Now().Unix())
		}
		if got := a.administer(bearer(access)); got != http.StatusCreated {
			t.Fatalf("administer over oidc: %d", got)
		}

		// The management channel over websocket is closed at the same moment.
		dialer := &websocket.Dialer{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
		ws, _, err := dialer.Dial("wss://localhost:"+port+"/fabric/v1/ws-api", http.Header{"zt-session": {short.token}})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ws.Close() }()
		opened := time.Now()
		_ = ws.SetReadDeadline(opened.Add(30 * time.Second))
		for err == nil {
			_, _, err = ws.ReadMessage()
		}
		t.Logf("websocket closed after %v: %v", time.Since(opened).Round(time.Millisecond), err)
		if time.Since(opened) > ttl+2*time.Second {
			t.Fatal("websocket outlived the token")
		}

		time.Sleep(time.Until(time.Unix(limit, 0).Add(time.Second)))
		if got := a.administer(zs(short)); got != http.StatusUnauthorized {
			t.Fatalf("session outlived its token: %d", got)
		}
		if got := a.administer(bearer(access)); got != http.StatusUnauthorized {
			t.Fatalf("oidc access token outlived its token: %d", got)
		}
		if status, out := a.tokens(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}, "client_id": {"hanzozt"},
			"scope": {"openid offline_access"}}); status == http.StatusOK {
			t.Fatalf("refresh outlived the IAM token: %v", out["expires_in"])
		}
		// The enforcer removes the record, so routers drop it too.
		deadline := time.Now().Add(30 * time.Second)
		for {
			_, out, _ := a.do("GET", "/edge/management/v1/api-sessions?filter="+url.QueryEscape(`identity="`+short.identityId+`" limit 500`), zs(admin), "")
			raw, _ := json.Marshal(out["data"])
			if !strings.Contains(string(raw), short.token) {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("expired admin api session was not deleted")
			}
			time.Sleep(time.Second)
		}
	})

	t.Run("a brand user's session is not cut at its token's expiry", func(t *testing.T) {
		a.t = t
		status, user := a.login(with(brand, func(c *claim) { c.ttl = 2 * time.Second }))
		if status != http.StatusOK {
			t.Fatalf("login: %d", status)
		}
		time.Sleep(3 * time.Second)
		if status, _, _ := a.do("GET", "/edge/management/v1/current-api-session", zs(user), ""); status != http.StatusOK {
			t.Fatalf("non-admin session: %d", status)
		}
	})

	t.Run("an admin signing in over oidc without the pinned key is not admin", func(t *testing.T) {
		a.t = t
		access, _, status := a.oidc(with(z, func(c *claim) { c.owner = "hanzo" }))
		if status != http.StatusOK {
			t.Fatalf("oidc: %d", status)
		}
		_, admin = a.login(fake.token(t, z))
		if got := a.administer(bearer(access)); got != http.StatusUnauthorized {
			t.Fatalf("administer: %d", got)
		}
	})

	for _, e := range record.entries {
		if strings.Contains(e, "eyJ") {
			t.Fatalf("a token reached the log: %.60s", e)
		}
		for _, secret := range a.issued {
			if strings.Contains(e, secret) {
				t.Fatalf("a session token reached the log: %.60s", e)
			}
		}
	}
}

// A database an earlier release seeded holds a password default admin and may
// trust another issuer. A boot removes the first and converges the second, and
// does so again after a rollback made them anew.
func TestABootConvergesASeededDatabase(t *testing.T) {
	const jwks = "https://hanzo.id/v1/iam/.well-known/jwks"
	cfg, _ := newHome(t, jwks)
	home := os.Getenv(constants.HomeVarName)
	boot := func(issuer, jwks string) {
		t.Helper()
		if err := seed(cfg, issuer, jwks, "", "", home); err != nil {
			t.Fatal(err)
		}
	}
	boot("https://hanzo.id", jwks)

	for round := range 2 {
		model.PinSuperAdmin(nil)
		withManagers(t, cfg, func(m *model.Managers) {
			if err := m.Identity.InitializeDefaultAdmin("admin", "a-random-password", "Default Admin"); err != nil {
				t.Fatalf("round %d: %v", round, err)
			}
		})
		model.PinSuperAdmin(testPin(jwks))
		boot(testIssuer, jwks)

		withManagers(t, cfg, func(m *model.Managers) {
			if admin, err := m.Identity.ReadDefaultAdmin(); err != nil || admin != nil {
				t.Fatalf("round %d: default admin survived: %v %v", round, admin, err)
			}
			updb, err := m.Authenticator.ReadByUsername("admin")
			if updb != nil {
				t.Fatalf("round %d: password authenticator survived: %v %v", round, updb.Id, err)
			}
			signer, err := m.ExternalJwtSigner.Read(iam)
			if err != nil || *signer.Issuer != testIssuer {
				t.Fatalf("round %d: signer issuer not converged: %v", round, err)
			}
		})
	}
}

func TestIamTrustTakesOneIssuerAndNamedKeys(t *testing.T) {
	set := func(issuer, jwks, kids string) error {
		t.Setenv(iamIssuer, issuer)
		t.Setenv(iamJwks, jwks)
		t.Setenv(iamKids, kids)
		_, _, _, err := iamTrust()
		return err
	}
	if err := set(testIssuer, "https://hanzo.id/jwks", hanzoKid+", cert-hanzo-pq"); err != nil {
		t.Fatal(err)
	}
	for name, err := range map[string]error{
		"two issuers": set("https://hanzo.ai,https://hanzo.id", "j", hanzoKid),
		"no issuer":   set("", "j", hanzoKid),
		"no keys":     set(testIssuer, "j", " , "),
	} {
		if err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
