package run

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/hanzozt/zt/v2/zt/constants"
)

// Disabling an identity, or signing it out, ends the OIDC tokens it already
// holds, not only its stored api sessions.
func TestEndingAnIdentityEndsItsOidcTokens(t *testing.T) {
	fake := newFakeIam(t)
	cfg, port := newHome(t, fake.url)
	if err := seed(cfg, testIssuer, fake.url, "", "", os.Getenv(constants.HomeVarName)); err != nil {
		t.Fatal(err)
	}
	a := serve(t, cfg, port)

	z := claim{owner: "admin", name: "z", sub: "cc88c42a-98e5-4ded-8dc8-2ce7b801eb47"}
	user := claim{owner: "hanzo", name: "u", sub: "2d4d67ab-0000-4000-8000-000000000000"}
	_, admin := a.login(fake.token(t, z))
	status, out, _ := a.do("POST", "/edge/management/v1/identities", zs(admin),
		fmt.Sprintf(`{"name":"u","type":"User","isAdmin":false,"externalId":%q,"authPolicyId":"iam"}`, user.sub))
	if status != http.StatusCreated {
		t.Fatalf("create: %d %v", status, out)
	}
	id := out["data"].(map[string]any)["id"].(string)

	works := func(access string) int {
		status, _, _ := a.do("GET", "/edge/client/v1/current-api-session", bearer(access), "")
		return status
	}
	signIn := func() (string, string) {
		// Token times are whole seconds, so a login in the second of a
		// revocation is refused with it.
		time.Sleep(1100 * time.Millisecond)
		access, refresh, status := a.oidc(fake.token(t, user))
		if status != http.StatusOK || works(access) != http.StatusOK {
			t.Fatalf("sign in: %d, then %d", status, works(access))
		}
		return access, refresh
	}
	refreshed := func(refresh string) int {
		status, _ := a.tokens(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh},
			"client_id": {"hanzozt"}, "scope": {"openid offline_access"}})
		return status
	}
	exchanged := func(access string) int {
		status, _ := a.tokens(url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:token-exchange"},
			"subject_token": {access}, "subject_token_type": {"urn:ietf:params:oauth:token-type:access_token"},
			"requested_token_type": {"urn:ietf:params:oauth:token-type:access_token"}, "client_id": {"hanzozt"}})
		return status
	}
	ended := func(how, access, refresh string) {
		t.Helper()
		if got := works(access); got != http.StatusUnauthorized {
			t.Errorf("%s: the access token still works: %d", how, got)
		}
		if got := refreshed(refresh); got == http.StatusOK {
			t.Errorf("%s: the refresh token still works", how)
		}
		if got := exchanged(access); got == http.StatusOK {
			t.Errorf("%s: the access token can still be exchanged", how)
		}
	}

	// Twice, so that a second revocation replaces the first.
	for round := range 2 {
		access, refresh := signIn()
		t.Logf("round %d: exchange of a live token: %d", round, exchanged(access))
		for _, action := range []string{"disable", "enable"} {
			body := `{}`
			if action == "disable" {
				body = `{"durationMinutes":0}`
			}
			if status, out, _ := a.do("POST", "/edge/management/v1/identities/"+id+"/"+action, zs(admin), body); status != http.StatusOK {
				t.Fatalf("%s: %d %v", action, status, out)
			}
		}
		ended(fmt.Sprintf("disabled then enabled (round %d)", round), access, refresh)
	}

	access, refresh := signIn()
	status, _, _ = a.do("GET", "/oidc/end_session?client_id=hanzozt&id_token_hint="+url.QueryEscape(a.idToken), nil, "")
	if status >= http.StatusBadRequest {
		t.Fatalf("end session: %d", status)
	}
	ended("signed out", access, refresh)
}
