package transport

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/curu-labs/vbot-controld/control/identity/sso"
	"github.com/curu-labs/vbot-controld/tenant"
)

func TestDisableLocalLogin(t *testing.T) {
	authn := tenant.NewAuthenticator(testJWTSecret)
	cp := newTestCP(t, nil, nil, nil, authn)
	cp.SingleOrgID = "corp"
	prin := tenant.Principal{OrgID: "corp", UserID: "employee"}
	// Capture credentials that predate a rollout changing the login policy.
	localJWT, localRefresh, _, err := cp.mintSessionTokens(t.Context(), prin, "local", "")
	if err != nil {
		t.Fatal(err)
	}
	devJWT, devRefresh, _, err := cp.mintSessionTokens(t.Context(), prin, "dev_sso", "")
	if err != nil {
		t.Fatal(err)
	}
	cp.DisableLocalLogin = true
	cp.DevSSO = true // a stale developer setting must not reopen logins
	if created, err := cp.BootstrapAdminFromEnv(t.Context(), "test_admin", "test-password"); err != nil || created {
		t.Fatal("disabled local login must skip local admin bootstrap")
	}
	h := cp.Handler()
	request := func(method, path, body string, want int) *httptest.ResponseRecorder {
		t.Helper()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
		if rec.Code != want || (want != http.StatusOK && rec.Header().Get("Location") != "") {
			t.Fatalf("%s %s: HTTP %d, want %d without redirect", method, path, rec.Code, want)
		}
		return rec
	}
	checkConfig := func(ssoEnabled bool) {
		t.Helper()
		rec := request("GET", "/auth/config", "", http.StatusOK)
		var cfg map[string]any
		if json.Unmarshal(rec.Body.Bytes(), &cfg) != nil || cfg["local_login_enabled"] != false ||
			cfg["dev_login_enabled"] != false || cfg["sso_enabled"] != ssoEnabled ||
			cfg["refresh_enabled"] != ssoEnabled || cfg["auth_required"] != true {
			t.Fatalf("unexpected login policy: %v", cfg)
		}
	}
	checkConfig(false)
	for _, path := range []string{"/auth/login", "/auth/oidc/login", "/api/auth/oidc/login", "/auth/callback"} {
		request("GET", path, "", http.StatusNotFound)
	}
	for _, path := range []string{"/auth/local/login", "/api/auth/login", "/auth/token/exchange", "/auth/refresh", "/api/auth/refresh"} {
		request("POST", path, "{}", http.StatusNotFound)
	}
	if err := cp.verifySessionActive(t.Context(), tenant.Principal{OrgID: "corp", UserID: "employee", RunnerID: "machine"}); err != nil {
		t.Fatalf("login policy changed machine authentication: %v", err)
	}

	cp.SSO = &stubExternalIAM{identity: sso.ExternalIdentity{
		Provider: "iam", Subject: "subject-42", OrgID: "corp", PreferredUserID: "employee",
	}}
	checkConfig(true)
	for _, path := range []string{"/auth/local/login", "/api/auth/login"} {
		request("POST", path, "{}", http.StatusNotFound)
	}
	for _, jwt := range []string{localJWT, devJWT} {
		if resp := callRPC(t, h, jwt, "auth.whoami", nil); resp.Error == nil || resp.Error.Code != CodeUnauthorized {
			t.Fatal("stale local or dev session accepted after enabling SSO only")
		}
	}
	for _, refresh := range []string{localRefresh, devRefresh} {
		request("POST", "/api/auth/refresh", `{"refresh_token":"`+refresh+`"}`, http.StatusUnauthorized)
	}
	exchange := request("POST", "/auth/token/exchange", `{"id_token":"test-id-token"}`, http.StatusOK)
	var tokens struct {
		Refresh string `json:"refresh_token"`
		Token   string `json:"token"`
	}
	if json.Unmarshal(exchange.Body.Bytes(), &tokens) != nil || tokens.Refresh == "" {
		t.Fatal("expected an SSO refresh token")
	}
	refreshed := request("POST", "/auth/refresh", `{"refresh_token":"`+tokens.Refresh+`"}`, http.StatusOK)
	original := tokens.Refresh
	if json.Unmarshal(refreshed.Body.Bytes(), &tokens) != nil || tokens.Refresh == "" || tokens.Refresh == original {
		t.Fatal("expected rotation of the SSO refresh token")
	}
	if resp := callRPC(t, h, tokens.Token, "auth.whoami", nil); resp.Error != nil {
		t.Fatalf("refreshed SSO access failed: %v", resp.Error)
	}
}
