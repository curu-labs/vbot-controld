package transport

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/control/identity/sso"
	"github.com/curu-labs/vbot-controld/control/runner"
	"github.com/curu-labs/vbot-controld/tenant"
)

func TestOIDCAdminConsoleMachineAccess(t *testing.T) {
	const (
		issuer   = "https://iam.example.com"
		clientID = "vbot"
		origin   = "https://vbot.example.com"
		callback = origin + "/auth/callback"
	)
	t.Setenv("VBOT_ADMIN_USERS", "employee-42")
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	// Exercise discovery and signed ID tokens with Casdoor's endpoint layout.
	encode := base64.RawURLEncoding.EncodeToString
	idp := http.NewServeMux()
	idp.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]string{
			"issuer":                 issuer,
			"authorization_endpoint": issuer + "/login/oauth/authorize",
			"token_endpoint":         issuer + "/api/login/oauth/access_token",
			"jwks_uri":               issuer + "/.well-known/jwks",
		})
	})
	idp.HandleFunc("GET /.well-known/jwks", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"keys": []map[string]string{{
			"kid": "test", "kty": "RSA", "alg": "RS256", "use": "sig",
			"n": encode(key.N.Bytes()), "e": encode(big.NewInt(int64(key.E)).Bytes()),
		}}})
	})
	var challenge string
	idp.HandleFunc("POST /api/login/oauth/access_token", func(w http.ResponseWriter, r *http.Request) {
		client, secret, ok := r.BasicAuth()
		sum := sha256.Sum256([]byte(r.FormValue("code_verifier")))
		if !ok || client != clientID || secret != "test-secret" || r.FormValue("redirect_uri") != callback || encode(sum[:]) != challenge {
			t.Fatal("incorrect OAuth client, callback or PKCE verifier")
		}
		subject := r.FormValue("code")
		claims, _ := json.Marshal(map[string]any{
			"iss": issuer, "aud": []string{clientID}, "exp": time.Now().Add(time.Minute).Unix(),
			"sub": subject, "email": subject + "@example.com", "org_id": "external-org",
		})
		input := encode([]byte(`{"alg":"RS256","kid":"test"}`)) + "." + encode(claims)
		hash := sha256.Sum256([]byte(input))
		sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, hash[:])
		if err != nil {
			t.Fatal(err)
		}
		writeJSON(w, map[string]string{"id_token": input + "." + encode(sig)})
	})

	authn := tenant.NewAuthenticator(testJWTSecret)
	cp := newTestCP(t, nil, runner.NewClusterHub("", runner.HubOptions{Authenticator: authn}), nil, authn)
	cp.DisableLocalLogin = true
	cp.SingleOrgID = "org_ops"
	cp.SandboxDriver = "k8s"
	cp.WebDistDir = t.TempDir()
	if err := os.WriteFile(filepath.Join(cp.WebDistDir, "index.html"), []byte("VBot SPA"), 0600); err != nil {
		t.Fatal(err)
	}
	cp.OIDC = sso.NewOIDCProvider(sso.OIDCConfig{
		IssuerURL: issuer, ClientID: clientID, ClientSecret: "test-secret", RedirectURL: callback,
		UserClaim: "sub", FixedOrgID: cp.SingleOrgID, StateSecret: "test-state-secret",
		HTTPClient: &http.Client{Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			idp.ServeHTTP(rec, r)
			return rec.Result(), nil
		})},
	}, authn)
	h := cp.Handler()
	get := func(target string, status int) *httptest.ResponseRecorder {
		t.Helper()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
		if rec.Code != status {
			t.Fatalf("got HTTP %d, want %d", rec.Code, status)
		}
		return rec
	}
	if get("/admin", http.StatusOK).Body.String() != "VBot SPA" {
		t.Fatal("admin route did not serve the web client")
	}
	if resp := callRPC(t, h, "", "admin.machines.list", nil); resp.Error == nil || resp.Error.Code != CodeUnauthorized {
		t.Fatal("anonymous access should require login")
	}
	for _, user := range []string{"employee-42", "employee-43"} {
		login := get("/auth/login?origin="+url.QueryEscape(origin+"/admin/machines"), http.StatusFound)
		authURL, err := login.Result().Location()
		if err != nil || authURL.Path != "/login/oauth/authorize" {
			t.Fatal("expected redirect to discovered authorization endpoint")
		}
		q := authURL.Query()
		challenge = q.Get("code_challenge")
		if q.Get("redirect_uri") != callback || q.Get("state") == "" || q.Get("code_challenge_method") != "S256" || challenge == "" {
			t.Fatal("missing callback URL, state or PKCE challenge")
		}
		cb := get("/auth/callback?state="+url.QueryEscape(q.Get("state"))+"&code="+user, http.StatusFound)
		location, err := cb.Result().Location()
		if err != nil || location.Scheme+"://"+location.Host+location.Path != origin+"/admin/machines" || location.RawQuery != "" {
			t.Fatal("callback did not return to the admin route")
		}
		fragment, _ := url.ParseQuery(location.Fragment)
		token := fragment.Get("vcoder_jwt")
		who := callRPC(t, h, token, "auth.whoami", nil)
		var identity map[string]any
		wantAdmin := user == "employee-42"
		if who.Error != nil || json.Unmarshal(who.Result, &identity) != nil || identity["org_id"] != cp.SingleOrgID ||
			identity["user_id"] != user || identity["auth_source"] != "sso" || identity["is_admin"] != wantAdmin {
			t.Fatalf("incorrect OIDC identity or role for %s", user)
		}
		resp := callRPC(t, h, token, "admin.machines.list", nil)
		if !wantAdmin {
			if resp.Error == nil || resp.Error.Code != CodeForbidden {
				t.Fatal("ordinary member should be denied access to the machine inventory")
			}
			continue
		}
		var result map[string]any
		if resp.Error != nil || json.Unmarshal(resp.Result, &result) != nil || result["driver"] != "k8s" || result["machines"] == nil {
			t.Fatalf("admin could not retrieve machine inventory: %v", resp.Error)
		}
	}
}
