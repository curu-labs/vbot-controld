package sso

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/control/storage/migrations"
	"github.com/curu-labs/vbot-controld/control/storage/sqlite"
	"github.com/curu-labs/vbot-controld/tenant"
)

func TestOIDCShortDBState_EnvelopeUnwrapping_JSONToken_AndFixedEnterpriseOrg(t *testing.T) {
	db, err := sqlite.OpenDB(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := migrations.Apply(db, false); err != nil {
		t.Fatal(err)
	}

	const (
		issuer       = "https://iam.internal.corp"
		clientID     = "vbot-app"
		clientSecret = "corp-iam-shared-secret-hs256"
	)

	mux := http.NewServeMux()
	mux.HandleFunc("/iam/token", func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("Content-Type"), "application/json") {
			http.Error(w, "enterprise IAM requires JSON body", http.StatusUnsupportedMediaType)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		var body map[string]string
		if err := json.Unmarshal(raw, &body); err != nil || body["code"] != "iam_code_99" || body["client_id"] != clientID || body["client_secret"] != clientSecret {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		idTok := signTestHS256JWT(t, clientSecret, map[string]any{
			"iss": issuer,
			"aud": "internal-alias-not-client-id",
			"sub": "emp-0042",
			"exp": time.Now().Add(time.Hour).Unix(),
		})
		// Wrapped enterprise envelope with camelCase keys!
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code": 0,
			"msg":  "ok",
			"data": map[string]any{
				"accessToken": "iam_at_777",
				"idToken":     idTok,
				"tokenType":   "Bearer",
			},
		})
	})
	mux.HandleFunc("/iam/userinfo", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer iam_at_777" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		// Wrapped enterprise userinfo with nested org.deptName!
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code": 0,
			"data": map[string]any{
				"sub":   "emp-0042",
				"empNo": "E0042",
				"name":  "赵六",
				"email": "zhaoliu@corp.internal",
				"org": map[string]any{
					"deptName": "智能驾驶平台部",
				},
			},
		})
	})

	authn := tenant.NewAuthenticator("test-jwt-secret-32-bytes-minimum!!")
	hc := &http.Client{Transport: handlerRoundTripper{handler: mux}}
	prov := NewOIDCProvider(OIDCConfig{
		ProviderName:      "内部 IAM",
		IssuerURL:         issuer,
		ClientID:          clientID,
		ClientSecret:      clientSecret,
		RedirectURL:       "https://vbot.corp.internal/auth/callback",
		AuthEndpoint:      issuer + "/iam/authorize",
		TokenEndpoint:     issuer + "/iam/token",
		UserinfoEndpoint:  issuer + "/iam/userinfo",
		TokenAuthMethod:   "post",
		TokenBodyFormat:   "json",
		FixedOrgID:        "corp_hq",
		UserClaim:         "data.empNo",
		DeptClaim:         "data.org.deptName",
		SkipAudienceCheck: true,
		HTTPClient:        hc,
	}, authn)
	prov.AttachSQLStore(db, false)

	// 1. State must be short (`st_...`, <= 48 chars) so legacy IAMs never truncate it.
	loginURL, state, err := prov.BeginAuthFlow(context.Background(), "http://127.0.0.1:18787/auth/desktop-callback/abc123")
	if err != nil {
		t.Fatalf("BeginAuthFlow: %v", err)
	}
	if !strings.HasPrefix(state, "st_") || len(state) > 48 {
		t.Fatalf("expected short DB-backed state (st_..., <=48 chars), got len=%d %q", len(state), state)
	}
	parsedLogin, _ := url.Parse(loginURL)
	if parsedLogin.Query().Get("state") != state {
		t.Fatalf("state mismatch in redirect URL")
	}

	// 2. Callback decodes wrapped JSON token + wrapped userinfo + dotted paths + locks FixedOrgID.
	extID, retOrigin, err := prov.AuthenticateCallback(context.Background(), state, "iam_code_99")
	if err != nil {
		t.Fatalf("AuthenticateCallback failed: %v", err)
	}
	if extID.OrgID != "corp_hq" {
		t.Fatalf("FixedOrgID must lock OrgID to corp_hq, got %q", extID.OrgID)
	}
	if extID.Subject != "E0042" || extID.PreferredUserID != "E0042" || extID.DisplayName != "赵六" || extID.Email != "zhaoliu@corp.internal" || extID.Department != "智能驾驶平台部" {
		t.Fatalf("unexpected ExternalIdentity: %+v", extID)
	}
	if retOrigin != "http://127.0.0.1:18787/auth/desktop-callback/abc123" {
		t.Fatalf("unexpected returnOrigin: %q", retOrigin)
	}

	// 3. Replaying the short DB state MUST fail.
	if _, _, err := prov.AuthenticateCallback(context.Background(), state, "iam_code_99"); err == nil {
		t.Fatal("expected short DB state replay rejection")
	}
}
