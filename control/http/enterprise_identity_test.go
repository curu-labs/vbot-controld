package controlhttp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	localauth "github.com/curu-labs/vbot-controld/control/identity/local"
	"github.com/curu-labs/vbot-controld/control/identity/sso"
	"github.com/curu-labs/vbot-controld/control/runner"
	"github.com/curu-labs/vbot-controld/tenant"
)

type stubExternalIAM struct {
	mu       sync.Mutex
	provider string
	identity sso.ExternalIdentity
}

func (s *stubExternalIAM) Enabled() bool        { return true }
func (s *stubExternalIAM) ProviderName() string { return "Corp IAM" }
func (s *stubExternalIAM) BeginAuthFlow(_ context.Context, returnOrigin string) (string, string, error) {
	return "https://iam.internal/auth?state=st_stub", "st_stub", nil
}
func (s *stubExternalIAM) HandleCallback(_ context.Context, _, _ string) (tenant.Principal, string, string, error) {
	return tenant.Principal{}, "", "", nil
}
func (s *stubExternalIAM) VerifyExternalIDToken(_ context.Context, _ string) (tenant.Principal, string, error) {
	return tenant.Principal{}, "", nil
}
func (s *stubExternalIAM) AuthenticateCallback(_ context.Context, state, code string) (sso.ExternalIdentity, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.identity, "http://127.0.0.1:18787/auth/desktop-callback/nonce1", nil
}
func (s *stubExternalIAM) AuthenticateExternalIDToken(_ context.Context, _ string) (sso.ExternalIdentity, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.identity, nil
}

func TestEnterpriseSingleOrg_IAMBinding_RefreshLogout_DisableAndOrgScopedAdmin(t *testing.T) {
	authn := tenant.NewAuthenticator("enterprise-single-org-secret-32bytes!")
	hub := runner.NewClusterHub("", runner.HubOptions{Authenticator: authn})
	cp := newTestCP(t, noopProvider{}, hub, nil, authn)
	cp.SingleOrgID = "corp_hq"
	cp.DefaultLocalOrg = "corp_hq"
	cp.AdminUsers = []string{"boss"}

	iam := &stubExternalIAM{
		provider: "corp-iam",
		identity: sso.ExternalIdentity{
			Provider:        "oidc:https://iam.corp.internal",
			Subject:         "emp_9001",
			OrgID:           "dept_old_ignored", // SingleOrgID MUST override this to corp_hq!
			PreferredUserID: "alice.li",
			Username:        "alice.li",
			Email:           "alice.li@corp.internal",
			DisplayName:     "李爱丽",
			Department:      "产品研发部",
		},
	}
	cp.SSO = iam
	h := cp.Handler()

	// 1. IAM callback locks org_id to SingleOrgID ("corp_hq"), provisions users table, and mints JWT + refresh token.
	cbRec := httptest.NewRecorder()
	h.ServeHTTP(cbRec, httptest.NewRequest(http.MethodGet, "/auth/callback?state=st_stub&code=ok", nil))
	if cbRec.Code != http.StatusFound {
		t.Fatalf("expected 302 from /auth/callback, got %d: %s", cbRec.Code, cbRec.Body.String())
	}
	loc := cbRec.Header().Get("Location")
	fragIdx := strings.IndexByte(loc, '#')
	if fragIdx < 0 {
		t.Fatalf("missing fragment in redirect %q", loc)
	}
	frag, _ := url.ParseQuery(loc[fragIdx+1:])
	aliceJWT := frag.Get("vcoder_jwt")
	aliceRefresh := frag.Get("vcoder_refresh")
	if aliceJWT == "" || aliceRefresh == "" || frag.Get("vcoder_org") != "corp_hq" || frag.Get("vcoder_user") != "alice.li" {
		t.Fatalf("unexpected callback fragment: %v", frag)
	}

	// 2. GET /api/v1/auth/me reports fixed enterprise org_id, department, and auth_source="sso".
	var who map[string]any
	doAPI(t, h, aliceJWT, http.MethodGet, "/api/v1/auth/me", nil).Decode(t, &who)
	if who["org_id"] != "corp_hq" || who["user_id"] != "alice.li" || who["department"] != "产品研发部" || who["auth_source"] != "sso" {
		t.Fatalf("unexpected whoami: %+v", who)
	}

	// 3. IAM user immediately appears in GET /api/v1/admin/overview (even with 0 bots/sessions).
	adminJWT, _, _, err := cp.MintSessionTokens(context.Background(), tenant.Principal{
		OrgID:  "corp_hq",
		UserID: "boss",
		Email:  "boss@corp.internal",
	}, "sso", "test")
	if err != nil {
		t.Fatal(err)
	}
	var ov struct {
		Users []localauth.AdminUserSummary `json:"users"`
	}
	doAPI(t, h, adminJWT, http.MethodGet, "/api/v1/admin/overview", nil).Decode(t, &ov)
	foundAlice := false
	for _, u := range ov.Users {
		if u.UserID == "alice.li" {
			foundAlice = true
			if u.OrgID != "corp_hq" || u.Department != "产品研发部" || u.AuthSource != "sso" {
				t.Fatalf("unexpected alice summary in admin.overview: %+v", u)
			}
		}
	}
	if !foundAlice {
		t.Fatalf("newly logged-in IAM user missing from admin.overview: %+v", ov.Users)
	}

	// 4. Employee changes department & email in IAM -> relogin keeps exact same user_id/org_id and updates profile!
	iam.mu.Lock()
	iam.identity.PreferredUserID = "alice.renamed"
	iam.identity.Email = "alice.renamed@corp.internal"
	iam.identity.Department = "AI 平台部"
	iam.mu.Unlock()

	cbRec2 := httptest.NewRecorder()
	h.ServeHTTP(cbRec2, httptest.NewRequest(http.MethodGet, "/auth/callback?state=st_stub&code=ok2", nil))
	if cbRec2.Code != http.StatusFound {
		t.Fatalf("second callback failed: %d %s", cbRec2.Code, cbRec2.Body.String())
	}
	frag2, _ := url.ParseQuery(strings.SplitN(cbRec2.Header().Get("Location"), "#", 2)[1])
	if frag2.Get("vcoder_user") != "alice.li" || frag2.Get("vcoder_org") != "corp_hq" {
		t.Fatalf("relogin drifted user_id/org_id: %v", frag2)
	}
	aliceJWT2 := frag2.Get("vcoder_jwt")
	who2 := map[string]any{}
	doAPI(t, h, aliceJWT2, http.MethodGet, "/api/v1/auth/me", nil).Decode(t, &who2)
	if who2["department"] != "AI 平台部" || who2["email"] != "alice.renamed@corp.internal" {
		t.Fatalf("expected updated profile in whoami, got %+v", who2)
	}

	// 5. POST /auth/refresh rotates refresh token and issues a fresh JWT; old refresh cannot be reused.
	refBody, _ := json.Marshal(map[string]string{"refresh_token": aliceRefresh})
	refRec := httptest.NewRecorder()
	h.ServeHTTP(refRec, httptest.NewRequest(http.MethodPost, "/auth/refresh", bytes.NewReader(refBody)))
	if refRec.Code != http.StatusOK {
		t.Fatalf("POST /auth/refresh failed: %d %s", refRec.Code, refRec.Body.String())
	}
	var refOut struct {
		Token        string `json:"token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresAt    int64  `json:"expires_at"`
	}
	_ = json.Unmarshal(refRec.Body.Bytes(), &refOut)
	if refOut.Token == "" || refOut.RefreshToken == "" || refOut.RefreshToken == aliceRefresh || refOut.ExpiresAt <= time.Now().Unix() {
		t.Fatalf("unexpected refresh output: %+v", refOut)
	}
	replayRec := httptest.NewRecorder()
	h.ServeHTTP(replayRec, httptest.NewRequest(http.MethodPost, "/auth/refresh", bytes.NewReader(refBody)))
	if replayRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on refresh token replay, got %d", replayRec.Code)
	}

	// 6. POST /auth/logout immediately revokes the session so its Access JWT is rejected!
	logoutReq := httptest.NewRequest(http.MethodPost, "/auth/logout", strings.NewReader(`{}`))
	logoutReq.Header.Set("Authorization", "Bearer "+refOut.Token)
	logoutRec := httptest.NewRecorder()
	h.ServeHTTP(logoutRec, logoutReq)
	if logoutRec.Code != http.StatusOK {
		t.Fatalf("POST /auth/logout failed: %d", logoutRec.Code)
	}
	if revokedResp := doAPI(t, h, refOut.Token, http.MethodGet, "/api/v1/auth/me", nil); revokedResp.Status != http.StatusUnauthorized {
		t.Fatalf("expected 401 after /auth/logout, got status=%d body=%s", revokedResp.Status, string(revokedResp.Body))
	}

	// 7. Admin disables Alice -> revokes her remaining session, blocks /auth/callback with 403, and blocks SSE with 403!
	if disResp := doAPI(t, h, adminJWT, http.MethodPatch, "/api/v1/admin/users/alice.li", map[string]any{
		"disabled": true,
	}); !disResp.OK() {
		t.Fatalf("admin disable failed: status=%d body=%s", disResp.Status, string(disResp.Body))
	}
	// Remaining session aliceJWT2 was revoked immediately on disable.
	if resp := doAPI(t, h, aliceJWT2, http.MethodGet, "/api/v1/auth/me", nil); resp.OK() {
		t.Fatalf("expected revoked/disabled error after admin disable, got status=%d body=%s", resp.Status, string(resp.Body))
	}
	// New IAM callback MUST be rejected with 403 before minting any JWT.
	cbDisabled := httptest.NewRecorder()
	h.ServeHTTP(cbDisabled, httptest.NewRequest(http.MethodGet, "/auth/callback?state=st_stub&code=ok3", nil))
	if cbDisabled.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for disabled user on /auth/callback, got %d %s", cbDisabled.Code, cbDisabled.Body.String())
	}
	// Disabled user without sid (legacy JWT) is ALSO rejected on client SSE / business REST with 403!
	legacyAliceJWT, _ := authn.SignToken(tenant.Principal{OrgID: "corp_hq", UserID: "alice.li", ExpUnix: time.Now().Add(time.Hour).Unix()})
	sseReq := httptest.NewRequest(http.MethodGet, "/api/v1/sessions/sess_1/events", nil)
	sseReq.Header.Set("Authorization", "Bearer "+legacyAliceJWT)
	sseRec := httptest.NewRecorder()
	h.ServeHTTP(sseRec, sseReq)
	if sseRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on SSE for disabled user, got %d %s", sseRec.Code, sseRec.Body.String())
	}

	// 8. Single-org admin guard & cross-org admin isolation.
	// In SingleOrgID mode:
	// - admin_root backdoor MUST NOT grant admin;
	// - foreign org_id with matching admin username MUST NOT grant admin;
	// - admin cannot pass a foreign org_id into admin.users.update.
	backdoorTok, _ := authn.SignToken(tenant.Principal{OrgID: "corp_hq", UserID: "admin_root", ExpUnix: time.Now().Add(time.Hour).Unix()})
	if resp := doAPI(t, h, backdoorTok, http.MethodGet, "/api/v1/admin/overview", nil); resp.Status != http.StatusForbidden {
		t.Fatalf("admin_root backdoor must be disabled in SingleOrgID mode, got status=%d body=%s", resp.Status, string(resp.Body))
	}
	foreignAdminTok, _ := authn.SignToken(tenant.Principal{OrgID: "foreign_org", UserID: "boss", ExpUnix: time.Now().Add(time.Hour).Unix()})
	if resp := doAPI(t, h, foreignAdminTok, http.MethodGet, "/api/v1/admin/overview", nil); resp.Status != http.StatusForbidden {
		t.Fatalf("foreign org matching VBOT_ADMIN_USERS must be rejected in SingleOrgID mode, got status=%d body=%s", resp.Status, string(resp.Body))
	}
	if crossOrgUpdate := doAPI(t, h, adminJWT, http.MethodPatch, "/api/v1/admin/users/someone", map[string]any{
		"org_id":   "other_org",
		"disabled": true,
	}); crossOrgUpdate.Status != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-org PATCH /api/v1/admin/users/:user_id, got status=%d body=%s", crossOrgUpdate.Status, string(crossOrgUpdate.Body))
	}

	// 9. Local login issues expiring Access JWT (non-zero ExpUnix) + refresh_token!
	if _, err := cp.BootstrapAdminFromEnv(context.Background(), "local_admin", "StrongPass123"); err != nil {
		t.Fatal(err)
	}
	locLoginRec := httptest.NewRecorder()
	h.ServeHTTP(locLoginRec, httptest.NewRequest(http.MethodPost, "/auth/local/login", strings.NewReader(`{"username":"local_admin","password":"StrongPass123"}`)))
	if locLoginRec.Code != http.StatusOK {
		t.Fatalf("local login failed: %d %s", locLoginRec.Code, locLoginRec.Body.String())
	}
	var locOut struct {
		Token        string `json:"token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresAt    int64  `json:"expires_at"`
		OrgID        string `json:"org_id"`
	}
	_ = json.Unmarshal(locLoginRec.Body.Bytes(), &locOut)
	if locOut.OrgID != "corp_hq" || locOut.RefreshToken == "" || locOut.ExpiresAt <= time.Now().Unix() {
		t.Fatalf("expected local login bound to corp_hq with refresh & expiry, got %+v", locOut)
	}
	verifiedLoc, err := authn.VerifyBearer(locOut.Token)
	if err != nil || verifiedLoc.ExpUnix <= time.Now().Unix() || verifiedLoc.SessionID == "" {
		t.Fatalf("expected local JWT to carry ExpUnix and SessionID, got %+v err=%v", verifiedLoc, err)
	}
}
