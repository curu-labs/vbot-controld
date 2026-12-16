package transport

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/control/vault"
	"github.com/curu-labs/vbot-controld/tenant"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func makeMockCursorJWT(exp time.Time) string {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"sub":"cursor-user","exp":%d}`, exp.Unix())))
	return header + "." + payload + ".mock-signature"
}

func mockHTTPResponse(status int, contentType, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{contentType}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func TestLocalAuthAndAdminUsers_VBOT9(t *testing.T) {
	ctx := context.Background()
	authn := tenant.NewAuthenticator("test-jwt-secret-key-for-vbot9-local-auth-32b")
	cp := newTestCP(t, nil, nil, nil, authn)
	cp.DefaultLocalOrg = "acme"
	cp.SetVault(vault.New("test-vault-secret-for-vbot9"))

	// 1. Bootstrap initial admin via `ADMIN_USERNAME` + `ADMIN_PASSWORD`.
	created, err := cp.BootstrapAdminFromEnv(ctx, "root.admin", "adminPass123")
	if err != nil || !created {
		t.Fatalf("BootstrapAdminFromEnv failed: created=%v err=%v", created, err)
	}
	// Idempotent re-bootstrap should return created=false without error.
	createdAgain, err := cp.BootstrapAdminFromEnv(ctx, "root.admin", "adminPass123")
	if err != nil || createdAgain {
		t.Fatalf("second BootstrapAdminFromEnv: created=%v err=%v", createdAgain, err)
	}

	handler := cp.Handler()

	// 2. `/auth/config` advertises `local_login_enabled: true` while keeping SSO config compatible.
	cfgReq := httptest.NewRequest(http.MethodGet, "/auth/config", nil)
	cfgRec := httptest.NewRecorder()
	handler.ServeHTTP(cfgRec, cfgReq)
	if cfgRec.Code != http.StatusOK {
		t.Fatalf("GET /auth/config status=%d", cfgRec.Code)
	}
	var cfgMap map[string]any
	_ = json.Unmarshal(cfgRec.Body.Bytes(), &cfgMap)
	if cfgMap["local_login_enabled"] != true || cfgMap["default_local_org"] != "acme" {
		t.Fatalf("unexpected /auth/config: %+v", cfgMap)
	}

	doJSON := func(method, path, bearer string, payload any) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(payload)
		req := httptest.NewRequest(method, path, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// 3. Login failure returns uniform `"用户名或密码错误"` (`401`) for both nonexistent user and wrong password.
	badUserRec := doJSON(http.MethodPost, "/auth/local/login", "", map[string]any{
		"username": "nobody",
		"password": "wrongpassword",
	})
	badPassRec := doJSON(http.MethodPost, "/auth/local/login", "", map[string]any{
		"username": "root.admin",
		"password": "wrongpassword",
	})
	if badUserRec.Code != http.StatusUnauthorized || badPassRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on login failures, got %d / %d", badUserRec.Code, badPassRec.Code)
	}
	var badUserErr, badPassErr struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	}
	_ = json.Unmarshal(badUserRec.Body.Bytes(), &badUserErr)
	_ = json.Unmarshal(badPassRec.Body.Bytes(), &badPassErr)
	if badUserErr.Code != badPassErr.Code || badUserErr.Message != badPassErr.Message || badUserErr.Message != "用户名或密码错误" {
		t.Fatalf("expected identical error message '用户名或密码错误', got %+v vs %+v", badUserErr, badPassErr)
	}

	// 4. Valid admin login returns signed JWT.
	adminLoginRec := doJSON(http.MethodPost, "/auth/local/login", "", map[string]any{
		"username": "root.admin",
		"password": "adminPass123",
	})
	if adminLoginRec.Code != http.StatusOK {
		t.Fatalf("admin login failed: %d %s", adminLoginRec.Code, adminLoginRec.Body.String())
	}
	var adminLogin struct {
		Token   string `json:"token"`
		OrgID   string `json:"org_id"`
		UserID  string `json:"user_id"`
		IsAdmin bool   `json:"is_admin"`
	}
	_ = json.Unmarshal(adminLoginRec.Body.Bytes(), &adminLogin)
	if adminLogin.Token == "" || adminLogin.OrgID != "acme" || adminLogin.UserID != "root.admin" || !adminLogin.IsAdmin {
		t.Fatalf("unexpected admin login response: %+v", adminLogin)
	}

	// 5. Admin creates users: validate username rules (`400`), short password (`400`), duplicate username (`409`), and valid creation (`201`).
	shortNameRec := doJSON(http.MethodPost, "/api/v1/admin/users", adminLogin.Token, map[string]any{
		"username": "a",
		"password": "password123",
	})
	if shortNameRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for 1-char username, got %d", shortNameRec.Code)
	}
	badCharRec := doJSON(http.MethodPost, "/api/v1/admin/users", adminLogin.Token, map[string]any{
		"username": "alice@corp",
		"password": "password123",
	})
	if badCharRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid char in username, got %d", badCharRec.Code)
	}
	shortPassRec := doJSON(http.MethodPost, "/api/v1/admin/users", adminLogin.Token, map[string]any{
		"username": "alice_01",
		"password": "12345",
	})
	if shortPassRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for <6 char password, got %d", shortPassRec.Code)
	}

	createAliceRec := doJSON(http.MethodPost, "/api/v1/admin/users", adminLogin.Token, map[string]any{
		"username": "alice_01",
		"password": "aliceInitPass",
		"is_admin": false,
	})
	if createAliceRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating alice_01, got %d %s", createAliceRec.Code, createAliceRec.Body.String())
	}

	dupAliceRec := doJSON(http.MethodPost, "/api/v1/admin/users", adminLogin.Token, map[string]any{
		"username": "ALICE_01",
		"password": "anotherPassword",
	})
	if dupAliceRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 for case-insensitive duplicate username, got %d %s", dupAliceRec.Code, dupAliceRec.Body.String())
	}

	// 6. Non-admin Alice logs in, cannot create users (`403`), and can change her own password after verifying old password.
	aliceLoginRec := doJSON(http.MethodPost, "/auth/local/login", "", map[string]any{
		"username": "alice_01",
		"password": "aliceInitPass",
	})
	if aliceLoginRec.Code != http.StatusOK {
		t.Fatalf("alice login failed: %d %s", aliceLoginRec.Code, aliceLoginRec.Body.String())
	}
	var aliceLogin struct {
		Token   string `json:"token"`
		IsAdmin bool   `json:"is_admin"`
	}
	_ = json.Unmarshal(aliceLoginRec.Body.Bytes(), &aliceLogin)
	if aliceLogin.IsAdmin {
		t.Fatalf("expected alice_01 is_admin=false")
	}

	forbidCreateRec := doJSON(http.MethodPost, "/api/v1/admin/users", aliceLogin.Token, map[string]any{
		"username": "bob_02",
		"password": "bobPassword",
	})
	if forbidCreateRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when non-admin creates user, got %d", forbidCreateRec.Code)
	}

	wrongOldRec := doJSON(http.MethodPost, "/api/v1/auth/password", aliceLogin.Token, map[string]any{
		"old": "wrongOldPass",
		"new": "newAlicePass99",
	})
	if wrongOldRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when old password is wrong, got %d", wrongOldRec.Code)
	}

	changePassRec := doJSON(http.MethodPost, "/api/v1/auth/password", aliceLogin.Token, map[string]any{
		"old": "aliceInitPass",
		"new": "newAlicePass99",
	})
	if changePassRec.Code != http.StatusOK {
		t.Fatalf("password change failed: %d %s", changePassRec.Code, changePassRec.Body.String())
	}

	// Old password now fails, new password succeeds.
	if doJSON(http.MethodPost, "/auth/local/login", "", map[string]any{"username": "alice_01", "password": "aliceInitPass"}).Code != http.StatusUnauthorized {
		t.Fatalf("expected old password to fail after password change")
	}
	if doJSON(http.MethodPost, "/auth/local/login", "", map[string]any{"username": "alice_01", "password": "newAlicePass99"}).Code != http.StatusOK {
		t.Fatalf("expected new password to succeed after password change")
	}
}

func TestCursorAuthAndGrokImport_VBOT8(t *testing.T) {
	ctx := context.Background()
	authn := tenant.NewAuthenticator("test-jwt-secret-key-for-vbot8-cursor-grok-32b")
	cp := newTestCP(t, nil, nil, nil, authn)
	cp.SetVault(vault.New("test-vault-secret-for-vbot8"))
	apps := cp.Apps

	const shareID = "AbCdEfGhIjKlMnOpQrSt1"
	const slug = "senior-go-reviewer"
	rawAccess := makeMockCursorJWT(time.Now().Add(1 * time.Hour))
	rawRefresh := "cursor-refresh-secret-token-v1"
	renewedAccess := makeMockCursorJWT(time.Now().Add(2 * time.Hour))

	var mu sync.Mutex
	pollReady := false
	forceRenewFail := false

	flightPayload := fmt.Sprintf(
		`<script>self.__next_f.push([1,"{\"shareId\":\"%s\",\"name\":\"Go 架构评审官\",\"sharerName\":\"curu\",\"description\":\"专注 Go 并发与安全代码审查\",\"slug\":\"%s\",\"color\":\"#2563eb\"}"])</script>`,
		shareID, slug,
	)

	apps.SetCursorEndpoints(ecosystem.CursorEndpoints{
		APIBase:           "https://cursor.mock.local",
		LoginPage:         "https://cursor.mock.local/loginDeepControl",
		ClientID:          "mock-cursor-cli-client",
		XAIBase:           "https://x.ai",
		AllowInsecureBlob: false,
		HTTPClient: &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				mu.Lock()
				ready := pollReady
				failRenew := forceRenewFail
				mu.Unlock()

				switch {
				case req.URL.Host == "cursor.mock.local" && req.URL.Path == "/auth/poll":
					if !ready {
						return mockHTTPResponse(http.StatusNotFound, "application/json", `{"status":"pending"}`), nil
					}
					return mockHTTPResponse(http.StatusOK, "application/json", fmt.Sprintf(
						`{"accessToken":%q,"refreshToken":%q}`, rawAccess, rawRefresh,
					)), nil

				case req.URL.Host == "cursor.mock.local" && req.URL.Path == "/oauth/token":
					if failRenew {
						return mockHTTPResponse(http.StatusUnauthorized, "application/json", `{"error":"invalid_grant"}`), nil
					}
					return mockHTTPResponse(http.StatusOK, "application/json", fmt.Sprintf(
						`{"access_token":%q,"refresh_token":%q}`, renewedAccess, rawRefresh,
					)), nil

				case req.URL.Host == "x.ai" && (req.URL.Path == "/bot/"+shareID || req.URL.Path == "/bot/marketplace/bots/"+slug):
					return mockHTTPResponse(http.StatusOK, "text/html", flightPayload), nil

				case req.URL.Host == "x.ai":
					return mockHTTPResponse(http.StatusNotFound, "text/html", "not found"), nil

				case req.URL.Host == "cursor.mock.local" && req.URL.Path == "/aiserver.v1.GrokBotService/GetGrokBotTemplateImportDetails":
					auth := req.Header.Get("Authorization")
					if auth != "Bearer "+rawAccess && auth != "Bearer "+renewedAccess {
						return mockHTTPResponse(http.StatusUnauthorized, "application/json", `{"code":"unauthenticated"}`), nil
					}
					return mockHTTPResponse(http.StatusOK, "application/json", `{"blobGetUrl":"https://storage.mock.example/grok-recipe.json"}`), nil

				case req.URL.Host == "storage.mock.example" && req.URL.Path == "/grok-recipe.json":
					if req.Header.Get("Authorization") != "" {
						t.Errorf("signed blob download MUST NOT leak user Cursor Authorization header")
					}
					recipeJSON := `{
						"persona": {
							"name": "Go 架构评审官",
							"description": "专注 Go 并发与安全代码审查",
							"instructions": "你是一位严谨的 Go 架构评审官，重点检查竞态、错误处理与 SQL 注入。"
						},
						"gettingStarted": "请先发送仓库目录结构或最近一次 PR diff。",
						"skills": [
							{"name": "Race Audit", "description": "并发竞态排查清单", "body": "检查 goroutine 生命周期与 mutex 锁顺序。"}
						],
						"routines": ["每日早间巡检 CI 失败用例"],
						"memories": ["团队统一使用 Go 1.24 与标准库 slog"]
					}`
					return mockHTTPResponse(http.StatusOK, "application/json", recipeJSON), nil
				}
				return mockHTTPResponse(http.StatusNotFound, "text/plain", "unhandled mock route: "+req.URL.String()), nil
			}),
		},
	})

	alice := tenant.Principal{OrgID: "acme", UserID: "alice"}
	bob := tenant.Principal{OrgID: "acme", UserID: "bob"}

	callRPC := func(caller tenant.Principal, method string, params any) (json.RawMessage, *protocol.RpcError) {
		rawParams, _ := json.Marshal(params)
		res, rpcErr := cp.dispatchClientMethod(tenant.WithPrincipal(ctx, caller), caller, method, rawParams)
		if rpcErr != nil {
			return nil, rpcErr
		}
		rawRes, _ := json.Marshal(res)
		return rawRes, nil
	}

	// 1. Not connected to Cursor: `grok.preview` returns friendly `need_cursor_auth: true` without throwing an RPC error!
	prevRaw, rpcErr := callRPC(alice, "grok.preview", map[string]any{"link": "https://x.ai/bot/" + shareID})
	if rpcErr != nil {
		t.Fatalf("expected no RPC error when Cursor is not connected, got %+v", rpcErr)
	}
	var prevUnauth struct {
		NeedCursorAuth bool   `json:"need_cursor_auth"`
		Message        string `json:"message"`
	}
	_ = json.Unmarshal(prevRaw, &prevUnauth)
	if !prevUnauth.NeedCursorAuth || !strings.Contains(prevUnauth.Message, "Cursor") {
		t.Fatalf("expected need_cursor_auth=true prompt, got %+v", prevUnauth)
	}

	// 2. PKCE sign-in flow + polling + multi-user isolation + Vault encryption at rest.
	signInRaw, rpcErr := callRPC(alice, "cursor.signin", map[string]any{})
	if rpcErr != nil {
		t.Fatalf("cursor.signin failed: %+v", rpcErr)
	}
	if !strings.Contains(string(signInRaw), "challenge=") || !strings.Contains(string(signInRaw), "uuid=") {
		t.Fatalf("unexpected signin URL: %s", string(signInRaw))
	}

	// Poll while waiting
	stRaw, rpcErr := callRPC(alice, "cursor.status", map[string]any{})
	if rpcErr != nil || !strings.Contains(string(stRaw), `"waiting":true`) {
		t.Fatalf("expected waiting=true status, got %s err=%v", string(stRaw), rpcErr)
	}

	// Complete browser login on mock server
	mu.Lock()
	pollReady = true
	mu.Unlock()

	stRaw, rpcErr = callRPC(alice, "cursor.status", map[string]any{})
	if rpcErr != nil || !strings.Contains(string(stRaw), `"signed_in":true`) {
		t.Fatalf("expected signed_in=true after poll, got %s err=%v", string(stRaw), rpcErr)
	}
	// RPC response must NEVER contain raw tokens
	if strings.Contains(string(stRaw), rawAccess) || strings.Contains(string(stRaw), rawRefresh) {
		t.Fatalf("cursor.status leaked raw tokens: %s", string(stRaw))
	}

	// Verify DB stores Vault-encrypted ciphertext, NEVER plaintext tokens!
	var curRec controldb.CursorSessionRecord
	if err := cp.GDB.Where("org_id = ? AND user_id = ?", alice.OrgID, alice.UserID).First(&curRec).Error; err != nil {
		t.Fatalf("query cursor_sessions: %v", err)
	}
	if curRec.AccessCipher == rawAccess || strings.Contains(curRec.AccessCipher, rawAccess) || curRec.RefreshCipher == rawRefresh || strings.Contains(curRec.RefreshCipher, rawRefresh) {
		t.Fatalf("cursor_sessions stored plaintext token instead of AES-256-GCM ciphertext!")
	}

	// Multi-user isolation: Bob cannot see Alice's Cursor login!
	bobStRaw, rpcErr := callRPC(bob, "cursor.status", map[string]any{})
	if rpcErr != nil || strings.Contains(string(bobStRaw), `"signed_in":true`) {
		t.Fatalf("Bob must not see Alice's Cursor session: %s", string(bobStRaw))
	}

	// 3. All 3 Grok link formats preview cleanly, while malformed/404 links return clear errors.
	for _, link := range []string{
		"https://x.ai/bot/" + shareID,
		"grokbot://app/v1/bot-template?id=" + shareID,
		"https://x.ai/bot/marketplace/bots/" + slug,
	} {
		raw, rerr := callRPC(alice, "grok.preview", map[string]any{"link": link})
		if rerr != nil {
			t.Fatalf("grok.preview(%q) failed: %+v", link, rerr)
		}
		if !strings.Contains(string(raw), "Go 架构评审官") || !strings.Contains(string(raw), "race-audit") {
			t.Fatalf("grok.preview(%q) missing converted fields: %s", link, string(raw))
		}
	}

	if _, badErr := callRPC(alice, "grok.preview", map[string]any{"link": "https://evil.example.com/bot/123"}); badErr == nil {
		t.Fatalf("expected invalid link error for non-x.ai domain")
	}
	if _, missErr := callRPC(alice, "grok.preview", map[string]any{"link": "https://x.ai/bot/ZzZzZzZzZzZzZzZzZzZz9"}); missErr == nil {
		t.Fatalf("expected missing bot error for 404 share ID")
	}

	// 4. Import creates a full VBot with instructions, skills (`getting-started` + `race-audit`), and memories!
	impRaw, rpcErr := callRPC(alice, "grok.import", map[string]any{
		"link": "https://x.ai/bot/marketplace/bots/" + slug,
	})
	if rpcErr != nil {
		t.Fatalf("grok.import failed: %+v", rpcErr)
	}
	var imported struct {
		BotID        string `json:"bot_id"`
		Name         string `json:"name"`
		Instructions string `json:"instructions"`
		FirstSkill   string `json:"first_skill"`
	}
	_ = json.Unmarshal(impRaw, &imported)
	if imported.BotID == "" || imported.Name != "Go 架构评审官" || imported.FirstSkill != "getting-started" || !strings.Contains(imported.Instructions, "竞态") {
		t.Fatalf("unexpected imported bot: %+v", imported)
	}
	mems, _ := cp.Bots.ListBotMemories(ctx, alice, imported.BotID)
	if len(mems) != 1 || !strings.Contains(mems[0].Content, "Go 1.24") {
		t.Fatalf("expected imported memory, got %+v", mems)
	}
	skills, _ := cp.Bots.ListVisibleSkills(ctx, alice, imported.BotID, false)
	foundRaceAudit := false
	for _, sk := range skills {
		if sk.Name == "race-audit" && sk.UsedByBot {
			foundRaceAudit = true
		}
	}
	if !foundRaceAudit {
		t.Fatalf("expected imported skill race-audit attached to bot, got %+v", skills)
	}

	// 5. Expired JWT auto-renews via refresh token; if renewal fails, session clears and prompts re-login.
	expiredJWT := makeMockCursorJWT(time.Now().Add(-5 * time.Minute))
	expCipher, _ := cp.vault.Encrypt(expiredJWT)
	refCipher, _ := cp.vault.Encrypt(rawRefresh)
	_ = cp.GDB.Model(&controldb.CursorSessionRecord{}).
		Where("org_id = ? AND user_id = ?", alice.OrgID, alice.UserID).
		Updates(map[string]any{"access_cipher": expCipher, "refresh_cipher": refCipher}).Error

	if _, rerr := callRPC(alice, "grok.preview", map[string]any{"link": "https://x.ai/bot/" + shareID}); rerr != nil {
		t.Fatalf("expected expired JWT to auto-renew seamlessly, got %+v", rerr)
	}

	// Now force renewal failure -> session cleared and returns `need_cursor_auth: true` prompt
	_ = cp.GDB.Model(&controldb.CursorSessionRecord{}).
		Where("org_id = ? AND user_id = ?", alice.OrgID, alice.UserID).
		Updates(map[string]any{"access_cipher": expCipher, "refresh_cipher": refCipher}).Error
	mu.Lock()
	forceRenewFail = true
	mu.Unlock()
	expiredPrevRaw, rerr := callRPC(alice, "grok.preview", map[string]any{"link": "https://x.ai/bot/" + shareID})
	if rerr != nil || !strings.Contains(string(expiredPrevRaw), `"need_cursor_auth":true`) {
		t.Fatalf("expected need_cursor_auth prompt on failed token renewal, got %s err=%v", string(expiredPrevRaw), rerr)
	}

	// 6. Sign out removes session cleanly.
	if _, rerr := callRPC(alice, "cursor.signout", map[string]any{}); rerr != nil {
		t.Fatalf("cursor.signout failed: %+v", rerr)
	}
}
