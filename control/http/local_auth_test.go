package controlhttp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/vault"
)

func TestLocalAuthAndAdminUsers_VBOT9(t *testing.T) {
	ctx := context.Background()
	authn := auth.NewAuthenticator("test-jwt-secret-key-for-vbot9-local-auth-32b")
	cp := newTestCP(t, nil, nil, nil, authn)
	cp.SetVault(vault.New("test-vault-secret-for-vbot9"))

	// 1. A local administrator already exists, so the built-in initial admin must not be created.
	rootAdmin, err := cp.LocalAuth.CreateLocalAccount(ctx, "root.admin", "adminPass123", true)
	if err != nil {
		t.Fatalf("CreateLocalAccount root.admin: %v", err)
	}
	createdAgain, err := cp.EnsureInitialAdmin(ctx)
	if err != nil || createdAgain {
		t.Fatalf("EnsureInitialAdmin must skip when an admin exists: created=%v err=%v", createdAgain, err)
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
	if cfgMap["local_login_enabled"] != true {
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
		UserID  string `json:"user_id"`
		IsAdmin bool   `json:"is_admin"`
	}
	_ = json.Unmarshal(adminLoginRec.Body.Bytes(), &adminLogin)
	if adminLogin.Token == "" || adminLogin.UserID != rootAdmin.UserID || !adminLogin.IsAdmin {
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
