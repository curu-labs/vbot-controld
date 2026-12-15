package ecosystem

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/tenant"
)

func TestResolveOAuthRedirectURI(t *testing.T) {
	cases := []struct {
		name, explicit, public, origin, want string
	}{
		{"显式优先", "https://a.example/cb", "https://pub.example", "http://127.0.0.1:8787", "https://a.example/cb"},
		{"其次对外地址", "", "https://pub.example/", "http://127.0.0.1:8787", "https://pub.example/auth/mcp/oauth/callback"},
		{"最后请求来源", "", "", "http://127.0.0.1:8787", "http://127.0.0.1:8787/auth/mcp/oauth/callback"},
		{"都没有", "  ", "", "", ""},
	}
	for _, c := range cases {
		if got := ResolveOAuthRedirectURI(c.explicit, c.public, c.origin); got != c.want {
			t.Errorf("%s: got %q want %q", c.name, got, c.want)
		}
	}
}

func TestNormalizePublicURL(t *testing.T) {
	ok := map[string]string{
		"":                               "",
		"https://vbot.example.com/":      "https://vbot.example.com",
		" http://10.223.156.8:8787 ":     "http://10.223.156.8:8787",
		"https://vbot.example.com/base/": "https://vbot.example.com/base",
	}
	for in, want := range ok {
		got, err := NormalizePublicURL(in)
		if err != nil || got != want {
			t.Errorf("NormalizePublicURL(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"vbot.example.com", "ftp://x.example", "https://", "https://x.example/?a=1", "https://x.example/#f"} {
		if _, err := NormalizePublicURL(bad); err == nil {
			t.Errorf("NormalizePublicURL(%q) should fail", bad)
		}
	}
}

func TestIsLoopbackOrigin(t *testing.T) {
	for origin, want := range map[string]bool{
		"http://127.0.0.1:18787":   true,
		"http://localhost:3000":    true,
		"http://[::1]:8787":        true,
		"https://vbot.example.com": false,
		"http://10.223.156.8:8787": false,
		"":                         false,
	} {
		if got := IsLoopbackOrigin(origin); got != want {
			t.Errorf("IsLoopbackOrigin(%q) = %v, want %v", origin, got, want)
		}
	}
}

// fakeOAuthServer 模拟飞书 token 接口：refresh_token 一次性，刷新后轮换，重复使用返回 20073。
type fakeOAuthServer struct {
	mu              sync.Mutex
	currentRefresh  string
	generation      int
	refreshCalls    atomic.Int32
	delay           time.Duration
	expiresIn       int64
	omitRefresh     bool   // 授权码换证时不返回 refresh_token
	failRefreshWith string // "permanent" | "transient" | ""
}

func (f *fakeOAuthServer) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/oauth/token", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.Header().Set("Content-Type", "application/json")
		switch body["grant_type"] {
		case "authorization_code":
			f.mu.Lock()
			f.generation = 0
			resp := map[string]any{"code": 0, "access_token": "uat_0", "expires_in": f.expiresIn}
			if !f.omitRefresh {
				f.currentRefresh = "ref_0"
				resp["refresh_token"] = "ref_0"
				resp["refresh_token_expires_in"] = 604800
			}
			f.mu.Unlock()
			_ = json.NewEncoder(w).Encode(resp)
		case "refresh_token":
			f.refreshCalls.Add(1)
			if f.delay > 0 {
				time.Sleep(f.delay)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			switch f.failRefreshWith {
			case "permanent":
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"code": 20037, "error": "invalid_grant", "error_description": "refresh_token expired"})
				return
			case "transient":
				w.WriteHeader(http.StatusServiceUnavailable)
				_ = json.NewEncoder(w).Encode(map[string]any{"code": 20072, "error": "temporarily_unavailable", "error_description": "retry later"})
				return
			}
			if body["client_id"] != "cli_1" || body["client_secret"] != "sec_1" || body["refresh_token"] != f.currentRefresh {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"code": 20073, "error": "invalid_grant", "error_description": "refresh_token already used"})
				return
			}
			f.generation++
			f.currentRefresh = "ref_" + itoa(f.generation)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": 0, "access_token": "uat_" + itoa(f.generation), "refresh_token": f.currentRefresh,
				"expires_in": 7200, "refresh_token_expires_in": 604800,
			})
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	})
	return mux
}

func itoa(n int) string { return strconv.Itoa(n) }

// connectViaOAuth 在 podA 发起授权、podB 完成回调，返回连接 ID。
func connectViaOAuth(t *testing.T, podA, podB *AppStore, who tenant.Principal) string {
	t.Helper()
	ctx := context.Background()
	if _, err := podA.SaveCatalogAppAdmin(ctx, SaveCatalogAppInput{
		Slug: "feishu", Title: "Feishu Docs", Kind: ConnKindMCPHTTP, AuthType: "oauth",
		EndpointURL:       "https://mcp.feishu.example/mcp",
		OAuthAuthorizeURL: "https://accounts.feishu.example/authorize",
		OAuthTokenURL:     "https://accounts.feishu.example/oauth/token",
		OAuthTokenBody:    "json",
	}); err != nil {
		t.Fatal(err)
	}
	authURL, err := podA.BeginOAuthFlow(ctx, who, "feishu", "cli_1", "sec_1", "https://vbot.example/cb", "")
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(authURL)
	conn, _, err := podB.CompleteOAuthCallback(ctx, u.Query().Get("state"), "code_ok")
	if err != nil {
		t.Fatalf("CompleteOAuthCallback: %v", err)
	}
	return conn.ConnectionID
}

func connStatus(t *testing.T, s *AppStore, id string) (status, refreshCipher string) {
	t.Helper()
	if err := s.db.QueryRow(`SELECT status, refresh_cipher FROM app_connections WHERE connection_id = ?`, id).Scan(&status, &refreshCipher); err != nil {
		t.Fatal(err)
	}
	return
}

var alice = tenant.Principal{OrgID: "org_acme", UserID: "alice"}

func TestOAuthRefresh_StoresStateEncrypted(t *testing.T) {
	f := &fakeOAuthServer{expiresIn: 7200}
	podA, podB := openSharedAppStores(t, f.handler())
	id := connectViaOAuth(t, podA, podB, alice)

	var refreshCipher, clientSecretCipher, clientID string
	var exp int64
	if err := podA.db.QueryRow(`SELECT refresh_cipher, oauth_client_secret_cipher, oauth_client_id, expires_at_ms FROM app_connections WHERE connection_id = ?`, id).
		Scan(&refreshCipher, &clientSecretCipher, &clientID, &exp); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(refreshCipher, "enc:v1:") || !strings.HasPrefix(clientSecretCipher, "enc:v1:") {
		t.Fatalf("refresh/client secret must be encrypted at rest: %q %q", refreshCipher, clientSecretCipher)
	}
	if strings.Contains(refreshCipher, "ref_0") || strings.Contains(clientSecretCipher, "sec_1") {
		t.Fatal("plaintext leaked into ciphertext columns")
	}
	if clientID != "cli_1" || exp <= time.Now().UnixMilli() {
		t.Fatalf("unexpected client_id=%q expires_at_ms=%d", clientID, exp)
	}
}

func TestOAuthRefresh_NotDueKeepsToken(t *testing.T) {
	f := &fakeOAuthServer{expiresIn: 7200}
	podA, podB := openSharedAppStores(t, f.handler())
	id := connectViaOAuth(t, podA, podB, alice)
	_, secret, err := podB.DecryptConnectionSecret(context.Background(), alice, id)
	if err != nil || secret != "uat_0" || f.refreshCalls.Load() != 0 {
		t.Fatalf("secret=%q err=%v refreshCalls=%d", secret, err, f.refreshCalls.Load())
	}
}

func TestOAuthRefresh_RefreshesWhenNearExpiry(t *testing.T) {
	f := &fakeOAuthServer{expiresIn: 60} // 小于提前量，授权后立刻视为临近过期
	podA, podB := openSharedAppStores(t, f.handler())
	id := connectViaOAuth(t, podA, podB, alice)
	ctx := context.Background()

	conn, secret, err := podB.DecryptConnectionSecret(ctx, alice, id)
	if err != nil || secret != "uat_1" || f.refreshCalls.Load() != 1 {
		t.Fatalf("secret=%q err=%v refreshCalls=%d", secret, err, f.refreshCalls.Load())
	}
	if conn.Status != "ok" {
		t.Fatalf("status = %q", conn.Status)
	}
	// 刷新后有效期变长，再次读取不应再刷新；另一个实例读到的也是新 token。
	if _, secret, err = podA.DecryptConnectionSecret(ctx, alice, id); err != nil || secret != "uat_1" || f.refreshCalls.Load() != 1 {
		t.Fatalf("second read: secret=%q err=%v refreshCalls=%d", secret, err, f.refreshCalls.Load())
	}
}

func TestOAuthRefresh_ConcurrentAcrossPodsRefreshesOnce(t *testing.T) {
	f := &fakeOAuthServer{expiresIn: 60, delay: 400 * time.Millisecond}
	podA, podB := openSharedAppStores(t, f.handler())
	id := connectViaOAuth(t, podA, podB, alice)

	const n = 12
	var wg sync.WaitGroup
	secrets := make([]string, n)
	errs := make([]error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			pod := podA
			if i%2 == 1 {
				pod = podB
			}
			_, secrets[i], errs[i] = pod.DecryptConnectionSecret(context.Background(), alice, id)
		}(i)
	}
	wg.Wait()

	if calls := f.refreshCalls.Load(); calls != 1 {
		t.Fatalf("refresh endpoint hit %d times, want exactly 1 (one-time refresh_token)", calls)
	}
	for i := 0; i < n; i++ {
		if errs[i] != nil || secrets[i] != "uat_1" {
			t.Fatalf("caller %d got secret=%q err=%v, want uat_1", i, secrets[i], errs[i])
		}
	}
	if status, _ := connStatus(t, podA, id); status != "ok" {
		t.Fatalf("status = %q", status)
	}
}

func TestOAuthRefresh_PermanentFailureMarksExpiredAndStops(t *testing.T) {
	f := &fakeOAuthServer{expiresIn: 60, failRefreshWith: "permanent"}
	podA, podB := openSharedAppStores(t, f.handler())
	id := connectViaOAuth(t, podA, podB, alice)
	ctx := context.Background()

	_, secret, err := podB.DecryptConnectionSecret(ctx, alice, id)
	if err != nil || secret != "uat_0" {
		t.Fatalf("should fall back to old token without error: secret=%q err=%v", secret, err)
	}
	status, refresh := connStatus(t, podA, id)
	if status != "expired" || refresh != "" {
		t.Fatalf("status=%q refreshCipher=%q, want expired and cleared", status, refresh)
	}
	if _, _, err = podA.DecryptConnectionSecret(ctx, alice, id); err != nil || f.refreshCalls.Load() != 1 {
		t.Fatalf("must not keep retrying a dead refresh_token: err=%v calls=%d", err, f.refreshCalls.Load())
	}
}

func TestOAuthRefresh_TransientFailureKeepsConnectionAndRetries(t *testing.T) {
	f := &fakeOAuthServer{expiresIn: 60, failRefreshWith: "transient"}
	podA, podB := openSharedAppStores(t, f.handler())
	id := connectViaOAuth(t, podA, podB, alice)
	ctx := context.Background()

	if _, secret, err := podB.DecryptConnectionSecret(ctx, alice, id); err != nil || secret != "uat_0" {
		t.Fatalf("secret=%q err=%v", secret, err)
	}
	status, refresh := connStatus(t, podA, id)
	if status != "ok" || refresh == "" {
		t.Fatalf("transient failure must not kill the connection: status=%q refresh=%q", status, refresh)
	}
	// 服务恢复后，下一次调用能刷新成功。
	f.mu.Lock()
	f.failRefreshWith = ""
	f.mu.Unlock()
	if _, secret, err := podA.DecryptConnectionSecret(ctx, alice, id); err != nil || secret != "uat_1" {
		t.Fatalf("after recovery: secret=%q err=%v", secret, err)
	}
}

func TestOAuthRefresh_NoRefreshTokenMeansNoAutoRenew(t *testing.T) {
	f := &fakeOAuthServer{expiresIn: 60, omitRefresh: true}
	podA, podB := openSharedAppStores(t, f.handler())
	id := connectViaOAuth(t, podA, podB, alice)
	if _, secret, err := podB.DecryptConnectionSecret(context.Background(), alice, id); err != nil || secret != "uat_0" || f.refreshCalls.Load() != 0 {
		t.Fatalf("secret=%q err=%v calls=%d", secret, err, f.refreshCalls.Load())
	}
	if _, refresh := connStatus(t, podA, id); refresh != "" {
		t.Fatalf("refresh state should be empty, got %q", refresh)
	}
}

func TestOAuthRefresh_ManualSecretClearsAutoRenew(t *testing.T) {
	f := &fakeOAuthServer{expiresIn: 60}
	podA, podB := openSharedAppStores(t, f.handler())
	id := connectViaOAuth(t, podA, podB, alice)
	ctx := context.Background()

	manual := "manual_pat"
	cur, err := podA.GetConnection(ctx, alice, id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := podA.SaveConnection(ctx, alice, SaveConnectionInput{
		ConnectionID: id, Name: cur.Name, Slug: cur.Slug, Kind: cur.Kind, EndpointURL: cur.EndpointURL, Secret: &manual,
	}); err != nil {
		t.Fatal(err)
	}
	if _, refresh := connStatus(t, podA, id); refresh != "" {
		t.Fatalf("manual secret must clear auto-renew state, got %q", refresh)
	}
	if _, secret, err := podB.DecryptConnectionSecret(ctx, alice, id); err != nil || secret != manual || f.refreshCalls.Load() != 0 {
		t.Fatalf("manual token must not be overwritten: secret=%q err=%v calls=%d", secret, err, f.refreshCalls.Load())
	}
}

func TestOAuthRefresh_ReAuthorizeDuringRefreshDiscardsStaleResult(t *testing.T) {
	// 刷新进行到一半时用户重新授权：旧刷新的结果不能覆盖新授权。
	f := &fakeOAuthServer{expiresIn: 60, delay: 500 * time.Millisecond}
	podA, podB := openSharedAppStores(t, f.handler())
	id := connectViaOAuth(t, podA, podB, alice)
	ctx := context.Background()

	done := make(chan string, 1)
	go func() {
		_, s, _ := podB.DecryptConnectionSecret(ctx, alice, id)
		done <- s
	}()
	time.Sleep(150 * time.Millisecond)

	// 用户此时重新授权（直接改写刷新数据，模拟新授权落库）。
	newRefresh, _ := podA.vault.Encrypt("ref_reauth")
	newAccess, _ := podA.vault.Encrypt("uat_reauth")
	if _, err := podA.db.Exec(`UPDATE app_connections SET secret_cipher = ?, refresh_cipher = ?, expires_at_ms = ? WHERE connection_id = ?`,
		newAccess, newRefresh, time.Now().Add(2*time.Hour).UnixMilli(), id); err != nil {
		t.Fatal(err)
	}
	<-done

	_, secret, err := podA.DecryptConnectionSecret(ctx, alice, id)
	if err != nil || secret != "uat_reauth" {
		t.Fatalf("stale refresh result overwrote the new authorization: secret=%q err=%v", secret, err)
	}
}
