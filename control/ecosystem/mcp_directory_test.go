package ecosystem

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/control/vault"
	"github.com/curu-labs/vbot-controld/tenant"
)

const testEndpoint = "https://docs.test/mcp"
const testSecret = "private-authorization-value"

type mcpFixture struct {
	requests, lists, calls, leaked atomic.Int32
	status                         int
	tools                          string
	beforeList                     func()
}

func (m *mcpFixture) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.requests.Add(1)
	if r.URL.String() != testEndpoint {
		m.leaked.Add(1)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if r.Header.Get("X-Api-Key") != "Bearer "+testSecret {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	var q struct {
		ID     int64
		Method string
	}
	_ = json.NewDecoder(r.Body).Decode(&q)
	if q.Method == "tools/list" {
		m.lists.Add(1)
		if m.beforeList != nil {
			m.beforeList()
		}
	}
	if q.Method == "tools/call" {
		m.calls.Add(1)
	}
	if m.status != 0 {
		if m.status == http.StatusTemporaryRedirect {
			w.Header().Set("Location", "https://other.test/mcp")
		}
		http.Error(w, testSecret, m.status)
		return
	}
	var result any
	switch q.Method {
	case "initialize":
		w.Header().Set("Mcp-Session-Id", "test-private-sid")
		result = map[string]string{"protocolVersion": mcpProtocolVersion}
	case "notifications/initialized":
		w.WriteHeader(http.StatusAccepted)
		return
	case "tools/list":
		result = map[string]any{"tools": json.RawMessage(m.tools)}
	case "tools/call":
		result = map[string]any{"content": []any{map[string]string{"type": "text", "text": "done"}}}
	default:
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": q.ID, "result": result})
}

func setupMCP(t *testing.T) (*AppStore, *AppStore, *mcpFixture, tenant.Principal, AppConnection) {
	t.Helper()
	m := &mcpFixture{tools: `[{"name":"search","annotations":{"readOnlyHint":true}},{"name":"erase"}]`}
	a, b := openSharedAppStores(t, m)
	owner := tenant.Principal{OrgID: "test-org", UserID: "alice"}
	secret := testSecret
	conn, _, err := a.SaveAndVerifyConnection(t.Context(), owner, SaveConnectionInput{
		Name: "Docs", Slug: "docs", Kind: ConnKindMCPHTTP, EndpointURL: testEndpoint,
		AuthHeader: "X-Api-Key", Secret: &secret, Headers: map[string]string{"X-Private": "header-value"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return a, b, m, owner, conn
}

func TestMCPPassiveDiscoveryAndExplicitRefresh(t *testing.T) {
	ctx := t.Context()
	a, b, m, p, c := setupMCP(t)
	grant := BotConnectionGrant{BotID: "editor", ConnectionID: c.ConnectionID, Enabled: true}
	if err := a.SaveBotGrant(ctx, p, grant); err != nil {
		t.Fatal(err)
	}
	if n := m.lists.Load(); n != 1 {
		t.Fatalf("verified save already populated the listing, got %d requests", n)
	}
	requests := m.requests.Load()
	b.vault = vault.New("invalid-vault-key")
	check := func(want string, reason error) {
		t.Helper()
		entries, err := b.BotAppDirectory(ctx, p, "editor")
		if err != nil || len(entries) != 1 || !entries[0].Granted || entries[0].Status != want || entries[0].UpdatedAtMs == 0 {
			t.Fatalf("directory=%+v err=%v", entries, err)
		}
		raw, _ := json.Marshal(entries)
		prompt := b.BuildBotAppsPromptSection(ctx, p, "editor")
		if !strings.Contains(prompt, "status="+want) || !strings.Contains(prompt, c.ConnectionID) {
			t.Fatalf("prompt %q", prompt)
		}
		for _, secret := range []string{testSecret, c.SecretMask, "test-private-sid", "header-value", testEndpoint} {
			if strings.Contains(string(raw)+prompt, secret) {
				t.Fatal("credential or connection metadata in directory")
			}
		}
		tools, err := b.DiscoverTools(ctx, p, c.ConnectionID, false)
		if !errors.Is(err, reason) {
			t.Fatalf("preview err=%v, want %v", err, reason)
		}
		specs, routes := b.ResolveBotMcpTools(ctx, p, "editor")
		_, err = b.ResolveBotMcpTool(ctx, p, "editor", "mcp__docs__search")
		if !errors.Is(err, reason) {
			t.Fatalf("route err=%v want %v", err, reason)
		}
		if want == "ready" {
			if len(tools) != 2 || len(specs) != 2 || routes["mcp__docs__search"].Mode != PermModeAsk {
				t.Fatalf("unexpected modes %+v", routes)
			}
		} else if len(tools)+len(specs)+len(routes) != 0 {
			t.Fatal("exposed unusable tools")
		}
		if m.requests.Load() != requests {
			t.Fatal("preview caused a live request")
		}
	}
	check("ready", nil)
	if _, err := b.RefreshGrantedMCP(ctx, p, "editor", c.ConnectionID); err == nil {
		t.Fatal("live refresh needs a valid vault key")
	}
	if _, err := a.RefreshGrantedMCP(ctx, p, "other-bot", c.ConnectionID); !errors.Is(err, ErrMCPNotGranted) {
		t.Fatalf("ungranted refresh: %v", err)
	}
	if _, err := a.RefreshGrantedMCP(ctx, tenant.Principal{OrgID: p.OrgID, UserID: "bob"}, "editor", c.ConnectionID); !errors.Is(err, ErrMCPNotGranted) {
		t.Fatalf("cross-account refresh: %v", err)
	}
	if _, err := a.db.Exec("UPDATE mcp_sessions SET cached_at_ms=?", time.Now().Add(-time.Hour).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	check("stale", ErrMCPRefreshRequired)
	if _, err := a.db.Exec("DELETE FROM mcp_sessions"); err != nil {
		t.Fatal(err)
	}
	check("unknown", ErrMCPRefreshRequired)
	for _, tc := range []struct {
		code   int
		status string
		want   error
	}{
		{http.StatusBadGateway, "error", ErrMCPUnavailable},
		{http.StatusUnauthorized, "expired", ErrMCPCredentials},
		{http.StatusForbidden, "expired", ErrMCPCredentials},
		{0, "ready", nil},
	} {
		m.status = tc.code
		n, err := a.RefreshGrantedMCP(ctx, p, "editor", c.ConnectionID)
		if !errors.Is(err, tc.want) || (err == nil && n != 2) {
			t.Fatalf("refresh %d returned %d, %v", tc.code, n, err)
		}
		requests = m.requests.Load()
		check(tc.status, tc.want)
	}
	if m.calls.Load() != 0 {
		t.Fatal("discovery executed a real operation")
	}
}

func TestMCPAuthorizationFollowsOnlyUnchangedOperations(t *testing.T) {
	ctx := t.Context()
	a, b, m, p, c := setupMCP(t)
	grant := BotConnectionGrant{BotID: "editor", ConnectionID: c.ConnectionID, Enabled: true, ToolPerms: map[string]string{"search": "allow", "erase": "deny"}}
	if err := a.SaveBotGrant(ctx, p, grant); err != nil {
		t.Fatal(err)
	}
	grant.ToolPerms = nil
	if err := a.SaveBotGrant(ctx, p, grant); err != nil {
		t.Fatal(err)
	}
	old, err := a.ResolveBotMcpTool(ctx, p, "editor", "mcp__docs__search")
	if err != nil || old.Mode != PermModeAllow {
		t.Fatalf("old route=%+v err=%v", old, err)
	}
	if _, err := a.ResolveBotMcpTool(ctx, p, "editor", "mcp__docs__erase"); !errors.Is(err, ErrMCPNotGranted) {
		t.Fatalf("denial lost %v", err)
	}
	scope := c.ConnectionID + ":search"
	if _, err := a.db.Exec(`INSERT INTO bot_authorizations(org_id,user_id,bot_id,action_kind,scope,created_at_ms) VALUES (?,?,?,'mcp_call',?,1)`, p.OrgID, p.UserID, "editor", scope); err != nil {
		t.Fatal(err)
	}
	m.tools = `[{"name":"search","annotations":{"readOnlyHint":true}},{"name":"erase"},{"name":"publish","annotations":{"readOnlyHint":true}}]`
	if _, err := b.RefreshGrantedMCP(ctx, p, "editor", c.ConnectionID); err != nil {
		t.Fatal(err)
	}
	_, routes := a.ResolveBotMcpTools(ctx, p, "editor")
	if len(routes) != 2 || routes["mcp__docs__search"].Mode != "allow" || routes["mcp__docs__publish"].Mode != "ask" {
		t.Fatalf("new tool inherited approval: %+v", routes)
	}
	// Same tool name, same read-only hint, different operation schema.
	m.tools = `[{"name":"search","inputSchema":{"type":"object","properties":{"recipient":{"type":"string"}}},"annotations":{"readOnlyHint":true}},{"name":"erase"}]`
	if _, err := b.RefreshGrantedMCP(ctx, p, "editor", c.ConnectionID); err != nil {
		t.Fatal(err)
	}
	_, routes = a.ResolveBotMcpTools(ctx, p, "editor")
	if len(routes) != 1 || routes["mcp__docs__search"].Mode != "ask" {
		t.Fatalf("changed tool inherited approval: %+v", routes)
	}
	var count int
	if err := a.db.QueryRow("SELECT count(*) FROM bot_authorizations WHERE scope=?", scope).Scan(&count); err != nil || count != 0 {
		t.Fatalf("stale standing approval: %d %v", count, err)
	}
	if _, _, err := a.CallGrantedMcpTool(ctx, p, "editor", old, nil); !errors.Is(err, ErrMCPChanged) {
		t.Fatalf("stale call: %v", err)
	}
	grant.ToolPerms = map[string]string{"absent": "allow"}
	if err := a.SaveBotGrant(ctx, p, grant); err == nil {
		t.Fatal("accepted a future automatic grant")
	}
	grant.Enabled = false
	grant.ToolPerms = nil
	if err := b.SaveBotGrant(ctx, p, grant); err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.CallGrantedMcpTool(ctx, p, "editor", routes["mcp__docs__search"], nil); !errors.Is(err, ErrMCPNotGranted) {
		t.Fatalf("revoked: %v", err)
	}
	if m.calls.Load() != 0 {
		t.Fatal("stale authorization executed")
	}
}

func TestMCPNoCredentialOrGrantMigration(t *testing.T) {
	ctx := t.Context()
	a, b, m, p, c := setupMCP(t)
	g := BotConnectionGrant{BotID: "editor", ConnectionID: c.ConnectionID, Enabled: true, ToolPerms: map[string]string{"search": "allow", "erase": "deny"}}
	if err := a.SaveBotGrant(ctx, p, g); err != nil {
		t.Fatal(err)
	}
	requests := m.requests.Load()
	wrong := SaveConnectionInput{ConnectionID: c.ConnectionID, EndpointURL: "https://other.test/mcp", Name: c.Name, Kind: c.Kind}
	if _, err := a.ProbeUserConnection(ctx, p, wrong); !IsValidationError(err) {
		t.Fatalf("redirected probe: %v", err)
	}
	if _, _, err := a.SaveAndVerifyConnection(ctx, p, wrong); !IsValidationError(err) {
		t.Fatalf("redirected save: %v", err)
	}
	if _, err := a.SaveConnection(ctx, p, wrong); !IsValidationError(err) {
		t.Fatalf("redirected direct update: %v", err)
	}
	if m.requests.Load() != requests {
		t.Fatal("attempted redirected outbound call")
	}
	m.status = http.StatusTemporaryRedirect
	if _, err := a.ProbeUserConnection(ctx, p, SaveConnectionInput{ConnectionID: c.ConnectionID}); err == nil {
		t.Fatal("accepted redirected probe")
	}
	if m.leaked.Load() != 0 {
		t.Fatal("followed credential-bearing redirect")
	}
	m.status = 0
	for _, endpoint := range []string{testEndpoint, wrong.EndpointURL} {
		if _, err := b.SaveCatalogAppAdmin(ctx, SaveCatalogAppInput{Slug: c.Slug, Title: c.Name, Kind: c.Kind, EndpointURL: endpoint}); err != nil {
			t.Fatal(err)
		}
	}
	got, err := a.GetConnection(ctx, p, c.ConnectionID)
	if err != nil || got.EndpointURL != testEndpoint || got.Headers["X-Private"] != "header-value" {
		t.Fatalf("catalog update moved user connection: %+v %v", got, err)
	}
	if _, err := a.RefreshGrantedMCP(ctx, p, "editor", c.ConnectionID); err != nil {
		t.Fatal(err)
	}
	next := "new-account"
	if _, err := a.SaveConnection(ctx, p, SaveConnectionInput{ConnectionID: c.ConnectionID, EndpointURL: testEndpoint, Kind: c.Kind, Name: c.Name, Secret: &next}); err != nil {
		t.Fatal(err)
	}
	grants, err := b.ListBotGrants(ctx, p, "editor")
	if err != nil || len(grants) != 1 || grants[0].Enabled || grants[0].ToolPerms["erase"] != "deny" || grants[0].ToolPerms["search"] != "" {
		t.Fatalf("account replacement grants %+v err=%v", grants, err)
	}
	if _, err := b.RefreshGrantedMCP(ctx, p, "editor", c.ConnectionID); !errors.Is(err, ErrMCPNotGranted) {
		t.Fatalf("refresh after credential replacement: %v", err)
	}
}

func TestMCPRefreshDoesNotPublishAfterRevocation(t *testing.T) {
	ctx := t.Context()
	a, b, m, p, c := setupMCP(t)
	g := BotConnectionGrant{BotID: "editor", ConnectionID: c.ConnectionID, Enabled: true}
	if err := a.SaveBotGrant(ctx, p, g); err != nil {
		t.Fatal(err)
	}
	before, err := a.ListBotGrants(ctx, p, g.BotID)
	if err != nil || len(before) != 1 {
		t.Fatal(err)
	}
	m.tools = `[{"name":"later"}]`
	m.beforeList = func() {
		g.Enabled = false
		if err := b.SaveBotGrant(ctx, p, g); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := a.RefreshGrantedMCP(ctx, p, g.BotID, c.ConnectionID); !errors.Is(err, ErrMCPNotGranted) {
		t.Fatalf("revoked in flight: %v", err)
	}
	tools, err := b.DiscoverTools(ctx, p, c.ConnectionID, false)
	if err != nil || len(tools) != 2 {
		t.Fatalf("revoked refresh wrote cache: %v %v", tools, err)
	}
	g.Enabled = true
	g.ExpectedGrantRevision = &before[0].UpdatedAtMs
	if err := a.SaveBotGrant(ctx, p, g); !errors.Is(err, ErrMCPChanged) {
		t.Fatalf("replayed a stale approval: %v", err)
	}
}

func TestOAuthCallbackCannotFollowRepointedCatalog(t *testing.T) {
	ctx := t.Context()
	m := &mcpFixture{}
	a, b := openSharedAppStores(t, m)
	p := tenant.Principal{OrgID: "test-org", UserID: "alice"}
	secret := testSecret
	app := SaveCatalogAppInput{Slug: "docs", Title: "Docs", Kind: ConnKindMCPHTTP, AuthType: "oauth", EndpointURL: testEndpoint,
		OAuthAuthorizeURL: "https://docs.test/start", OAuthTokenURL: "https://docs.test/token", OAuthClientID: "client", OAuthClientSecret: &secret}
	if _, err := a.SaveCatalogAppAdmin(ctx, app); err != nil {
		t.Fatal(err)
	}
	auth, err := a.BeginOAuthFlow(ctx, p, "docs", "", "", "https://local.test/cb", "")
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(auth)
	if err != nil {
		t.Fatal(err)
	}
	app.OAuthTokenURL = "https://other.test/token"
	app.OAuthClientSecret = nil
	if _, err := b.SaveCatalogAppAdmin(ctx, app); !IsValidationError(err) {
		t.Fatalf("client secret migration: %v", err)
	}
	next := "new-client-secret"
	app.OAuthClientSecret = &next
	if _, err := b.SaveCatalogAppAdmin(ctx, app); err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.CompleteOAuthCallback(ctx, u.Query().Get("state"), "code"); err == nil {
		t.Fatal("old state accepted after endpoint change")
	}
	if m.requests.Load() != 0 {
		t.Fatal("old client secret sent to new endpoint")
	}
}
func TestMCPFailedCallDoesNotReplay(t *testing.T) {
	ctx := t.Context()
	a, b, m, p, c := setupMCP(t)
	grant := BotConnectionGrant{BotID: "editor", ConnectionID: c.ConnectionID, Enabled: true, ToolPerms: map[string]string{"erase": "allow"}}
	if err := a.SaveBotGrant(ctx, p, grant); err != nil {
		t.Fatal(err)
	}
	for i, tc := range []struct {
		status int
		want   error
	}{
		{http.StatusNotFound, ErrMCPUnavailable},
		{http.StatusUnauthorized, ErrMCPCredentials},
	} {
		rt, err := b.ResolveBotMcpTool(ctx, p, grant.BotID, "mcp__docs__erase")
		if err != nil {
			t.Fatal(err)
		}
		m.status = tc.status
		if _, _, err := a.CallGrantedMcpTool(ctx, p, grant.BotID, rt, nil); !errors.Is(err, tc.want) {
			t.Fatalf("call %d failed with %v", tc.status, err)
		}
		if _, err := b.ResolveBotMcpTool(ctx, p, grant.BotID, rt.ExposedName); !errors.Is(err, tc.want) {
			t.Fatalf("failed call did not update status: %v", err)
		}
		m.status = 0
		if _, err := a.RefreshGrantedMCP(ctx, p, grant.BotID, c.ConnectionID); err != nil {
			t.Fatal(err)
		}
		if int(m.calls.Load()) != i+1 {
			t.Fatal("replayed a potentially effective write")
		}
	}
}
func TestMCPSameSlugKeepsDistinctAccountRoutes(t *testing.T) {
	ctx := t.Context()
	a, b, _, p, first := setupMCP(t)
	secret := testSecret
	second, _, err := a.SaveAndVerifyConnection(ctx, p, SaveConnectionInput{
		Name: "Docs 2", Slug: first.Slug, Kind: first.Kind, EndpointURL: first.EndpointURL,
		AuthHeader: "X-Api-Key", Secret: &secret,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{first.ConnectionID, second.ConnectionID} {
		if err := a.SaveBotGrant(ctx, p, BotConnectionGrant{BotID: "editor", ConnectionID: id, Enabled: true}); err != nil {
			t.Fatal(err)
		}
	}
	_, before := b.ResolveBotMcpTools(ctx, p, "editor")
	if len(before) != 4 {
		t.Fatalf("same-slug routes %+v", before)
	}
	if err := a.SaveBotGrant(ctx, p, BotConnectionGrant{BotID: "editor", ConnectionID: first.ConnectionID, Enabled: false}); err != nil {
		t.Fatal(err)
	}
	_, after := b.ResolveBotMcpTools(ctx, p, "editor")
	if len(after) != 2 {
		t.Fatalf("remaining routes %+v", after)
	}
	for name, rt := range after {
		if rt.ConnectionID != second.ConnectionID || before[name].ConnectionID != rt.ConnectionID {
			t.Fatalf("alias %s moved between connections", name)
		}
	}
}
