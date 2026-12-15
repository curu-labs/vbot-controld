package transport

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/agent/office"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
	"github.com/curu-labs/vbot-controld/control/policy"
	"github.com/curu-labs/vbot-controld/control/vault"
)

func pendingAppTestCard(t *testing.T, cp *ControlPlane, botID, tool, ref string) agent.Action {
	t.Helper()
	ctx := t.Context()
	store := cp.Agent.Store()
	session, err := store.CreateSession(ctx, agent.Session{OrgID: testPrincipal.OrgID, UserID: testPrincipal.UserID, BotID: botID})
	if err != nil {
		t.Fatal(err)
	}
	// Inspect the callback decision before the employee consumes the action.
	if ok, err := store.TryAcquireLimited(ctx, session.SessionID, "test-owner", 60000, 0); err != nil || !ok {
		t.Fatalf("acquire: %v", err)
	}
	args, _ := json.Marshal(map[string]string{"app": ref})
	_, verdict, _, preview, err := cp.prepareAppCatalogTool(ctx, testPrincipal, office.BotRuntimeProfile{BotID: botID}, tool, args)
	if err != nil || verdict != policy.VerdictAsk {
		t.Fatalf("prepare %s: %s %v", tool, verdict, err)
	}
	raw, _ := json.Marshal(preview)
	a, err := store.CreateAction(ctx, agent.Action{SessionID: session.SessionID, Kind: agent.ActionApproval, ToolName: tool, Arguments: args, Preview: raw})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func checkAppCard(t *testing.T, cp *ControlPlane, a agent.Action, status string) agent.Action {
	t.Helper()
	got, err := cp.Agent.Store().GetAction(t.Context(), a.ActionID)
	if err != nil || got.Status != status {
		t.Fatalf("%s status=%q want %q err=%v", a.ActionID, got.Status, status, err)
	}
	return got
}

func TestAppGrantCallbackUsesBotAndAccountID(t *testing.T) {
	ctx := t.Context()
	cp := NewControlPlane(newTestRuntime(t, nil), nil, nil)
	cp.AllowPrivateEndpoints = true
	cp.SetVault(vault.New("test-only"))
	apps := cp.ensureAppStore()
	save := func(url string) ecosystem.AppConnection {
		t.Helper()
		conn, err := apps.SaveConnection(ctx, testPrincipal, ecosystem.SaveConnectionInput{Name: "Forge", Slug: "forge", Kind: ecosystem.ConnKindGitHub, EndpointURL: url})
		if err != nil {
			t.Fatal(err)
		}
		return conn
	}
	a := save("https://a.test")
	b := save("https://b.test")
	if _, _, _, _, err := cp.prepareAppCatalogTool(ctx, testPrincipal, office.BotRuntimeProfile{BotID: "bot1"}, office.ToolAppGrant, json.RawMessage(`{"app":"forge"}`)); err == nil {
		t.Fatal("ambiguous grant picked a connection by name")
	}
	first := pendingAppTestCard(t, cp, "bot1", office.ToolAppGrant, a.ConnectionID)
	otherAccount := pendingAppTestCard(t, cp, "bot1", office.ToolAppGrant, b.ConnectionID)
	otherBot := pendingAppTestCard(t, cp, "bot2", office.ToolAppGrant, a.ConnectionID)
	cp.autoResolvePendingGrantGate(ctx, testPrincipal, "bot1", a)
	checkAppCard(t, cp, first, "pending")
	grant := ecosystem.BotConnectionGrant{BotID: "bot1", ConnectionID: a.ConnectionID, Enabled: true}
	if err := apps.SaveBotGrant(ctx, testPrincipal, grant); err != nil {
		t.Fatal(err)
	}
	cp.autoResolvePendingGrantGate(ctx, testPrincipal, "bot1", a)
	cp.autoResolvePendingGrantGate(ctx, testPrincipal, "bot1", a)
	checkAppCard(t, cp, first, "approved")
	checkAppCard(t, cp, otherAccount, "pending")
	checkAppCard(t, cp, otherBot, "pending")
}

func TestAppConnectCallbackChecksServiceAndPendingCard(t *testing.T) {
	ctx := t.Context()
	cp := NewControlPlane(newTestRuntime(t, nil), nil, nil)
	cp.AllowPrivateEndpoints = true
	cp.SetVault(vault.New("test-only"))
	apps := cp.ensureAppStore()
	input := ecosystem.SaveCatalogAppInput{AppID: "builtin-forge", Title: "Forge", Slug: "forge", Kind: ecosystem.ConnKindGitHub, AuthType: "token", EndpointURL: "https://forge.test/api"}
	if _, err := apps.SaveCatalogAppAdmin(ctx, input); err != nil {
		t.Fatal(err)
	}
	first := pendingAppTestCard(t, cp, "bot1", office.ToolAppConnect, input.AppID)
	second := pendingAppTestCard(t, cp, "bot2", office.ToolAppConnect, input.Slug)
	token := "test-secret"
	save := func(endpoint string) ecosystem.AppConnection {
		t.Helper()
		conn, err := apps.SaveConnection(ctx, testPrincipal, ecosystem.SaveConnectionInput{Name: input.Title, Slug: input.Slug, Kind: input.Kind, EndpointURL: endpoint, Secret: &token})
		if err != nil {
			t.Fatal(err)
		}
		return conn
	}
	wrong := save("https://other.test")
	cp.resolveAppConnection(ctx, testPrincipal, input.Slug, wrong.ConnectionID, "bot1", "")
	checkAppCard(t, cp, first, "pending")
	conn := save(input.EndpointURL)
	cp.autoResolvePendingToolGate(ctx, testPrincipal, office.ToolAppConnect, input.Slug, conn.ConnectionID)
	checkAppCard(t, cp, first, "pending")
	checkAppCard(t, cp, second, "pending")
	cp.resolveAppConnection(ctx, testPrincipal, input.Slug, conn.ConnectionID, "bot1", "")
	bound := checkAppCard(t, cp, first, "approved")
	checkAppCard(t, cp, second, "pending")
	if !strings.Contains(string(bound.Preview), conn.ConnectionID) || strings.Contains(string(bound.Preview), token) {
		t.Fatal("approved status missing account binding or exposed a token")
	}
	prof := office.BotRuntimeProfile{BotID: "bot1"}
	out, isErr, _, err := cp.executeAppConnect(ctx, testPrincipal, prof, first.Arguments, &bound)
	if err != nil || isErr || !strings.Contains(out, conn.ConnectionID) || strings.Contains(out, wrong.ConnectionID) {
		t.Fatalf("wrong account: %s %v", out, err)
	}
	if _, err := apps.ToggleCatalogAppAdmin(ctx, input.Slug, false); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := cp.executeAppConnect(ctx, testPrincipal, prof, first.Arguments, &bound); err == nil {
		t.Fatal("accepted disabled service")
	}
	cp.autoResolvePendingToolGate(ctx, testPrincipal, office.ToolAppConnect, input.Slug, conn.ConnectionID)
	checkAppCard(t, cp, second, "pending")
	input.EndpointURL = "https://changed.test"
	if _, err := apps.SaveCatalogAppAdmin(ctx, input); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := cp.executeAppConnect(ctx, testPrincipal, prof, first.Arguments, &bound); err == nil {
		t.Fatal("accepted repointed service")
	}
	next := save(input.EndpointURL)
	cp.autoResolvePendingToolGate(ctx, testPrincipal, office.ToolAppConnect, input.Slug, next.ConnectionID)
	checkAppCard(t, cp, second, "pending")
}

func TestAppConnectUnauthenticatedCatalog(t *testing.T) {
	ctx := t.Context()
	cp := NewControlPlane(newTestRuntime(t, nil), nil, nil)
	cp.AllowPrivateEndpoints = true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     int64
			Method string
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if r.Header.Get("Authorization") != "" {
			t.Error("unexpected credential")
		}
		var result any
		switch req.Method {
		case "initialize":
			result = map[string]string{"protocolVersion": "2025-03-26"}
		case "notifications/initialized":
			w.WriteHeader(202)
			return
		case "tools/list":
			result = map[string]any{"tools": []any{}}
		default:
			t.Errorf("unexpected method %q", req.Method)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
	}))
	defer srv.Close()
	apps := cp.ensureAppStore()
	if _, err := apps.SaveCatalogAppAdmin(ctx, ecosystem.SaveCatalogAppInput{Slug: "public", Title: "Public", Kind: ecosystem.ConnKindMCPHTTP, AuthType: "none", EndpointURL: srv.URL}); err != nil {
		t.Fatal(err)
	}
	args := json.RawMessage(`{"app":"public"}`)
	prof := office.BotRuntimeProfile{BotID: "bot1"}
	if _, verdict, _, _, err := cp.prepareAppCatalogTool(ctx, testPrincipal, prof, office.ToolAppConnect, args); err != nil || verdict != policy.VerdictAllow {
		t.Fatalf("no-auth preparation: %v %v", verdict, err)
	}
	out, isErr, _, err := cp.ExecuteBotCloudTool(ctx, testPrincipal, "s1", "r1", "", prof, office.ToolAppConnect, args)
	if err != nil || isErr || !strings.Contains(out, `"status":"connected"`) || strings.Contains(out, `"granted":true`) {
		t.Fatalf("unexpected connection: %s err=%v", out, err)
	}
}
