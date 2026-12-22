package controlhttp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/runner"
	"github.com/curu-labs/vbot-controld/control/vault"
	"github.com/curu-labs/vbot-controld/tenant"
)

// 一条填 MCP 地址的 Gitea 连接，令牌只填一次：内置的 pr_fetch 走同站点的 REST 接口，
// MCP 工具走 /mcp，两边收到的都是同一个 Bearer 令牌。
func TestForgeConnectionServesBuiltinAndMCPTools(t *testing.T) {
	const pat = "gitea_pat_once_4321"
	var badAuth atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer "+pat {
			badAuth.Store(r.URL.Path + " " + got)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/mcp" {
			var req struct {
				ID     int64  `json:"id"`
				Method string `json:"method"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			var result any
			switch req.Method {
			case "notifications/initialized":
				w.WriteHeader(http.StatusAccepted)
				return
			case "initialize":
				result = map[string]any{"protocolVersion": "2025-03-26"}
			case "tools/list":
				result = map[string]any{"tools": []map[string]any{
					{"name": "list_issues", "description": "List issues", "annotations": map[string]any{"readOnlyHint": true}},
				}}
			case "tools/call":
				result = map[string]any{"content": []map[string]any{{"type": "text", "text": "ISSUE-42: flaky test"}}}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
			return
		}
		switch r.URL.Path {
		case "/api/v1/user":
			_ = json.NewEncoder(w).Encode(map[string]any{"login": "alice"})
		case "/api/v1/repos/team/svc/pulls/3":
			_ = json.NewEncoder(w).Encode(map[string]any{"number": 3, "title": "Speed up cache warmup", "state": "open"})
		case "/api/v1/repos/team/svc/pulls/3/files":
			w.Write([]byte("[]"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	prov := llm.NewScriptedProvider(
		toolCallStep(
			// MCP 只读工具放前面：先读了 PR（外部内容）后，后续工具会按安全策略转审批。
			llm.ToolCall{ID: "c_mcp", Name: "mcp__gitea__list_issues", Arguments: json.RawMessage(`{}`)},
			llm.ToolCall{ID: "c_pr", Name: "pr_fetch", Arguments: json.RawMessage(`{"repo":"team/svc","pr_number":3}`)},
		),
		sendStep("done"), sleepStep(),
	)
	authn := tenant.NewAuthenticator("")
	cp := newTestCP(t, prov, runner.NewClusterHub("", runner.HubOptions{Authenticator: authn}), nil, authn)
	cp.AllowPrivateEndpoints = true
	cp.SetVault(vault.New("unit-test-master-secret-2026"))
	useTestHub(t, cp, resolveTestHubDir(t))
	h := cp.Handler()
	call := func(method, path string, body any) []byte {
		t.Helper()
		res := doAPI(t, h, "acme:forge-tester", method, path, body)
		if !res.OK() {
			t.Fatalf("%s %s: status=%d body=%s", method, path, res.Status, res.Body)
		}
		return res.Body
	}

	// 不传前缀：Gitea 默认用 Bearer，保存前会同时校验 MCP 和 REST。
	secret := pat
	var conn ecosystem.AppConnection
	_ = json.Unmarshal(call(http.MethodPut, "/api/v1/ecosystem/connections", ecosystem.SaveConnectionInput{
		Name: "Gitea", Slug: "gitea", Kind: ecosystem.ConnKindGitea, EndpointURL: srv.URL + "/mcp", Secret: &secret,
	}), &conn)
	if conn.AuthPrefix != "Bearer " || !conn.HasMCP() {
		t.Fatalf("connection = %+v", conn)
	}
	var tools struct {
		Tools []ecosystem.RemoteMcpTool `json:"tools"`
	}
	_ = json.Unmarshal(call(http.MethodGet, "/api/v1/ecosystem/connections/"+conn.ConnectionID+"/tools", nil), &tools)
	if len(tools.Tools) != 1 || tools.Tools[0].Name != "list_issues" {
		t.Fatalf("tools = %+v", tools.Tools)
	}

	var b bot.Bot
	_ = json.Unmarshal(call(http.MethodPost, "/api/v1/bots", map[string]any{"template_id": "swe-engineer"}), &b)
	call(http.MethodPut, "/api/v1/bots/"+b.BotID+"/grants", map[string]any{"connection_id": conn.ConnectionID, "enabled": true})
	call(http.MethodPost, "/api/v1/sessions/"+b.SessionID+"/turns", map[string]any{"prompt": "看看 PR #3 和最近的 issue"})
	waitFor(t, "report", func() bool { return len(sentToUser(t, cp, b.SessionID)) == 1 })
	waitSessionIdle(t, cp, b.SessionID)

	if len(prov.Reqs) < 2 {
		t.Fatalf("model calls = %d", len(prov.Reqs))
	}
	got := m3ToolResults(prov.Reqs[1])
	if !strings.Contains(got, "Speed up cache warmup") || !strings.Contains(got, "ISSUE-42: flaky test") {
		t.Fatalf("expected pr_fetch and MCP results, got %s", got)
	}
	if v := badAuth.Load(); v != nil {
		t.Fatalf("request without the shared Bearer token: %v", v)
	}
}
