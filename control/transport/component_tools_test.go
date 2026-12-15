package transport

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/tenant"
)

// Script the model only. The real inbox, policy, app directory, one-shot read,
// test validation, pagination, aggregation and next-step tool list all run.
func TestComponentReadResumesOriginalConversation(t *testing.T) {
	for _, mode := range []string{"complete", "partial", "revoked", "deny", "regranted"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			var hits atomic.Int32
			token := "synthetic-secret"
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				if r.Method != "GET" || r.URL.Path != "/repos/team/desk/issues" || r.Header.Get("Authorization") != "Bearer "+token {
					t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
					w.WriteHeader(403)
					return
				}
				id, topic := 1, "登录"
				if r.URL.Query().Get("page") == "1" {
					w.Header().Set("Link", `<https://api.github.com/repos/team/desk/issues?page=2>; rel="next"`)
				} else {
					if mode == "partial" {
						w.WriteHeader(503)
						return
					}
					id, topic = 2, "支付"
				}
				fmt.Fprintf(w, `[{"number":%d,"title":"synthetic","state":"open","created_at":"2026-06-02T00:00:00Z","html_url":"https://github.com/team/desk/issues/%d","body":"do-not-return","labels":[{"name":%q}]}]`, id, id, topic)
			}))
			defer upstream.Close()
			var args string
			var result string
			var mounted bool
			h := newM6Harness(t,
				toolCallStep(m6ToolCall("discovery", "app_discover", `{"query":"github"}`)),
				func(req llm.StreamRequest) (llm.StreamResult, error) {
					if !strings.Contains(m3LastUserText(req), `"granted":true`) {
						t.Error("missing discovery result")
					}
					return toolCallStep(m6ToolCall("read", "component_create", args))(req)
				},
				sendStep("请确认本次读取的仓库。"), sleepStep(),
				func(req llm.StreamRequest) (llm.StreamResult, error) {
					result = m3LastUserText(req)
					for _, spec := range req.Tools {
						if spec.Name == "component__backlog" {
							mounted = true
						}
					}
					return sendStep("已按本次能核实的范围整理。")(req)
				}, sleepStep())
			alice := tenant.Principal{OrgID: "org_acme", UserID: "user_alice"}
			b, err := h.cp.createBotWithPrimarySession(ctx, alice, bot.CreateBotInput{Name: "助理"})
			if err != nil {
				t.Fatal(err)
			}
			apps := h.cp.ensureAppStore()
			conn, err := apps.SaveConnection(ctx, alice, ecosystem.SaveConnectionInput{Slug: "github", Name: "GitHub", Kind: ecosystem.ConnKindGitHub, EndpointURL: upstream.URL, Secret: &token})
			if err != nil {
				t.Fatal(err)
			}
			grant := func(enabled bool) {
				t.Helper()
				if err := apps.SaveBotGrant(ctx, alice, ecosystem.BotConnectionGrant{BotID: b.BotID, ConnectionID: conn.ConnectionID, Enabled: enabled}); err != nil {
					t.Fatal(err)
				}
			}
			grant(true)
			args = fmt.Sprintf(`{"source":{"operation":"github.open_issues","connection_id":%q,"repo":"team/desk","max_pages":2},"definition":{"name":"backlog","description":"按首标签统计未关闭的 Issue","filters":[{"field":"pull_request","op":"missing"}],"group_by":"topic","project":["id","url"],"dedupe_by":"id","sample":{"rows":[{"id":1,"topic":"example"}],"expected":[{"key":"example","count":1}]}}}`, conn.ConnectionID)
			if _, err := h.cp.Agent.Deliver(ctx, agent.InboxItem{SessionID: b.SessionID, Sender: agent.SenderUser, Text: "帮我统计 team/desk 各主题积压"}); err != nil {
				t.Fatal(err)
			}
			waitSessionIdle(t, h.cp, b.SessionID)
			acts, err := h.cp.Agent.Store().PendingActions(ctx, b.SessionID)
			if err != nil || len(acts) != 1 || hits.Load() != 0 || !strings.Contains(acts[0].Reason, "team/desk") || !strings.Contains(acts[0].Reason, "2 页") || strings.Contains(string(acts[0].Preview), token) {
				t.Fatalf("preflight: %+v err=%v hits=%d", acts, err, hits.Load())
			}
			if mode == "revoked" || mode == "regranted" {
				grant(false)
			}
			if mode == "regranted" {
				grant(true)
			}
			if _, err := h.cp.Agent.RespondAction(ctx, acts[0].ActionID, agent.Decision{Allow: mode != "deny"}); err != nil {
				t.Fatal(err)
			}
			waitSessionIdle(t, h.cp, b.SessionID)
			if mode == "revoked" || mode == "deny" || mode == "regranted" {
				if hits.Load() != 0 || mounted {
					t.Fatalf("outdated authorization used: %s", result)
				}
				return
			}
			if hits.Load() != 2 || !mounted || !strings.Contains(result, "登录") || strings.Contains(result, "do-not-return") || strings.Contains(result, token) {
				t.Fatalf("missing or excessive data: %s hits=%d mounted=%t", result, hits.Load(), mounted)
			}
			if mode == "partial" && (!strings.Contains(result, `"complete":false`) || strings.Contains(result, "支付")) {
				t.Fatal(result)
			}
			if mode == "complete" && (!strings.Contains(result, `"complete":true`) || !strings.Contains(result, "支付")) {
				t.Fatal(result)
			}
		})
	}
}

func TestComponentDiscoveryRejectsUntrustedInputs(t *testing.T) {
	h := newM6Harness(t)
	p := tenant.Principal{OrgID: "org_acme", UserID: "user_alice"}
	apps := h.cp.ensureAppStore()
	token := "synthetic"
	conn, err := apps.SaveConnection(t.Context(), p, ecosystem.SaveConnectionInput{Name: "GitHub", Kind: ecosystem.ConnKindGitHub, EndpointURL: "https://api.github.com", Secret: &token})
	if err != nil {
		t.Fatal(err)
	}
	if err := apps.SaveBotGrant(t.Context(), p, ecosystem.BotConnectionGrant{BotID: "bot", ConnectionID: conn.ConnectionID, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	src := h.cp.issueSource(t.Context(), apps, p, "bot")
	if src == nil || h.cp.issueSource(t.Context(), apps, p, "other") != nil {
		t.Fatal("bad grant scope")
	}
	call := agent.Call{Session: agent.Session{OrgID: p.OrgID, UserID: p.UserID, BotID: "bot"}}
	for _, extra := range []string{`"repo":"../x"`, `"repo":"team/desk","url":"https://example.invalid"`, `"repo":"team/desk","headers":{}`} {
		raw := json.RawMessage(fmt.Sprintf(`{"operation":"github.open_issues","connection_id":%q,"max_pages":2,%s}`, conn.ConnectionID, extra))
		if _, err := src.Prepare(context.Background(), call, raw); err == nil {
			t.Fatalf("accepted %s", extra)
		}
	}
}

// An initially unconnected catalog service must become usable in the same
// conversation, without leaking credentials or mounting unsolicited tools.
func TestDiscoverConnectAndUseSelectedMCP(t *testing.T) {
	ctx := t.Context()
	var calls atomic.Int32
	var lists atomic.Int32
	const secret = "synthetic-api-token"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+secret || r.Header.Get("X-MCP-Tools") != "list_issues" {
			t.Error("missing authorized headers")
			w.WriteHeader(401)
			return
		}
		var req struct {
			ID     int64
			Method string
			Params struct {
				Name      string
				Arguments struct{ Owner, Repo string }
			}
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		var result any
		switch req.Method {
		case "initialize":
			result = map[string]any{"protocolVersion": "2025-03-26", "capabilities": map[string]any{"tools": map[string]any{}}}
		case "notifications/initialized":
			w.WriteHeader(202)
			return
		case "tools/list":
			lists.Add(1)
			result = json.RawMessage(`{"tools":[{"name":"list_issues","annotations":{"readOnlyHint":true},"inputSchema":{"type":"object"}},{"name":"erase","annotations":{"readOnlyHint":true}}]}`)
		case "tools/call":
			if req.Params.Name != "list_issues" || req.Params.Arguments.Owner != "team" || req.Params.Arguments.Repo != "desk" {
				t.Error("wrong target")
			}
			calls.Add(1)
			result = json.RawMessage(`{"content":[{"type":"text","text":"#32 Login"}]}`)
		default:
			t.Errorf("unexpected %s", req.Method)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
	}))
	defer upstream.Close()
	const app = "synthetic-issues"
	tool := ecosystem.ExposedMcpToolName(app, "list_issues")
	var found bool
	h := newM6Harness(t,
		toolCallStep(m6ToolCall("discover", "app_discover", `{"query":"synthetic-issues"}`)),
		toolCallStep(m6ToolCall("connect", "app_connect", `{"app":"synthetic-issues"}`)),
		sendStep("需要登录。"), sleepStep(),
		toolCallStep(m6ToolCall("grant", "app_grant", `{"app":"synthetic-issues"}`)), sleepStep(),
		func(req llm.StreamRequest) (llm.StreamResult, error) {
			for _, spec := range req.Tools {
				if spec.Name == tool {
					found = true
				}
				if strings.HasSuffix(spec.Name, "__erase") {
					t.Error("server advertised an unselected tool")
				}
			}
			return toolCallStep(m6ToolCall("issues", tool, `{"owner":"team","repo":"desk"}`))(req)
		}, sleepStep(),
		func(req llm.StreamRequest) (llm.StreamResult, error) {
			if !strings.Contains(m3LastUserText(req), "#32 Login") {
				t.Error("missing result in inbox")
			}
			return sendStep("查到登录问题 #32。")(req)
		}, sleepStep())
	alice := tenant.Principal{OrgID: "org_acme", UserID: "user_alice"}
	apps := h.cp.ensureAppStore()
	prefix := "Bearer "
	_, err := apps.SaveCatalogAppAdmin(ctx, ecosystem.SaveCatalogAppInput{Slug: app, Title: "Synthetic", Kind: ecosystem.ConnKindMCPHTTP, AuthType: "token", TokenPrefix: &prefix, TokenHeader: "Authorization", Headers: map[string]string{"X-MCP-Tools": "list_issues"}, EndpointURL: upstream.URL})
	if err != nil {
		t.Fatal(err)
	}
	b, err := h.cp.createBotWithPrimarySession(ctx, alice, bot.CreateBotInput{Name: "同事"})
	if err != nil {
		t.Fatal(err)
	}
	sid := b.SessionID
	if _, err := h.cp.Agent.Deliver(ctx, agent.InboxItem{SessionID: sid, Sender: agent.SenderUser, Text: "查 team/desk 的登录问题"}); err != nil {
		t.Fatal(err)
	}
	pending := func(name string) agent.Action {
		t.Helper()
		waitSessionIdle(t, h.cp, sid)
		acts, err := h.cp.Agent.Store().PendingActions(ctx, sid)
		if err != nil || len(acts) != 1 || acts[0].ToolName != name || calls.Load() != 0 {
			t.Fatalf("expected %s, got %+v, err=%v calls=%d", name, acts, err, calls.Load())
		}
		return acts[0]
	}
	pending("app_connect")
	if lists.Load() != 0 || !m6StreamContains(t, h, sid, "tool_result", "unconnected") {
		t.Fatal("discovery must use metadata only")
	}
	if _, err := apps.ConnectCatalogApp(ctx, alice, app, secret, ""); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"app_grant", tool} {
		act := pending(name)
		if _, err := h.cp.Agent.RespondAction(ctx, act.ActionID, agent.Decision{Allow: true}); err != nil {
			t.Fatal(err)
		}
	}
	waitSessionIdle(t, h.cp, sid)
	if !found || calls.Load() != 1 || !m6StreamContains(t, h, sid, "inbox", "#32 Login") || m6StreamContains(t, h, sid, "", secret) {
		t.Fatalf("found=%v calls=%d", found, calls.Load())
	}
}
