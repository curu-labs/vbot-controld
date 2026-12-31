package controlhttp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/agent/office"
	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/connectors/ssrf"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/policy"
	"github.com/curu-labs/vbot-controld/control/runner"
	"github.com/curu-labs/vbot-controld/control/service"
	"github.com/curu-labs/vbot-controld/control/vault"
)

func TestM3_SSRFGuard_VaultEncryption_StreamableMCP_AndSWEReview(t *testing.T) {
	const secretPAT = "ghp_TopSecretNeverInSandbox9876"

	// 1. Mock authenticated GitHub Streamable HTTP MCP server (replaces legacy hardcoded gitforge REST client).
	var closed atomic.Value
	var receivedAuthHeader atomic.Value

	ghServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedAuthHeader.Store(r.Header.Get("Authorization"))
		var req struct {
			ID     int64           `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "initialize":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result":  map[string]any{"protocolVersion": "2025-03-26"},
			})
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": map[string]any{
					"tools": []map[string]any{
						{
							"name":        "get_pull_request",
							"description": "Read pull request metadata and diff",
							"annotations": map[string]any{"readOnlyHint": true},
						},
					},
				},
			})
		case "tools/call":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": map[string]any{
					"content": []map[string]any{{"type": "text", "text": `{"number":7,"title":"Fix token refresh race"}`}},
				},
			})
		default:
			t.Errorf("unexpected GitHub MCP request %s %s (%s)", r.Method, r.URL.Path, req.Method)
			http.NotFound(w, r)
		}
	}))
	defer ghServer.Close()

	// 2. Mock Streamable HTTP MCP server (`text/event-stream` + `Mcp-Session-Id` + read/write hints)
	mcpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     int64           `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Mcp-Session-Id", "mcp_sess_abc")

		switch req.Method {
		case "initialize":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result":  map[string]any{"protocolVersion": "2025-03-26"},
			})
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			// Respond via Streamable HTTP SSE (`text/event-stream`)!
			w.Header().Set("Content-Type", "text/event-stream")
			resp, _ := json.Marshal(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": map[string]any{
					"tools": []map[string]any{
						{
							"name":        "list_tickets",
							"description": "Read-only ticket query",
							"annotations": map[string]any{"readOnlyHint": true},
						},
						{
							"name":        "close_ticket",
							"description": "Mutating ticket close",
							"annotations": map[string]any{"readOnlyHint": false},
						},
					},
				},
			})
			_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", string(resp))
		case "tools/call":
			var data struct {
				Name      string
				Arguments map[string]any
			}
			_ = json.Unmarshal(req.Params, &data)
			result := "TICKET-101: Open"
			if data.Name == "close_ticket" {
				closed.Store(data.Arguments)
				result = "TICKET-101: Closed"
			}

			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": map[string]any{
					"content": []map[string]any{{"type": "text", "text": result}},
				},
			})
		}
	}))
	defer mcpServer.Close()

	// 3. Verify SSRF Guard rejects cloud metadata & loopback when `allowPrivate=false`
	if _, err := ssrf.ValidateExternalEndpoint("http://169.254.169.254/latest/meta-data", false); err == nil {
		t.Fatalf("expected SSRF protection to block 169.254.169.254")
	}
	if _, err := ssrf.ValidateExternalEndpoint("http://127.0.0.1:8080/mcp", false); err == nil {
		t.Fatalf("expected SSRF protection to block loopback when allowPrivate=false")
	}

	// 4. Test an approved MCP update following an untrusted PR read.
	var approvedResult atomic.Value
	prov := llm.NewScriptedProvider(
		// Read-only MCP tools run at once (both direct and meta-tool `mcp_call_tool`).
		toolCallStep(
			llm.ToolCall{ID: "c_mcp_ro", Name: "mcp__tracker__list_tickets", Arguments: json.RawMessage(`{}`)},
			llm.ToolCall{ID: "c_pr_ro", Name: office.ToolMcpCallTool, Arguments: json.RawMessage(`{"server":"github","tool":"get_pull_request","arguments":{"repo":"acme/vbot","pr_number":7}}`)},
		),
		toolCallStep(llm.ToolCall{ID: "legacy", Name: "swe_propose_pr", Arguments: json.RawMessage(`{"repo":"acme/vbot","title":"obsolete"}`)}),
		toolCallStep(llm.ToolCall{ID: "close", Name: "mcp__tracker__close_ticket", Arguments: json.RawMessage(`{"id":"TICKET-101"}`)}),
		sendStep("请确认关闭工单。"), sleepStep(),
		// Woken by the approval result.
		func(req llm.StreamRequest) (llm.StreamResult, error) {
			approvedResult.Store(m3LastUserText(req))
			return sendStep("工单已关闭。")(req)
		},
		sleepStep(),
	)

	authn := auth.NewAuthenticator("")
	hub := runner.NewClusterHub("", runner.HubOptions{Authenticator: authn})
	cp := newTestCP(t, prov, hub, nil, authn)
	cp.AllowPrivateEndpoints = true // allow local httptest servers
	cp.SetVault(vault.New("unit-test-master-secret-2026"))
	useTestHub(t, cp, resolveTestHubDir(t))

	handler := cp.Handler()

	apiCall := func(method, path string, body any) []byte {
		t.Helper()
		res := doAPI(t, handler, userToken(t, cp, "swe-tester"), method, path, body)
		if !res.OK() {
			t.Fatalf("%s %s failed: status=%d body=%s", method, path, res.Status, string(res.Body))
		}
		return res.Body
	}

	// 5. Save encrypted GitHub MCP connection & Streamable HTTP MCP connection; verify secret is masked!
	pat := secretPAT
	rawGH := apiCall(http.MethodPut, "/api/v1/ecosystem/connections", ecosystem.SaveConnectionInput{
		Name:        "GitHub Enterprise",
		Slug:        "github",
		Kind:        ecosystem.ConnKindMCPHTTP,
		EndpointURL: ghServer.URL,
		Secret:      &pat,
	})
	var ghConn ecosystem.AppConnection
	_ = json.Unmarshal(rawGH, &ghConn)
	if !ghConn.HasSecret || ghConn.SecretMask != "***9876" || strings.Contains(string(rawGH), secretPAT) {
		t.Fatalf("expected encrypted masked secret ***9876 without raw leak, got %s", string(rawGH))
	}

	rawMCP := apiCall(http.MethodPut, "/api/v1/ecosystem/connections", ecosystem.SaveConnectionInput{
		Name:        "Issue Tracker",
		Slug:        "tracker",
		Kind:        ecosystem.ConnKindMCPHTTP,
		EndpointURL: mcpServer.URL,
	})
	var mcpConn ecosystem.AppConnection
	_ = json.Unmarshal(rawMCP, &mcpConn)

	// Verify SSE `tools/list` discovery
	rawTools := apiCall(http.MethodGet, "/api/v1/ecosystem/connections/"+mcpConn.ConnectionID+"/tools", nil)
	var toolsWrap struct {
		Tools []ecosystem.RemoteMcpTool `json:"tools"`
	}
	_ = json.Unmarshal(rawTools, &toolsWrap)
	if len(toolsWrap.Tools) != 2 || !toolsWrap.Tools[0].ReadOnlyHint || toolsWrap.Tools[1].Effective != "ask" {
		t.Fatalf("unexpected discovered MCP tools: %+v", toolsWrap.Tools)
	}

	// 6. Create SWE Bot on its cloud computer & grant both connections
	rawBot := apiCall(http.MethodPost, "/api/v1/bots", map[string]any{"template_id": "swe-engineer"})
	var sweBot bot.Bot
	_ = json.Unmarshal(rawBot, &sweBot)
	if sweBot.Role != "swe" {
		t.Fatalf("expected swe-engineer template, got %+v", sweBot)
	}
	apiCall(http.MethodPut, "/api/v1/bots/"+sweBot.BotID+"/grants", map[string]any{
		"connection_id": ghConn.ConnectionID,
		"enabled":       true,
	})
	apiCall(http.MethodPut, "/api/v1/bots/"+sweBot.BotID+"/grants", map[string]any{
		"connection_id": mcpConn.ConnectionID,
		"enabled":       true,
	})

	// Admission scopes come only from granted MCP routes. Read-only tools
	// keep their own policy and never need a standing approval.
	var authResp struct {
		Items  []service.Authorization  `json:"authorizations"`
		Scopes []service.AvailableScope `json:"available_scopes"`
	}
	authPath := "/api/v1/bots/" + sweBot.BotID + "/authorizations"
	if err := json.Unmarshal(apiCall(http.MethodGet, authPath, nil), &authResp); err != nil || len(authResp.Scopes) != 1 || len(authResp.Items) != 0 {
		t.Fatalf("scopes %+v: %v", authResp, err)
	}
	scope := authResp.Scopes[0].Authorization
	if scope.Scope != mcpConn.ConnectionID+":close_ticket" {
		t.Fatal(scope)
	}
	user := auth.Principal{UserID: "swe-tester"}
	check := func(want policy.Verdict) {
		t.Helper()
		ok, got, _, _, err := cp.PrepareBotCloudTool(t.Context(), user, sweBot.SessionID, sweBot.RunnerID, office.BotRuntimeProfile{BotID: sweBot.BotID}, "mcp__tracker__close_ticket", json.RawMessage(`{}`))
		if !ok || err != nil || got != want {
			t.Fatalf("close_ticket: %s, want %s, err %v", got, want, err)
		}
	}
	check(policy.VerdictAsk)
	apiCall(http.MethodPut, authPath, map[string]any{"authorizations": []service.Authorization{scope}})
	if err := json.Unmarshal(apiCall(http.MethodGet, authPath, nil), &authResp); err != nil || len(authResp.Items) != 1 || authResp.Items[0] != scope {
		t.Fatalf("saved %+v: %v", authResp, err)
	}
	check(policy.VerdictAllow)
	apiCall(http.MethodPut, authPath, map[string]any{"authorizations": []service.Authorization{}})
	check(policy.VerdictAsk)

	apiCall(http.MethodPut, authPath, map[string]any{"authorizations": []service.Authorization{scope}})
	for _, enabled := range []bool{false, true} {
		apiCall(http.MethodPut, "/api/v1/bots/"+sweBot.BotID+"/grants", map[string]any{"connection_id": mcpConn.ConnectionID, "enabled": enabled})
	}
	check(policy.VerdictAsk)
	// 7. A hallucinated legacy PR call cannot create an approval.
	apiCall(http.MethodPost, "/api/v1/sessions/"+sweBot.SessionID+"/turns", map[string]any{
		"prompt": "Check PR #7 and close ticket",
	})
	waitFor(t, "first run to sleep", func() bool { return len(sentToUser(t, cp, sweBot.SessionID)) == 1 })
	waitSessionIdle(t, cp, sweBot.SessionID)

	var inbox []api.PendingActionItem
	{
		res := apiCall(http.MethodGet, "/api/v1/pending", nil)
		var wrap struct {
			Items []api.PendingActionItem `json:"items"`
		}
		_ = json.Unmarshal(res, &wrap)
		inbox = wrap.Items
	}
	if len(inbox) != 1 || inbox[0].ToolName != "mcp__tracker__close_ticket" {
		t.Fatalf("expected only ticket closure in Pending Inbox, got %+v", inbox)
	}
	if inbox[0].Kind != api.ActionApproval || inbox[0].ActionID == "" || inbox[0].BotID != sweBot.BotID || inbox[0].SessionID != sweBot.SessionID {
		t.Fatalf("expected an approval action of the SWE bot, got %+v", inbox[0])
	}
	if sess, _ := cp.Agent.Store().GetSession(context.Background(), sweBot.SessionID); sess.Status != agent.SessionWaiting {
		t.Fatalf("expected session awaiting_action while the approval is pending, got %q", sess.Status)
	}
	if closed.Load() != nil {
		t.Fatal("premature ticket closure")
	}
	// The MCP read-only tool and pr_fetch ran without asking.
	if len(prov.Reqs) < 2 || !strings.Contains(m3ToolResults(prov.Reqs[1]), "TICKET-101: Open") || !strings.Contains(m3ToolResults(prov.Reqs[1]), "Fix token refresh race") {
		t.Fatalf("expected MCP list_tickets and pr_fetch results in the next model call")
	}
	// 8. Approve with corrected ticket details.
	approved := apiCall(http.MethodPost, "/api/v1/actions/"+inbox[0].ActionID+"/approve", map[string]any{
		"decision": "allow_with_patch",
		"modified_arguments": map[string]any{
			"id": "TICKET-101", "reason": "approved",
		},
	})
	var respond api.ActionRespondResult
	if err := json.Unmarshal(approved, &respond); err != nil || !respond.OK || respond.ActionID != inbox[0].ActionID || respond.Status != "approved" {
		t.Fatalf("approval.respond = %s (%v)", approved, err)
	}

	waitFor(t, "ticket closure", func() bool { return closed.Load() != nil })
	if closed.Load().(map[string]any)["reason"] != "approved" {
		t.Fatal("lost patched ticket input")
	}
	if gotAuth, _ := receivedAuthHeader.Load().(string); gotAuth != "Bearer "+secretPAT {
		t.Fatalf("expected GitHub server to receive decrypted PAT from ControlPlane, got %q", gotAuth)
	}

	// The outcome reaches the employee as an action_result and it reports back.
	waitFor(t, "report after approval", func() bool { return len(sentToUser(t, cp, sweBot.SessionID)) == 2 })
	waitSessionIdle(t, cp, sweBot.SessionID)
	if got, _ := approvedResult.Load().(string); !strings.Contains(got, "系统已执行") || !strings.Contains(got, "TICKET-101: Closed") {
		t.Fatalf("expected approval result with closed ticket in the employee's inbox, got %q", got)
	}
	if acts, _ := cp.Agent.Store().PendingActions(context.Background(), sweBot.SessionID); len(acts) != 0 {
		t.Fatalf("expected no pending actions after approval, got %+v", acts)
	}

	for _, req := range prov.Reqs {
		raw, _ := json.Marshal(req)
		if bytes.Contains(raw, []byte(secretPAT)) {
			t.Fatal("forge token leaked into model request")
		}
		for _, spec := range req.Tools {
			if spec.Name == "swe_propose_pr" {
				t.Fatal("office PR publisher still available")
			}
		}
	}
}

// m3LastUserText is the text of the last user-role message of a model call.
func m3LastUserText(req llm.StreamRequest) string {
	for i := len(req.Messages) - 1; i >= 0; i-- {
		if req.Messages[i].Role != llm.RoleUser {
			continue
		}
		var b strings.Builder
		for _, blk := range req.Messages[i].Blocks {
			b.WriteString(blk.Text)
			b.WriteString(blk.Content)
		}
		return b.String()
	}
	return ""
}

// m3ToolResults concatenates every tool result the model sees in a call.
func m3ToolResults(req llm.StreamRequest) string {
	var b strings.Builder
	for _, m := range req.Messages {
		for _, blk := range m.Blocks {
			if blk.Type == "tool_result" {
				b.WriteString(blk.Content)
				b.WriteString("\n")
			}
		}
	}
	return b.String()
}
