package transport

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

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/agent/office"
	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/connectors/ssrf"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/policy"
	"github.com/curu-labs/vbot-controld/control/runner"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/control/vault"
	"github.com/curu-labs/vbot-controld/tenant"
)

func TestM3_SSRFGuard_VaultEncryption_StreamableMCP_AndSWEReview(t *testing.T) {
	const secretPAT = "ghp_TopSecretNeverInSandbox9876"

	// 1. Office employees may read the PR but cannot publish branches.
	var closed atomic.Value
	var receivedAuthHeader atomic.Value

	ghServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedAuthHeader.Store(r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/user":
			_ = json.NewEncoder(w).Encode(map[string]any{"login": "alice", "id": 1})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/vbot/pulls/7":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number":   7,
				"title":    "Fix token refresh race",
				"state":    "open",
				"html_url": "https://github.example/acme/vbot/pull/7",
				"body":     "Fixes concurrent token refresh",
				"user":     map[string]any{"login": "alice"},
				"base":     map[string]any{"ref": "main"},
				"head":     map[string]any{"ref": "feat/refresh"},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/vbot/pulls/7/files":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"filename": "auth.go", "status": "modified", "additions": 5, "deletions": 1, "patch": "@@ -1 +1,5 @@\n+mu.Lock()"},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/vbot/pulls/7/comments":
			w.Write([]byte("[]"))
		default:
			t.Errorf("unexpected GitForge request %s %s", r.Method, r.URL.Path)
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
		// Read-only MCP tool + pr_fetch run at once.
		toolCallStep(
			llm.ToolCall{ID: "c_mcp_ro", Name: "mcp__tracker__list_tickets", Arguments: json.RawMessage(`{}`)},
			llm.ToolCall{ID: "c_pr_ro", Name: "pr_fetch", Arguments: json.RawMessage(`{"repo":"acme/vbot","pr_number":7}`)},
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

	authn := tenant.NewAuthenticator("")
	hub := runner.NewClusterHub("", runner.HubOptions{Authenticator: authn})
	cp := newTestCP(t, prov, hub, nil, authn)
	cp.SetVault(vault.New("unit-test-master-secret-2026"))
	cp.AllowPrivateEndpoints = true // allow local httptest servers
	cp.HubDir = resolveTestHubDir(t)

	httpSrv := httptest.NewServer(cp.Handler())
	defer httpSrv.Close()

	rpcCall := func(method string, params any) json.RawMessage {
		t.Helper()
		body, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      "1",
			"method":  method,
			"params":  params,
		})
		req, _ := http.NewRequest(http.MethodPost, httpSrv.URL+"/rpc", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer acme:swe-tester")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("rpc %s http err: %v", method, err)
		}
		defer resp.Body.Close()
		var env struct {
			Result json.RawMessage    `json:"result"`
			Error  *protocol.RpcError `json:"error"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&env); err != nil {
			t.Fatalf("decode %s: %v", method, err)
		}
		if env.Error != nil {
			t.Fatalf("rpc %s failed: [%d] %s", method, env.Error.Code, env.Error.Message)
		}
		return env.Result
	}

	// 5. Save encrypted GitHub connection & Streamable HTTP MCP connection; verify secret is masked!
	pat := secretPAT
	rawGH := rpcCall("ecosystem.connections.save", ecosystem.SaveConnectionInput{
		Name:        "GitHub Enterprise",
		Slug:        "github",
		Kind:        ecosystem.ConnKindGitHub,
		EndpointURL: ghServer.URL,
		Secret:      &pat,
	})
	var ghConn ecosystem.AppConnection
	_ = json.Unmarshal(rawGH, &ghConn)
	if !ghConn.HasSecret || ghConn.SecretMask != "***9876" || strings.Contains(string(rawGH), secretPAT) {
		t.Fatalf("expected encrypted masked secret ***9876 without raw leak, got %s", string(rawGH))
	}

	rawMCP := rpcCall("ecosystem.connections.save", ecosystem.SaveConnectionInput{
		Name:        "Issue Tracker",
		Slug:        "tracker",
		Kind:        ecosystem.ConnKindMCPHTTP,
		EndpointURL: mcpServer.URL,
	})
	var mcpConn ecosystem.AppConnection
	_ = json.Unmarshal(rawMCP, &mcpConn)

	// Verify SSE `tools/list` discovery
	rawTools := rpcCall("ecosystem.connections.tools", map[string]any{"connection_id": mcpConn.ConnectionID})
	var toolsWrap struct {
		Tools []ecosystem.RemoteMcpTool `json:"tools"`
	}
	_ = json.Unmarshal(rawTools, &toolsWrap)
	if len(toolsWrap.Tools) != 2 || !toolsWrap.Tools[0].ReadOnlyHint || toolsWrap.Tools[0].Effective != "ask" || toolsWrap.Tools[1].Effective != "ask" {
		t.Fatalf("unexpected discovered MCP tools: %+v", toolsWrap.Tools)
	}

	// 6. Create SWE Bot on its cloud computer & grant both connections
	rawBot := rpcCall("bot.create", map[string]any{"template_id": "swe-engineer"})
	var sweBot bot.Bot
	_ = json.Unmarshal(rawBot, &sweBot)
	if sweBot.Role != "swe" {
		t.Fatalf("expected swe-engineer template, got %+v", sweBot)
	}
	rpcCall("bot.grants.save", map[string]any{
		"bot_id":        sweBot.BotID,
		"connection_id": ghConn.ConnectionID,
		"enabled":       true,
	})
	rpcCall("bot.grants.save", map[string]any{
		"bot_id":        sweBot.BotID,
		"connection_id": mcpConn.ConnectionID,
		"enabled":       true,
		"tool_perms":    map[string]string{"list_tickets": "allow"},
	})

	// Admission scopes come only from granted MCP routes. Explicitly allowed tools
	// do not need a second standing approval.
	var auth struct {
		Items  []authorization  `json:"authorizations"`
		Scopes []availableScope `json:"available_scopes"`
	}
	id := map[string]string{"bot_id": sweBot.BotID}
	if err := json.Unmarshal(rpcCall("bot.authorizations.list", id), &auth); err != nil || len(auth.Scopes) != 1 || len(auth.Items) != 0 {
		t.Fatalf("scopes %+v: %v", auth, err)
	}
	scope := auth.Scopes[0].authorization
	if scope.Scope != mcpConn.ConnectionID+":close_ticket" {
		t.Fatal(scope)
	}
	user := tenant.Principal{OrgID: "acme", UserID: "swe-tester"}
	const closeTool = "mcp__tracker__close_ticket"
	prof := office.BotRuntimeProfile{BotID: sweBot.BotID}
	check := func(want policy.Verdict) agent.Action {
		t.Helper()
		ok, got, _, preview, err := cp.PrepareBotCloudTool(t.Context(), user, sweBot.SessionID, sweBot.RunnerID, prof, closeTool, json.RawMessage(`{}`))
		if !ok || err != nil || got != want {
			t.Fatalf("close_ticket: %s, want %s, err %v", got, want, err)
		}
		raw, _ := json.Marshal(preview)
		return agent.Action{SessionID: sweBot.SessionID, ToolName: closeTool, Arguments: json.RawMessage(`{}`), Preview: raw}
	}
	before := check(policy.VerdictAsk)
	remember, rememberErr := cp.rememberApproval(t.Context(), user, before, api.RememberBotAuthorization)
	if rememberErr != nil || remember == nil {
		t.Fatalf("expected current approval to be eligible for remember: %v", rememberErr)
	}
	if _, _, _, err := cp.ExecuteBotCloudTool(t.Context(), user, sweBot.SessionID, "run", sweBot.RunnerID, prof, closeTool, before.Arguments); err != ecosystem.ErrMCPNotGranted {
		t.Fatalf("missing approval: %v", err)
	}
	rpcCall("bot.authorizations.save", map[string]any{"bot_id": sweBot.BotID, "authorizations": []authorization{scope}})
	if err := json.Unmarshal(rpcCall("bot.authorizations.list", id), &auth); err != nil || len(auth.Items) != 1 || auth.Items[0] != scope {
		t.Fatalf("saved %+v: %v", auth, err)
	}
	check(policy.VerdictAllow)
	rpcCall("bot.authorizations.save", map[string]any{"bot_id": sweBot.BotID, "authorizations": []authorization{}})
	check(policy.VerdictAsk)

	rpcCall("bot.authorizations.save", map[string]any{"bot_id": sweBot.BotID, "authorizations": []authorization{scope}})
	for _, enabled := range []bool{false, true} {
		rpcCall("bot.grants.save", map[string]any{"bot_id": sweBot.BotID, "connection_id": mcpConn.ConnectionID, "enabled": enabled, "tool_perms": map[string]string{"list_tickets": "allow"}})
	}
	check(policy.VerdictAsk)
	// Neither a stale pending action nor an in-flight remember callback
	// may reinstate an authorization after a revoke and re-grant.
	if fn, rpcErr := cp.rememberApproval(t.Context(), user, before, api.RememberBotAuthorization); fn != nil || rpcErr == nil {
		t.Fatal("accepted stale remembered approval")
	}
	if _, _, _, err := cp.ExecuteBotCloudTool(t.Context(), user, sweBot.SessionID, "run", sweBot.RunnerID, prof, closeTool, before.Arguments, &before); err != ecosystem.ErrMCPChanged {
		t.Fatalf("stale approval: %v", err)
	}
	tx, err := cp.DB.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	err = remember(t.Context(), tx)
	_ = tx.Rollback()
	if err == nil {
		t.Fatal("stale remember callback restored authorization")
	}
	// 7. A hallucinated legacy PR call cannot create an approval.
	rpcCall("turn.submit", map[string]any{
		"session_id": sweBot.SessionID,
		"prompt":     "Check PR #7 and close ticket",
	})
	waitFor(t, "first run to sleep", func() bool { return len(sentToUser(t, cp, sweBot.SessionID)) == 1 })
	waitSessionIdle(t, cp, sweBot.SessionID)

	var inbox []api.PendingActionItem
	{
		res := rpcCall("pending.list", map[string]any{})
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
	approved := rpcCall("approval.respond", map[string]any{
		"action_id": inbox[0].ActionID,
		"decision":  "allow_with_patch",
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
