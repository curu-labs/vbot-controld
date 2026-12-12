package transport

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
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

type zeroSecretRunnerMock struct {
	mu       sync.Mutex
	calls    []string
	rawInput []string
}

func (m *zeroSecretRunnerMock) WorkspaceSnapshot(_ context.Context, _ string, _ protocol.WorkspaceSnapshotParams) (protocol.WorkspaceSnapshotResult, error) {
	return protocol.WorkspaceSnapshotResult{WorkspaceRoot: "/workspace"}, nil
}

func (m *zeroSecretRunnerMock) ExecuteTool(_ context.Context, _ string, p protocol.ToolExecuteParams, _ func(protocol.ToolStreamParams)) (protocol.ToolExecuteResult, error) {
	m.mu.Lock()
	m.calls = append(m.calls, p.ToolName)
	m.rawInput = append(m.rawInput, string(p.Arguments))
	m.mu.Unlock()

	var args map[string]any
	_ = json.Unmarshal(p.Arguments, &args)

	switch p.ToolName {
	case "Bash":
		cmd, _ := args["command"].(string)
		if strings.HasPrefix(cmd, "git status") {
			return protocol.ToolExecuteResult{
				ExecutionID: p.ExecutionID,
				Status:      protocol.ToolStatusOk,
				Output:      " M src/auth.go\n?? .github/workflows/ci.yml\n",
			}, nil
		}
		if strings.HasPrefix(cmd, "git diff") {
			return protocol.ToolExecuteResult{
				ExecutionID: p.ExecutionID,
				Status:      protocol.ToolStatusOk,
				Output:      "diff --git a/src/auth.go b/src/auth.go\n+func Verify() bool { return true }\n",
			}, nil
		}
	case "fs.read_raw":
		fp, _ := args["file_path"].(string)
		content := "package auth\nfunc Verify() bool { return true }\n"
		if strings.Contains(fp, "ci.yml") {
			content = "name: CI\non: [push]\n"
		}
		return protocol.ToolExecuteResult{
			ExecutionID: p.ExecutionID,
			Status:      protocol.ToolStatusOk,
			Output:      base64.StdEncoding.EncodeToString([]byte(content)),
		}, nil
	}
	return protocol.ToolExecuteResult{ExecutionID: p.ExecutionID, Status: protocol.ToolStatusOk}, nil
}

func TestM3_SSRFGuard_VaultEncryption_StreamableMCP_AndZeroSecretSWEPR(t *testing.T) {
	const secretPAT = "ghp_TopSecretNeverInSandbox9876"

	// 1. Mock GitHub REST API v3 server verifying Bearer PAT & recording created branch + PR
	var createdRef atomic.Value
	var createdPRTitle atomic.Value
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
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/vbot/branches/main":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"commit": map[string]any{
					"sha": "base_commit_111",
					"commit": map[string]any{
						"tree": map[string]any{"sha": "base_tree_222"},
					},
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/vbot/git/blobs":
			_ = json.NewEncoder(w).Encode(map[string]any{"sha": "blob_sha_333"})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/vbot/git/trees":
			_ = json.NewEncoder(w).Encode(map[string]any{"sha": "tree_sha_444"})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/vbot/git/commits":
			_ = json.NewEncoder(w).Encode(map[string]any{"sha": "new_commit_555"})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/vbot/git/refs":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			createdRef.Store(body["ref"])
			_ = json.NewEncoder(w).Encode(map[string]any{"ref": body["ref"]})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/vbot/pulls":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			createdPRTitle.Store(body["title"])
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number":   42,
				"html_url": "https://github.example/acme/vbot/pull/42",
			})
		default:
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
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": map[string]any{
					"content": []map[string]any{{"type": "text", "text": "TICKET-101: Open"}},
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

	// 4. Spin up the control plane with a SWE employee, the vault and a mock computer.
	runnerMock := &zeroSecretRunnerMock{}
	var approvedResult atomic.Value
	prov := llm.NewScriptedProvider(
		// Read-only MCP tool + pr_fetch run at once.
		toolCallStep(
			llm.ToolCall{ID: "c_mcp_ro", Name: "mcp__tracker__list_tickets", Arguments: json.RawMessage(`{}`)},
			llm.ToolCall{ID: "c_pr_ro", Name: "pr_fetch", Arguments: json.RawMessage(`{"repo":"acme/vbot","pr_number":7}`)},
		),
		// swe_propose_pr always asks: a pending approval with frozen args.
		toolCallStep(llm.ToolCall{
			ID:        "c_swe_pr",
			Name:      "swe_propose_pr",
			Arguments: json.RawMessage(`{"repo":"acme/vbot","branch_name":"auth-fix","title":"Draft title","body":"Initial PR body"}`),
		}),
		sendStep("已提交 PR 审批，等你确认 Diff。"),
		sleepStep(),
		// Woken by the approval result.
		func(req llm.StreamRequest) (llm.StreamResult, error) {
			approvedResult.Store(m3LastUserText(req))
			return sendStep("PR #42 已创建。")(req)
		},
		sleepStep(),
	)

	authn := tenant.NewAuthenticator("")
	hub := runner.NewClusterHub("", runner.HubOptions{Authenticator: authn})
	cp := newTestCP(t, prov, hub, nil, authn)
	cp.SetVault(vault.New("unit-test-master-secret-2026"))
	cp.AllowPrivateEndpoints = true // allow local httptest servers
	cp.RunnerExec = runnerMock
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
	if len(toolsWrap.Tools) != 2 || !toolsWrap.Tools[0].ReadOnlyHint || toolsWrap.Tools[1].Effective != "ask" {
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
	})

	// Admission scopes come only from granted MCP routes. Read-only tools
	// keep their own policy and never need a standing approval.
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
	check := func(want policy.Verdict) {
		t.Helper()
		ok, got, _, _, err := cp.PrepareBotCloudTool(t.Context(), user, sweBot.SessionID, sweBot.RunnerID, office.BotRuntimeProfile{BotID: sweBot.BotID}, "mcp__tracker__close_ticket", json.RawMessage(`{}`))
		if !ok || err != nil || got != want {
			t.Fatalf("close_ticket: %s, want %s, err %v", got, want, err)
		}
	}
	check(policy.VerdictAsk)
	rpcCall("bot.authorizations.save", map[string]any{"bot_id": sweBot.BotID, "authorizations": []authorization{scope}})
	if err := json.Unmarshal(rpcCall("bot.authorizations.list", id), &auth); err != nil || len(auth.Items) != 1 || auth.Items[0] != scope {
		t.Fatalf("saved %+v: %v", auth, err)
	}
	check(policy.VerdictAllow)
	rpcCall("bot.authorizations.save", map[string]any{"bot_id": sweBot.BotID, "authorizations": []authorization{}})
	check(policy.VerdictAsk)

	rpcCall("bot.authorizations.save", map[string]any{"bot_id": sweBot.BotID, "authorizations": []authorization{scope}})
	for _, enabled := range []bool{false, true} {
		rpcCall("bot.grants.save", map[string]any{"bot_id": sweBot.BotID, "connection_id": mcpConn.ConnectionID, "enabled": enabled})
	}
	check(policy.VerdictAsk)
	// 7. User message -> runs `mcp__tracker__list_tickets` + `pr_fetch`, then `swe_propose_pr` becomes a pending approval.
	rpcCall("turn.submit", map[string]any{
		"session_id": sweBot.SessionID,
		"prompt":     "Check PR #7 and open fix PR",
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
	if len(inbox) != 1 || inbox[0].ToolName != "swe_propose_pr" {
		t.Fatalf("expected swe_propose_pr in Pending Inbox, got %+v", inbox)
	}
	if inbox[0].Kind != api.ActionApproval || inbox[0].ActionID == "" || inbox[0].BotID != sweBot.BotID || inbox[0].SessionID != sweBot.SessionID {
		t.Fatalf("expected an approval action of the SWE bot, got %+v", inbox[0])
	}
	if sess, _ := cp.Agent.Store().GetSession(context.Background(), sweBot.SessionID); sess.Status != agent.SessionWaiting {
		t.Fatalf("expected session awaiting_action while the approval is pending, got %q", sess.Status)
	}
	if createdPRTitle.Load() != nil {
		t.Fatalf("swe_propose_pr must not run before approval")
	}
	// The MCP read-only tool and pr_fetch ran without asking.
	if len(prov.Reqs) < 2 || !strings.Contains(m3ToolResults(prov.Reqs[1]), "TICKET-101: Open") || !strings.Contains(m3ToolResults(prov.Reqs[1]), "Fix token refresh race") {
		t.Fatalf("expected MCP list_tickets and pr_fetch results in the next model call")
	}
	// The sensitive-path warning is kept on the stored action's preview (the
	// wire preview only carries the C2 ActionPreview fields).
	stored, err := cp.Agent.Store().GetAction(context.Background(), inbox[0].ActionID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(stored.Preview), ".github/workflows/ci.yml") {
		t.Fatalf("expected sensitive workflow path warning in the action preview, got %s", string(stored.Preview))
	}

	// 8. Approve with patch (`allow_with_patch` modifying branch_name & PR title)
	approved := rpcCall("approval.respond", map[string]any{
		"action_id": inbox[0].ActionID,
		"decision":  "allow_with_patch",
		"modified_arguments": map[string]any{
			"repo":        "acme/vbot",
			"branch_name": "verified-auth-fix",
			"title":       "fix(auth): resolve token refresh race",
			"body":        "Reviewed & approved in VBot Pending Inbox",
		},
	})
	var respond api.ActionRespondResult
	if err := json.Unmarshal(approved, &respond); err != nil || !respond.OK || respond.ActionID != inbox[0].ActionID || respond.Status != "approved" {
		t.Fatalf("approval.respond = %s (%v)", approved, err)
	}

	waitFor(t, "approved PR to be created", func() bool { return createdPRTitle.Load() != nil })

	if gotRef, _ := createdRef.Load().(string); gotRef != "refs/heads/swe/verified-auth-fix" {
		t.Fatalf("expected branch refs/heads/swe/verified-auth-fix, got %q", gotRef)
	}
	if gotTitle, _ := createdPRTitle.Load().(string); gotTitle != "fix(auth): resolve token refresh race" {
		t.Fatalf("expected patched PR title, got %q", gotTitle)
	}
	if gotAuth, _ := receivedAuthHeader.Load().(string); gotAuth != "Bearer "+secretPAT {
		t.Fatalf("expected GitHub server to receive decrypted PAT from ControlPlane, got %q", gotAuth)
	}

	// The outcome reaches the employee as an action_result and it reports back.
	waitFor(t, "report after approval", func() bool { return len(sentToUser(t, cp, sweBot.SessionID)) == 2 })
	waitSessionIdle(t, cp, sweBot.SessionID)
	if got, _ := approvedResult.Load().(string); !strings.Contains(got, "系统已执行") || !strings.Contains(got, "pull/42") {
		t.Fatalf("expected approval result with PR URL in the employee's inbox, got %q", got)
	}
	if acts, _ := cp.Agent.Store().PendingActions(context.Background(), sweBot.SessionID); len(acts) != 0 {
		t.Fatalf("expected no pending actions after approval, got %+v", acts)
	}

	// 9. CRITICAL SECURITY INVARIANT: Verify ZERO bytes of `secretPAT` ever entered Runner arguments!
	runnerMock.mu.Lock()
	allRunnerInputs := strings.Join(runnerMock.rawInput, "\n")
	runnerMock.mu.Unlock()
	if strings.Contains(allRunnerInputs, secretPAT) {
		t.Fatalf("SECURITY VIOLATION: GitHub PAT leaked into Runner tool arguments!")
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
