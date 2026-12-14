package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/curu-labs/agent-core/llm"
	"github.com/curu-labs/agent-core/loop"
	"github.com/curu-labs/agent-core/protocol"
	"github.com/curu-labs/agent-core/runner"
	"github.com/curu-labs/agent-core/tenant"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/office"
	sessionsqlite "github.com/curu-labs/vbot-controld/control/storage/sqlite"
	providermodel "github.com/curu-labs/vbot-controld/sandbox-provider/model"
	providersvc "github.com/curu-labs/vbot-controld/sandbox-provider/service"
)

type inMemorySandboxDriver struct {
	baseDir string
}

func (d inMemorySandboxDriver) Name() string { return "test-mem" }

func (d inMemorySandboxDriver) CreateSandbox(_ context.Context, spec providermodel.SandboxSpec) (string, error) {
	if err := providermodel.ValidateGitCloneInputs(spec.RepoURL, spec.GitBranch); err != nil {
		return "", err
	}
	if d.baseDir != "" {
		return d.baseDir + "/" + spec.SandboxID, nil
	}
	return "/workspace", nil
}

func (d inMemorySandboxDriver) DestroySandbox(_ context.Context, _ string) error { return nil }

type scriptedBotProvider struct {
	fn func(req llm.StreamRequest) llm.StreamResult
}

func (p scriptedBotProvider) StreamTurn(_ context.Context, req llm.StreamRequest, _ llm.StreamCallbacks) (llm.StreamResult, error) {
	return p.fn(req), nil
}

type fakeRunnerForPatch struct {
	mu           sync.Mutex
	executedArgs []string
}

func (f *fakeRunnerForPatch) snapshot() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, len(f.executedArgs))
	copy(out, f.executedArgs)
	return out
}

func (f *fakeRunnerForPatch) WorkspaceSnapshot(_ context.Context, _ string, _ protocol.WorkspaceSnapshotParams) (protocol.WorkspaceSnapshotResult, error) {
	return protocol.WorkspaceSnapshotResult{WorkspaceRoot: "/workspace"}, nil
}

func (f *fakeRunnerForPatch) ExecuteTool(_ context.Context, _ string, p protocol.ToolExecuteParams, _ runner.StreamCallback) (protocol.ToolExecuteResult, error) {
	f.mu.Lock()
	f.executedArgs = append(f.executedArgs, string(p.Arguments))
	f.mu.Unlock()
	return protocol.ToolExecuteResult{
		ExecutionID: p.ExecutionID,
		Status:      protocol.ToolStatusOk,
		Output:      "patched-ok",
	}, nil
}

func TestBotFirstRPC_AutoBootstrap_PendingInbox_AndAllowWithPatch(t *testing.T) {
	st, err := sessionsqlite.Open(":memory:", nil)
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	defer st.Close()

	fakeRun := &fakeRunnerForPatch{}
	var callNum atomic.Int32
	prov := scriptedBotProvider{fn: func(_ llm.StreamRequest) llm.StreamResult {
		if callNum.Add(1) == 1 {
			// Trigger `git push` which matches Chief Bot's `require_rules` -> suspends into Pending Inbox!
			return llm.StreamResult{
				ToolCalls: []llm.ToolCall{{
					ID:        "call_push_1",
					Name:      "Bash",
					Arguments: json.RawMessage(`{"command":"git push origin draft"}`),
				}},
			}
		}
		return llm.StreamResult{Text: "已完成推送"}
	}}

	hub := runner.NewHub("")
	eng := office.MustNewEngine(st, fakeRun, prov, loop.Config{})
	cp := NewAuthenticatedControlPlane(st, hub, eng, tenant.NewAuthenticator(""))
	cp.Sandboxes = providersvc.NewManager(
		inMemorySandboxDriver{baseDir: t.TempDir()},
		tenant.NewAuthenticator(""),
		nil,
		providersvc.ManagerConfig{IdleTTL: 10 * time.Minute},
	)
	srv := httptest.NewServer(cp.Handler())
	defer srv.Close()

	rpcCall := func(method string, params any) map[string]any {
		t.Helper()
		rawParams, _ := json.Marshal(params)
		body, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      "1",
			"method":  method,
			"params":  json.RawMessage(rawParams),
		})
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/rpc", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer org_acme:alice")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("rpc %s http err: %v", method, err)
		}
		defer resp.Body.Close()
		var frame struct {
			Result map[string]any     `json:"result"`
			Error  *protocol.RpcError `json:"error"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&frame); err != nil {
			t.Fatalf("decode %s: %v", method, err)
		}
		if frame.Error != nil {
			t.Fatalf("rpc %s error: %+v", method, frame.Error)
		}
		return frame.Result
	}

	// 1. Auto-bootstrap Chief Bot + Persistent Machine on first `bot.list`
	listRes := rpcCall("bot.list", map[string]any{"auto_bootstrap": true})
	rawBots, _ := json.Marshal(listRes["bots"])
	var bots []bot.Bot
	_ = json.Unmarshal(rawBots, &bots)
	if len(bots) != 1 || !bots[0].IsPrimary || bots[0].Name != "首席助理" {
		t.Fatalf("expected auto-bootstrapped Chief Bot, got %+v", bots)
	}
	chief := bots[0]

	// 2. Verify dedicated persistent Machine was created in `ready` state
	machStatus := rpcCall("machine.status", map[string]any{})
	if machStatus["machine"] == nil {
		t.Fatalf("expected user persistent machine in machine.status: %+v", machStatus)
	}

	// 3. Give Chief Bot a `git push` require_rule. A command in the sandbox runs
	// unconfirmed unless a role rule requires confirmation.
	rpcCall("bot.update", map[string]any{
		"bot_id":        chief.BotID,
		"require_rules": []string{`git push`},
	})

	// 4. Submit a task that hits Chief Bot's `git push` require_rule -> lands in Global Pending Inbox
	rpcCall("turn.submit", map[string]any{
		"session_id": chief.SessionID,
		"prompt":     "推送当前分支",
	})

	var inbox []PendingInboxItem
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		inRes := rpcCall("pending.list", map[string]any{})
		rawItems, _ := json.Marshal(inRes["items"])
		_ = json.Unmarshal(rawItems, &inbox)
		if len(inbox) == 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if len(inbox) != 1 || inbox[0].BotID != chief.BotID || inbox[0].BotName != "首席助理" {
		t.Fatalf("expected 1 item in Global Pending Inbox for Chief Bot, got %+v", inbox)
	}

	// 5. Approve WITH PATCH (`allow_with_patch` + `modified_arguments`) and verify Runner receives patched command!
	rpcCall("approval.respond", map[string]any{
		"session_id":         chief.SessionID,
		"approval_id":        inbox[0].GateID,
		"decision":           "allow_with_patch",
		"modified_arguments": map[string]any{"command": "git push origin swe/safe-branch"},
	})

	deadline = time.Now().Add(3 * time.Second)
	var gotArgs []string
	for time.Now().Before(deadline) {
		gotArgs = fakeRun.snapshot()
		if len(gotArgs) == 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if len(gotArgs) != 1 || gotArgs[0] != `{"command":"git push origin swe/safe-branch"}` {
		t.Fatalf("expected runner to execute patched arguments, got %+v", gotArgs)
	}
}
