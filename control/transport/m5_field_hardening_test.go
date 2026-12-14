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
	"time"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/runner"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/control/vault"
	"github.com/curu-labs/vbot-controld/tenant"
)

// m5Inbox returns the newest user-role entry of a model call and whether it is
// a tool result.
func m5Inbox(req llm.StreamRequest) (string, bool) {
	for i := len(req.Messages) - 1; i >= 0; i-- {
		m := req.Messages[i]
		if m.Role != llm.RoleUser {
			continue
		}
		var b strings.Builder
		toolResult := false
		for _, blk := range m.Blocks {
			if blk.Type == "tool_result" {
				toolResult = true
			}
			b.WriteString(blk.Text)
			b.WriteString(blk.Content)
		}
		return b.String(), toolResult
	}
	return "", false
}

func m5Send(to, text string) llm.ToolCall {
	args, _ := json.Marshal(map[string]string{"to": to, "text": text})
	return llm.ToolCall{ID: fmt.Sprintf("c_send_%s_%d", to, len(text)), Name: agent.ToolSend, Arguments: args}
}

func TestM5_ColleagueDeliverables_UsageAccounting_BotSpec_AndActionExpiry(t *testing.T) {
	// Mock GitHub API for `repo_list` & `pr_list`
	ghAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/user":
			_ = json.NewEncoder(w).Encode(map[string]any{"login": "alice", "id": 1})
		case strings.HasPrefix(r.URL.Path, "/user/repos"):
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"full_name": "acme/vbot", "html_url": "https://github.example/acme/vbot", "default_branch": "main", "private": true},
			})
		case strings.HasPrefix(r.URL.Path, "/repos/acme/vbot/pulls"):
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"number": 18, "title": "feat: colleague messaging", "state": "open", "html_url": "https://github.example/acme/vbot/pull/18", "user": map[string]any{"login": "octocat"}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ghAPI.Close()

	var chiefFinished atomic.Bool
	var chiefName, revName string // set before any message is delivered
	usage := llm.Usage{InputTokens: 100, OutputTokens: 40}

	prov := scriptedBotProvider{fn: func(req llm.StreamRequest) llm.StreamResult {
		inbox, isToolResult := m5Inbox(req)
		sleep := llm.StreamResult{Text: "(done)", Usage: usage}
		if strings.Contains(req.SystemPrompt, "岗位：pr_review") {
			switch {
			case isToolResult && strings.Contains(inbox, "feat: colleague messaging"):
				return llm.StreamResult{ToolCalls: []llm.ToolCall{m5Send(chiefName, "已查明 acme/vbot 当前有待审 PR #18（feat: colleague messaging）。")}, Usage: usage}
			case !isToolResult && strings.Contains(inbox, "开放 PR"):
				return llm.StreamResult{ToolCalls: []llm.ToolCall{
					{ID: "c_rl", Name: "repo_list", Arguments: json.RawMessage(`{}`)},
					{ID: "c_pl", Name: "pr_list", Arguments: json.RawMessage(`{"repo":"acme/vbot"}`)},
				}, Usage: usage}
			}
			return sleep
		}

		// Chief Assistant: `send` to the reviewer -> reply arrives in its inbox -> `deliver_file` -> report.
		switch {
		case isToolResult && strings.Contains(inbox, "已登记交付物"):
			chiefFinished.Store(true)
			return llm.StreamResult{ToolCalls: []llm.ToolCall{m5Send("user", "已汇总 PR #18 结论并沉淀交付报告。")}, Usage: usage}
		case !isToolResult && strings.Contains(inbox, "PR #18"):
			return llm.StreamResult{ToolCalls: []llm.ToolCall{{
				ID:        "c_deliv",
				Name:      "deliver_file",
				Arguments: json.RawMessage(`{"path":"reports/pr-18-audit.md","note":"PR #18 审查汇总报告"}`),
			}}, Usage: usage}
		case !isToolResult && strings.Contains(inbox, "交付物报告"):
			return llm.StreamResult{ToolCalls: []llm.ToolCall{
				m5Send("user", "收到，我先请代码评审员查一下。"),
				m5Send(revName, "请列出已授权仓库和开放 PR"),
			}, Usage: usage}
		}
		return sleep
	}}

	authn := tenant.NewAuthenticator("")
	hub := runner.NewClusterHub("", runner.HubOptions{Authenticator: authn})
	cp := newTestCP(t, prov, hub, nil, authn)
	cp.SetVault(vault.New("m5-test-vault-key"))
	cp.AllowPrivateEndpoints = true
	cp.HubDir = resolveTestHubDir(t)

	srv := httptest.NewServer(cp.Handler())
	defer srv.Close()

	rpcCall := func(method string, params any) (json.RawMessage, *protocol.RpcError) {
		body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": "1", "method": method, "params": params})
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/rpc", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer acme:m5-user")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("rpc %s http err: %v", method, err)
		}
		defer resp.Body.Close()
		var env struct {
			Result json.RawMessage    `json:"result"`
			Error  *protocol.RpcError `json:"error"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&env)
		return env.Result, env.Error
	}
	mustRPC := func(method string, params any) json.RawMessage {
		t.Helper()
		res, rerr := rpcCall(method, params)
		if rerr != nil {
			t.Fatalf("rpc %s failed: [%d] %s", method, rerr.Code, rerr.Message)
		}
		return res
	}

	// 1. Seed Chief & PR Reviewer + grant GitHub connection to PR Reviewer
	rawBots := mustRPC("bot.list", map[string]any{"auto_bootstrap": true})
	var listWrap struct {
		Bots []bot.Bot `json:"bots"`
	}
	_ = json.Unmarshal(rawBots, &listWrap)
	var chief bot.Bot
	for _, b := range listWrap.Bots {
		if b.IsPrimary {
			chief = b
		}
	}

	rawRev := mustRPC("bot.create", map[string]any{"template_id": "pr-reviewer"})
	var revBot bot.Bot
	_ = json.Unmarshal(rawRev, &revBot)

	pat := "ghp_m5_token"
	rawConn := mustRPC("ecosystem.connections.save", map[string]any{
		"kind":         "github",
		"name":         "GitHub Enterprise",
		"endpoint_url": ghAPI.URL,
		"secret":       pat,
	})
	var savedConn struct {
		ConnectionID string `json:"connection_id"`
	}
	_ = json.Unmarshal(rawConn, &savedConn)
	mustRPC("bot.grants.save", map[string]any{
		"bot_id":        revBot.BotID,
		"connection_id": savedConn.ConnectionID,
		"enabled":       true,
	})

	chiefName, revName = chief.Name, revBot.Name

	// 2. Chief `send`s to the PR Reviewer -> Reviewer runs `repo_list` + `pr_list` and `send`s back
	// -> the reply lands in the Chief's inbox -> Chief calls `deliver_file` and reports.
	mustRPC("turn.submit", map[string]any{
		"session_id": chief.SessionID,
		"prompt":     "请找代码评审员查一下仓库和开放 PR，并生成交付物报告",
	})
	waitFor(t, "chief to finish after colleague reply + deliver_file", chiefFinished.Load)
	waitFor(t, "chief final report", func() bool { return len(sentToUser(t, cp, chief.SessionID)) == 2 })
	waitSessionIdle(t, cp, chief.SessionID)
	waitSessionIdle(t, cp, revBot.SessionID)

	// 3. Verify Deliverable (`G1`) & Per-Bot Token Accounting (`G3`)
	rawDeliv := mustRPC("bot.deliverables.list", map[string]any{"bot_id": chief.BotID})
	if !strings.Contains(string(rawDeliv), "/workspace/reports/pr-18-audit.md") {
		t.Fatalf("expected normalized deliverable path in bot.deliverables.list, got %s", string(rawDeliv))
	}

	rawUsage := mustRPC("bot.usage.get", map[string]any{"bot_id": chief.BotID})
	var usageOut bot.BotUsageSummary
	_ = json.Unmarshal(rawUsage, &usageOut)
	if usageOut.TodayTotalTokens <= 0 || usageOut.TodayTurns < 1 {
		t.Fatalf("expected positive token accounting on Chief Bot, got %+v", usageOut)
	}

	// 4. Verify `vcoderbot.grok/1` `BotSpec` Export & Import (`G4`) + imported routines start disabled (`G2`)
	mustRPC("bot.schedules.save", map[string]any{
		"bot_id":    revBot.BotID,
		"name":      "每日早间 PR 巡检",
		"cron_expr": "0 9 * * 1-5",
		"prompt":    "检查 acme/vbot 开放 PR",
	})
	rawExport := mustRPC("bot.spec.export", map[string]any{"bot_id": revBot.BotID, "include_memories": true})
	var expOut struct {
		RawJSON string `json:"raw_json"`
	}
	_ = json.Unmarshal(rawExport, &expOut)
	if !strings.Contains(expOut.RawJSON, `"format": "vcoderbot.grok/1"`) {
		t.Fatalf("expected vcoderbot.grok/1 format in exported BotSpec, got %s", expOut.RawJSON)
	}

	importedSpec := strings.Replace(expOut.RawJSON, `"代码评审员"`, `"导入评审专家"`, 1)
	rawImported := mustRPC("bot.spec.import", map[string]any{"raw_json": importedSpec})
	var impBot bot.Bot
	_ = json.Unmarshal(rawImported, &impBot)
	rawImpScheds := mustRPC("bot.schedules.list", map[string]any{"bot_id": impBot.BotID})
	var schedWrap struct {
		Schedules []bot.Schedule      `json:"schedules"`
		Reminders *[]api.ReminderView `json:"reminders"`
	}
	_ = json.Unmarshal(rawImpScheds, &schedWrap)
	if len(schedWrap.Schedules) != 1 || schedWrap.Schedules[0].Enabled {
		t.Fatalf("expected imported routine to start disabled until Dry Run, got %+v", schedWrap.Schedules)
	}
	if schedWrap.Reminders == nil || len(*schedWrap.Reminders) != 0 || strings.Contains(string(rawImpScheds), `"wakeups"`) {
		t.Fatalf("expected bot.schedules.list to carry an empty reminders list (no wakeups), got %s", rawImpScheds)
	}

	// 5. Unanswered pending actions expire on the scheduler tick and the employee is told (`G7`).
	ctx := context.Background()
	stale, err := cp.Agent.Store().CreateAction(ctx, agent.Action{
		SessionID: revBot.SessionID,
		Kind:      agent.ActionApproval,
		ToolName:  "pr_comment",
		Arguments: json.RawMessage(`{"repo":"acme/vbot","pr_number":18,"body":"LGTM"}`),
		Reason:    "comment on PR",
	})
	if err != nil {
		t.Fatal(err)
	}
	cp.TickScheduler(ctx, time.Now().Add(8*24*time.Hour))
	if acts, _ := cp.Agent.Store().PendingActions(ctx, revBot.SessionID); len(acts) != 0 {
		t.Fatalf("expected stale action to be expired by TickScheduler, got %+v", acts)
	}
	if a, _ := cp.Agent.Store().GetAction(ctx, stale.ActionID); a.Status == "pending" {
		t.Fatalf("expected stale action to leave pending, got %+v", a)
	}
	waitSessionIdle(t, cp, revBot.SessionID)
	evs, _ := cp.Agent.Store().ListEventsSince(ctx, revBot.SessionID, 0)
	expiredEvent := false
	for _, e := range evs {
		var p api.ApprovalResolved
		if e.Kind == api.EventApprovalResolved && json.Unmarshal(e.Payload, &p) == nil &&
			p.ActionID == stale.ActionID && p.Decision == "expired" && p.Via == api.ViaSystem {
			expiredEvent = true
		}
	}
	if !expiredEvent {
		t.Fatalf("expected approval_resolved{decision: expired, via: system} for %s", stale.ActionID)
	}
	if _, rerr := rpcCall("approval.respond", map[string]any{"action_id": stale.ActionID, "decision": "allow_once"}); rerr == nil || rerr.Code != api.CodeConflict {
		t.Fatalf("expected approving an expired action to be a conflict (-32009), got %+v", rerr)
	}
	if _, rerr := rpcCall("approval.respond", map[string]any{"action_id": "act_missing", "decision": "allow_once"}); rerr == nil || rerr.Code != api.CodeNotFound {
		t.Fatalf("expected an unknown action to be -32004, got %+v", rerr)
	}
}

// The per-bot daily token budget (`G3`) stops the employee before its next model call.
func TestM5_DailyBudgetBreakerStopsEmployee(t *testing.T) {
	var calls atomic.Int32
	prov := scriptedBotProvider{fn: func(req llm.StreamRequest) llm.StreamResult {
		calls.Add(1)
		if inbox, isToolResult := m5Inbox(req); !isToolResult && strings.Contains(inbox, "用户发来消息") {
			return llm.StreamResult{ToolCalls: []llm.ToolCall{m5Send("user", "好的。")}, Usage: llm.Usage{InputTokens: 300, OutputTokens: 100}}
		}
		return llm.StreamResult{Text: "(done)"}
	}}
	authn := tenant.NewAuthenticator("")
	cp := newTestCP(t, prov, runner.NewClusterHub("", runner.HubOptions{Authenticator: authn}), nil, authn)
	cp.HubDir = resolveTestHubDir(t)
	h := cp.Handler()
	mustRPC := func(method string, params any) json.RawMessage {
		t.Helper()
		f := callRPC(t, h, "acme:m5-budget", method, params)
		if f.Error != nil {
			t.Fatalf("rpc %s failed: [%d] %s", method, f.Error.Code, f.Error.Message)
		}
		return f.Result
	}

	var created bot.Bot
	_ = json.Unmarshal(mustRPC("bot.create", map[string]any{"template_id": "pr-reviewer"}), &created)
	mustRPC("turn.submit", map[string]any{"session_id": created.SessionID, "prompt": "第一件事"})
	waitFor(t, "first reply", func() bool { return len(sentToUser(t, cp, created.SessionID)) == 1 })
	waitSessionIdle(t, cp, created.SessionID)

	// Trip the breaker (`limit = 10` < today's tokens).
	mustRPC("bot.usage.set_limit", map[string]any{"bot_id": created.BotID, "daily_token_limit": 10})
	before := calls.Load()
	ctx := context.Background()
	seq, _ := cp.Agent.Store().LatestEventSeq(ctx, created.SessionID)
	mustRPC("turn.submit", map[string]any{"session_id": created.SessionID, "prompt": "测试超预算熔断"})
	waitFor(t, "budget breaker turn_failed", func() bool {
		evs, _ := cp.Agent.Store().ListEventsSince(ctx, created.SessionID, seq)
		for _, e := range evs {
			var p api.TurnFailed
			if e.Kind == api.EventTurnFailed && json.Unmarshal(e.Payload, &p) == nil && strings.Contains(p.Error, "预算") {
				if p.TurnID == "" || p.TurnID != e.TurnID || p.RetryAfterMs <= 0 {
					t.Fatalf("unexpected turn_failed payload: %s", e.Payload)
				}
				return true
			}
		}
		return false
	})
	if calls.Load() != before {
		t.Fatalf("expected no model call over budget")
	}
	// The refused run must not spin: the loop settles.
	waitFor(t, "loop to stop after the breaker", func() bool { return !cp.Agent.Running(created.SessionID) })
	time.Sleep(50 * time.Millisecond)
	evs, _ := cp.Agent.Store().ListEventsSince(ctx, created.SessionID, seq)
	failed := 0
	for _, e := range evs {
		if e.Kind == api.EventTurnFailed {
			failed++
		}
	}
	if failed != 1 {
		t.Fatalf("expected exactly one turn_failed for the over-budget message, got %d", failed)
	}
}
