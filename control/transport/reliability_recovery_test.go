package transport

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/runner"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	providersvc "github.com/curu-labs/vbot-controld/sandbox-provider/service"
	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/gorilla/websocket"
)

func TestRestartRecoveryReclaimsDeadLoopAndLostBackgroundTask(t *testing.T) {
	send := func(text string) llm.ToolCall {
		args, _ := json.Marshal(map[string]string{"to": "user", "text": text})
		return llm.ToolCall{ID: "c_send_" + fmt.Sprint(len(text)), Name: agent.ToolSend, Arguments: args}
	}
	prov := scriptedBotProvider{fn: func(req llm.StreamRequest) llm.StreamResult {
		// React to the newest inbox entry; a tool result ends the run.
		last := req.Messages[len(req.Messages)-1]
		if len(last.Blocks) == 0 || last.Blocks[0].Type != "text" {
			return llm.StreamResult{Text: "(done)"}
		}
		inbox := last.Blocks[0].Text
		var calls []llm.ToolCall
		if strings.Contains(inbox, "重启后继续汇报") {
			calls = append(calls, send("已恢复，继续汇报。"))
		}
		if strings.Contains(inbox, "执行进程已丢失") {
			calls = append(calls, send("后台任务结果未知，我检查后重试。"))
		}
		if len(calls) == 0 {
			return llm.StreamResult{Text: "(done)"}
		}
		return llm.StreamResult{ToolCalls: calls}
	}}
	authn := tenant.NewAuthenticator("")
	cp := newTestCP(t, prov, runner.NewClusterHub("", runner.HubOptions{Authenticator: authn}), nil, authn)
	cp.HubDir = resolveTestHubDir(t)
	tok := "org_acme:user_alice"
	bResp := callRPC(t, cp.Handler(), tok, "bot.create", map[string]any{"name": "Crash Recovery Bot"})
	if bResp.Error != nil {
		t.Fatalf("bot.create: %+v", bResp.Error)
	}
	var crashBot bot.Bot
	_ = json.Unmarshal(bResp.Result, &crashBot)
	sid := crashBot.SessionID

	// Simulate a process that died mid-run: its loop lease expired while the
	// session still reads running, a long tool call was in the background, and a
	// user message arrived that nobody picked up.
	ctx := context.Background()
	st := cp.Agent.Store()
	if ok, err := st.TryAcquire(ctx, sid, "dead-pod", -1000); err != nil || !ok {
		t.Fatalf("acquire as dead pod: ok=%v err=%v", ok, err)
	}
	if err := st.SetStatus(ctx, sid, agent.SessionRunning, "run_crashed_1"); err != nil {
		t.Fatal(err)
	}
	lost, err := st.CreateTask(ctx, agent.Task{SessionID: sid, Kind: api.TaskRunnerTool, Title: "sleep 30", TimeoutMs: 60_000})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.Enqueue(ctx, agent.InboxItem{SessionID: sid, Kind: agent.KindMessage, Sender: agent.SenderUser, Text: "重启后继续汇报"}); err != nil {
		t.Fatal(err)
	}

	// The next scheduler tick on a live process takes over the dead loop and
	// reaps the background call whose process is gone.
	cp.TickScheduler(ctx, time.Now().Add(time.Hour))
	waitFor(t, "recovered replies", func() bool { return len(sentToUser(t, cp, sid)) == 2 })
	waitSessionIdle(t, cp, sid)

	tasks, _ := st.ListTasks(ctx, sid, 10)
	if len(tasks) != 1 || tasks[0].Handle != lost.Handle || tasks[0].Status != "unknown" || tasks[0].Kind != api.TaskRunnerTool {
		t.Fatalf("expected the lost background task to be marked unknown, got %+v", tasks)
	}
	evs, _ := st.ListEventsSince(ctx, sid, 0)
	finished := false
	for _, e := range evs {
		var p api.TaskFinished
		if e.Kind == api.EventTaskFinished && json.Unmarshal(e.Payload, &p) == nil &&
			p.Handle == lost.Handle && p.Kind == api.TaskRunnerTool && p.Status == "unknown" && p.Title == "sleep 30" {
			finished = true
		}
	}
	if !finished {
		t.Fatalf("expected task_finished{kind: runner_tool, status: unknown} for %s, got %+v", lost.Handle, evs)
	}
	sess, _ := st.GetSession(ctx, sid)
	if sess.Status != agent.SessionIdle {
		t.Fatalf("expected the session to settle idle after recovery, got %q", sess.Status)
	}
}

func TestLegacyDesktopEmployeeRestoresCloudWithoutReplayingApproval(t *testing.T) {
	h := newM6Harness(t)
	ctx := context.Background()
	caller := tenant.Principal{OrgID: "org_acme", UserID: "user_alice"}
	store := h.cp.Agent.Store()
	old, err := store.CreateSession(ctx, agent.Session{OrgID: caller.OrgID, UserID: caller.UserID, RunnerID: "desktop-legacy"})
	if err != nil {
		t.Fatal(err)
	}
	b, err := h.cp.Bots.CreateBot(ctx, caller, old.SessionID, bot.CreateBotInput{Name: "旧员工", RunnerID: old.RunnerID})
	if err != nil {
		t.Fatal(err)
	}
	if err = store.SetBot(ctx, old.SessionID, b.BotID); err != nil {
		t.Fatal(err)
	}
	a, err := store.CreateAction(ctx, agent.Action{SessionID: old.SessionID, ToolName: "Write", Kind: agent.ActionApproval})
	if err != nil {
		t.Fatal(err)
	}
	if err = h.cp.BeforeRun(ctx, old, "recover"); err != nil {
		t.Fatal(err)
	}
	id := providersvc.UserMachineID(caller)
	sess, err := store.GetSession(ctx, old.SessionID)
	if err != nil || sess.RunnerID != id {
		t.Fatalf("session: %+v, %v", sess, err)
	}
	saved, err := h.cp.Bots.GetBot(ctx, caller, b.BotID)
	if err != nil || saved.RunnerID != id {
		t.Fatalf("employee: %+v, %v", saved, err)
	}
	action, err := store.GetAction(ctx, a.ActionID)
	if err != nil || action.Status != "expired" {
		t.Fatalf("old approval: %+v, %v", action, err)
	}
}

func TestEmployeeRejectsDesktopPrimaryRunnerAndForgedCards(t *testing.T) {
	h := newM6Harness(t)
	h.cp.Sandboxes = nil // externally provisioned cloud runner

	// Connect two real WebSocket mock runners (`runner-cloud` and `runner-desktop`)
	dialRunner := func(runnerID string, mode protocol.RunnerMode) func() {
		devTok, _ := h.authn.SignToken(tenant.Principal{
			OrgID:    "org_acme",
			UserID:   "user_alice",
			RunnerID: runnerID,
			ExpUnix:  time.Now().Add(time.Hour).Unix(),
		})
		wsURL := "ws" + strings.TrimPrefix(h.server.URL, "http") + "/ws/runner"
		c, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
		if err != nil {
			t.Fatalf("dial runner %s: %v", runnerID, err)
		}
		peer := protocol.NewPeer(c, func(_ context.Context, _ string, _ json.RawMessage) (any, *protocol.RpcError) {
			return protocol.ToolExecuteResult{Status: protocol.ToolStatusOk, Output: "ran-on-" + runnerID}, nil
		}, nil)
		go func() { _ = peer.Serve(context.Background()) }()
		var regOut protocol.RunnerRegisterResult
		if err := peer.Call(context.Background(), "runner.register", protocol.RunnerRegisterParams{
			RunnerID:      runnerID,
			Mode:          mode,
			Hostname:      runnerID,
			WorkspaceRoot: "/workspace/" + runnerID,
			AuthToken:     devTok,
		}, &regOut); err != nil {
			t.Fatalf("register %s: %v", runnerID, err)
		}
		waitRunnerPublished(t, h.cp.Runners, runnerID)
		return func() { _ = c.Close() }
	}
	stopCloud := dialRunner("runner-cloud", protocol.RunnerModeCloudVM)
	defer stopCloud()
	stopDesktop := dialRunner("runner-desktop", protocol.RunnerModeDesktopLocal)
	defer stopDesktop()

	bResp := callRPC(t, h.handler, h.aliceTok, "bot.create", map[string]any{
		"name":      "Switchable Bot",
		"runner_id": "runner-cloud",
	})
	var swBot bot.Bot
	_ = json.Unmarshal(bResp.Result, &swBot)

	if bResp.Error != nil {
		t.Fatal(bResp.Error)
	}
	// A desktop may only be used as an explicitly authorized connector.
	updResp := callRPC(t, h.handler, h.aliceTok, "bot.update", map[string]any{
		"bot_id":    swBot.BotID,
		"runner_id": "runner-desktop",
	})
	if updResp.Error == nil || updResp.Error.Code != CodeForbidden {
		t.Fatalf("desktop switch should fail: %+v", updResp)
	}
	meta, err := h.cp.Agent.Store().GetSession(context.Background(), swBot.SessionID)
	if err != nil || meta.RunnerID != "runner-cloud" {
		t.Fatalf("expected sessions.runner_id to remain on runner-cloud, got %q (err=%v)", meta.RunnerID, err)
	}

	// Verify forged Feishu card callback without a `feishu_approval_cards` row is rejected with 403!
	forgedBody, _ := json.Marshal(map[string]any{
		"action": map[string]any{
			"value": map[string]any{
				"approval_id": "appr_forged",
				"session_id":  swBot.SessionID,
				"decision":    "allow_once",
			},
		},
	})
	forgedReq := httptest.NewRequest(http.MethodPost, "/webhooks/feishu/card", bytes.NewReader(forgedBody))
	forgedRec := httptest.NewRecorder()
	h.handler.ServeHTTP(forgedRec, forgedReq)
	if forgedRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden on forged Feishu card callback, got %d", forgedRec.Code)
	}

	// Verify `admin_intern` or `admin@customer.com` does NOT gain platform super-admin!
	internTok, _ := h.authn.SignToken(tenant.Principal{
		OrgID:   "org_customer",
		UserID:  "admin_intern",
		Email:   "admin@customer.com",
		ExpUnix: time.Now().Add(time.Hour).Unix(),
	})
	internAdmin := callRPC(t, h.handler, internTok, "admin.overview", map[string]any{})
	if internAdmin.Error == nil || internAdmin.Error.Code != CodeForbidden {
		t.Fatalf("expected admin_intern / admin@customer.com to be forbidden from admin.overview, got %+v", internAdmin.Error)
	}
}
