package transport

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/agent/office"
	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/runner"
	sandboxprovider "github.com/curu-labs/vbot-controld/sandbox-provider"
)

func TestOfficeComputerSleepsThroughChatAndServiceUntilFileRead(t *testing.T) {
	ctx := t.Context()
	provider := llm.NewScriptedProvider(
		toolCallStep(m6ToolCall("schedule", office.ToolScheduleList, "{}")),
		sendStep("纪要提到周五交付。"), sleepStep(),
		toolCallStep(m6ToolCall("read", "Read", `{"file_path":"plan.md"}`)),
		sendStep("已取到计划。"), sleepStep(),
	)
	exec := &fakeRunnerForPatch{}
	cp := newTestCP(t, provider, runner.NewHub(""), exec, nil)
	b, err := cp.createBotWithPrimarySession(ctx, testPrincipal, bot.CreateBotInput{Name: "助理"})
	if err != nil {
		t.Fatal(err)
	}
	if err := cp.Sandboxes.Hibernate(ctx, b.RunnerID); err != nil {
		t.Fatal(err)
	}
	send := func(prompt string) {
		t.Helper()
		if _, err := cp.Agent.Deliver(ctx, agent.InboxItem{SessionID: b.SessionID, Sender: agent.SenderUser, Text: prompt}); err != nil {
			t.Fatal(err)
		}
		waitSessionIdle(t, cp, b.SessionID)
	}
	send("整理纪要（周五交付）并核对例行任务。")
	machines := cp.Sandboxes.ListForUser(testPrincipal)
	if len(machines) != 1 || machines[0].Status != sandboxprovider.StatusStopped || len(exec.snapshot()) != 0 {
		t.Fatalf("chat woke the computer: %+v", machines)
	}
	send("再看工作区 plan.md。")
	events, err := cp.Agent.Store().ListEventsSince(ctx, b.SessionID, 0)
	if err != nil {
		t.Fatal(err)
	}
	var wakes int
	var scheduleOK bool
	for _, event := range events {
		switch event.Kind {
		case api.EventMachineWoken:
			wakes++
		case api.EventToolFinished:
			var got api.ToolFinished
			if json.Unmarshal(event.Payload, &got) == nil && got.ToolName == office.ToolScheduleList && got.Status == "ok" {
				scheduleOK = true
			}
		}
	}
	if !scheduleOK || wakes != 1 || len(exec.snapshot()) != 1 || len(sentToUser(t, cp, b.SessionID)) != 2 {
		t.Fatalf("schedule=%t wakes=%d executed=%v events=%+v", scheduleOK, wakes, exec.snapshot(), events)
	}
}

func TestOfflineCloudComputerRetainsPartialAnswerAndBudget(t *testing.T) {
	ctx := t.Context()
	const summary = "纪要明确了周五交付。云文件暂未核对。"
	provider := llm.NewScriptedProvider(
		toolCallStep(m6ToolCall("read", "Read", `{"file_path":"plan.md"}`)),
		sendStep(summary), sleepStep(),
	)
	exec := &fakeRunnerForPatch{}
	cp := newTestCP(t, provider, runner.NewHub(""), exec, nil)
	cp.Sandboxes = nil // Externally managed VM has not connected.
	b, err := cp.createBotWithPrimarySession(ctx, testPrincipal, bot.CreateBotInput{Name: "助理"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cp.Agent.Deliver(ctx, agent.InboxItem{SessionID: b.SessionID, Sender: agent.SenderUser, Text: "整理周五交付的会议纪要，再看工作区计划。"}); err != nil {
		t.Fatal(err)
	}
	waitSessionIdle(t, cp, b.SessionID)
	if got := sentToUser(t, cp, b.SessionID); len(got) != 1 || got[0] != summary || len(exec.snapshot()) > 0 {
		t.Fatalf("reply=%q runner=%v", got, exec.snapshot())
	}
	if len(provider.Reqs) != 3 || !strings.Contains(provider.Reqs[1].SystemPrompt, "独立步骤") {
		t.Fatalf("missing unavailable hint, requests=%d", len(provider.Reqs))
	}
	s, err := cp.Agent.Store().GetSession(ctx, b.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	cp.BrowserExecutor = func(context.Context, string, string, json.RawMessage) (string, error) {
		t.Fatal("browser executed offline")
		return "", nil
	}
	for _, name := range []string{office.ToolBrowserSnapshot, office.ToolDeliverFile} {
		tool := cp.cloudTool(llm.ToolSpec{Name: name}, office.BotRuntimeProfile{BotID: b.BotID})
		result, err := tool.Run(ctx, agent.Call{Session: s, Name: name, Args: json.RawMessage(`{"path":"plan.md"}`)})
		if err == nil || result.Failure != agent.FailureUnavailable {
			t.Fatalf("%s while offline: %+v %v", name, result, err)
		}
	}
	if err := cp.Bots.SetDailyTokenLimit(ctx, testPrincipal, b.BotID, 1); err != nil {
		t.Fatal(err)
	}
	cp.Bots.RecordSessionTurnUsage(ctx, b.SessionID, 1, 1, time.Now())
	if err := cp.BeforeRun(ctx, s, "over-budget"); !errors.Is(err, bot.ErrBotDailyBudgetExceeded) {
		t.Fatalf("daily budget skipped: %v", err)
	}
}

func TestRepairedBindingProvisionsOnlyForItsOwnerOnDemand(t *testing.T) {
	ctx := t.Context()
	cp := newTestCP(t, noopProvider{}, runner.NewHub(""), nil, nil)
	store := cp.Agent.Store()
	s, err := store.CreateSession(ctx, agent.Session{OrgID: testPrincipal.OrgID, UserID: testPrincipal.UserID, RunnerID: "desktop-legacy"})
	if err != nil {
		t.Fatal(err)
	}
	b, err := cp.Bots.CreateBot(ctx, testPrincipal, s.SessionID, bot.CreateBotInput{Name: "旧员工", RunnerID: s.RunnerID})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetBot(ctx, s.SessionID, b.BotID); err != nil {
		t.Fatal(err)
	}
	if err := cp.BeforeRun(ctx, s, "repair"); err != nil {
		t.Fatal(err)
	}
	s, err = store.GetSession(ctx, s.SessionID)
	if err != nil || s.RunnerID != sandboxprovider.UserMachineID(testPrincipal) {
		t.Fatalf("legacy binding: %+v %v", s, err)
	}
	if err := cp.PrepareComputer(ctx, s, "optional-spill", false); err == nil {
		t.Fatal("offline VM accepted for optional output storage")
	}
	if machines := cp.Sandboxes.ListForUser(testPrincipal); len(machines) != 0 {
		t.Fatalf("binding repair unexpectedly provisioned a machine: %+v", machines)
	}
	if err := cp.PrepareComputer(ctx, s, "read-file", true); err != nil {
		t.Fatal(err)
	}
	if err := cp.Sandboxes.Hibernate(ctx, s.RunnerID); err != nil {
		t.Fatal(err)
	}
	foreign := s
	foreign.UserID = "other"
	if err := cp.PrepareComputer(ctx, foreign, "wrong-owner", true); err == nil {
		t.Fatal("another employee's VM was authorized")
	}
	if machines := cp.Sandboxes.ListForUser(testPrincipal); len(machines) != 1 || machines[0].Status != sandboxprovider.StatusStopped {
		t.Fatalf("wrong owner woke machine: %+v", machines)
	}
}
