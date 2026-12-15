package transport

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/agent/office"
	"github.com/curu-labs/vbot-controld/control/bot"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/control/policy"
	"github.com/curu-labs/vbot-controld/control/runner"
	"github.com/curu-labs/vbot-controld/control/storage/cluster"
	"github.com/curu-labs/vbot-controld/tenant"
)

func TestParseScheduleCreateArgsModes(t *testing.T) {
	loc := time.FixedZone("CST", 8*3600)
	now := time.Date(2026, 12, 14, 16, 38, 0, 0, loc)

	t.Run("after_minutes one-time", func(t *testing.T) {
		raw := json.RawMessage(`{"name":"打招呼","after_minutes":5,"prompt":"对用户说你好"}`)
		parsed, err := parseScheduleCreateArgs("bot_1", raw, now)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		wantMs := now.Add(5 * time.Minute).UnixMilli()
		if parsed.input.OnceAtMs != wantMs {
			t.Fatalf("OnceAtMs = %d, want %d", parsed.input.OnceAtMs, wantMs)
		}
		if parsed.input.CronExpr != "" || parsed.input.IntervalMinutes != 0 {
			t.Fatalf("unexpected cron/interval fields: %+v", parsed.input)
		}
		if !strings.Contains(parsed.reason, "5 分钟后") {
			t.Fatalf("expected human reason, got %q", parsed.reason)
		}
	})

	t.Run("once_at local datetime", func(t *testing.T) {
		raw := json.RawMessage(`{"name":"会议提醒","once_at":"2026-12-14 17:00","prompt":"提醒开会"}`)
		parsed, err := parseScheduleCreateArgs("bot_1", raw, now)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		wantMs := time.Date(2026, 12, 14, 17, 0, 0, 0, loc).UnixMilli()
		if parsed.input.OnceAtMs != wantMs {
			t.Fatalf("OnceAtMs = %d, want %d", parsed.input.OnceAtMs, wantMs)
		}
	})

	t.Run("interval_minutes", func(t *testing.T) {
		raw := json.RawMessage(`{"name":"巡检","interval_minutes":10,"prompt":"检查服务状态"}`)
		parsed, err := parseScheduleCreateArgs("bot_1", raw, now)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if parsed.input.IntervalMinutes != 10 {
			t.Fatalf("IntervalMinutes = %d, want 10", parsed.input.IntervalMinutes)
		}
	})

	t.Run("cron_expr", func(t *testing.T) {
		raw := json.RawMessage(`{"name":"早报","cron_expr":"0 9 * * 1-5","prompt":"整理早报"}`)
		parsed, err := parseScheduleCreateArgs("bot_1", raw, now)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if parsed.input.CronExpr != "0 9 * * 1-5" {
			t.Fatalf("CronExpr = %q", parsed.input.CronExpr)
		}
	})

	t.Run("validation errors", func(t *testing.T) {
		cases := []string{
			`{"name":"x","prompt":"hi"}`,
			`{"name":"x","interval_minutes":2,"prompt":"hi"}`,
			`{"name":"x","once_at":"2026-12-14 16:30","prompt":"hi"}`,
			`{"name":"x","cron_expr":"0 9 * * *","interval_minutes":10,"prompt":"hi"}`,
			`{"name":"x","after_minutes":0,"prompt":"hi"}`,
		}
		for _, raw := range cases {
			if _, err := parseScheduleCreateArgs("bot_1", json.RawMessage(raw), now); err == nil {
				t.Fatalf("expected error for %s", raw)
			}
		}
	})
}

func TestScheduleCreateOneTimeAndSameMinuteDelivery(t *testing.T) {
	ctx := context.Background()
	gdb, rawDB, _, err := controldb.Open(ctx, controldb.Config{DSN: ":memory:"})
	if err != nil {
		t.Fatal(err)
	}
	defer rawDB.Close()

	store, err := agent.NewStore(gdb, cluster.NewMemoryEventBus(128))
	if err != nil {
		t.Fatal(err)
	}
	hub := runner.NewClusterHub("", runner.HubOptions{})
	rt := agent.New(store, nil, hub, agent.Config{})
	cp := NewAuthenticatedControlPlane(rt, hub, nil, tenant.NewAuthenticator("test-secret-012345678901234567890123"))

	caller := tenant.Principal{OrgID: "local", UserID: "dev@localhost"}
	bots := cp.ensureBotStore()
	sessID := "sess-schedule-test"
	b, err := bots.CreateBot(ctx, caller, sessID, bot.CreateBotInput{
		Name:      "首席助理",
		Role:      "chief",
		RunnerID:  "vm-test",
		IsPrimary: true,
	})
	if err != nil {
		t.Fatalf("CreateBot: %v", err)
	}
	if _, err := store.CreateSession(ctx, agent.Session{
		SessionID: b.SessionID, OrgID: caller.OrgID, UserID: caller.UserID, BotID: b.BotID, RunnerID: b.RunnerID,
	}); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	prof := office.BotRuntimeProfile{BotID: b.BotID, Name: b.Name, Role: b.Role}
	args := json.RawMessage(`{"name":"问候提醒","after_minutes":5,"prompt":"对用户说你好"}`)

	handled, verdict, reason, preview, err := cp.PrepareBotCloudTool(ctx, caller, b.SessionID, b.RunnerID, prof, office.ToolScheduleCreate, args)
	if err != nil || !handled || verdict != policy.VerdictAsk {
		t.Fatalf("PrepareBotCloudTool = (%v, %v, %q, %v, %v)", handled, verdict, reason, preview, err)
	}
	previewMap, ok := preview.(map[string]any)
	if !ok || previewMap["kind"] != "schedule_create" {
		t.Fatalf("expected schedule_create preview, got %+v", preview)
	}

	out, isErr, _, err := cp.ExecuteBotCloudTool(ctx, caller, b.SessionID, "run_1", b.RunnerID, prof, office.ToolScheduleCreate, args)
	if err != nil || isErr {
		t.Fatalf("ExecuteBotCloudTool = (%q, %v, %v)", out, isErr, err)
	}
	if !strings.Contains(out, "例行工作") {
		t.Fatalf("expected output to mention 例行工作, got %q", out)
	}

	// Add a second schedule due at the exact same minute and verify both are delivered into inbox without DedupeKey collision.
	now := time.Now()
	dueAt := now.Add(2 * time.Minute)
	if _, err := bots.SaveSchedule(ctx, caller, bot.SaveScheduleInput{
		BotID: b.BotID, Name: "任务A", OnceAtMs: dueAt.UnixMilli(), Prompt: "执行A",
	}, now); err != nil {
		t.Fatalf("SaveSchedule A: %v", err)
	}
	if _, err := bots.SaveSchedule(ctx, caller, bot.SaveScheduleInput{
		BotID: b.BotID, Name: "任务B", OnceAtMs: dueAt.UnixMilli(), Prompt: "执行B",
	}, now); err != nil {
		t.Fatalf("SaveSchedule B: %v", err)
	}

	fired := cp.TickScheduler(ctx, dueAt.Add(time.Second))
	if fired != 2 {
		t.Fatalf("TickScheduler fired = %d, want 2", fired)
	}
	inbox, err := store.PendingInbox(ctx, b.SessionID)
	if err != nil {
		t.Fatalf("PendingInbox: %v", err)
	}
	var gotA, gotB bool
	for _, it := range inbox {
		if strings.Contains(it.Text, "任务A") {
			gotA = true
		}
		if strings.Contains(it.Text, "任务B") {
			gotB = true
		}
	}
	if !gotA || !gotB {
		t.Fatalf("expected both due routines in inbox (gotA=%v gotB=%v), inbox=%+v", gotA, gotB, inbox)
	}
}

func TestScheduleCRUDAndReminderCancel(t *testing.T) {
	ctx := context.Background()
	gdb, rawDB, _, err := controldb.Open(ctx, controldb.Config{DSN: ":memory:"})
	if err != nil {
		t.Fatal(err)
	}
	defer rawDB.Close()

	store, err := agent.NewStore(gdb, cluster.NewMemoryEventBus(128))
	if err != nil {
		t.Fatal(err)
	}
	hub := runner.NewClusterHub("", runner.HubOptions{})
	rt := agent.New(store, nil, hub, agent.Config{})
	cp := NewAuthenticatedControlPlane(rt, hub, nil, tenant.NewAuthenticator("test-secret-012345678901234567890123"))

	caller := tenant.Principal{OrgID: "local", UserID: "dev@localhost"}
	bots := cp.ensureBotStore()
	b, err := bots.CreateBot(ctx, caller, "sess-schedule-crud", bot.CreateBotInput{
		Name: "首席助理", Role: "chief", RunnerID: "vm-test", IsPrimary: true,
	})
	if err != nil {
		t.Fatalf("CreateBot: %v", err)
	}
	if _, err := store.CreateSession(ctx, agent.Session{
		SessionID: b.SessionID, OrgID: caller.OrgID, UserID: caller.UserID, BotID: b.BotID, RunnerID: b.RunnerID,
	}); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	prof := office.BotRuntimeProfile{BotID: b.BotID, Name: b.Name, Role: b.Role}

	// 1. Create an interval schedule
	createArgs := json.RawMessage(`{"name":"巡检服务","interval_minutes":10,"prompt":"检查健康状态"}`)
	out, isErr, _, err := cp.ExecuteBotCloudTool(ctx, caller, b.SessionID, "run_1", b.RunnerID, prof, office.ToolScheduleCreate, createArgs)
	if err != nil || isErr {
		t.Fatalf("create failed: %q %v", out, err)
	}
	scheds, err := bots.ListSchedules(ctx, caller, b.BotID)
	if err != nil || len(scheds) != 1 {
		t.Fatalf("ListSchedules: %+v %v", scheds, err)
	}
	sid := scheds[0].ScheduleID

	// Also add a future reminder in agent_inbox
	rem, _, err := store.Enqueue(ctx, agent.InboxItem{
		SessionID:   b.SessionID,
		Kind:        agent.KindReminder,
		Sender:      "system",
		Text:        "提醒用户开会",
		DeliverAtMs: time.Now().Add(20 * time.Minute).UnixMilli(),
	})
	if err != nil {
		t.Fatalf("Enqueue reminder: %v", err)
	}

	// 2. schedule_list is read-only (VerdictAllow) and returns both schedule + reminder
	handled, verdict, _, _, err := cp.PrepareBotCloudTool(ctx, caller, b.SessionID, b.RunnerID, prof, office.ToolScheduleList, json.RawMessage(`{}`))
	if err != nil || !handled || verdict != policy.VerdictAllow {
		t.Fatalf("schedule_list prepare = (%v, %v, %v)", handled, verdict, err)
	}
	listOut, isErr, _, err := cp.ExecuteBotCloudTool(ctx, caller, b.SessionID, "run_1", b.RunnerID, prof, office.ToolScheduleList, json.RawMessage(`{}`))
	if err != nil || isErr {
		t.Fatalf("schedule_list execute: %q %v", listOut, err)
	}
	if !strings.Contains(listOut, sid) || !strings.Contains(listOut, "巡检服务") || !strings.Contains(listOut, rem.ID) {
		t.Fatalf("schedule_list output missing items:\n%s", listOut)
	}

	// 3. schedule_update prepares preview and updates interval + enabled
	updArgs, _ := json.Marshal(map[string]any{
		"schedule_id":      sid,
		"interval_minutes": 15,
		"enabled":          false,
	})
	handled, verdict, _, pv, err := cp.PrepareBotCloudTool(ctx, caller, b.SessionID, b.RunnerID, prof, office.ToolScheduleUpdate, updArgs)
	if err != nil || !handled || verdict != policy.VerdictAsk {
		t.Fatalf("schedule_update prepare = (%v, %v, %v)", handled, verdict, err)
	}
	if pm, ok := pv.(map[string]any); !ok || pm["kind"] != "schedule_update" || pm["title"] != "巡检服务" {
		t.Fatalf("unexpected schedule_update preview: %+v", pv)
	}
	updOut, isErr, _, err := cp.ExecuteBotCloudTool(ctx, caller, b.SessionID, "run_2", b.RunnerID, prof, office.ToolScheduleUpdate, updArgs)
	if err != nil || isErr || !strings.Contains(updOut, "已暂停") {
		t.Fatalf("schedule_update execute: %q %v", updOut, err)
	}
	updated, err := bots.GetSchedule(ctx, caller, b.BotID, sid)
	if err != nil || updated.IntervalMinutes != 15 || updated.Enabled {
		t.Fatalf("unexpected updated schedule: %+v %v", updated, err)
	}

	// 4. schedule_delete cancels a reminder when given reminder_id
	delRemArgs, _ := json.Marshal(map[string]any{"reminder_id": rem.ID})
	handled, verdict, _, pv, err = cp.PrepareBotCloudTool(ctx, caller, b.SessionID, b.RunnerID, prof, office.ToolScheduleDelete, delRemArgs)
	if err != nil || !handled || verdict != policy.VerdictAsk {
		t.Fatalf("schedule_delete(reminder) prepare = (%v, %v, %v)", handled, verdict, err)
	}
	if pm, ok := pv.(map[string]any); !ok || pm["kind"] != "schedule_delete" {
		t.Fatalf("unexpected reminder delete preview: %+v", pv)
	}
	if delOut, isErr, _, err := cp.ExecuteBotCloudTool(ctx, caller, b.SessionID, "run_3", b.RunnerID, prof, office.ToolScheduleDelete, delRemArgs); err != nil || isErr {
		t.Fatalf("schedule_delete(reminder) execute: %q %v", delOut, err)
	}
	pendingAfter, _ := store.PendingInbox(ctx, b.SessionID)
	if len(pendingAfter) != 0 {
		t.Fatalf("expected reminder cancelled, got %+v", pendingAfter)
	}

	// 5. schedule_delete deletes the schedule
	delSchedArgs, _ := json.Marshal(map[string]any{"schedule_id": sid})
	handled, verdict, _, pv, err = cp.PrepareBotCloudTool(ctx, caller, b.SessionID, b.RunnerID, prof, office.ToolScheduleDelete, delSchedArgs)
	if err != nil || !handled || verdict != policy.VerdictAsk {
		t.Fatalf("schedule_delete(schedule) prepare = (%v, %v, %v)", handled, verdict, err)
	}
	if pm, ok := pv.(map[string]any); !ok || pm["kind"] != "schedule_delete" || pm["title"] != "巡检服务" {
		t.Fatalf("unexpected schedule delete preview: %+v", pv)
	}
	if delOut, isErr, _, err := cp.ExecuteBotCloudTool(ctx, caller, b.SessionID, "run_4", b.RunnerID, prof, office.ToolScheduleDelete, delSchedArgs); err != nil || isErr {
		t.Fatalf("schedule_delete(schedule) execute: %q %v", delOut, err)
	}
	schedsAfter, _ := bots.ListSchedules(ctx, caller, b.BotID)
	if len(schedsAfter) != 0 {
		t.Fatalf("expected 0 schedules after delete, got %+v", schedsAfter)
	}
}
