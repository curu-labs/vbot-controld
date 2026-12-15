package bot

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/tenant"
)

func seedTestBotsFromHub(t *testing.T, st *SQLStore) {
	t.Helper()
	hubBots := filepath.Join("..", "..", "..", "vbot-hub", "bots")
	if info, err := os.Stat(hubBots); err == nil && info.IsDir() {
		if _, serr := st.SyncTemplatesFromDir(context.Background(), hubBots); serr != nil {
			t.Fatalf("SyncTemplatesFromDir(%s): %v", hubBots, serr)
		}
		return
	}
	tmp := t.TempDir()
	fixtures := map[string]string{
		"chief-assistant.json": `{"format":"vcoderbot.grok/1","name":"首席助理","avatar":"👑","role":"chief","default_primary":true,"description":"默认主助理","instructions":"你是首席助理。","skills":[],"routines":[],"plugins":[],"memories":[]}`,
		"swe-engineer.json":    `{"format":"vcoderbot.grok/1","name":"SWE 工程师","avatar":"🛠️","role":"swe","description":"研发工程师","instructions":"你是 SWE 工程师。","skills":[],"routines":[],"plugins":[],"memories":[]}`,
		"oncall-sentinel.json": `{"format":"vcoderbot.grok/1","name":"巡检值班员","avatar":"📡","role":"oncall","description":"巡检值班","instructions":"你是巡检值班员。","skills":[],"routines":[{"name":"巡检","cron_expr":"0 9 * * 1-5","prompt":"检查健康度"}],"plugins":[],"memories":[]}`,
	}
	for name, body := range fixtures {
		if err := os.WriteFile(filepath.Join(tmp, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.SyncTemplatesFromDir(context.Background(), tmp); err != nil {
		t.Fatalf("SyncTemplatesFromDir(tmp): %v", err)
	}
}

func TestBotLifecycleMemoriesAndSchedules(t *testing.T) {
	gdb, rawDB, _, err := controldb.Open(context.Background(), controldb.Config{DSN: ":memory:"})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer rawDB.Close()

	st, err := NewSQLStore(gdb)
	if err != nil {
		t.Fatalf("NewSQLStore: %v", err)
	}
	seedTestBotsFromHub(t, st)

	alice := tenant.Principal{OrgID: "org_acme", UserID: "alice"}

	// 1. Create Chief Bot & SWE Bot; verify single-primary invariant
	chief, err := st.CreateBot(context.Background(), alice, "sess_chief", CreateBotInput{
		TemplateID: "chief-assistant",
		RunnerID:   "vm-user-alice",
	})
	if err != nil || !chief.IsPrimary || chief.Avatar != "👑" {
		t.Fatalf("unexpected chief bot: %+v (err=%v)", chief, err)
	}

	swe, err := st.CreateBot(context.Background(), alice, "sess_swe", CreateBotInput{
		TemplateID: "swe-engineer",
		RunnerID:   "vm-user-alice",
		IsPrimary:  true, // promoting SWE demotes previous chief
	})
	if err != nil || !swe.IsPrimary {
		t.Fatalf("create swe: %+v (err=%v)", swe, err)
	}
	reloadedChief, _ := st.GetBot(context.Background(), alice, chief.BotID)
	if reloadedChief.IsPrimary {
		t.Fatalf("expected previous primary bot to be demoted atomically")
	}

	// 2. Two-tier memory (`user_facts` shared + `bot_memories` isolated & capped at 500 bytes)
	if err := st.SetUserFact(context.Background(), alice, "主仓库", "acme/vbot"); err != nil {
		t.Fatalf("SetUserFact: %v", err)
	}
	if _, err := st.SaveBotMemory(context.Background(), alice, swe.BotID, strings.Repeat("x", 501)); err == nil {
		t.Fatalf("expected >500 byte memory to be rejected")
	}
	mem, err := st.SaveBotMemory(context.Background(), alice, swe.BotID, "发布前必须跑 go test -race ./...")
	if err != nil {
		t.Fatalf("SaveBotMemory: %v", err)
	}

	promptSec := st.BuildSystemPromptSection(context.Background(), swe)
	if !strings.Contains(promptSec, "acme/vbot") || !strings.Contains(promptSec, mem.MemoryID) || !strings.Contains(promptSec, "首席助理") {
		t.Fatalf("expected prompt section to include user_facts, private memory, and colleague roster:\n%s", promptSec)
	}
	// Chief Bot must NOT see SWE Bot's private memory!
	chiefSec := st.BuildSystemPromptSection(context.Background(), reloadedChief)
	if strings.Contains(chiefSec, "发布前必须跑") {
		t.Fatalf("private bot memory leaked across bots!")
	}

	// 3. Cron < 3 min rejected; valid interval schedule catches up missed ticks once
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	if _, err := st.SaveSchedule(context.Background(), alice, SaveScheduleInput{
		BotID:    swe.BotID,
		CronExpr: "* * * * *",
		Prompt:   "too frequent",
	}, now); err == nil {
		t.Fatalf("expected every-1-minute cron to be rejected (< 3m rule)")
	}

	sched, err := st.SaveSchedule(context.Background(), alice, SaveScheduleInput{
		BotID:           swe.BotID,
		Name:            "每15分钟巡检",
		IntervalMinutes: 15,
		Prompt:          "检查 CI 状态",
	}, now)
	if err != nil {
		t.Fatalf("SaveSchedule: %v", err)
	}

	// Advance clock 31 minutes -> the schedule missed two ticks but fires ONCE.
	var triggered []string
	n := st.DispatchDue(context.Background(), now.Add(31*time.Minute), func(_ context.Context, sessionID, runnerID, name, prompt string) error {
		triggered = append(triggered, sessionID+"::"+runnerID+"::"+name+"::"+prompt)
		return nil
	})
	if n != 1 || len(triggered) != 1 || triggered[0] != "sess_swe::vm-user-alice::每15分钟巡检::检查 CI 状态" {
		t.Fatalf("expected 1 due schedule trigger, got %d (%+v)", n, triggered)
	}
	if n := st.DispatchDue(context.Background(), now.Add(32*time.Minute), func(context.Context, string, string, string, string) error {
		t.Fatal("schedule must not fire again before its next tick")
		return nil
	}); n != 0 {
		t.Fatalf("expected no re-fire, got %d", n)
	}
	_ = sched
}

func TestReliableScheduleRetry(t *testing.T) {
	gdb, rawDB, _, err := controldb.Open(context.Background(), controldb.Config{DSN: ":memory:"})
	if err != nil {
		t.Fatal(err)
	}
	defer rawDB.Close()

	st, err := NewSQLStore(gdb)
	if err != nil {
		t.Fatal(err)
	}
	seedTestBotsFromHub(t, st)
	alice := tenant.Principal{OrgID: "org_acme", UserID: "alice"}
	b, err := st.CreateBot(context.Background(), alice, "sess_rel", CreateBotInput{
		TemplateID: "oncall-sentinel",
		RunnerID:   "vm-user-alice",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Intra-hour <3m burst (`0,1 9 * * *`) MUST be rejected even when saved after 09:01!
	baseNow := time.Date(2026, 12, 6, 9, 0, 30, 0, time.UTC)
	if _, err := st.SaveSchedule(context.Background(), alice, SaveScheduleInput{
		BotID:    b.BotID,
		CronExpr: "0,1 9 * * *",
		Prompt:   "burst",
	}, baseNow); err == nil {
		t.Fatalf("expected 0,1 9 * * * to be rejected by ValidateCronMinGap")
	}

	// One-shot schedule (`once_at_ms`) must NOT be lost when `submit` fails transiently (e.g. turn quota full)
	onceTarget := baseNow.Add(5 * time.Minute)
	if _, err := st.SaveSchedule(context.Background(), alice, SaveScheduleInput{
		BotID:    b.BotID,
		Name:     "一次性发布提醒",
		OnceAtMs: onceTarget.UnixMilli(),
		Prompt:   "核对发布状态",
	}, baseNow); err != nil {
		t.Fatal(err)
	}

	failErr := errors.New("quota exceeded")
	if n := st.DispatchDue(context.Background(), onceTarget.Add(time.Second), func(_ context.Context, _, _, _, _ string) error {
		return failErr
	}); n != 0 {
		t.Fatalf("expected 0 successful triggers on transient failure, got %d", n)
	}
	scheds, _ := st.ListSchedules(context.Background(), alice, b.BotID)
	if len(scheds) != 1 || !scheds[0].Enabled || !strings.HasPrefix(scheds[0].LastStatus, "retrying") {
		t.Fatalf("expected one-shot schedule to stay enabled with retry backoff, got %+v", scheds)
	}

	// After 31s backoff elapses, retry succeeds and disables the one-shot schedule cleanly
	var delivered int
	if n := st.DispatchDue(context.Background(), onceTarget.Add(35*time.Second), func(_ context.Context, _, _, _, _ string) error {
		delivered++
		return nil
	}); n != 1 || delivered != 1 {
		t.Fatalf("expected retry to deliver once after backoff, got n=%d delivered=%d", n, delivered)
	}
	schedsAfter, _ := st.ListSchedules(context.Background(), alice, b.BotID)
	if len(schedsAfter) != 1 || schedsAfter[0].Enabled || schedsAfter[0].LastStatus != "triggered" {
		t.Fatalf("expected delivered one-shot schedule to disable itself, got %+v", schedsAfter)
	}
}

func TestZeroCompileSeedAndDirectoryHotUpdate(t *testing.T) {
	gdb, rawDB, _, err := controldb.Open(context.Background(), controldb.Config{DSN: ":memory:"})
	if err != nil {
		t.Fatal(err)
	}
	defer rawDB.Close()

	st, err := NewSQLStore(gdb)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	alice := tenant.Principal{OrgID: "org_acme", UserID: "alice"}

	// 1. Without hub directory, zero templates or public skills are compiled into the binary.
	tpls, err := st.ListOfficialTemplates(ctx)
	if err != nil || len(tpls) != 0 {
		t.Fatalf("expected 0 compiled-in templates without hub sync, got %d (err=%v)", len(tpls), err)
	}
	sks, err := st.ListVisibleSkills(ctx, alice, "", false)
	if err != nil || len(sks) != 0 {
		t.Fatalf("expected 0 compiled-in public skills without hub sync, got %d (err=%v)", len(sks), err)
	}

	// 2. Sync external bots/ and skills/ directories and hot-update content while preserving admin overrides.
	botsDir := filepath.Join(t.TempDir(), "bots")
	skillsDir := filepath.Join(t.TempDir(), "skills")
	_ = os.MkdirAll(botsDir, 0o755)
	_ = os.MkdirAll(skillsDir, 0o755)

	_ = os.WriteFile(filepath.Join(botsDir, "chief-assistant.json"), []byte(`{
		"format":"vcoderbot.grok/1","name":"首席助理","avatar":"👑","role":"chief","default_primary":true,
		"description":"v1 简介","instructions":"v1 提示词","skills":[],"routines":[],"plugins":[],"memories":[]
	}`), 0o644)
	_ = os.WriteFile(filepath.Join(skillsDir, "plane-onboarding.md"), []byte("---\nname: plane-onboarding\ndescription: v1 技能描述\n---\n\nv1 技能正文\n"), 0o644)

	if n, err := st.SyncTemplatesFromDir(ctx, botsDir); err != nil || n != 1 {
		t.Fatalf("initial SyncTemplatesFromDir: n=%d err=%v", n, err)
	}
	if n, err := st.SyncPublicSkillsFromDir(ctx, skillsDir); err != nil || n != 1 {
		t.Fatalf("initial SyncPublicSkillsFromDir: n=%d err=%v", n, err)
	}

	// Hot-update both files on disk -> DB reflects v2 immediately
	_ = os.WriteFile(filepath.Join(botsDir, "chief-assistant.json"), []byte(`{
		"format":"vcoderbot.grok/1","name":"首席助理","avatar":"👑","role":"chief","default_primary":true,
		"description":"v2 热更新简介","instructions":"v2 热更新提示词","skills":[],"routines":[],"plugins":[],"memories":[]
	}`), 0o644)
	_ = os.WriteFile(filepath.Join(skillsDir, "plane-onboarding.md"), []byte("---\nname: plane-onboarding\ndescription: v2 技能描述\n---\n\nv2 热更新技能正文\n"), 0o644)

	if n, err := st.SyncTemplatesFromDir(ctx, botsDir); err != nil || n != 1 {
		t.Fatalf("hot-reload SyncTemplatesFromDir: n=%d err=%v", n, err)
	}
	if n, err := st.SyncPublicSkillsFromDir(ctx, skillsDir); err != nil || n != 1 {
		t.Fatalf("hot-reload SyncPublicSkillsFromDir: n=%d err=%v", n, err)
	}

	created, err := st.CreateBot(ctx, alice, "sess_hot", CreateBotInput{TemplateID: "chief-assistant"})
	if err != nil || created.Instructions != "v2 热更新提示词" {
		t.Fatalf("expected newly created bot to receive hot-updated prompt, got %q (err=%v)", created.Instructions, err)
	}
	loadedSk, err := st.GetVisibleSkillByName(ctx, alice, "plane-onboarding")
	if err != nil || !strings.Contains(loadedSk.Body, "v2 热更新技能正文") {
		t.Fatalf("expected hot-updated public skill body, got %+v (err=%v)", loadedSk, err)
	}

	// Admin online edit (`source = 'admin'`) must NOT be overwritten by subsequent hub syncs
	_, err = st.SavePublicSkillAdmin(ctx, SaveSkillInput{
		Text: "---\nname: plane-onboarding\ndescription: 管理员定制版\n---\n\n管理员内网专属规程\n",
	})
	if err != nil {
		t.Fatalf("SavePublicSkillAdmin: %v", err)
	}
	_ = os.WriteFile(filepath.Join(skillsDir, "plane-onboarding.md"), []byte("---\nname: plane-onboarding\ndescription: v3 外部版\n---\n\nv3 外部正文\n"), 0o644)
	if n, err := st.SyncPublicSkillsFromDir(ctx, skillsDir); err != nil || n != 0 {
		t.Fatalf("expected admin-customized public skill to resist hub overwrite, got n=%d err=%v", n, err)
	}
	afterAdminSk, _ := st.GetVisibleSkillByName(ctx, alice, "plane-onboarding")
	if !strings.Contains(afterAdminSk.Body, "管理员内网专属规程") {
		t.Fatalf("admin public skill was overwritten: %+v", afterAdminSk)
	}
}
