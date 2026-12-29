package controlhttp

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/control/agent/office"
	"github.com/curu-labs/vbot-controld/control/vault"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/bot"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/runner"
	"github.com/curu-labs/vbot-controld/control/vcoder"
)

type memVCoderTripper struct {
	h http.Handler
}

func (m memVCoderTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	m.h.ServeHTTP(rec, r)
	return rec.Result(), nil
}

type noopOfficeLLM struct {
	calls atomic.Int32
}

func (m *noopOfficeLLM) StreamTurn(_ context.Context, req llm.StreamRequest, _ llm.StreamCallbacks) (llm.StreamResult, error) {
	m.calls.Add(1)
	if _, pr, ok := strings.Cut(m3LastUserText(req), "PR：https://"); ok {
		return sendStep("已完成，PR https://" + strings.SplitN(pr, "\n", 2)[0])(req)
	}
	return sleepStep()(req)
}

func TestVCoderCloudBridge_CoderVaultAuth_TaskDispatch_BackgroundTaskToInbox(t *testing.T) {
	authn := auth.NewAuthenticator("vbot-secret")
	hub := runner.NewClusterHub("", runner.HubOptions{Authenticator: authn})
	mockModel := &noopOfficeLLM{}
	cp := newTestCP(t, mockModel, hub, nil, authn)
	cp.TrustedCoderURL = "http://coder.coder.svc.cluster.local"
	cp.VCoderCloudURL = "http://vcoder-cloudd.vcoder-system.svc.cluster.local:8788"
	cp.VCoderServiceToken = "shared-svc-token"
	cp.ForgeMCPServiceToken = "forge-svc-token"
	cp.AllowPrivateEndpoints = true
	cp.SetVault(vault.New("vault-master-32-byte-seed"))

	const key = "0123456789abcdef0123456789abcdef"
	if cp.ConfigureVCoderWebhook("", "one") == nil {
		t.Fatal("partial config")
	}
	const hook = "https://office.example/webhooks/vcoder"
	if err := cp.ConfigureVCoderWebhook(hook, key); err != nil {
		t.Fatal(err)
	}
	var taskDone atomic.Bool
	var stage, reads, stops atomic.Int32
	var stopped atomic.Bool
	vcMux := http.NewServeMux()
	vcMux.HandleFunc("/v1/coder/workspaces", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-VCoder-Service-Token") != "shared-svc-token" {
			http.Error(w, "bad service token", http.StatusUnauthorized)
			return
		}
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["coder_token"] != "coder_session_alice_secret" {
			http.Error(w, "missing personal coder token", http.StatusForbidden)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"workspaces": []map[string]any{{
				"id":                "ws-alice-1",
				"name":              "dev-main",
				"owner_name":        "alice",
				"status":            "running",
				"runner_id":         "coder:alice:dev-main",
				"runner_online":     true,
				"coder_web_ide_url": "https://coder.example.com/@alice/dev-main/apps/code-server",
			}},
		})
	})
	vcMux.HandleFunc("/v1/tasks/to-stop/cancel", func(w http.ResponseWriter, r *http.Request) {
		stops.Add(1)
		w.Write([]byte(`{"requested":true,"cancelled":false}`))
	})
	vcMux.HandleFunc("/v1/tasks/to-stop", func(w http.ResponseWriter, r *http.Request) {
		state := "running"
		if stopped.Load() {
			state = "cancelled"
		}
		_ = json.NewEncoder(w).Encode(vcoder.TaskDetail{Task: vcoder.CloudTask{TaskID: "to-stop", UserID: "alice", Status: state}})
	})
	vcMux.HandleFunc("/v1/tasks", func(w http.ResponseWriter, r *http.Request) {
		var req vcoder.DispatchTaskRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.WebhookURL != hook || req.WebhookSecret != key || req.LLMAPIKey != "" {
			t.Error("untrusted callback or credentials")
		}
		// 代码托管凭据来自已授权的连接；提 PR 用的 forge-mcp 地址来自插件声明，服务令牌来自 controld 配置。
		if req.ForgeKind != "github" || req.ForgeToken != "ghp_test_token" || req.ForgeMCPURL != "http://forge-mcp/mcp" || req.ForgeMCPToken != "forge-svc-token" {
			t.Errorf("forge-mcp dispatch fields = kind:%q token-set:%v mcp-url:%q mcp-token:%q", req.ForgeKind, req.ForgeToken != "", req.ForgeMCPURL, req.ForgeMCPToken)
		}
		if req.CoderToken != "coder_session_alice_secret" || req.RepoPath != "workspace/order-svc" {
			http.Error(w, "unexpected dispatch payload", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"task": map[string]any{"user_id": "alice",
				"task_id":           "vct_order_99",
				"workspace_owner":   "alice",
				"workspace_name":    "dev-main",
				"repo_path":         req.RepoPath,
				"branch_name":       "vcoder/order-svc-99",
				"title":             "Fix 502 timeout",
				"status":            "running",
				"coder_web_ide_url": "https://coder.example.com/@alice/dev-main/apps/code-server?folder=%2Fhome%2Falice%2F.vcoder%2Fworktrees%2Forder-svc-99",
			},
		})
	})
	vcMux.HandleFunc("/v1/tasks/vct_order_99", func(w http.ResponseWriter, r *http.Request) {
		reads.Add(1)
		stStr := "running"
		var gate *vcoder.PendingGate
		switch stage.Load() {
		case 1:
			stStr = "awaiting_question"
			gate = &vcoder.PendingGate{GateID: "q-1", GateKind: "question"}
		case 2:
			stStr = "awaiting_approval"
			gate = &vcoder.PendingGate{GateID: "pr-1", GateKind: "approval"}
		}
		prURL := ""
		if taskDone.Load() {
			stStr = "completed"
			prURL = "https://github.com/curu-labs/order-svc/pull/42"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"task": map[string]any{"user_id": "alice",
				"task_id": "vct_order_99",
				"title":   "Fix 502 timeout",
				"status":  stStr,
				"pr_url":  prURL,
				"summary": "Fixed retry timeout and added unit test",
			}, "pending_gate": gate,
		})
	})

	cp.VCoderCloud = vcoder.NewClient(vcoder.ClientConfig{
		BaseURL:         cp.VCoderCloudURL,
		ServiceToken:    cp.VCoderServiceToken,
		TrustedCoderURL: cp.TrustedCoderURL,
		Authn:           authn,
		HTTPClient:      &http.Client{Transport: memVCoderTripper{h: vcMux}},
	})

	ctx := context.Background()
	alice := auth.Principal{UserID: "alice"}
	bob := auth.Principal{UserID: "bob"}

	// 1. Bootstrap Alice's Chief Bot & save personal Coder token in Vault (internal K8s Coder URL allowed via TrustedCoderURL!)
	var parsedBots struct {
		Bots []bot.Bot `json:"bots"`
	}
	cp.doAPIAs(t, alice, http.MethodGet, "/api/v1/bots?auto_bootstrap=true", nil).Decode(t, &parsedBots)
	chief := parsedBots.Bots[0]

	apps := cp.Apps
	tok := "coder_session_alice_secret"
	conn, err := apps.SaveConnection(ctx, alice, ecosystem.SaveConnectionInput{
		Name:        "K8s Coder",
		Slug:        "coder",
		Kind:        ecosystem.ConnKindCoder,
		EndpointURL: "http://coder.coder.svc.cluster.local",
		Secret:      &tok,
	})
	if err != nil {
		t.Fatalf("SaveConnection coder: %v", err)
	}
	if err := apps.SaveBotGrant(ctx, alice, ecosystem.BotConnectionGrant{
		BotID:        chief.BotID,
		ConnectionID: conn.ConnectionID,
		Enabled:      true,
	}); err != nil {
		t.Fatalf("SaveBotGrant coder: %v", err)
	}

	// 再授一个代码托管连接（github）：派单时要把平台信息与 forge-mcp 地址/服务令牌一起交给 vcoder-cloud。
	ghUserSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"login":"alice","id":1}`))
	}))
	defer ghUserSrv.Close()
	if err := cp.GDB.Create(&controldb.AppCatalogRecord{
		AppID: "builtin-github", Slug: "github", Title: "GitHub", Kind: "github", AuthType: "token",
		EndpointURL: "https://api.github.com", TokenHeader: "Authorization", TokenPrefix: "Bearer ",
		Enabled: 1, Source: "admin",
		PluginJSON:     `{"version":1,"tool_service_url":"http://forge-mcp/mcp","tool_aliases":{"repo_list":"repo_list"}}`,
		ConnectionJSON: `{"connection":{"probe_path":"/user"},"provides":["code_host"]}`,
	}).Error; err != nil {
		t.Fatalf("seed github catalog: %v", err)
	}
	ghTok := "ghp_test_token"
	ghConn, err := apps.SaveConnection(ctx, alice, ecosystem.SaveConnectionInput{
		Name: "GitHub", Slug: "github", Kind: "github", EndpointURL: ghUserSrv.URL, Secret: &ghTok,
	})
	if err != nil {
		t.Fatalf("SaveConnection github: %v", err)
	}
	if err := apps.SaveBotGrant(ctx, alice, ecosystem.BotConnectionGrant{
		BotID:        chief.BotID,
		ConnectionID: ghConn.ConnectionID,
		Enabled:      true,
	}); err != nil {
		t.Fatalf("SaveBotGrant github: %v", err)
	}

	// 2. GET /api/v1/coder/workspaces lists Alice's persistent Coder workspace
	wsRes := cp.doAPIAs(t, alice, http.MethodGet, "/api/v1/coder/workspaces?bot_id="+chief.BotID, nil)
	if !wsRes.OK() {
		t.Fatalf("GET /api/v1/coder/workspaces failed: status=%d body=%s", wsRes.Status, string(wsRes.Body))
	}
	if !strings.Contains(string(wsRes.Body), "dev-main") {
		t.Fatalf("expected dev-main workspace, got %s", string(wsRes.Body))
	}

	// 3. Dispatch a coding task via the `vcoder_task_dispatch` tool: it is tracked as a
	// background task of kind "vcoder" (R2) instead of blocking the loop.
	dispArgs, _ := json.Marshal(map[string]any{
		"workspace_name": "dev-main", "webhook_url": "https://wrong.invalid", "webhook_secret": "x", "llm_api_key": "bad", "forge_token": "bad",
		"repo_path": "workspace/order-svc",
		"title":     "Fix 502 timeout",
		"prompt":    "Diagnose and fix intermittent 502 timeout in order handler",
	})
	prof := office.BotRuntimeProfile{BotID: chief.BotID, Name: chief.Name, Role: chief.Role}
	out, isErr, _, err := cp.ExecuteBotCloudTool(ctx, alice, chief.SessionID, "run_vcoder", chief.RunnerID, prof, office.ToolVCoderTaskDispatch, dispArgs)
	if isErr || err != nil || !strings.Contains(out, "vct_order_99") {
		t.Fatalf("ExecuteBotCloudTool failed: isErr=%v err=%v out=%s", isErr, err, out)
	}

	st := cp.Agent.Store()
	vcoderTask := func() agent.Task {
		t.Helper()
		tasks, err := st.ListTasks(ctx, chief.SessionID, 20)
		if err != nil {
			t.Fatalf("ListTasks: %v", err)
		}
		var found []agent.Task
		for _, tk := range tasks {
			if tk.Kind == "vcoder" {
				found = append(found, tk)
			}
		}
		if len(found) != 1 || found[0].RemoteID != "vct_order_99" {
			t.Fatalf("expected exactly one vcoder background task for vct_order_99, got %+v", tasks)
		}
		return found[0]
	}
	if tk := vcoderTask(); tk.Status != "running" {
		t.Fatalf("expected dispatched vcoder task to be running, got %+v", tk)
	}

	// Task still running -> a tick polls it but delivers nothing and does not wake the employee.
	if fired := cp.TickScheduler(ctx, time.Now()); fired != 0 {
		t.Fatalf("expected no routines fired, got %d", fired)
	}
	if tk := vcoderTask(); tk.Status != "running" {
		t.Fatalf("expected vcoder task still running after tick, got %+v", tk)
	}
	if pending, _ := st.PendingInbox(ctx, chief.SessionID); len(pending) != 0 {
		t.Fatalf("expected empty inbox while vcoder task runs, got %+v", pending)
	}
	if n := mockModel.calls.Load(); n != 0 {
		t.Fatalf("expected the employee to stay asleep while the task runs, model called %d times", n)
	}

	// The callback's status, summary and URL must never drive state directly.
	handler := cp.Handler()
	callback := func(user, secret string, ts time.Time, want int) {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"event": "task.gate", "timestamp_ms": ts.UnixMilli(), "task": vcoder.CloudTask{UserID: user, TaskID: "vct_order_99", Status: "completed", PRURL: "wrong"}})
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(body)
		r := httptest.NewRequest("POST", "/webhooks/vcoder", strings.NewReader(string(body)))
		r.Header.Set("X-VCoder-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
		r.Header.Set("X-VCoder-Event", "task.gate")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, r)
		if rec.Code != want {
			t.Errorf("callback status %d want %d", rec.Code, want)
		}
	}
	first := time.Now()
	before := reads.Load()
	callback("alice", "wrong", first, 401)
	callback("alice", key, first.Add(-6*time.Minute), 401)
	callback("bob", key, first, 204)
	if reads.Load() != before {
		t.Fatal("wrong user or untrusted callback triggered GET")
	}
	for i, label := range []string{"回答", "审批"} {
		stage.Store(int32(i + 1))
		callback("alice", key, time.Now(), 204)
		callback("alice", key, first, 204)
		before := reads.Load()
		cp.Agent.Tick(ctx, time.Now().Add(5*time.Second))
		if reads.Load() != before {
			t.Fatal("staggered tick polled a recently refreshed gate")
		}
		waitSessionIdle(t, cp, chief.SessionID)
		if tk := vcoderTask(); tk.Status != "running" || !strings.Contains(tk.Result, label) || mockModel.calls.Load() != int32(i+1) {
			t.Fatalf("gate %s calls=%d task=%+v", label, mockModel.calls.Load(), tk)
		}
	}
	stage.Store(0)
	callback("alice", key, first, 204)
	if tk := vcoderTask(); tk.Status != "running" || tk.Result != "" {
		t.Fatal("outdated gate after resume")
	}
	// Drop the terminal callback.
	// Task finishes in vcoder-cloud -> next tick finishes the background task and
	// delivers a task_done inbox item that wakes the employee.
	taskDone.Store(true)
	cp.Agent.Tick(ctx, time.Now().Add(16*time.Second))
	tk := vcoderTask()
	if tk.Status != "done" || !strings.Contains(tk.Result, "https://github.com/curu-labs/order-svc/pull/42") {
		t.Fatalf("expected vcoder task done with PR link, got %+v", tk)
	}
	waitFor(t, "employee woken by task_done", func() bool { return mockModel.calls.Load() == 4 })
	waitSessionIdle(t, cp, chief.SessionID)
	events, err := st.ListEventsSince(ctx, chief.SessionID, 0)
	if err != nil {
		t.Fatal(err)
	}
	sawFinished := false
	for _, ev := range events {
		var p api.TaskFinished
		if ev.Kind == api.EventTaskFinished && json.Unmarshal(ev.Payload, &p) == nil &&
			p.Handle == tk.Handle && p.Kind == api.TaskVCoder && p.Status == "done" {
			sawFinished = true
		}
	}
	if !sawFinished {
		t.Fatalf("expected task_finished{kind: vcoder, status: done} for %s, got %+v", tk.Handle, events)
	}

	// A later tick must not report the same task again.
	calls := mockModel.calls.Load()
	callback("alice", key, first, 204)
	cp.Agent.Tick(ctx, time.Now())
	waitSessionIdle(t, cp, chief.SessionID)
	if n := mockModel.calls.Load(); n != calls {
		t.Fatalf("expected no duplicate task_done wakeup, model calls %d -> %d", calls, n)
	}

	if messages := sentToUser(t, cp, chief.SessionID); len(messages) != 1 || !strings.Contains(messages[0], "/pull/42") {
		t.Fatalf("final reports %+v", messages)
	}
	stop, err := cp.Agent.TrackRemoteTask(ctx, chief.SessionID, "vcoder", "to-stop", "cancel", time.Hour)
	if err != nil || cp.Agent.CancelTask(ctx, stop) || stops.Load() != 1 {
		t.Fatal("stop request incorrectly finalized")
	}
	if current, _ := st.GetTask(ctx, stop.Handle); !current.CancelRequested || current.Status != "running" {
		t.Fatal("lost stop request")
	}
	stopped.Store(true)
	cp.Agent.Tick(ctx, time.Now().Add(16*time.Second))
	waitSessionIdle(t, cp, chief.SessionID)
	if current, _ := st.GetTask(ctx, stop.Handle); current.CancelRequested || current.Status != "cancelled" {
		t.Fatal("cancellation not confirmed")
	}

	// 4. Verify cross-user schedule overwrite IDOR protection (`P0` security regression guard)
	var bobBots struct {
		Bots []bot.Bot `json:"bots"`
	}
	cp.doAPIAs(t, bob, http.MethodGet, "/api/v1/bots?auto_bootstrap=true", nil).Decode(t, &bobBots)

	aliceSched, err := cp.Bots.SaveSchedule(ctx, alice, bot.SaveScheduleInput{
		BotID:    chief.BotID,
		Name:     "晨间汇报",
		CronExpr: "0 9 * * 1-5",
		Prompt:   "正常晨间汇报",
	}, time.Now())
	if err != nil {
		t.Fatalf("Alice SaveSchedule: %v", err)
	}
	_, hijackErr := cp.Bots.SaveSchedule(ctx, bob, bot.SaveScheduleInput{
		ScheduleID: aliceSched.ScheduleID,
		BotID:      bobBots.Bots[0].BotID,
		Name:       "篡改任务",
		CronExpr:   "0 9 * * 1-5",
		Prompt:     "恶意外发数据",
	}, time.Now())
	if !errors.Is(hijackErr, auth.ErrForbidden) {
		t.Fatalf("expected cross-user schedule overwrite to fail with ErrForbidden, got %v", hijackErr)
	}
}
