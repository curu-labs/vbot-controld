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

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/agent/office"
	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/remotetask"
	"github.com/curu-labs/vbot-controld/control/runner"
	"github.com/curu-labs/vbot-controld/control/vault"
)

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
	cp.AllowPrivateEndpoints = true
	cp.SetVault(vault.New("vault-master-32-byte-seed"))

	const key = "0123456789abcdef0123456789abcdef"
	const hook = "https://office.example/webhooks/remote-task/swe-cloud"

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
		if body["workspace_host_token"] != "coder_session_alice_secret" || body["coder_token"] != "coder_session_alice_secret" {
			http.Error(w, "missing personal workspace host token", http.StatusForbidden)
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
				"web_ide_url":       "https://coder.example.com/@alice/dev-main/apps/code-server",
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
		_ = json.NewEncoder(w).Encode(remotetask.TaskDetail{Task: remotetask.Task{TaskID: "to-stop", UserID: "alice", Status: state}})
	})
	vcMux.HandleFunc("/v1/tasks", func(w http.ResponseWriter, r *http.Request) {
		var req remotetask.DispatchTaskRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.WebhookURL != hook || req.WebhookSecret != key || req.LLMAPIKey != "" || req.CodeHostToken != "" {
			t.Error("untrusted callback or credentials")
		}
		if req.WorkspaceHostToken != "coder_session_alice_secret" || req.LegacyWorkspaceToken != "coder_session_alice_secret" || req.RepoPath != "workspace/order-svc" {
			http.Error(w, "unexpected dispatch payload", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"task": map[string]any{
				"user_id":           "alice",
				"task_id":           "vct_order_99",
				"workspace_owner":   "alice",
				"workspace_name":    "dev-main",
				"repo_path":         req.RepoPath,
				"branch_name":       "vcoder/order-svc-99",
				"title":             "Fix 502 timeout",
				"status":            "running",
				"web_ide_url":       "https://coder.example.com/@alice/dev-main/apps/code-server?folder=%2Fhome%2Falice%2F.vcoder%2Fworktrees%2Forder-svc-99",
				"coder_web_ide_url": "https://coder.example.com/@alice/dev-main/apps/code-server?folder=%2Fhome%2Falice%2F.vcoder%2Fworktrees%2Forder-svc-99",
			},
		})
	})
	vcMux.HandleFunc("/v1/tasks/vct_order_99", func(w http.ResponseWriter, r *http.Request) {
		reads.Add(1)
		stStr := "running"
		var gate *remotetask.PendingGate
		switch stage.Load() {
		case 1:
			stStr = "awaiting_question"
			gate = &remotetask.PendingGate{GateID: "q-1", GateKind: "question"}
		case 2:
			stStr = "awaiting_approval"
			gate = &remotetask.PendingGate{GateID: "pr-1", GateKind: "approval"}
		}
		prURL := ""
		if taskDone.Load() {
			stStr = "completed"
			prURL = "https://github.com/curu-labs/order-svc/pull/42"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"task": map[string]any{
				"user_id": "alice",
				"task_id": "vct_order_99",
				"title":   "Fix 502 timeout",
				"status":  stStr,
				"pr_url":  prURL,
				"summary": "Fixed retry timeout and added unit test",
			},
			"pending_gate": gate,
		})
	})

	cp.RemoteTasks.SetHTTPClient(&http.Client{Transport: memHandlerTripper{h: vcMux}})

	ctx := context.Background()
	admin := auth.Principal{UserID: "admin_root"}
	alice := auth.Principal{UserID: "alice"}
	bob := auth.Principal{UserID: "bob"}

	// 0. Live DB-backed Admin CRUD registers the remote task engine without restarting controld.
	if badRes := cp.doAPIAs(t, alice, http.MethodGet, "/api/v1/admin/remote-task-engines", nil); badRes.Status != http.StatusForbidden {
		t.Fatalf("non-admin GET /api/v1/admin/remote-task-engines = %d, want 403", badRes.Status)
	}
	var savedEng remotetask.Engine
	cp.doAPIAs(t, admin, http.MethodPut, "/api/v1/admin/remote-task-engines", map[string]any{
		"slug":                 "swe-cloud",
		"title":                "SWE Remote Engine",
		"base_url":             "http://engine.internal:8788",
		"service_token_header": "X-VCoder-Service-Token",
		"service_token":        "shared-svc-token",
		"workspaces_path":      "/v1/coder/workspaces",
		"webhook_url":          hook,
		"webhook_secret":       key,
		"webhook_sig_header":   "X-VCoder-Signature",
		"enabled":              true,
		"is_default":           true,
	}).Decode(t, &savedEng)
	if !savedEng.IsDefault || !savedEng.HasServiceToken || !savedEng.HasWebhookSecret {
		t.Fatalf("unexpected saved engine: %+v", savedEng)
	}
	var engList struct {
		Engines []remotetask.Engine `json:"engines"`
	}
	cp.doAPIAs(t, admin, http.MethodGet, "/api/v1/admin/remote-task-engines", nil).Decode(t, &engList)
	if len(engList.Engines) != 1 || engList.Engines[0].Slug != "swe-cloud" {
		t.Fatalf("unexpected engine list: %+v", engList.Engines)
	}

	// 1. Bootstrap Alice's Chief Bot & save personal workspace host token via generic ConnKindHTTPAPI
	//    (internal K8s URL allowed via TrustedInternalURLs!).
	var parsedBots struct {
		Bots []bot.Bot `json:"bots"`
	}
	cp.doAPIAs(t, alice, http.MethodGet, "/api/v1/bots?auto_bootstrap=true", nil).Decode(t, &parsedBots)
	chief := parsedBots.Bots[0]

	apps := cp.Apps
	tok := "coder_session_alice_secret"
	conn, err := apps.SaveConnection(ctx, alice, ecosystem.SaveConnectionInput{
		Name:        "K8s Workspace Host",
		Slug:        "coder",
		Kind:        ecosystem.ConnKindHTTPAPI,
		EndpointURL: "http://coder.coder.svc.cluster.local",
		Secret:      &tok,
	})
	if err != nil {
		t.Fatalf("SaveConnection http_api: %v", err)
	}
	if err := apps.SaveBotGrant(ctx, alice, ecosystem.BotConnectionGrant{
		BotID:        chief.BotID,
		ConnectionID: conn.ConnectionID,
		Enabled:      true,
	}); err != nil {
		t.Fatalf("SaveBotGrant workspace_host: %v", err)
	}

	// 2. `/api/v1/remote-workspaces` lists Alice's persistent workspace; legacy `/api/v1/coder/workspaces` is gone (404).
	wsRes := cp.doAPIAs(t, alice, http.MethodGet, "/api/v1/remote-workspaces?bot_id="+chief.BotID, nil)
	if !wsRes.OK() {
		t.Fatalf("GET /api/v1/remote-workspaces failed: status=%d body=%s", wsRes.Status, string(wsRes.Body))
	}
	if !strings.Contains(string(wsRes.Body), "dev-main") || !strings.Contains(string(wsRes.Body), `"engine_ready":true`) || strings.Contains(string(wsRes.Body), `"vcoder_cloud_ready"`) {
		t.Fatalf("unexpected /api/v1/remote-workspaces body: %s", string(wsRes.Body))
	}
	if oldRes := cp.doAPIAs(t, alice, http.MethodGet, "/api/v1/coder/workspaces?bot_id="+chief.BotID, nil); oldRes.Status != http.StatusNotFound {
		t.Fatalf("expected removed legacy /api/v1/coder/workspaces to return 404, got %d", oldRes.Status)
	}

	// 3. Dispatch a remote task via generic `remote_task_dispatch` tool: tracked as
	//    background task of kind "remote_task" instead of blocking the loop.
	dispArgs, _ := json.Marshal(map[string]any{
		"workspace_name": "dev-main", "webhook_url": "https://wrong.invalid", "webhook_secret": "x", "llm_api_key": "bad", "forge_token": "bad",
		"repo_path": "workspace/order-svc",
		"title":     "Fix 502 timeout",
		"prompt":    "Diagnose and fix intermittent 502 timeout in order handler",
	})
	prof := office.BotRuntimeProfile{BotID: chief.BotID, Name: chief.Name, Role: chief.Role}
	out, isErr, _, err := cp.ExecuteBotCloudTool(ctx, alice, chief.SessionID, "run_remote", chief.RunnerID, prof, office.ToolRemoteTaskDispatch, dispArgs)
	if isErr || err != nil || !strings.Contains(out, "vct_order_99") {
		t.Fatalf("ExecuteBotCloudTool failed: isErr=%v err=%v out=%s", isErr, err, out)
	}

	st := cp.Agent.Store()
	remoteTask := func() agent.Task {
		t.Helper()
		tasks, err := st.ListTasks(ctx, chief.SessionID, 20)
		if err != nil {
			t.Fatalf("ListTasks: %v", err)
		}
		var found []agent.Task
		for _, tk := range tasks {
			if tk.Kind == api.TaskRemote {
				found = append(found, tk)
			}
		}
		if len(found) != 1 || found[0].RemoteID != "vct_order_99" {
			t.Fatalf("expected exactly one remote_task background task for vct_order_99, got %+v", tasks)
		}
		return found[0]
	}
	if tk := remoteTask(); tk.Status != "running" {
		t.Fatalf("expected dispatched remote task to be running, got %+v", tk)
	}

	// Task still running -> a tick polls it but delivers nothing and does not wake the employee.
	if fired := cp.TickScheduler(ctx, time.Now()); fired != 0 {
		t.Fatalf("expected no routines fired, got %d", fired)
	}
	if tk := remoteTask(); tk.Status != "running" {
		t.Fatalf("expected remote task still running after tick, got %+v", tk)
	}
	if pending, _ := st.PendingInbox(ctx, chief.SessionID); len(pending) != 0 {
		t.Fatalf("expected empty inbox while remote task runs, got %+v", pending)
	}
	if n := mockModel.calls.Load(); n != 0 {
		t.Fatalf("expected the employee to stay asleep while the task runs, model called %d times", n)
	}

	// Signed webhook callbacks on `/webhooks/remote-task/swe-cloud` (legacy `/webhooks/vcoder` returns 404).
	handler := cp.Handler()
	callbackAt := func(webhookPath, sigHeader, evHeader, user, secret string, ts time.Time, want int) {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"event": "task.gate", "timestamp_ms": ts.UnixMilli(), "task": remotetask.Task{UserID: user, TaskID: "vct_order_99", Status: "completed", PRURL: "wrong"}})
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(body)
		r := httptest.NewRequest(http.MethodPost, webhookPath, strings.NewReader(string(body)))
		r.Header.Set(sigHeader, "sha256="+hex.EncodeToString(mac.Sum(nil)))
		r.Header.Set(evHeader, "task.gate")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, r)
		if rec.Code != want {
			t.Errorf("callback %s status %d want %d", webhookPath, rec.Code, want)
		}
	}
	first := time.Now()
	before := reads.Load()
	callbackAt("/webhooks/vcoder", "X-VBot-Signature", "X-VBot-Event", "alice", key, first, 404)
	callbackAt("/webhooks/remote-task/swe-cloud", "X-VBot-Signature", "X-VBot-Event", "alice", "wrong", first, 401)
	callbackAt("/webhooks/remote-task/swe-cloud", "X-VCoder-Signature", "X-VBot-Event", "alice", key, first.Add(-6*time.Minute), 401)
	callbackAt("/webhooks/remote-task/swe-cloud", "X-VBot-Signature", "X-VBot-Event", "bob", key, first, 204)
	if reads.Load() != before {
		t.Fatal("wrong user or untrusted callback triggered GET")
	}
	for i, label := range []string{"回答", "审批"} {
		stage.Store(int32(i + 1))
		callbackAt("/webhooks/remote-task/swe-cloud", "X-VBot-Signature", "X-VBot-Event", "alice", key, time.Now(), 204)
		callbackAt("/webhooks/remote-task/swe-cloud", "X-VBot-Signature", "X-VBot-Event", "alice", key, first, 204)
		before := reads.Load()
		cp.Agent.Tick(ctx, time.Now().Add(5*time.Second))
		if reads.Load() != before {
			t.Fatal("staggered tick polled a recently refreshed gate")
		}
		waitSessionIdle(t, cp, chief.SessionID)
		if tk := remoteTask(); tk.Status != "running" || !strings.Contains(tk.Result, label) || mockModel.calls.Load() != int32(i+1) {
			t.Fatalf("gate %s calls=%d task=%+v", label, mockModel.calls.Load(), tk)
		}
	}
	stage.Store(0)
	callbackAt("/webhooks/remote-task/swe-cloud", "X-VCoder-Signature", "X-VBot-Event", "alice", key, first, 204)
	if tk := remoteTask(); tk.Status != "running" || tk.Result != "" {
		t.Fatal("outdated gate after resume")
	}

	// Task finishes -> next tick finishes background task and delivers task_done inbox item.
	taskDone.Store(true)
	cp.Agent.Tick(ctx, time.Now().Add(16*time.Second))
	tk := remoteTask()
	if tk.Status != "done" || !strings.Contains(tk.Result, "https://github.com/curu-labs/order-svc/pull/42") {
		t.Fatalf("expected remote task done with PR link, got %+v", tk)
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
			p.Handle == tk.Handle && p.Kind == api.TaskRemote && p.Status == "done" {
			sawFinished = true
		}
	}
	if !sawFinished {
		t.Fatalf("expected task_finished{kind: remote_task, status: done} for %s, got %+v", tk.Handle, events)
	}

	// A later tick must not report the same task again.
	calls := mockModel.calls.Load()
	callbackAt("/webhooks/remote-task/swe-cloud", "X-VBot-Signature", "X-VBot-Event", "alice", key, first, 204)
	cp.Agent.Tick(ctx, time.Now())
	waitSessionIdle(t, cp, chief.SessionID)
	if n := mockModel.calls.Load(); n != calls {
		t.Fatalf("expected no duplicate task_done wakeup, model calls %d -> %d", calls, n)
	}

	if messages := sentToUser(t, cp, chief.SessionID); len(messages) != 1 || !strings.Contains(messages[0], "/pull/42") {
		t.Fatalf("final reports %+v", messages)
	}

	// Background remote_task cancel confirmation.
	stop, err := cp.Agent.TrackRemoteTask(ctx, chief.SessionID, api.TaskRemote, "to-stop", "cancel", time.Hour)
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

	// Live Admin toggle disable + delete take effect immediately without restarting controld.
	cp.doAPIAs(t, admin, http.MethodPost, "/api/v1/admin/remote-task-engines/swe-cloud/toggle", map[string]any{"enabled": false})
	if res := cp.doAPIAs(t, alice, http.MethodGet, "/api/v1/remote-workspaces?bot_id="+chief.BotID+"&engine=swe-cloud", nil); res.Status != http.StatusBadRequest {
		t.Fatalf("expected disabled engine to fail with 400, got %d %s", res.Status, string(res.Body))
	}
	cp.doAPIAs(t, admin, http.MethodDelete, "/api/v1/admin/remote-task-engines/swe-cloud", nil)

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
