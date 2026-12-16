package e2e

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/api"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	controlhttp "github.com/curu-labs/vbot-controld/control/http"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/runner"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/control/service"
	"github.com/curu-labs/vbot-controld/control/storage/cluster"
	"github.com/curu-labs/vbot-controld/tenant"
)

// The launching pod never owns the socket. A fresh runtime with only the
// shared database and directory must recover the cursor and stop the shell.
func TestRunnerTaskTakeover(t *testing.T) {
	bin := requireRunnerBin(t)
	root := t.TempDir()
	store := openE2EStore(t, cluster.NewMemoryEventBus(2048))
	dir := cluster.NewMemoryRunnerDirectory()
	wire := newChanListener()
	peer := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		a, b := net.Pipe()
		wire.conns <- a
		return b, nil
	}}}
	t.Cleanup(peer.CloseIdleConnections)
	startPod := func(id string, ln *chanListener, steps ...llm.ScriptedStep) (*runner.Hub, *agent.Runtime, *http.Server) {
		hub := runner.NewClusterHub("", runner.HubOptions{PodID: id, PodPeerURL: "http://" + id, Directory: dir, Authenticator: e2eAuthn, InternalSecret: "test-only", PeerHTTPClient: peer})
		rt := agent.New(store, nil, hub, agent.Config{Owner: id, ForegroundWait: 150 * time.Millisecond})
		cp := service.NewAuthenticatedControlPlane(rt, hub, llm.NewScriptedProvider(steps...), e2eAuthn)
		server := &http.Server{Handler: controlhttp.NewServer(cp).Handler()}
		go func() { _ = server.Serve(ln) }()
		t.Cleanup(func() { _ = server.Close() })
		return hub, rt, server
	}
	hub, _, _ := startPod("socket", wire)
	const rid = "vm_durable"
	user := tenant.Principal{OrgID: "org_default", UserID: "user_default", ExpUnix: time.Now().Add(time.Hour).Unix()}
	device := user
	device.RunnerID = rid
	token, err := e2eAuthn.SignToken(device)
	if err != nil {
		t.Fatal(err)
	}
	start := func() *syncBuffer {
		return startRustRunner(t, bin, wire, "--runner-id", rid, "--workspace", root, "--mode", "vm", "--token", token)
	}
	stderr := start()
	waitRunner(t, hub, rid, stderr)
	ctx := tenant.WithPrincipal(context.Background(), user)
	lease, err := hub.BackgroundLease(ctx, rid, "")
	if err != nil || lease == "" {
		t.Fatalf("missing background support %q %v", lease, err)
	}
	origin := newChanListener()
	_, _, srv := startPod("origin", origin,
		tools(call("a", "Bash", `{"command":"echo '第一步'; sleep 2; printf late > should-not-exist"}`)), tools(call("conflict", "Write", `{"file_path":"conflict","content":"blocked"}`), sendToUser("notify1", "已开始")), rest(),
		tools(call("b", "Bash", `{"command":"echo 'second'; sleep 6","run_in_background":true}`), sendToUser("notify2", "已开始")), rest(),
		tools(call("c", "Bash", `{"command":"printf 'failed-once'; exit 7","run_in_background":true}`), sendToUser("notify3", "已开始")), rest())
	client := dialE2EClient(t, origin, "")
	handles := map[string]string{}
	sids := map[int]string{}
	for i := 1; i <= 3; i++ {
		sid := client.createEmployee(t, fmt.Sprintf("SWE 工程师 %d", i), rid)
		sids[i] = sid
		client.do(t, http.MethodPost, "/api/v1/sessions/"+sid+"/turns", map[string]string{"prompt": "run jobs"}, nil)
		for client.waitEvent(t, api.EventTurnCompleted, stderr).SessionID != sid {
		}
		jobs, err := store.ListTasks(ctx, sid, 10)
		if err != nil || len(jobs) != 1 {
			events, _ := store.ListEventsSince(ctx, sid, 0)
			for _, e := range events {
				t.Logf("%s %.250s", e.Kind, e.Payload)
			}
			t.Fatalf("task %d: %+v %v", i, jobs, err)
		}
		handles[jobs[0].RemoteID] = jobs[0].Handle
	}
	client.Close()
	_ = srv.Close()
	if _, err = os.Stat(filepath.Join(root, "conflict")); !os.IsNotExist(err) {
		t.Fatal("conflicting write was allowed")
	}
	if handles["bg_1"] == "" || handles["bg_2"] == "" || handles["bg_3"] == "" {
		t.Fatalf("missing durable runner handles: %+v", handles)
	}
	next := newChanListener()
	_, rt, _ := startPod("takeover", next, rest(), rest(), rest(), rest())
	cli := dialE2EClient(t, next, "")
	// Simulate an interrupted launch checkpoint and a changed registration.
	// The original Rust engine must prove ownership via its cached launch.
	if err = store.GORM().Table("agent_tasks").Where("handle = ?", handles["bg_1"]).Updates(map[string]any{
		"runner_lease": "previous",
		"remote_id":    "",
	}).Error; err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); time.Sleep(25 * time.Millisecond) {
		rt.Tick(ctx, time.Now())
		a, _ := store.GetTask(ctx, handles["bg_1"])
		b, _ := store.GetTask(ctx, handles["bg_2"])
		c, _ := store.GetTask(ctx, handles["bg_3"])
		if a.Result != "" && b.Result != "" && c.Status != "running" {
			break
		}
	}
	verify := func(n int, status, contains string) {
		t.Helper()
		task, err := store.GetTask(ctx, handles[fmt.Sprintf("bg_%d", n)])
		if err != nil || task.Status != status || strings.Count(task.Result, contains) != 1 {
			t.Fatalf("task %d want %s %s got %+v %v", n, status, contains, task, err)
		}
	}
	verify(1, "running", "第一步")
	verify(2, "running", "second")
	verify(3, "failed", "failed-once")
	cancel := func(n int) bool {
		var res struct {
			Cancelled bool `json:"cancelled"`
		}
		cli.do(t, http.MethodPost, "/api/v1/sessions/"+sids[n]+"/tasks/"+handles[fmt.Sprintf("bg_%d", n)]+"/cancel", nil, &res)
		return res.Cancelled
	}
	if !cancel(1) || cancel(1) {
		t.Fatal("expected only the first stop to succeed")
	}
	verify(1, "cancelled", "第一步")

	// Reuse the same runner identity and task numbers in a new process.
	start()
	var fresh string
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		fresh, _ = hub.BackgroundLease(ctx, rid, "")
		if fresh != "" && fresh != lease {
			break
		}
	}
	if fresh == "" || fresh == lease {
		t.Fatal("runner did not re-register")
	}
	for i := 1; i <= 2; i++ {
		out, err := hub.ExecutePinned(ctx, rid, "", fresh, protocol.ToolExecuteParams{ExecutionID: fmt.Sprint("new", i), ToolName: "bash.exec", SessionID: sids[i], TimeoutMs: 4000, Arguments: []byte(fmt.Sprintf(`{"command":"sleep 1; printf new > fresh%d","run_in_background":true}`, i))})
		if err != nil || !strings.Contains(out.Output, fmt.Sprintf("task_id=bg_%d.", i)) {
			t.Fatalf("replacement task: %+v %v", out, err)
		}
	}
	if cancel(2) {
		t.Fatal("reported an unverified stop")
	}
	verify(2, "unknown", "无法确认")
	rt.Tick(ctx, time.Now())
	time.Sleep(2100 * time.Millisecond)
	if _, err = os.Stat(filepath.Join(root, "should-not-exist")); !os.IsNotExist(err) {
		t.Fatalf("cancelled shell kept running: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(root, "fresh2")); err != nil || string(b) != "new" {
		t.Fatalf("replacement task was stopped: %v", err)
	}
	for _, handle := range handles {
		var count int64
		if err = store.GORM().Model(&controldb.AgentInboxRecord{}).Where("dedupe_key = ?", "task:"+handle).Count(&count).Error; err != nil || count != 1 {
			t.Fatalf("inbox count %d: %v", count, err)
		}
	}
	for _, sid := range sids {
		var n int64
		if err = store.GORM().Model(&controldb.AgentEventRecord{}).Where("session_id = ? AND kind = ?", sid, api.EventTaskFinished).Count(&n).Error; err != nil || n != 1 {
			t.Fatalf("completion count %d: %v", n, err)
		}
		history := dialE2EClient(t, next, "").history(t, sid)
		if len(history.Tasks) != 1 || history.Tasks[0].Status == "running" {
			t.Fatalf("reconnected history: %+v", history.Tasks)
		}
	}
}
