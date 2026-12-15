package transport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/bot"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/runner"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	redisstore "github.com/curu-labs/vbot-controld/control/storage/redis"
	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/google/uuid"
	"github.com/gorilla/websocket"
)

// Run only against disposable, isolated test services. Each replica owns a SQL
// pool, Redis backend, Runner hub, loop runtime and HTTP listener.
type loadReplica struct {
	cp  *ControlPlane
	url string
}
type loadClient struct {
	sid       string
	principal tenant.Principal
	conn      *websocket.Conn
}

type loadModel struct{ calls atomic.Int64 }

func (m *loadModel) StreamTurn(ctx context.Context, req llm.StreamRequest, _ llm.StreamCallbacks) (llm.StreamResult, error) {
	m.calls.Add(1)
	select {
	case <-ctx.Done():
		return llm.StreamResult{}, ctx.Err()
	case <-time.After(50 * time.Millisecond):
	}
	res := llm.StreamResult{Usage: llm.Usage{InputTokens: 100, OutputTokens: 20}}
	if len(req.Messages) > 0 {
		for _, b := range req.Messages[len(req.Messages)-1].Blocks {
			if b.Type == "tool_result" {
				res.Text = "done"
				return res, nil
			}
		}
	}
	res.ToolCalls = []llm.ToolCall{{ID: "notify", Name: agent.ToolSend, Arguments: json.RawMessage(`{"recipient":"user","text":"received"}`)}}
	return res, nil
}

func loadPhase(t *testing.T, name string, count, workers int, work func(int) error) {
	t.Helper()
	durations := make([]time.Duration, count)
	errs := make(chan error, count)
	var wg sync.WaitGroup
	start := time.Now()
	for i := range workers {
		wg.Go(func() {
			for k := i; k < count; k += workers {
				now := time.Now()
				if err := work(k); err != nil {
					errs <- fmt.Errorf("item %d: %w", k, err)
				}
				durations[k] = time.Since(now)
			}
		})
	}
	wg.Wait()
	elapsed := time.Since(start)
	slices.Sort(durations)
	p := func(n int) time.Duration { return durations[(count*n+99)/100-1].Round(time.Microsecond) }
	t.Logf("%s count=%d workers=%d errors=%d wall=%v completed/s=%.1f p50=%v p95=%v p99=%v", name, count, workers, len(errs), elapsed.Round(time.Millisecond), float64(count-len(errs))/elapsed.Seconds(), p(50), p(95), p(99))
	if len(errs) > 0 {
		t.Fatal(<-errs)
	}
}

func (c *loadClient) read(kind string) error {
	c.conn.SetReadDeadline(time.Now().Add(100 * time.Second))
	for {
		var frame protocol.RawFrame
		if err := c.conn.ReadJSON(&frame); err != nil {
			return err
		}
		if frame.Error != nil {
			return errors.New(frame.Error.Message)
		}
		if kind == "" && frame.IsResponse() {
			return nil
		}
		if frame.Method != "session.event" {
			continue
		}
		var e protocol.SessionEventParams
		if err := json.Unmarshal(frame.Params, &e); err != nil {
			return err
		}
		if e.SessionID != c.sid {
			return errors.New("foreign session")
		}
		if e.Kind == api.EventTurnFailed {
			return fmt.Errorf("turn failed: %s", e.Payload)
		}
		if e.Kind == kind {
			return nil
		}
	}
}

func TestReplicaCapacity(t *testing.T) {
	users, _ := strconv.Atoi(os.Getenv("VBOT_LOAD_USERS"))
	if users <= 0 {
		t.Skip("set VBOT_LOAD_USERS to run the isolated capacity test")
	}
	dsn, addr, bin := os.Getenv("VBOT_TEST_POSTGRES_URL"), os.Getenv("VBOT_TEST_REDIS_ADDR"), os.Getenv("VBOT_RUNNER_BIN")
	if bin == "" {
		bin = os.Getenv("VCODER_RUNNER_BIN")
	}
	if dsn == "" || addr == "" || bin == "" || users < 3 {
		t.Fatal("requires test PostgreSQL, disposable Redis, Runner and at least 3 users")
	}
	ctx := t.Context()
	admin, adminRaw, _, err := controldb.OpenDialector(controldb.Config{DSN: dsn})
	if err != nil {
		t.Fatal(err)
	}
	key := "capacity_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if err = admin.Exec("CREATE SCHEMA " + key).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		defer adminRaw.Close()
		if err := admin.Exec("DROP SCHEMA " + key + " CASCADE").Error; err != nil {
			t.Error(err)
		}
	})
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	query := u.Query()
	query.Set("search_path", key)
	u.RawQuery = query.Encode()
	auth := tenant.NewAuthenticator(uuid.NewString())
	model := &loadModel{}
	var pods [3]loadReplica
	for i := range pods {
		srv := httptest.NewUnstartedServer(nil)
		gdb, rawDB, _, err := controldb.Open(ctx, controldb.Config{DSN: u.String()})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rawDB.Close() })
		bus := redisstore.NewBackendWithOptions(redisstore.Options{Addr: addr, KeyPrefix: key})
		st, err := agent.NewStore(gdb, bus)
		if err != nil {
			t.Fatal(err)
		}
		id := fmt.Sprintf("load-%d", i)
		hub := runner.NewClusterHub("", runner.HubOptions{PodID: id, Directory: bus, PodPeerURL: "http://" + srv.Listener.Addr().String(), Authenticator: auth, InternalSecret: key})
		cp := NewAuthenticatedControlPlane(agent.New(st, nil, hub, agent.Config{Owner: id}), hub, model, auth)
		cp.TokenLimits.PerOrg = 2500000
		cp.TokenLimits.PerUser = 250000
		cp.SetAutoTidy(false, 0)
		cp.Sandboxes = cpTestSandboxes(t, auth, hub)
		cp.ensureBotStore()
		cp.ensureAppStore()
		srv.Config.Handler = cp.Handler()
		srv.Start()
		t.Cleanup(srv.Close)
		pods[i] = loadReplica{cp, "ws" + strings.TrimPrefix(srv.URL, "http")}
	}
	active := min(users-1, 100)
	clients := make([]loadClient, users)
	t.Cleanup(func() {
		for _, c := range clients {
			if c.conn != nil {
				c.conn.Close()
			}
		}
	})
	store := pods[0].cp.Agent.Store()
	for i := range clients {
		c := &clients[i]
		c.principal = tenant.Principal{OrgID: "org", UserID: fmt.Sprintf("user%d", i), ExpUnix: time.Now().Add(time.Hour).Unix()}
		if i <= active {
			b, err := pods[i%3].cp.createBotWithPrimarySession(ctx, c.principal, bot.CreateBotInput{Name: "Employee", Role: "swe", IsPrimary: true})
			if err != nil {
				t.Fatal(err)
			}
			c.sid = b.SessionID
		} else {
			s, err := store.CreateSession(ctx, agent.Session{OrgID: "org", UserID: c.principal.UserID})
			if err != nil {
				t.Fatal(err)
			}
			c.sid = s.SessionID
		}
	}
	loadPhase(t, "authenticated subscribe", users, min(32, users), func(i int) error {
		c := &clients[i]
		tok, err := auth.SignToken(c.principal)
		if err != nil {
			return err
		}
		c.conn, _, err = websocket.DefaultDialer.Dial(pods[i%3].url+"/ws/client", http.Header{"Authorization": {"Bearer " + tok}})
		if err != nil {
			return err
		}
		if err := c.conn.WriteJSON(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "session.subscribe", "params": map[string]any{"session_id": c.sid}}); err != nil {
			return err
		}
		return c.read("")
	})
	loadPhase(t, "cross-replica live event", users, min(64, users), func(i int) error {
		c := &clients[i]
		if _, err := pods[(i+1)%3].cp.Agent.Store().AppendEvent(ctx, c.sid, "", "capacity_probe", map[string]int{"i": i}); err != nil {
			return err
		}
		return c.read("capacity_probe")
	})
	gdb := pods[0].cp.GDB
	var peakPending, peakLoops int
	sample := func() {
		var pending, loops int64
		if err := gdb.Model(&controldb.AgentInboxRecord{}).Where("status IN ?", []string{"pending", "processing"}).Count(&pending).Error; err != nil {
			t.Error(err)
		}
		if err := gdb.Model(&controldb.AgentSessionRecord{}).Where("loop_owner <> ''").Count(&loops).Error; err != nil {
			t.Error(err)
		}
		peakPending = max(peakPending, int(pending))
		peakLoops = max(peakLoops, int(loops))
	}
	stop := make(chan struct{})
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		tick := time.NewTicker(20 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-stop:
				return
			case <-tick.C:
				sample()
			}
		}
	}()
	func() {
		defer func() { close(stop); <-exited }()
		loadPhase(t, "turn.submit to turn_completed", active, active, func(i int) error {
			c := &clients[i]
			if err := c.conn.WriteJSON(map[string]any{"jsonrpc": "2.0", "id": 2, "method": "turn.submit", "params": map[string]any{"session_id": c.sid, "prompt": "report", "client_message_id": "load"}}); err != nil {
				return err
			}
			return c.read(api.EventTurnCompleted)
		})
	}()
	waitFor(t, "loop leases released", func() bool {
		var n int64
		return gdb.Model(&controldb.AgentSessionRecord{}).Where("loop_owner <> ''").Count(&n).Error == nil && n == 0
	})
	var outCounts struct {
		Reports int64
		Unique  int64
	}
	if err := gdb.Raw(`SELECT COUNT(*) AS reports, COUNT(DISTINCT session_id) AS unique FROM agent_messages WHERE direction = 'out'`).Scan(&outCounts).Error; err != nil {
		t.Fatal(err)
	}
	var backlog int64
	if err := gdb.Model(&controldb.AgentInboxRecord{}).Where("status IN ?", []string{"pending", "processing"}).Count(&backlog).Error; err != nil {
		t.Fatal(err)
	}
	reports, unique := int(outCounts.Reports), int(outCounts.Unique)
	t.Logf("peak_pending_or_processing=%d peak_leases=%d backlog=%d reports=%d duplicates=%d model_calls=%d", peakPending, peakLoops, backlog, reports, reports-unique, model.calls.Load())
	if unique != active || reports != active || backlog != 0 || model.calls.Load() != int64(active*2) {
		t.Fatal("active work did not converge")
	}
	testForwardedTools(t, pods, clients[0], bin, auth)

	c := &clients[active]
	// Use production timing for the full recovery drill.
	lease, interval := 1500*time.Millisecond, 250*time.Millisecond
	if os.Getenv("VBOT_LOAD_REAL_LEASE") == "1" {
		lease, interval = time.Minute, 15*time.Second
	}
	if _, _, err := store.Enqueue(ctx, agent.InboxItem{SessionID: c.sid, Kind: agent.KindSystem, Sender: "system", Text: "resume"}); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if ok, err := store.TryAcquire(ctx, c.sid, "lost", lease.Milliseconds()); !ok || err != nil {
		t.Fatal(err)
	}
	if claimed, err := store.ClaimDue(ctx, c.sid, "lost-turn", time.Now().UnixMilli()); err != nil || len(claimed) != 1 {
		t.Fatal(claimed, err)
	}
	for _, pod := range pods[1:] {
		pod.cp.StartScheduler(ctx, interval)
	}
	if err := c.read(api.EventTurnCompleted); err != nil {
		t.Fatal(err)
	}
	lag := time.Since(start)
	t.Logf("abandoned inbox recovery=%v residual_lease=%v tick=%v", lag, lease, interval)
	waitFor(t, "recovered loop release", func() bool {
		var n int64
		return gdb.Model(&controldb.AgentSessionRecord{}).Where("loop_owner <> ''").Count(&n).Error == nil && n == 0
	})
	if lag < lease || len(sentToUser(t, pods[1].cp, c.sid)) != 1 {
		t.Fatal("premature or duplicate recovery")
	}
}

func testForwardedTools(t *testing.T, pods [3]loadReplica, c loadClient, bin string, auth *tenant.Authenticator) {
	t.Helper()
	dir := t.TempDir()
	owner := c.principal
	owner.RunnerID = "vm_load"
	token, err := auth.SignToken(owner)
	if err != nil {
		t.Fatal(err)
	}
	runCtx, cancel := context.WithCancel(t.Context())
	defer cancel()
	proc := exec.CommandContext(runCtx, bin, "--connect", pods[0].url+"/ws/runner", "--once", "--mode", "vm", "--runner-id", owner.RunnerID, "--workspace", dir, "--token", token)
	proc.Stderr = os.Stderr
	if err := proc.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cancel(); _ = proc.Wait() }()
	ctx, stop := context.WithTimeout(tenant.WithPrincipal(t.Context(), c.principal), time.Minute)
	defer stop()
	if err := pods[1].cp.Runners.WaitForRunner(ctx, owner.RunnerID); err != nil {
		t.Fatal(err)
	}
	const calls = 96
	loadPhase(t, "remote bash.exec", calls, 24, func(i int) error {
		id := fmt.Sprintf("tool-%d", i)
		raw, _ := json.Marshal(map[string]string{"command": "printf x >> " + id})
		out, err := pods[1+i%2].cp.Runners.ExecuteTool(ctx, owner.RunnerID, protocol.ToolExecuteParams{SessionID: c.sid, ExecutionID: id, IdempotencyKey: id, ToolName: "bash.exec", Arguments: raw, TimeoutMs: 10000}, nil)
		if err != nil {
			return err
		}
		if out.Status != protocol.ToolStatusOk {
			return errors.New(out.Output)
		}
		return nil
	})
	extra := 0
	for i := range calls {
		body, err := os.ReadFile(filepath.Join(dir, fmt.Sprintf("tool-%d", i)))
		if err != nil || len(body) < 1 {
			t.Fatalf("missing effect %d: %v", i, err)
		}
		extra += len(body) - 1
	}
	t.Logf("tool effects=%d duplicates=%d", calls, extra)
	if extra > 0 {
		t.Fatal("duplicate tool effects")
	}
}
