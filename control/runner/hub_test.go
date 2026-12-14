package runner

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/control/storage/cluster"
	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/gorilla/websocket"
)

func TestRunnerWSRejectsBrowserOrigin(t *testing.T) {
	hub := NewHub("")
	srv := httptest.NewServer(http.HandlerFunc(hub.ServeWS))
	t.Cleanup(srv.Close)
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")

	hdr := http.Header{}
	hdr.Set("Origin", "https://evil.example")
	conn, resp, err := websocket.DefaultDialer.Dial(wsURL, hdr)
	if err == nil {
		_ = conn.Close()
		t.Fatal("expected /ws/runner to reject browser WebSocket upgrade carrying Origin header")
	}
	if resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for non-empty Origin, got resp=%+v err=%v", resp, err)
	}

	okConn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("expected non-browser runner without Origin to connect, got %v", err)
	}
	_ = okConn.Close()
}

// fakeRunner connects to the hub over a real WebSocket; handle answers the
// hub's calls (tool.execute…).
type fakeRunner struct {
	peer *protocol.Peer
	ctx  context.Context
}

func connect(t *testing.T, hub *Hub, handle protocol.RequestHandler) *fakeRunner {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(hub.ServeWS))
	t.Cleanup(srv.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	peer := protocol.NewPeer(conn, handle, nil)
	t.Cleanup(peer.Close)
	go peer.Serve(ctx)
	return &fakeRunner{peer: peer, ctx: ctx}
}

func (r *fakeRunner) register(p protocol.RunnerRegisterParams) (protocol.RunnerRegisterResult, error) {
	var res protocol.RunnerRegisterResult
	err := r.peer.Call(r.ctx, "runner.register", p, &res)
	return res, err
}

func mustPublished(t *testing.T, hub *Hub, runnerID string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := hub.WaitForRunner(ctx, runnerID); err != nil {
		t.Fatal(err)
	}
}

func TestRegisterNegotiation(t *testing.T) {
	t.Run("unsupported major is refused and not routable", func(t *testing.T) {
		hub := NewHub("")
		_, err := connect(t, hub, nil).register(protocol.RunnerRegisterParams{RunnerID: "future", Mode: protocol.RunnerModeCloudVM, ProtocolVersion: "2.0"})
		var rpcErr *protocol.RpcError
		if !errors.As(err, &rpcErr) || rpcErr.Code != protocol.CodeProtocolUnsupported || !strings.Contains(rpcErr.Message, "upgrade") {
			t.Fatalf("got %v", err)
		}
		if _, ok := hub.RunnerInfo(context.Background(), "future"); ok {
			t.Fatal("a refused runner must not be routable")
		}
	})

	t.Run("1.1 runner: reported sandbox flag and capabilities, shared with peer pods", func(t *testing.T) {
		dir := cluster.NewMemoryRunnerDirectory()
		hub := NewClusterHub("", HubOptions{PodID: "pod", Directory: dir})
		no := false
		res, err := connect(t, hub, nil).register(protocol.RunnerRegisterParams{
			RunnerID: "r", Mode: protocol.RunnerModeCloudVM, ProtocolVersion: "1.1", Sandboxed: &no, Capabilities: []string{"fs.read"},
		})
		if err != nil || res.ServerVersion != protocol.CoreVersion || res.ProtocolVersion != protocol.ProtocolVersion {
			t.Fatalf("%+v %v", res, err)
		}
		mustPublished(t, hub, "r")
		info, _ := hub.RunnerInfo(context.Background(), "r")
		route, _, _ := dir.GetRoute(context.Background(), "r")
		for _, v := range []struct {
			sandboxed bool
			proto     string
			caps      []string
		}{{info.Sandboxed, info.ProtocolVersion, info.Capabilities}, {route.Sandboxed, route.ProtocolVersion, route.Capabilities}} {
			if v.sandboxed || v.proto != "1.1" || !slices.Equal(v.caps, []string{"fs.read"}) {
				t.Fatalf("info %+v route %+v", info, route)
			}
		}
	})

	t.Run("1.0 runner: no new fields, implied capabilities", func(t *testing.T) {
		hub := NewHub("")
		r := connect(t, hub, nil)
		var raw json.RawMessage
		if err := r.peer.Call(r.ctx, "runner.register", protocol.RunnerRegisterParams{RunnerID: "old", Mode: protocol.RunnerModeDesktopLocal, Capabilities: []string{"fs.read"}}, &raw); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), "protocol_version") {
			t.Fatalf("a 1.0 runner must not get protocol_version: %s", raw)
		}
		mustPublished(t, hub, "old")
		info, _ := hub.RunnerInfo(context.Background(), "old")
		if info.ProtocolVersion != protocol.LegacyProtocolVersion || info.Sandboxed || !slices.Contains(info.Capabilities, "bash.background") || slices.Contains(info.Capabilities, "worktree") {
			t.Fatalf("%+v", info)
		}
	})
}

// The Rust runner reads frames until its registration result arrives, so the
// hub must not route calls to it before that response is written.
func TestRunnerRoutableOnlyAfterRegisterResponse(t *testing.T) {
	for i := 0; i < 30; i++ {
		hub := NewHub("")
		srv := httptest.NewServer(http.HandlerFunc(hub.ServeWS))
		conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http"), nil)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		go func() {
			if hub.WaitForRunner(ctx, "r") == nil {
				_, _ = hub.ExecuteTool(ctx, "r", protocol.ToolExecuteParams{ToolName: "fs.read", Arguments: json.RawMessage(`{}`)}, nil)
			}
		}()
		_ = conn.WriteJSON(protocol.RawFrame{JSONRPC: "2.0", ID: json.RawMessage(`"reg"`), Method: "runner.register",
			Params: json.RawMessage(`{"runner_id":"r","mode":"cloud_vm","capabilities":["fs.read"]}`)})
		var first protocol.RawFrame
		if err := conn.ReadJSON(&first); err != nil {
			t.Fatal(err)
		}
		if !first.IsResponse() || string(first.ID) != `"reg"` {
			t.Fatalf("round %d: runner got %q before its registration result", i, first.Method)
		}
		cancel()
		conn.Close()
		srv.Close()
	}
}

func TestExecuteToolWireNameAndCapability(t *testing.T) {
	hub := NewHub("")
	got := make(chan string, 4)
	r := connect(t, hub, func(_ context.Context, _ string, params json.RawMessage) (any, *protocol.RpcError) {
		var p protocol.ToolExecuteParams
		_ = json.Unmarshal(params, &p)
		got <- p.ToolName
		return protocol.ToolExecuteResult{ExecutionID: p.ExecutionID, Status: protocol.ToolStatusOk}, nil
	})
	if _, err := r.register(protocol.RunnerRegisterParams{RunnerID: "r", Mode: protocol.RunnerModeCloudVM, ProtocolVersion: "1.1", Capabilities: []string{"fs.read", "bash.background"}}); err != nil {
		t.Fatal(err)
	}
	mustPublished(t, hub, "r")
	for model, wire := range map[string]string{"Read": "fs.read", "TaskOutput": "bash.task_output"} {
		if _, err := hub.ExecuteTool(r.ctx, "r", protocol.ToolExecuteParams{ToolName: model, Arguments: json.RawMessage(`{}`)}, nil); err != nil {
			t.Fatal(err)
		}
		if name := <-got; name != wire {
			t.Errorf("%s sent as %q, want %q", model, name, wire)
		}
	}
	res, err := hub.ExecuteTool(r.ctx, "r", protocol.ToolExecuteParams{ToolName: "Bash", Arguments: json.RawMessage(`{"command":"id"}`)}, nil)
	if err != nil || res.Status != protocol.ToolStatusError || !strings.Contains(res.Output, `missing capability "bash.exec"`) {
		t.Fatalf("%+v %v", res, err)
	}
	select {
	case name := <-got:
		t.Fatalf("runner received %s without the capability", name)
	default:
	}
}

type countingDirectory struct {
	*cluster.MemoryRunnerDirectory
	refreshes atomic.Int32
}

func (d *countingDirectory) RefreshRoute(ctx context.Context, r cluster.RunnerRoute, ttl time.Duration) error {
	d.refreshes.Add(1)
	return d.MemoryRunnerDirectory.RefreshRoute(ctx, r, ttl)
}

// A runner that reconnects replaces its old connection; the old one's cleanup
// and heartbeats must not touch the new route.
func TestReconnectKeepsNewRoute(t *testing.T) {
	dir := &countingDirectory{MemoryRunnerDirectory: cluster.NewMemoryRunnerDirectory()}
	hub := NewClusterHub("", HubOptions{PodID: "pod", Directory: dir})
	closed := make(chan int32, 2)
	var conns atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := conns.Add(1)
		hub.ServeWS(w, r)
		closed <- n
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	dial := func() (*protocol.Peer, string) {
		conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http"), nil)
		if err != nil {
			t.Fatal(err)
		}
		peer := protocol.NewPeer(conn, nil, nil)
		t.Cleanup(peer.Close)
		go peer.Serve(ctx)
		var res protocol.RunnerRegisterResult
		if err := peer.Call(ctx, "runner.register", protocol.RunnerRegisterParams{RunnerID: "same", Mode: protocol.RunnerModeDesktopLocal}, &res); err != nil {
			t.Fatal(err)
		}
		return peer, res.LeaseID
	}
	_, oldLease := dial()
	current, newLease := dial()
	select {
	case n := <-closed:
		if n != 1 {
			t.Fatal("the new connection was closed")
		}
	case <-ctx.Done():
		t.Fatal("the replaced connection was not closed")
	}
	if route, ok, _ := dir.GetRoute(ctx, "same"); !ok || route.LeaseID != newLease {
		t.Fatalf("route after reconnect: %+v %v", route, ok)
	}
	// A call after a notification acts as a barrier: the hub handles frames in order.
	heartbeat := func(lease string) {
		_ = current.Notify("runner.heartbeat", protocol.RunnerHeartbeatParams{RunnerID: "same", LeaseID: lease})
		_ = current.Call(ctx, "barrier", map[string]string{}, nil)
	}
	heartbeat(oldLease)
	if n := dir.refreshes.Load(); n != 0 {
		t.Fatalf("a stale lease refreshed the route %d times", n)
	}
	heartbeat(newLease)
	if n := dir.refreshes.Load(); n != 1 {
		t.Fatalf("current lease refreshes = %d", n)
	}
}

// A device token may only register its own runner id, or the id derived from
// it and the SHA-256 of the workspace path (the desktop's contract).
func TestDeviceTokenWorkspaceIdentity(t *testing.T) {
	const derived = "device::workspace::c52ddf65534b7b46035084358ab7902be4bfef220bdb503ac7039cc861905b05" // "/workspace"
	auth := tenant.NewAuthenticator("device-secret")
	userToken, _ := auth.SignToken(tenant.Principal{OrgID: "org", UserID: "user", ExpUnix: time.Now().Add(time.Hour).Unix()})
	if _, err := connect(t, NewClusterHub("", HubOptions{Authenticator: auth}), nil).register(protocol.RunnerRegisterParams{RunnerID: "vm-user", Mode: protocol.RunnerModeCloudVM, AuthToken: userToken}); err == nil {
		t.Fatal("user login token registered as cloud VM")
	}
	token, _ := auth.SignToken(tenant.Principal{OrgID: "org", UserID: "user", RunnerID: "device", ExpUnix: time.Now().Add(time.Hour).Unix()})
	for _, c := range []struct {
		name, id, root string
		mode           protocol.RunnerMode
		ok             bool
	}{
		{"token runner id", "device", "/workspace", protocol.RunnerModeDesktopLocal, true},
		{"derived id", derived, "/workspace", protocol.RunnerModeDesktopLocal, true},
		{"utf-8 path", "device::workspace::4b34309d85d778b72cb4eb42dc8b9fc8868d84dd25d7e92fd2ed789c2ec8f8ae", "/工作区/项目", protocol.RunnerModeDesktopLocal, true},
		{"other path", derived, "/other", protocol.RunnerModeDesktopLocal, false},
		{"made-up suffix", "device::workspace::other", "/workspace", protocol.RunnerModeDesktopLocal, false},
		{"other base", strings.Replace(derived, "device::", "another::", 1), "/workspace", protocol.RunnerModeDesktopLocal, false},
		{"cloud mode", derived, "/workspace", protocol.RunnerModeCloudVM, false},
		{"no path", derived, "", protocol.RunnerModeDesktopLocal, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := connect(t, NewClusterHub("", HubOptions{Authenticator: auth}), nil).register(protocol.RunnerRegisterParams{RunnerID: c.id, WorkspaceRoot: c.root, Mode: c.mode, AuthToken: token})
			if (err == nil) != c.ok {
				t.Fatalf("ok=%v err=%v", c.ok, err)
			}
		})
	}
}

// Peer-pod forwarding fails closed without the shared secret.
func TestInternalForwardNeedsSecret(t *testing.T) {
	call := func(hub *Hub, secret string) int {
		req := httptest.NewRequest(http.MethodPost, "/internal/runner-rpc", strings.NewReader(`{"runner_id":"r","method":"tool.execute","params":{}}`))
		req.Header.Set("X-VCoder-Internal-Secret", secret)
		rec := httptest.NewRecorder()
		hub.ServeInternalForward(rec, req)
		return rec.Code
	}
	for _, configured := range []string{"", "peer-secret"} {
		hub := NewClusterHub("", HubOptions{InternalSecret: configured})
		for _, sent := range []string{"", "wrong"} {
			if code := call(hub, sent); code != http.StatusUnauthorized {
				t.Fatalf("configured=%q sent=%q: %d", configured, sent, code)
			}
		}
	}
	if code := call(NewClusterHub("", HubOptions{InternalSecret: "peer-secret"}), "peer-secret"); code != http.StatusNotFound {
		t.Fatalf("an authenticated call should reach the runner lookup, got %d", code)
	}
}
