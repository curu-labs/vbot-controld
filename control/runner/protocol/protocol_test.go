package protocol

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	agentrpc "github.com/curu-labs/vbot-controld/control/runner/protocol/spec"
	"github.com/gorilla/websocket"
)

func TestOpCatalogue(t *testing.T) {
	ops := Ops()
	category := map[string]ToolCategory{
		"fs.read": CategoryRead, "fs.read_raw": CategoryRead, "search.glob": CategoryRead, "search.grep": CategoryRead, "bash.task_output": CategoryRead,
		"fs.write": CategoryEdit, "fs.write_raw": CategoryEdit, "fs.edit": CategoryEdit,
		"bash.exec": CategoryExec, "bash.task_stop": CategoryExec,
	}
	for _, name := range []string{"worktree.enter", "worktree.exit", "EnterWorktree", "ExitWorktree"} {
		if ops.Supports(name, []string{"worktree"}) {
			t.Errorf("office control plane would route %q", name)
		}
	}
	all := ops.All()
	if len(all) != len(category) {
		t.Fatalf("catalogue has %d operations, want %d", len(all), len(category))
	}
	for _, o := range all {
		if o.Category != category[o.Name] {
			t.Errorf("%s: category %q want %q", o.Name, o.Category, category[o.Name])
		}
	}
	for name, want := range map[string]string{"Read": "fs.read", "Bash": "bash.exec", "TaskOutput": "bash.task_output"} {
		if o, ok := ops.Lookup(name); !ok || o.Name != want {
			t.Errorf("Lookup(%q) = %q", name, o.Name)
		}
	}
	for _, c := range []struct{ name, proto, want string }{
		{"TaskOutput", "1.1", "bash.task_output"},
		{"TaskOutput", "", "TaskOutput"}, // 1.0 runners dispatch the legacy name
		{"Read", "", "fs.read"},
		{"mcp__x__y", "1.1", "mcp__x__y"},
	} {
		if got := ops.WireName(c.name, c.proto); got != c.want {
			t.Errorf("WireName(%q, %q) = %q want %q", c.name, c.proto, got, c.want)
		}
	}
	legacy := ops.Capabilities([]string{"fs.read", "bash.exec"}, "")
	if !slices.Contains(legacy, "bash.background") || slices.Contains(legacy, "worktree") {
		t.Errorf("1.0 runners imply the legacy-named capabilities: %v", legacy)
	}
	if got := ops.Capabilities([]string{"fs.read"}, "1.1"); !slices.Equal(got, []string{"fs.read"}) {
		t.Errorf("1.1 capabilities are taken as reported: %v", got)
	}
	for name, want := range map[string]bool{"Read": true, "Bash": false, "TaskOutput": false, "mcp__x__y": false} {
		if got := ops.Supports(name, []string{"fs.read"}); got != want {
			t.Errorf("Supports(%q) = %v", name, got)
		}
	}
}

func TestActivityStep(t *testing.T) {
	for _, c := range []struct{ op, args, want string }{
		{"fs.read", `{"file_path":"src/main.go","limit":10}`, "Reading src/main.go"},
		{"bash.exec", `{"command":"go test ./...\necho done"}`, "Running go test ./..."},
		{"bash.exec", `{"command":"` + strings.Repeat("x", 100) + `"}`, "Running " + strings.Repeat("x", 79) + "…"},
		{"bash.task_output", `{"task_id":7}`, "Checking background task 7"},
		{"fs.write", `not json`, "Writing"},
	} {
		o, _ := Ops().Lookup(c.op)
		if got := o.ActivityStep(json.RawMessage(c.args)); got != c.want {
			t.Errorf("%s %s: %q want %q", c.op, c.args, got, c.want)
		}
	}
}

func TestOpCatalogueRejectsBadFiles(t *testing.T) {
	good := `{"name":"x.y","model_names":["X"],"capability":"x","effect":"none","category":"read","activity":"Reading {path}","args":{"properties":{"path":{}}}}`
	for name, body := range map[string]string{
		"x.y.json": strings.Replace(good, `"category":"read"`, `"category":"exec"`, 1), // read-only must be read
		"x.y.jsn":  good,                                                               // ignored: not json
		"z.json":   good,                                                               // file name must match
	} {
		_, err := loadOps(fstest.MapFS{"tools/" + name: {Data: []byte(body)}}, "tools")
		if (err == nil) != (name == "x.y.jsn") {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	bad := strings.Replace(good, "{path}", "{file_path}", 1)
	if _, err := loadOps(fstest.MapFS{"tools/x.y.json": {Data: []byte(bad)}}, "tools"); err == nil {
		t.Error("an activity placeholder must name an argument")
	}
}

func TestProtocolNegotiation(t *testing.T) {
	for _, v := range []string{"", "1.0", "1.1", "1.7", "v1.3.0"} {
		if rej := CheckRunnerProtocol(v); rej != nil {
			t.Errorf("%q refused: %v", v, rej)
		}
	}
	for v, upgrade := range map[string]string{"2.0": "server", "0.9": "runner"} {
		rej := CheckRunnerProtocol(v)
		var data ProtocolRejection
		if rej == nil || rej.Code != CodeProtocolUnsupported || json.Unmarshal(rej.Data, &data) != nil || data.Upgrade != upgrade {
			t.Errorf("%s: %+v", v, rej)
		}
	}
	if rej := CheckRunnerProtocol("one"); rej == nil || rej.Code != CodeInvalidParams {
		t.Errorf("garbage version: %+v", rej)
	}
	if !atLeast("", "1.0") || atLeast("", "1.1") || !atLeast("1.2", "1.1") || atLeast("2.0", "1.1") == false {
		t.Error("atLeast")
	}
}

// The golden frames are what both controld and the Rust runner must accept.
func TestGoldenFrames(t *testing.T) {
	var golden map[string]json.RawMessage
	if err := json.Unmarshal(agentrpc.GoldenVectors, &golden); err != nil {
		t.Fatal(err)
	}
	frame := func(key string, params any) RawFrame {
		t.Helper()
		var f RawFrame
		if err := json.Unmarshal(golden[key], &f); err != nil {
			t.Fatalf("%s: %v", key, err)
		}
		if params != nil {
			if err := json.Unmarshal(f.Params, params); err != nil {
				t.Fatalf("%s params: %v", key, err)
			}
		}
		return f
	}

	var vmReg RunnerRegisterParams
	if f := frame("runner_register_cloud_vm_request", &vmReg); !f.IsRequest() || f.Method != "runner.register" ||
		vmReg.Mode != RunnerModeCloudVM || vmReg.ProtocolVersion != ProtocolVersion || vmReg.Sandboxed == nil || !*vmReg.Sandboxed || !vmReg.IsSandboxed() {
		t.Fatalf("cloud_vm register: %+v %+v", f, vmReg)
	}
	var reg RunnerRegisterParams
	if f := frame("runner_register_desktop_local_request", &reg); !f.IsRequest() || f.Method != "runner.register" ||
		reg.Mode != RunnerModeDesktopLocal || reg.ProtocolVersion != ProtocolVersion || reg.Sandboxed == nil || *reg.Sandboxed || reg.IsSandboxed() {
		t.Fatalf("desktop_local register: %+v %+v", f, reg)
	}
	for _, caps := range [][]string{vmReg.Capabilities, reg.Capabilities} {
		for _, c := range caps {
			known := c == "workspace.snapshot" || c == "pty" || slices.ContainsFunc(Ops().All(), func(o Op) bool { return o.Capability == c })
			if !known {
				t.Errorf("golden capability %q is not in the catalogue", c)
			}
		}
	}
	var legacy RunnerRegisterParams
	frame("runner_register_request_legacy_1_0", &legacy)
	if legacy.ProtocolVersion != "" || CheckRunnerProtocol(legacy.ProtocolVersion) != nil || !legacy.IsSandboxed() {
		t.Fatalf("a 1.0 cloud runner is accepted and sandboxed: %+v", legacy)
	}
	var legacyResp struct {
		Result map[string]any `json:"result"`
	}
	_ = json.Unmarshal(golden["runner_register_response_legacy_1_0"], &legacyResp)
	if _, has := legacyResp.Result["protocol_version"]; has {
		t.Fatal("a 1.0 runner gets no protocol_version")
	}
	var rejected struct {
		Error RpcError `json:"error"`
	}
	_ = json.Unmarshal(golden["runner_register_rejected"], &rejected)
	want := CheckRunnerProtocol("2.0")
	compact := func(raw json.RawMessage) string {
		var v ProtocolRejection
		_ = json.Unmarshal(raw, &v)
		b, _ := json.Marshal(v)
		return string(b)
	}
	if rejected.Error.Code != want.Code || rejected.Error.Message != want.Message || compact(rejected.Error.Data) != compact(want.Data) {
		t.Fatalf("golden rejection drifted:\n got %s %s\nwant %s %s", rejected.Error.Message, rejected.Error.Data, want.Message, want.Data)
	}

	var exec ToolExecuteParams
	frame("tool_execute_request", &exec)
	if exec.ToolName != "fs.edit" || exec.IdempotencyKey == "" {
		t.Fatalf("tool.execute: %+v", exec)
	}
	var bgExec ToolExecuteParams
	frame("tool_execute_background_bash_request", &bgExec)
	if bgExec.ToolName != "bash.exec" || bgExec.IdempotencyKey == "" {
		t.Fatalf("tool.execute background: %+v", bgExec)
	}
	var cancel ToolCancelParams
	frame("tool_cancel_request", &cancel)
	if cancel.ExecutionID != "exec_42" {
		t.Fatalf("tool.cancel: %+v", cancel)
	}
	var stream ToolStreamParams
	if f := frame("tool_stream_notification", &stream); !f.IsNotification() || stream.Stream != "stdout" || stream.Seq != 1 {
		t.Fatalf("tool.stream: %+v %+v", f, stream)
	}
}

// peers connects two Peers over a real WebSocket.
func peers(t *testing.T, serverReq, clientReq RequestHandler, serverNotify NotificationHandler) (server, client *Peer) {
	t.Helper()
	got := make(chan *Peer, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			return
		}
		p := NewPeer(ws, serverReq, serverNotify)
		got <- p
		_ = p.Serve(context.Background())
	}))
	t.Cleanup(srv.Close)
	ws, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	client = NewPeer(ws, clientReq, nil)
	go func() { _ = client.Serve(context.Background()) }()
	t.Cleanup(client.Close)
	return <-got, client
}

func TestPeerBothWays(t *testing.T) {
	notes := make(chan string, 4)
	echo := func(_ context.Context, method string, params json.RawMessage) (any, *RpcError) {
		if method == "fail" {
			return nil, &RpcError{Code: CodeInvalidParams, Message: "no"}
		}
		return map[string]any{"method": method, "params": params}, nil
	}
	server, client := peers(t, echo, echo, func(method string, _ json.RawMessage) { notes <- method })
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	var out struct{ Method string }
	if err := client.Call(ctx, "up", map[string]int{"n": 1}, &out); err != nil || out.Method != "up" {
		t.Fatalf("client→server: %+v %v", out, err)
	}
	if err := server.Call(ctx, "down", nil, &out); err != nil || out.Method != "down" {
		t.Fatalf("server→client over the same socket: %+v %v", out, err)
	}
	var rpcErr *RpcError
	if err := client.Call(ctx, "fail", nil, nil); !errors.As(err, &rpcErr) || rpcErr.Code != CodeInvalidParams {
		t.Fatalf("error response: %v", err)
	}
	_ = client.Notify("first", nil)
	_ = client.Notify("second", nil)
	if a, b := <-notes, <-notes; a != "first" || b != "second" {
		t.Fatalf("notifications out of order: %s %s", a, b)
	}

	client.Close()
	<-server.Done()
	if err := server.Call(ctx, "late", nil, nil); !errors.Is(err, ErrPeerClosed) {
		t.Fatalf("call on a closed peer: %v", err)
	}
}

// AfterResponse runs only after the answer is on the wire, and a call pending
// when the connection drops fails instead of hanging.
func TestPeerAfterResponseAndDrop(t *testing.T) {
	answered := make(chan struct{})
	afterRan := make(chan bool, 1)
	block := make(chan struct{})
	server, client := peers(t, func(_ context.Context, method string, _ json.RawMessage) (any, *RpcError) {
		if method == "hang" {
			<-block
			return nil, nil
		}
		return AfterResponse{Result: "ok", After: func() {
			select {
			case <-answered:
				afterRan <- true
			case <-time.After(time.Second):
				afterRan <- false
			}
		}}, nil
	}, nil, nil)
	defer close(block)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var res string
	if err := client.Call(ctx, "register", nil, &res); err != nil || res != "ok" {
		t.Fatal(res, err)
	}
	close(answered)
	if !<-afterRan {
		t.Fatal("After ran before the response arrived")
	}

	done := make(chan error, 1)
	go func() { done <- client.Call(ctx, "hang", nil, nil) }()
	time.Sleep(50 * time.Millisecond)
	server.Close()
	if err := <-done; !errors.Is(err, ErrPeerClosed) {
		t.Fatalf("pending call after drop: %v", err)
	}
}
