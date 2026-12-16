package e2e

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/api"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/runner"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/control/storage/cluster"
	"github.com/curu-labs/vbot-controld/control/transport"
	"github.com/curu-labs/vbot-controld/control/transport/response"
	providersvc "github.com/curu-labs/vbot-controld/sandbox-provider/service"
	"github.com/curu-labs/vbot-controld/tenant"
)

// chanListener feeds both OS pipe connections (from child `vbot-runner`) and `net.Pipe()`
// client connections into standard `http.Server` + `gorilla/websocket` without requiring TCP ports.
type chanListener struct {
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newChanListener() *chanListener {
	return &chanListener{
		conns:  make(chan net.Conn, 16),
		closed: make(chan struct{}),
	}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *chanListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *chanListener) Addr() net.Addr {
	return &net.UnixAddr{Name: "inproc", Net: "unix"}
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

// so `http.Server` + `gorilla/websocket` perform a genuine RFC 6455 WebSocket upgrade over stdio pipes.
// bridgeSubprocessStdio bridges a child process's stdout/stdin pipes onto a `net.Pipe()`
// so `net/http`'s `Hijack()` deadline cancellation (`SetReadDeadline`) works natively.
func bridgeSubprocessStdio(r io.ReadCloser, w io.WriteCloser) net.Conn {
	srvConn, proxyConn := net.Pipe()
	go func() {
		_, _ = io.Copy(proxyConn, r)
		_ = proxyConn.Close()
	}()
	go func() {
		_, _ = io.Copy(w, proxyConn)
		_ = w.Close()
	}()
	return srvConn
}

// requireRunnerBin returns the path of a `vbot-runner` binary supplied via
// VBOT_RUNNER_BIN (falling back to legacy VCODER_RUNNER_BIN). The runner is
// built from github.com/curu-labs/agent-core (slated to rename to vbot-runner).
// Locally the tests are skipped when the variable is unset.
func requireRunnerBin(t *testing.T) string {
	t.Helper()
	bin := strings.TrimSpace(os.Getenv("VBOT_RUNNER_BIN"))
	envName := "VBOT_RUNNER_BIN"
	if bin == "" {
		bin = strings.TrimSpace(os.Getenv("VCODER_RUNNER_BIN"))
		envName = "VCODER_RUNNER_BIN"
	}
	if bin == "" {
		t.Skip("VBOT_RUNNER_BIN not set; skipping real vbot-runner E2E test")
	}
	st, err := os.Stat(bin)
	if err != nil {
		t.Fatalf("%s=%q is not accessible: %v", envName, bin, err)
	}
	if st.IsDir() {
		t.Fatalf("%s=%q is a directory, expected an executable", envName, bin)
	}
	return bin
}

var e2eDBSeq atomic.Int64

// openE2EStore opens an agent store on a private in-memory SQLite database.
func openE2EStore(t *testing.T, bus cluster.EventBus) *agent.Store {
	t.Helper()
	gdb, rawDB, _, err := controldb.Open(context.Background(), controldb.Config{
		DSN: fmt.Sprintf("file:e2e%d?mode=memory&cache=shared", e2eDBSeq.Add(1)),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rawDB.Close() })
	st, err := agent.NewStore(gdb, bus)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// serveE2E serves h over an in-process listener.
func serveE2E(t *testing.T, h http.Handler) *chanListener {
	t.Helper()
	ln := newChanListener()
	srv := &http.Server{Handler: h}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = ln.Close()
		_ = srv.Close()
	})
	return ln
}

// startRustRunner spawns the real vbot-runner and connects it to ln over stdio.
func startRustRunner(t *testing.T, bin string, ln *chanListener, args ...string) *syncBuffer {
	t.Helper()
	ctx, stop := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, bin, append([]string{"--connect", "ws+stdio:///ws/runner", "--once"}, args...)...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	stderr := &syncBuffer{}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start rust vbot-runner: %v", err)
	}
	t.Cleanup(func() {
		stop()
		_ = cmd.Wait()
	})
	ln.conns <- bridgeSubprocessStdio(stdout, stdin)
	return stderr
}

func waitRunner(t *testing.T, hub *runner.Hub, runnerID string, stderr *syncBuffer) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if err := hub.WaitForRunner(ctx, runnerID); err != nil {
		t.Fatalf("runner %s did not register in time: %v (stderr: %s)", runnerID, err, stderr.String())
	}
}

// e2eClient is a C2 v3 HTTP REST + SSE client that records session events.
type e2eClient struct {
	httpClient *http.Client
	baseURL    string
	bearer     string
	origin     string
	events     chan protocol.SessionEventParams
	mu         sync.Mutex
	all        []protocol.SessionEventParams
	sseCancel  context.CancelFunc
	sseResp    *http.Response
}

// e2eAuthn signs the tokens of the single-pod e2e control planes.
var e2eAuthn = tenant.NewAuthenticator("e2e-jwt-secret-0123456789abcdefghijkl")

// e2eToken is a JWT for the default e2e user.
func e2eToken(t *testing.T) string {
	t.Helper()
	tok, err := e2eAuthn.SignToken(tenant.Principal{OrgID: "org_default", UserID: "user_default", ExpUnix: time.Now().Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func dialE2EClient(t *testing.T, ln *chanListener, bearer string) *e2eClient {
	t.Helper()
	if bearer == "" {
		bearer = e2eToken(t)
	}
	hc := &http.Client{
		Transport: &http.Transport{
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				srvSide, cliSide := net.Pipe()
				ln.conns <- srvSide
				return cliSide, nil
			},
		},
	}
	c := &e2eClient{
		httpClient: hc,
		baseURL:    "http://localhost",
		bearer:     bearer,
		events:     make(chan protocol.SessionEventParams, 4096),
	}
	t.Cleanup(c.Close)
	return c
}

func newHTTPE2EClient(t *testing.T, baseURL, bearer, origin string) *e2eClient {
	t.Helper()
	c := &e2eClient{
		httpClient: &http.Client{},
		baseURL:    strings.TrimRight(baseURL, "/"),
		bearer:     bearer,
		origin:     origin,
		events:     make(chan protocol.SessionEventParams, 4096),
	}
	t.Cleanup(c.Close)
	return c
}

func (c *e2eClient) Close() {
	c.mu.Lock()
	cancel := c.sseCancel
	resp := c.sseResp
	c.sseCancel = nil
	c.sseResp = nil
	c.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
}

func (c *e2eClient) subscribeSSE(sessionID string, afterSeq uint64) error {
	c.Close()
	ctx, cancel := context.WithCancel(context.Background())
	u := fmt.Sprintf("%s/api/v1/sessions/%s/events", c.baseURL, url.PathEscape(sessionID))
	if afterSeq > 0 {
		u += fmt.Sprintf("?after_seq=%d", afterSeq)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		cancel()
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.bearer)
	if c.origin != "" {
		req.Header.Set("Origin", c.origin)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		cancel()
		return err
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		cancel()
		return fmt.Errorf("sse status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	c.mu.Lock()
	c.sseCancel = cancel
	c.sseResp = resp
	c.mu.Unlock()
	go func() {
		defer resp.Body.Close()
		scanner := bufio.NewScanner(resp.Body)
		scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
		var evName, data string
		for scanner.Scan() {
			line := scanner.Text()
			if line == "" {
				if evName == "session.event" && data != "" {
					var evt protocol.SessionEventParams
					if json.Unmarshal([]byte(data), &evt) == nil {
						c.mu.Lock()
						c.all = append(c.all, evt)
						c.mu.Unlock()
						select {
						case c.events <- evt:
						default:
						}
					}
				}
				evName, data = "", ""
				continue
			}
			if strings.HasPrefix(line, ":") {
				continue
			}
			if strings.HasPrefix(line, "event:") {
				evName = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
			} else if strings.HasPrefix(line, "data:") {
				part := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
				if data == "" {
					data = part
				} else {
					data += "\n" + part
				}
			}
		}
	}()
	return nil
}

func (c *e2eClient) call(t *testing.T, method string, params, out any) {
	t.Helper()
	if err := c.try(method, params, out); err != nil {
		t.Fatalf("%s: %v", method, err)
	}
}

func (c *e2eClient) try(method string, params, out any) error {
	var m map[string]any
	if params != nil {
		raw, _ := json.Marshal(params)
		_ = json.Unmarshal(raw, &m)
	}
	if m == nil {
		m = map[string]any{}
	}
	str := func(k string) string {
		if v, ok := m[k]; ok && v != nil {
			return fmt.Sprint(v)
		}
		return ""
	}
	esc := func(k string) string { return url.PathEscape(str(k)) }

	if method == "session.subscribe" {
		var afterSeq uint64
		if v, ok := m["after_seq"].(float64); ok && v > 0 {
			afterSeq = uint64(v)
		}
		return c.subscribeSSE(str("session_id"), afterSeq)
	}

	var httpMethod, path string
	var sendBody bool
	switch method {
	case "bot.create":
		httpMethod, path, sendBody = http.MethodPost, "/api/v1/bots", true
	case "bot.deliverables.list":
		httpMethod, path = http.MethodGet, "/api/v1/bots/"+esc("bot_id")+"/deliverables"
	case "session.history":
		httpMethod, path = http.MethodGet, "/api/v1/sessions/"+esc("session_id")+"/history"
	case "turn.submit":
		httpMethod, path, sendBody = http.MethodPost, "/api/v1/sessions/"+esc("session_id")+"/turns", true
	case "turn.cancel":
		httpMethod, path = http.MethodPost, "/api/v1/sessions/"+esc("session_id")+"/turns/cancel"
	case "tasks.cancel":
		httpMethod, path = http.MethodPost, "/api/v1/sessions/"+esc("session_id")+"/tasks/"+esc("handle")+"/cancel"
	case "approval.respond":
		httpMethod, path, sendBody = http.MethodPost, "/api/v1/actions/"+esc("action_id")+"/approve", true
	case "device.list":
		httpMethod, path = http.MethodGet, "/api/v1/devices"
	case "device.set_grant":
		httpMethod, path, sendBody = http.MethodPut, "/api/v1/devices/"+esc("runner_id")+"/grant", true
	case "device.delete":
		httpMethod, path = http.MethodDelete, "/api/v1/devices/"+esc("runner_id")
	case "device.rules.delete":
		q := url.Values{}
		if r := str("rule"); r != "" {
			q.Set("rule", r)
		}
		httpMethod, path = http.MethodDelete, "/api/v1/devices/"+esc("runner_id")+"/rules?"+q.Encode()
	default:
		return fmt.Errorf("unsupported e2e method %q", method)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var bodyReader io.Reader
	if sendBody && params != nil {
		raw, _ := json.Marshal(params)
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, httpMethod, c.baseURL+path, bodyReader)
	if err != nil {
		return err
	}
	if sendBody && params != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+c.bearer)
	if c.origin != "" {
		req.Header.Set("Origin", c.origin)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var eb response.ErrorBody
		_ = json.Unmarshal(body, &eb)
		if eb.Message != "" {
			return fmt.Errorf("%s: %s", eb.Code, eb.Message)
		}
		return fmt.Errorf("http %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if out != nil && len(bytes.TrimSpace(body)) > 0 {
		return json.Unmarshal(body, out)
	}
	return nil
}

// waitEvent consumes events until one of the given kind arrives.
func (c *e2eClient) waitEvent(t *testing.T, kind string, stderr *syncBuffer) protocol.SessionEventParams {
	t.Helper()
	timeout := time.After(10 * time.Second)
	for {
		select {
		case evt := <-c.events:
			if evt.Kind == kind {
				return evt
			}
		case <-timeout:
			t.Fatalf("timed out waiting for %s event (runner stderr: %s)", kind, stderr.String())
		}
	}
}

func (c *e2eClient) seen(kind, contains string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, e := range c.all {
		if e.Kind == kind && strings.Contains(string(e.Payload), contains) {
			return true
		}
	}
	return false
}

// createEmployee hires an employee working on runnerID and subscribes to its session.
func (c *e2eClient) createEmployee(t *testing.T, name, runnerID string) string {
	t.Helper()
	var b struct {
		SessionID string `json:"session_id"`
	}
	c.call(t, "bot.create", map[string]any{"name": name, "role": "swe", "runner_id": runnerID}, &b)
	if b.SessionID == "" {
		t.Fatalf("bot.create returned no session")
	}
	c.call(t, "session.subscribe", protocol.SessionSubscribeParams{SessionID: b.SessionID}, nil)
	return b.SessionID
}

type e2eHistory = api.SessionHistoryResult

func (c *e2eClient) history(t *testing.T, sessionID string) e2eHistory {
	t.Helper()
	var h e2eHistory
	c.call(t, "session.history", map[string]string{"session_id": sessionID}, &h)
	return h
}

// chat flattens the user↔employee chat as "direction: text" lines; every
// message of the chat view is with the user.
func chat(t *testing.T, h e2eHistory) []string {
	t.Helper()
	var out []string
	for _, m := range h.Messages {
		if m.Peer != "user" {
			t.Fatalf("unexpected peer in the chat view: %+v", m)
		}
		out = append(out, m.Direction+": "+m.Text)
	}
	return out
}

func call(id, name, args string) llm.ToolCall {
	return llm.ToolCall{ID: id, Name: name, Arguments: json.RawMessage(args)}
}

func tools(calls ...llm.ToolCall) llm.ScriptedStep {
	return func(llm.StreamRequest) (llm.StreamResult, error) { return llm.StreamResult{ToolCalls: calls}, nil }
}

func sendToUser(id, text string) llm.ToolCall {
	args, _ := json.Marshal(map[string]string{"to": "user", "text": text})
	return llm.ToolCall{ID: id, Name: agent.ToolSend, Arguments: args}
}

func rest() llm.ScriptedStep {
	return func(llm.StreamRequest) (llm.StreamResult, error) { return llm.StreamResult{Text: "(rest)"}, nil }
}

// requestContains reports whether any tool result or message the model was shown contains s.
func requestContains(req llm.StreamRequest, s string) bool {
	for _, m := range req.Messages {
		for _, b := range m.Blocks {
			if strings.Contains(b.Content, s) || strings.Contains(b.Text, s) {
				return true
			}
		}
	}
	return false
}

// A desktop is online first. The request must stay pending until the
// user's actual cloud machine connects, including after retries run out.
func TestEmployeeWaitsForCloudWithOnlyDesktopOnline(t *testing.T) {
	bin := requireRunnerBin(t)
	desk, cloud := t.TempDir(), t.TempDir()
	store := openE2EStore(t, nil)
	hub := runner.NewClusterHub("", runner.HubOptions{Authenticator: e2eAuthn})
	rt := agent.New(store, nil, hub, agent.Config{MaxFailures: 1})
	provider := llm.NewScriptedProvider(tools(call("write", "Write", `{"file_path":"report.md","content":"report"}`)), rest())
	cp := transport.NewAuthenticatedControlPlane(rt, hub, provider, e2eAuthn)
	ln := serveE2E(t, cp.Handler())
	stderr := startRustRunner(t, bin, ln, "--runner-id", "desktop", "--workspace", desk, "--mode", "desktop", "--token", e2eToken(t))
	waitRunner(t, hub, "desktop", stderr)
	cli := dialE2EClient(t, ln, "")
	if err := cli.try("bot.create", map[string]string{"name": "不能绑定", "runner_id": "desktop"}, nil); err == nil || !strings.Contains(err.Error(), "forbidden") {
		t.Fatalf("desktop primary accepted: %v", err)
	}
	sid := cli.createEmployee(t, "报告员工", "")
	cli.call(t, "turn.submit", map[string]string{"session_id": sid, "prompt": "写报告"}, nil)
	cli.waitEvent(t, api.EventTurnFailed, stderr)
	ctx := context.Background()
	if store.Runnable(ctx, sid, time.Now().UnixMilli()) {
		t.Fatal("offline machine caused a retry loop")
	}
	if _, err := os.Stat(filepath.Join(desk, "report.md")); !os.IsNotExist(err) {
		t.Fatalf("unexpected desktop file: %v", err)
	}
	machine := providersvc.UserMachineID(tenant.Principal{OrgID: "org_default", UserID: "user_default"})
	vmToken, err := e2eAuthn.SignToken(tenant.Principal{OrgID: "org_default", UserID: "user_default", RunnerID: machine, ExpUnix: time.Now().Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	cloudErr := startRustRunner(t, bin, ln, "--runner-id", machine, "--workspace", cloud, "--mode", "vm", "--token", vmToken)
	waitRunner(t, hub, machine, cloudErr)
	// Registration resumes the original message without another user prompt.
	cli.waitEvent(t, api.EventTurnCompleted, cloudErr)
	if data, err := os.ReadFile(filepath.Join(cloud, "report.md")); err != nil || string(data) != "report" {
		t.Fatalf("cloud report %q: %v", data, err)
	}
	if _, err := os.Stat(filepath.Join(desk, "report.md")); !os.IsNotExist(err) {
		t.Fatalf("unexpected desktop file: %v", err)
	}
}

func TestDesktopWriteApprovalE2E(t *testing.T) {
	bin := requireRunnerBin(t)
	for _, scenario := range []string{"deny", "approve", "changed", "revoke", "remember"} {
		t.Run(scenario, func(t *testing.T) {
			desk, cloud := t.TempDir(), t.TempDir()
			store := openE2EStore(t, nil)
			hub := runner.NewClusterHub("", runner.HubOptions{Authenticator: e2eAuthn})
			rt := agent.New(store, nil, hub, agent.Config{})
			provider := llm.NewScriptedProvider(tools(call("local-report", "local__write", `{"file_path":"report.md","content":"report"}`)), rest(), rest())
			cp := transport.NewAuthenticatedControlPlane(rt, hub, provider, e2eAuthn)
			ln := serveE2E(t, cp.Handler())
			token := e2eToken(t)
			stderr := startRustRunner(t, bin, ln, "--runner-id", "desk", "--workspace", desk, "--mode", "desktop", "--token", token)
			waitRunner(t, hub, "desk", stderr)
			machine := providersvc.UserMachineID(tenant.Principal{OrgID: "org_default", UserID: "user_default"})
			vmToken, err := e2eAuthn.SignToken(tenant.Principal{OrgID: "org_default", UserID: "user_default", RunnerID: machine, ExpUnix: time.Now().Add(time.Hour).Unix()})
			if err != nil {
				t.Fatal(err)
			}
			vmErr := startRustRunner(t, bin, ln, "--runner-id", machine, "--workspace", cloud, "--mode", "vm", "--token", vmToken)
			waitRunner(t, hub, machine, vmErr)
			cli := dialE2EClient(t, ln, token)
			sid := cli.createEmployee(t, "报告员工", machine)
			var list struct {
				Devices []api.DeviceView `json:"devices"`
			}
			cli.call(t, "device.list", map[string]any{}, &list)
			if len(list.Devices) != 1 || !list.Devices[0].Online || list.Devices[0].Grant != "ask" {
				t.Fatal(list)
			}
			if cli.try("device.delete", map[string]string{"runner_id": "desk"}, nil) == nil {
				t.Fatal("deleted online device")
			}
			cli.call(t, "turn.submit", map[string]string{"session_id": sid, "prompt": "将报告另存至本机"}, nil)
			cli.waitEvent(t, api.EventTurnCompleted, stderr)
			hist := cli.history(t, sid)
			if len(hist.PendingActions) != 1 {
				t.Fatalf("expected device approval: %+v", hist.PendingActions)
			}
			a := hist.PendingActions[0]
			if a.Preview == nil || a.Preview.DeviceRunnerID != "desk" {
				t.Fatalf("device preview: %+v", a)
			}
			path := filepath.Join(desk, "report.md")
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatal("file written before approval")
			}
			params := api.ApprovalRespondParams{ActionID: a.ActionID, Decision: api.DecisionAllowOnce}
			switch scenario {
			case "deny":
				params.Decision = api.DecisionDeny
			case "changed":
				if err := os.WriteFile(path, []byte("new"), 0600); err != nil {
					t.Fatal(err)
				}
			case "revoke":
				cli.call(t, "device.set_grant", api.DeviceSetGrantParams{RunnerID: "desk", Grant: api.GrantNever}, nil)
			case "remember":
				params.Decision = api.DecisionAllowAlways
				params.RememberScope = api.RememberDeviceRule
			}
			cli.call(t, "approval.respond", params, nil)
			cli.waitEvent(t, api.EventTurnCompleted, stderr)
			again := dialE2EClient(t, ln, token)
			if again.try("approval.respond", params, nil) == nil {
				t.Fatal("duplicate approval accepted")
			}
			if len(again.history(t, sid).PendingActions) != 0 {
				t.Fatal("action still pending")
			}
			if scenario == "remember" {
				again.call(t, "device.list", nil, &list)
				if len(list.Devices[0].AllowRules) != 1 {
					t.Fatal(list)
				}
				again.call(t, "device.rules.delete", map[string]string{"runner_id": "desk", "rule": list.Devices[0].AllowRules[0]}, nil)
				again.call(t, "device.list", nil, &list)
				if len(list.Devices[0].AllowRules) != 0 {
					t.Fatal(list)
				}
			}
			data, err := os.ReadFile(path)
			switch scenario {
			case "approve", "remember":
				if string(data) != "report" {
					t.Fatalf("report %q: %v", data, err)
				}
			case "changed":
				if string(data) != "new" {
					t.Fatal("overwrote concurrent file")
				}
			default:
				if !os.IsNotExist(err) {
					t.Fatalf("unexpected write: %s", data)
				}
			}
			if _, err := os.Stat(filepath.Join(cloud, "report.md")); !os.IsNotExist(err) {
				t.Fatal("local tool wrote to cloud")
			}
		})
	}
}

// An employee works on the real Rust runner: it greps and reads, edits with
// curly-quote preservation, runs a shell command whose output streams live to
// the client, and only then talks to the user with send.
func TestEmployeeOnRustRunnerEndToEnd(t *testing.T) {
	runnerBin := requireRunnerBin(t)

	wsDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(wsDir, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	appPath := filepath.Join(wsDir, "src", "app.ts")
	if err := os.WriteFile(appPath, []byte("export const banner = \u201CHello draft\u201D;\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var sawGrep bool
	scripted := llm.NewScriptedProvider(
		tools(
			call("call_grep_1", "Grep", `{"pattern":"banner","glob":"*.ts"}`),
			call("call_read_1", "Read", `{"file_path":"src/app.ts"}`),
		),
		func(req llm.StreamRequest) (llm.StreamResult, error) {
			sawGrep = requestContains(req, "app.ts")
			return llm.StreamResult{ToolCalls: []llm.ToolCall{
				call("call_edit_1", "Edit", `{"file_path":"src/app.ts","old_string":"export const banner = \"Hello draft\";","new_string":"export const banner = \"Hello production\";"}`),
			}}, nil
		},
		tools(call("call_bash_1", "Bash", `{"command":"printf 'verify-step-1\\nverify-step-2\\n'"}`)),
		func(llm.StreamRequest) (llm.StreamResult, error) {
			return llm.StreamResult{
				Text:      "verification passed; tell the user",
				ToolCalls: []llm.ToolCall{sendToUser("call_send_1", "Banner updated and verified.")},
				Usage:     llm.Usage{InputTokens: 512, OutputTokens: 64},
			}, nil
		},
		rest(),
	)

	store := openE2EStore(t, nil)
	hub := runner.NewHub("secret_runner_tok")
	rt := agent.New(store, nil, hub, agent.Config{})
	cp := transport.NewAuthenticatedControlPlane(rt, hub, scripted, e2eAuthn)
	ln := serveE2E(t, cp.Handler())

	stderr := startRustRunner(t, runnerBin, ln,
		"--runner-id", "rust_edge_01", "--workspace", wsDir, "--mode", "vm", "--token", "secret_runner_tok")
	waitRunner(t, hub, "rust_edge_01", stderr)

	cli := dialE2EClient(t, ln, "")
	sid := cli.createEmployee(t, "SWE 工程师", "rust_edge_01")

	var submitted api.TurnSubmitResult
	cli.call(t, "turn.submit", map[string]any{"session_id": sid, "prompt": "Update the banner to production and run verification"}, &submitted)
	if !submitted.Queued || submitted.InboxID == "" || submitted.MessageID != agent.MessageIDOf(submitted.InboxID) {
		t.Fatalf("expected turn.submit to queue an inbox message, got %+v", submitted)
	}
	done := cli.waitEvent(t, api.EventTurnCompleted, stderr)
	var completed api.TurnCompleted
	if err := json.Unmarshal(done.Payload, &completed); err != nil || completed.TurnID != done.TurnID || !completed.Spoke ||
		completed.Usage == nil || completed.Usage.InputTokens < 512 || completed.Usage.OutputTokens < 64 {
		t.Fatalf("unexpected turn_completed: %s", done.Payload)
	}

	if !sawGrep {
		t.Fatalf("expected the Grep result from the runner to reach the model")
	}
	updated, err := os.ReadFile(appPath)
	if err != nil {
		t.Fatal(err)
	}
	if want := "export const banner = \u201CHello production\u201D;\n"; string(updated) != want {
		t.Fatalf("expected curly-quote preserved edit %q, got %q", want, string(updated))
	}
	if !cli.seen("tool_stream", "verify-step-1") {
		t.Fatalf("expected live tool_stream chunks from the Rust runner")
	}

	// R1: the user sees the prompt and the send, never the model's private text.
	h := cli.history(t, sid)
	view := chat(t, h)
	if len(view) != 2 || view[0] != "in: Update the banner to production and run verification" || view[1] != "out: Banner updated and verified." {
		t.Fatalf("unexpected chat view: %q", view)
	}
	if h.Messages[0].ID != submitted.MessageID {
		t.Fatalf("expected the chat message id %s, got %+v", submitted.MessageID, h.Messages[0])
	}
	if h.Session.TurnStatus != agent.SessionIdle {
		t.Fatalf("expected idle employee after the run, got %s", h.Session.TurnStatus)
	}

	// Runner idempotency cache: a replay with the same key is served from cache.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	write := protocol.ToolExecuteParams{
		ExecutionID:    "exec_idem_1",
		IdempotencyKey: "sess_idem:turn_1:write_once",
		SessionID:      sid,
		TurnID:         "run_idem",
		ToolName:       "fs.write",
		Arguments:      json.RawMessage(`{"file_path":"once.txt","content":"v1"}`),
		TimeoutMs:      5000,
	}
	first, err := hub.ExecuteTool(ctx, "rust_edge_01", write, nil)
	if err != nil || first.Status != protocol.ToolStatusOk || first.Cached {
		t.Fatalf("unexpected first idempotent write: %+v, err=%v", first, err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "once.txt"), []byte("external_v2"), 0o644); err != nil {
		t.Fatal(err)
	}
	write.ExecutionID = "exec_idem_2"
	replay, err := hub.ExecuteTool(ctx, "rust_edge_01", write, nil)
	if err != nil || !replay.Cached {
		t.Fatalf("expected cached=true on idempotent replay, got %+v, err=%v", replay, err)
	}
	if disk, _ := os.ReadFile(filepath.Join(wsDir, "once.txt")); string(disk) != "external_v2" {
		t.Fatalf("idempotent replay overwrote file! got %q", string(disk))
	}

	// Gapless catch-up for a reconnecting client.
	missed, err := store.ListEventsSince(ctx, sid, 4)
	if err != nil || len(missed) == 0 || missed[0].Seq != 5 {
		t.Fatalf("expected gapless replay starting at seq 5, got %d events (err=%v)", len(missed), err)
	}
}

// The runner confines the workspace even when the cloud asks it to escape, and
// turn.cancel stops a long command on the runner promptly.
func TestCancelAndZeroTrustBoundaryE2E(t *testing.T) {
	runnerBin := requireRunnerBin(t)
	wsDir := t.TempDir()

	scripted := llm.NewScriptedProvider(
		tools(call("call_long_sleep", "Bash", `{"command":"sleep 30"}`)),
	)
	store := openE2EStore(t, nil)
	hub := runner.NewHub("")
	rt := agent.New(store, nil, hub, agent.Config{})
	cp := transport.NewAuthenticatedControlPlane(rt, hub, scripted, e2eAuthn)
	ln := serveE2E(t, cp.Handler())

	stderr := startRustRunner(t, runnerBin, ln, "--runner-id", "rust_cancel_01", "--workspace", wsDir, "--mode", "vm")
	waitRunner(t, hub, "rust_cancel_01", stderr)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	escape, err := hub.ExecuteTool(ctx, "rust_cancel_01", protocol.ToolExecuteParams{
		ExecutionID:    "exec_escape",
		IdempotencyKey: "escape_1",
		SessionID:      "s_sec",
		TurnID:         "t_sec",
		ToolName:       "fs.write",
		Arguments:      json.RawMessage(`{"file_path":"../escape_outside.txt","content":"pwned"}`),
		TimeoutMs:      3000,
	}, nil)
	if err != nil || escape.Status != protocol.ToolStatusDenied {
		t.Fatalf("expected Rust zero-trust runner to deny scope escape, got %+v (err=%v)", escape, err)
	}

	cli := dialE2EClient(t, ln, "")
	sid := cli.createEmployee(t, "SWE 工程师", "rust_cancel_01")
	cli.call(t, "turn.submit", map[string]any{"session_id": sid, "prompt": "Run a long sleep"}, nil)

	cli.waitEvent(t, api.EventToolStarted, stderr)
	time.Sleep(80 * time.Millisecond) // let `sleep 30` actually start on the runner
	t0 := time.Now()
	var res struct {
		Cancelled bool `json:"cancelled"`
	}
	cli.call(t, "turn.cancel", map[string]string{"session_id": sid}, &res)
	if !res.Cancelled {
		t.Fatalf("expected turn.cancel to stop the running loop")
	}
	cancelled := cli.waitEvent(t, api.EventTurnCancelled, stderr)
	var tc api.TurnCancelled
	if err := json.Unmarshal(cancelled.Payload, &tc); err != nil || tc.TurnID == "" || tc.TurnID != cancelled.TurnID || tc.Reason == "" {
		t.Fatalf("unexpected turn_cancelled: %s", cancelled.Payload)
	}
	if elapsed := time.Since(t0); elapsed > 2*time.Second {
		t.Fatalf("cancellation took too long: %v", elapsed)
	}
	if tasks, _ := store.ListTasks(ctx, sid, 10); len(tasks) != 0 {
		t.Fatalf("a cancelled call must not move to the background, got %+v", tasks)
	}
}

// Two pods share one database; Alice's runner is connected to Pod-1 only.
// Bob cannot hire an employee on Alice's computer. Alice's employee runs on
// Pod-2 (tool calls forwarded to Pod-1), the runner enforces read-before-edit,
// and a sensitive write waits as a pending action. Pod-2 then goes away and
// Alice approves on Pod-1, which runs the frozen call and wakes the employee.
func TestCrossPodEmployeeApprovalAndReadBeforeEditE2E(t *testing.T) {
	runnerBin := requireRunnerBin(t)
	wsDir := t.TempDir()
	svcFile := filepath.Join(wsDir, "service.go")
	if err := os.WriteFile(svcFile, []byte("package svc\n\nfunc Version() string {\n\treturn \"v1\"\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	hotBus := cluster.NewMemoryEventBus(2048)
	dir := cluster.NewMemoryRunnerDirectory()
	store := openE2EStore(t, hotBus)

	authn := tenant.NewAuthenticator("acme-enterprise-jwt-secret")
	exp := time.Now().Add(time.Hour).Unix()
	aliceToken, _ := authn.SignToken(tenant.Principal{OrgID: "acme", UserID: "alice", ExpUnix: exp})
	aliceDeviceToken, _ := authn.SignToken(tenant.Principal{OrgID: "acme", UserID: "alice", RunnerID: "alice_mac_runner", ExpUnix: exp})
	bobToken, _ := authn.SignToken(tenant.Principal{OrgID: "acme", UserID: "bob", ExpUnix: exp})

	var sawReadBeforeEdit, sawApprovedResult bool
	scripted := llm.NewScriptedProvider(
		// Run 1 (Pod-2): a blind Edit is refused by the runner's file-state cache.
		tools(call("call_blind_edit", "Edit", `{"file_path":"service.go","old_string":"return \"v1\"","new_string":"return \"v2\""}`)),
		func(req llm.StreamRequest) (llm.StreamResult, error) {
			sawReadBeforeEdit = requestContains(req, "has not been read")
			return llm.StreamResult{ToolCalls: []llm.ToolCall{call("call_read_svc", "Read", `{"file_path":"service.go"}`)}}, nil
		},
		// The edit now succeeds; writing .env is sensitive and waits for Alice.
		tools(
			call("call_valid_edit", "Edit", `{"file_path":"service.go","old_string":"return \"v1\"","new_string":"return \"v2\""}`),
			call("call_env", "Write", `{"file_path":".env","content":"CHANNEL=stable\n"}`),
		),
		tools(sendToUser("call_send_wait", "Version bumped to v2; waiting for your approval to write .env.")),
		rest(),
		// Run 2 (Pod-1): the approved write's result arrives as an inbox message.
		func(req llm.StreamRequest) (llm.StreamResult, error) {
			sawApprovedResult = requestContains(req, "call_env") || requestContains(req, ".env")
			return llm.StreamResult{ToolCalls: []llm.ToolCall{sendToUser("call_send_done", "Done: v2 released on stable.")}}, nil
		},
		rest(),
	)

	pod1Ln := newChanListener()
	pod2Ln := newChanListener()
	peerClient := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{
		DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
			srvSide, cliSide := net.Pipe()
			if strings.HasPrefix(addr, "pod1") {
				pod1Ln.conns <- srvSide
			} else {
				pod2Ln.conns <- srvSide
			}
			return cliSide, nil
		},
	}}
	newPod := func(podID, peerURL string, ln *chanListener) (*runner.Hub, *http.Server) {
		hub := runner.NewClusterHub("", runner.HubOptions{
			PodID:          podID,
			PodPeerURL:     peerURL,
			Directory:      dir,
			Authenticator:  authn,
			InternalSecret: "cluster_sec",
			PeerHTTPClient: peerClient,
		})
		rt := agent.New(store, nil, hub, agent.Config{Owner: podID})
		cp := transport.NewAuthenticatedControlPlane(rt, hub, scripted, authn)
		srv := &http.Server{Handler: cp.Handler()}
		go func() { _ = srv.Serve(ln) }()
		t.Cleanup(func() {
			_ = ln.Close()
			_ = srv.Close()
		})
		return hub, srv
	}
	hub1, _ := newPod("pod_1", "http://pod1.internal", pod1Ln)
	_, srv2 := newPod("pod_2", "http://pod2.internal", pod2Ln)

	stderr := startRustRunner(t, runnerBin, pod1Ln,
		"--runner-id", "alice_mac_runner", "--workspace", wsDir, "--mode", "vm", "--token", aliceDeviceToken)
	waitRunner(t, hub1, "alice_mac_runner", stderr)

	// 1. Bob on Pod-2 may not put an employee on Alice's computer.
	bob := dialE2EClient(t, pod2Ln, bobToken)
	err := bob.try("bot.create", map[string]any{"name": "Bob SWE", "role": "swe", "runner_id": "alice_mac_runner"}, nil)
	if err == nil || !strings.Contains(err.Error(), "forbidden") {
		t.Fatalf("expected Bob to be forbidden from using Alice's runner, got err=%v", err)
	}

	// 2. Alice works through Pod-2 although her runner is on Pod-1.
	alice2 := dialE2EClient(t, pod2Ln, aliceToken)
	sid := alice2.createEmployee(t, "SWE 工程师", "alice_mac_runner")
	alice2.call(t, "turn.submit", map[string]any{"session_id": sid, "prompt": "Bump Version in service.go to v2 and set CHANNEL=stable in .env"}, nil)
	approval := alice2.waitEvent(t, api.EventApprovalRequested, stderr)
	alice2.waitEvent(t, api.EventTurnCompleted, stderr)

	var gate api.PendingActionView
	_ = json.Unmarshal(approval.Payload, &gate)
	if gate.ActionID == "" || gate.Kind != api.ActionApproval || gate.SessionID != sid || gate.ToolName != "Write" ||
		gate.ToolCallID != "call_env" || gate.TurnID != approval.TurnID {
		t.Fatalf("expected the .env Write to wait for approval, got %s", approval.Payload)
	}
	if !sawReadBeforeEdit {
		t.Fatalf("expected the runner to enforce read-before-edit")
	}
	if disk, _ := os.ReadFile(svcFile); !strings.Contains(string(disk), `return "v2"`) {
		t.Fatalf("expected service.go to be updated to v2, got:\n%s", disk)
	}
	if _, err := os.Stat(filepath.Join(wsDir, ".env")); !os.IsNotExist(err) {
		t.Fatalf(".env must not be written before approval")
	}

	// 3. Pod-2 goes away; the employee sleeps with nothing in memory to lose.
	alice2.Close()
	_ = srv2.Close()

	alice1 := dialE2EClient(t, pod1Ln, aliceToken)
	h := alice1.history(t, sid)
	if h.Session.TurnStatus != agent.SessionWaiting || len(h.PendingActions) != 1 || h.PendingActions[0].ActionID != gate.ActionID {
		t.Fatalf("expected the pending .env write on Pod-1, got status=%s actions=%+v", h.Session.TurnStatus, h.PendingActions)
	}
	alice1.call(t, "session.subscribe", protocol.SessionSubscribeParams{SessionID: sid, AfterSeq: h.LastSeq}, nil)
	var responded api.ActionRespondResult
	alice1.call(t, "approval.respond", map[string]any{
		"action_id": gate.ActionID,
		"decision":  api.DecisionAllowOnce,
	}, &responded)
	if !responded.OK || responded.ActionID != gate.ActionID || responded.Status != "approved" {
		t.Fatalf("approval.respond = %+v", responded)
	}
	resolvedEv := alice1.waitEvent(t, api.EventApprovalResolved, stderr)
	var resolved api.ApprovalResolved
	if err := json.Unmarshal(resolvedEv.Payload, &resolved); err != nil || resolved.ActionID != gate.ActionID ||
		resolved.ToolCallID != "call_env" || resolved.Decision != api.DecisionAllowOnce || resolved.Via != api.ViaDesktop {
		t.Fatalf("unexpected approval_resolved: %s", resolvedEv.Payload)
	}
	alice1.waitEvent(t, api.EventTurnCompleted, stderr)

	env, err := os.ReadFile(filepath.Join(wsDir, ".env"))
	if err != nil || string(env) != "CHANNEL=stable\n" {
		t.Fatalf("expected the approved .env write with frozen arguments, got %q (err=%v)", env, err)
	}
	if !sawApprovedResult {
		t.Fatalf("expected the approved action's result in the employee's inbox")
	}
	view := chat(t, alice1.history(t, sid))
	want := []string{
		"in: Bump Version in service.go to v2 and set CHANNEL=stable in .env",
		"out: Version bumped to v2; waiting for your approval to write .env.",
		"out: Done: v2 released on stable.",
	}
	if strings.Join(view, "\n") != strings.Join(want, "\n") {
		t.Fatalf("unexpected chat view:\n%s", strings.Join(view, "\n"))
	}
}

// A runner call that outlives the foreground wait moves to the background
// (design R2); the employee stays responsive and its result comes back as an
// inbox message that wakes the employee again.
func TestLongRunnerCallMovesToBackgroundE2E(t *testing.T) {
	runnerBin := requireRunnerBin(t)
	wsDir := t.TempDir()

	var sawBackgroundHandle, sawTaskOutput bool
	scripted := llm.NewScriptedProvider(
		tools(call("call_build", "Bash", `{"command":"sleep 1; printf 'bg-build-ok\\n'"}`)),
		func(req llm.StreamRequest) (llm.StreamResult, error) {
			sawBackgroundHandle = requestContains(req, "已转入后台")
			return llm.StreamResult{ToolCalls: []llm.ToolCall{sendToUser("call_send_started", "Build started in the background.")}}, nil
		},
		rest(),
		func(req llm.StreamRequest) (llm.StreamResult, error) {
			sawTaskOutput = requestContains(req, "bg-build-ok")
			return llm.StreamResult{ToolCalls: []llm.ToolCall{sendToUser("call_send_done", "Build finished: bg-build-ok.")}}, nil
		},
		rest(),
	)
	store := openE2EStore(t, nil)
	hub := runner.NewHub("")
	rt := agent.New(store, nil, hub, agent.Config{ForegroundWait: 200 * time.Millisecond})
	cp := transport.NewAuthenticatedControlPlane(rt, hub, scripted, e2eAuthn)
	ln := serveE2E(t, cp.Handler())

	stderr := startRustRunner(t, runnerBin, ln, "--runner-id", "rust_bg_01", "--workspace", wsDir, "--mode", "vm")
	waitRunner(t, hub, "rust_bg_01", stderr)

	cli := dialE2EClient(t, ln, "")
	sid := cli.createEmployee(t, "SWE 工程师", "rust_bg_01")
	cli.call(t, "turn.submit", map[string]any{"session_id": sid, "prompt": "Run the build"}, nil)

	startedEv := cli.waitEvent(t, api.EventTaskStarted, stderr)
	var started api.TaskStarted
	if err := json.Unmarshal(startedEv.Payload, &started); err != nil || started.Handle == "" || started.Kind != api.TaskRunnerTool ||
		started.ToolCallID != "call_build" || started.Title == "" {
		t.Fatalf("unexpected task_started: %s", startedEv.Payload)
	}
	cli.waitEvent(t, api.EventTurnCompleted, stderr)
	if !sawBackgroundHandle {
		t.Fatalf("expected the model to get a background handle instead of blocking")
	}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	cp.StartScheduler(ctx, 50*time.Millisecond)
	finishedEv := cli.waitEvent(t, api.EventTaskFinished, stderr)
	var finished api.TaskFinished
	if err := json.Unmarshal(finishedEv.Payload, &finished); err != nil || finished.Handle != started.Handle || finished.Kind != api.TaskRunnerTool || finished.Status != "done" {
		t.Fatalf("unexpected task_finished: %s", finishedEv.Payload)
	}
	cli.waitEvent(t, api.EventTurnCompleted, stderr)
	if !sawTaskOutput {
		t.Fatalf("expected the background result to reach the employee as an inbox message")
	}

	h := cli.history(t, sid)
	if len(h.Tasks) != 1 || h.Tasks[0].Handle != started.Handle || h.Tasks[0].Kind != api.TaskRunnerTool || h.Tasks[0].Status != "done" ||
		!strings.Contains(h.Tasks[0].Result, "bg-build-ok") {
		t.Fatalf("expected one finished background task, got %+v", h.Tasks)
	}
	view := chat(t, h)
	if len(view) != 3 || view[0] != "in: Run the build" || view[1] != "out: Build started in the background." || view[2] != "out: Build finished: bg-build-ok." {
		t.Fatalf("unexpected chat view: %q", view)
	}
}
