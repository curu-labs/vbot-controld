package transport

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/control/agent"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/runner"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/gorilla/websocket"
)

// Shared test environment for the server package.

var testDBSeq atomic.Int64

// newTestRuntime builds an agent runtime on a private in-memory SQLite database.
func newTestRuntime(t *testing.T, runners agent.RunnerClient) *agent.Runtime {
	t.Helper()
	gdb, rawDB, _, err := controldb.Open(context.Background(), controldb.Config{
		DSN:          fmt.Sprintf("file:srvtest%d?mode=memory&cache=shared", testDBSeq.Add(1)),
		MaxOpenConns: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rawDB.Close() })
	st, err := agent.NewStore(gdb, nil)
	if err != nil {
		t.Fatal(err)
	}
	return agent.New(st, nil, runners, agent.Config{})
}

// testJWTSecret signs the tokens of control planes built without an
// authenticator in tests.
const testJWTSecret = "controld-test-jwt-secret-0123456789abcdef"

// testPrincipal is the caller of requests without credentials in dev-auth tests.
var testPrincipal = tenant.Principal{OrgID: "org_default", UserID: "user_default"}

// withDevAuth lets tests authenticate with short "org:user" bearer tokens, or
// none at all (testPrincipal), besides tokens signed by the control plane.
// Production verifies signed JWTs only.
func withDevAuth(cp *ControlPlane) *ControlPlane {
	strict := cp.Authn
	cp.verifyBearer = func(raw string) (tenant.Principal, error) {
		tok := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(raw), "Bearer "))
		if tok == "" {
			return testPrincipal, nil
		}
		if org, user, ok := strings.Cut(tok, ":"); ok && org != "" && user != "" && !strings.Contains(tok, ".") {
			return tenant.Principal{OrgID: org, UserID: user}, nil
		}
		return strict.VerifyBearer(raw)
	}
	return cp
}

// NewControlPlane builds a dev-auth control plane (see withDevAuth).
func NewControlPlane(rt *agent.Runtime, runners *runner.Hub, provider llm.Provider) *ControlPlane {
	return withDevAuth(NewAuthenticatedControlPlane(rt, runners, provider, tenant.NewAuthenticator(testJWTSecret)))
}

// newTestCP wires a control plane on a fresh runtime. runners defaults to the
// hub when nil; an authn without a secret gives a dev-auth control plane.
func newTestCP(t *testing.T, provider llm.Provider, hub *runner.Hub, runners agent.RunnerClient, authn *tenant.Authenticator) *ControlPlane {
	t.Helper()
	if runners == nil && hub != nil {
		runners = hub
	}
	var cp *ControlPlane
	if authn == nil || !authn.Enabled() {
		cp = NewControlPlane(newTestRuntime(t, runners), hub, provider)
	} else {
		cp = NewAuthenticatedControlPlane(newTestRuntime(t, runners), hub, provider, authn)
	}
	cp.Sandboxes = cpTestSandboxes(t, cp.Authn, hub)
	return cp
}

// waitSessionIdle waits until the session's loop sleeps with nothing due.
func waitSessionIdle(t *testing.T, cp *ControlPlane, sessionID string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if !cp.Agent.Running(sessionID) && !cp.Agent.Store().Runnable(context.Background(), sessionID, time.Now().UnixMilli()) {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("session %s did not go idle", sessionID)
}

// waitFor polls cond until it holds.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// sentToUser returns the texts the employee sent the user, oldest first.
func sentToUser(t *testing.T, cp *ControlPlane, sessionID string) []string {
	t.Helper()
	msgs, err := cp.Agent.Store().ListMessages(context.Background(), sessionID, agent.SenderUser, "", 0, 200)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, m := range msgs {
		if m.Direction == "out" {
			out = append(out, m.Text)
		}
	}
	return out
}

// sendStep is a scripted model step that sends text to the user.
func sendStep(text string) llm.ScriptedStep {
	args, _ := json.Marshal(map[string]string{"to": "user", "text": text})
	return toolCallStep(llm.ToolCall{ID: "c_send_" + fmt.Sprint(len(text)), Name: agent.ToolSend, Arguments: args})
}

// toolCallStep is a scripted model step that calls tools.
func toolCallStep(calls ...llm.ToolCall) llm.ScriptedStep {
	return func(llm.StreamRequest) (llm.StreamResult, error) { return llm.StreamResult{ToolCalls: calls}, nil }
}

// sleepStep ends a run without speaking.
func sleepStep() llm.ScriptedStep {
	return func(llm.StreamRequest) (llm.StreamResult, error) { return llm.StreamResult{Text: "(done)"}, nil }
}

type noopProvider struct{}

func (noopProvider) StreamTurn(_ context.Context, _ llm.StreamRequest, _ llm.StreamCallbacks) (llm.StreamResult, error) {
	return llm.StreamResult{Text: "ok"}, nil
}

func callRPC(t *testing.T, h http.Handler, token, method string, params any) protocol.RawFrame {
	t.Helper()
	rawParams, _ := json.Marshal(params)
	body, _ := json.Marshal(protocol.RawFrame{
		JSONRPC: "2.0",
		ID:      json.RawMessage(`"req_1"`),
		Method:  method,
		Params:  rawParams,
	})
	req := httptest.NewRequest(http.MethodPost, "/rpc", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("unexpected status %d: %s", rec.Code, rec.Body.String())
	}
	var out protocol.RawFrame
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode rpc frame: %v", err)
	}
	return out
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

type inprocPipeListener struct {
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newInprocPipeListener() *inprocPipeListener {
	return &inprocPipeListener{
		conns:  make(chan net.Conn, 16),
		closed: make(chan struct{}),
	}
}

func (l *inprocPipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *inprocPipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *inprocPipeListener) Addr() net.Addr {
	return &net.UnixAddr{Name: "inproc", Net: "unix"}
}

func startInprocServer(t *testing.T, handler http.Handler) (*inprocPipeListener, func()) {
	t.Helper()
	ln := newInprocPipeListener()
	srv := &http.Server{Handler: handler}
	go func() { _ = srv.Serve(ln) }()
	return ln, func() {
		_ = ln.Close()
		_ = srv.Close()
	}
}

func dialInprocWS(t *testing.T, ln *inprocPipeListener, path, token string) *websocket.Conn {
	t.Helper()
	dialer := websocket.Dialer{
		NetDialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			clientSide, serverSide := net.Pipe()
			ln.conns <- serverSide
			return clientSide, nil
		},
	}
	hdr := http.Header{}
	if token != "" {
		hdr.Set("Authorization", "Bearer "+token)
	}
	conn, _, err := dialer.Dial("ws://inproc.local"+path, hdr)
	if err != nil {
		t.Fatalf("dial inproc ws %s: %v", path, err)
	}
	return conn
}

// waitRunnerPublished waits until the hub has published a registered runner.
func waitRunnerPublished(t *testing.T, hub *runner.Hub, runnerID string) {
	t.Helper()
	waitCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := hub.WaitForRunner(waitCtx, runnerID); err != nil {
		t.Fatalf("wait for runner %q to be published: %v", runnerID, err)
	}
}
