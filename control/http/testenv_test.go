package controlhttp

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/agent"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/runner"
	"github.com/curu-labs/vbot-controld/control/service"
	"github.com/gorilla/websocket"
)

// ControlPlane aliases Server in tests so test helpers share both HTTP and service methods.
type ControlPlane = Server

func NewAuthenticatedControlPlane(rt *agent.Runtime, runners *runner.Hub, provider llm.Provider, authn *auth.Authenticator) *ControlPlane {
	return NewServer(service.NewAuthenticatedControlPlane(rt, runners, provider, authn))
}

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

// NewControlPlane builds a control plane that verifies real signed JWTs with testJWTSecret.
func NewControlPlane(rt *agent.Runtime, runners *runner.Hub, provider llm.Provider) *ControlPlane {
	return NewAuthenticatedControlPlane(rt, runners, provider, auth.NewAuthenticator(testJWTSecret))
}

// userToken signs a JWT for userID with cp's authenticator. Tests authenticate
// only through such tokens; there is no bare-identity bypass.
func userToken(t *testing.T, cp *ControlPlane, userID string) string {
	t.Helper()
	tok, err := cp.Authn.SignToken(auth.Principal{UserID: userID, ExpUnix: time.Now().Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// seedUserRecords inserts `users` rows for fixture user IDs. Admin listing and user management
// operate on that directory, so fixtures that call them must exist there.
func seedUserRecords(t *testing.T, cp *ControlPlane, userIDs ...string) {
	t.Helper()
	gdb, ok := cp.GORMDatabase()
	if !ok {
		t.Fatal("seedUserRecords requires a database")
	}
	for _, id := range userIDs {
		if err := gdb.Create(&controldb.UserRecord{UserID: id, Username: id, UsernameLower: id, CreatedAtMs: 1, UpdatedAtMs: 1}).Error; err != nil {
			t.Fatal(err)
		}
	}
}

// newTestCP wires a control plane on a fresh runtime. runners defaults to the
// hub when nil. An authn without a secret is replaced by the test authenticator,
// so every test control plane verifies signed tokens.
func newTestCP(t *testing.T, provider llm.Provider, hub *runner.Hub, runners agent.RunnerClient, authn *auth.Authenticator) *ControlPlane {
	t.Helper()
	if runners == nil && hub != nil {
		runners = hub
	}
	if authn == nil || !authn.Enabled() {
		authn = auth.NewAuthenticator(testJWTSecret)
	}
	cp := NewAuthenticatedControlPlane(newTestRuntime(t, runners), hub, provider, authn)
	cp.Sandboxes = cpTestSandboxes(t, cp.Authn, hub)
	cp.AdminUsers = []string{"admin_root"}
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
