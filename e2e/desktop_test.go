package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/api"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/runner"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/control/transport"
	providersvc "github.com/curu-labs/vbot-controld/sandbox-provider/service"
	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/gorilla/websocket"
)

// Use the real desktop host and embedded runner without opening a window.
// Client RPCs use the origin actually selected by the host.
func TestOfflineDelegation(t *testing.T) {
	app := os.Getenv("VBOT_DESKTOP_BIN")
	if app == "" {
		t.Skip("set VBOT_DESKTOP_BIN to the built vbot-desktop")
	}
	bin := requireRunnerBin(t)
	for _, upgrade := range []bool{false, true} {
		t.Run(map[bool]string{false: "fresh_default", true: "upgrade_fallback"}[upgrade], func(t *testing.T) {
			if upgrade {
				busy, err := net.Listen("tcp", "127.0.0.1:18787")
				if err == nil {
					defer busy.Close()
				}
			}
			user := tenant.Principal{OrgID: "org_default", UserID: "user_default", ExpUnix: time.Now().Add(time.Hour).Unix()}
			machine := providersvc.UserMachineID(user)
			desk, cloud, state := t.TempDir(), t.TempDir(), t.TempDir()
			dbFile := filepath.Join(state, "office.db")
			if upgrade {
				legacy, err := os.ReadFile("../control/db/dbtest/testdata/legacy.sql")
				if err != nil {
					t.Fatal(err)
				}
				gdb, rawDB, _, err := controldb.OpenDialector(controldb.Config{DSN: dbFile})
				if err != nil {
					t.Fatal(err)
				}
				if _, err = rawDB.Exec(string(legacy)); err != nil {
					t.Fatal(err)
				}
				// The upgraded owner already has an employee and history.
				for _, table := range []string{"bots", "sessions", "turn_checkpoints", "session_waits"} {
					if err = gdb.Exec("UPDATE "+table+" SET org_id=?,user_id=? WHERE session_id='s'", user.OrgID, user.UserID).Error; err != nil {
						t.Fatal(err)
					}
				}
				if err = gdb.Exec("UPDATE sessions SET runner_id=? WHERE session_id='s'", machine).Error; err != nil {
					t.Fatal(err)
				}
				if err = rawDB.Close(); err != nil {
					t.Fatal(err)
				}
			}
			start := func(provider llm.Provider) (*httptest.Server, *agent.Runtime, *runner.Hub, func()) {
				gdb, rawDB, _, err := controldb.Open(t.Context(), controldb.Config{DSN: dbFile})
				if err != nil {
					t.Fatal(err)
				}
				store, err := agent.NewStore(gdb, nil)
				if err != nil {
					t.Fatal(err)
				}
				hub := runner.NewClusterHub("", runner.HubOptions{Authenticator: e2eAuthn})
				rt := agent.New(store, nil, hub, agent.Config{MaxFailures: 1, ForegroundWait: 250 * time.Millisecond})
				cp := transport.NewAuthenticatedControlPlane(rt, hub, provider, e2eAuthn)
				srv := httptest.NewServer(cp.Handler())
				stop := func() { srv.Close(); _ = rawDB.Close() }
				return srv, rt, hub, stop
			}
			token := e2eToken(t)
			desktop := func(srv *httptest.Server, hub *runner.Hub) (string, func()) {
				ctx, stop := context.WithCancel(t.Context())
				cmd := exec.CommandContext(ctx, app, "--headless", "--state-config", filepath.Join(state, "client.json"), "--workspace", desk, "--runner-id", "acceptance", "--cloud-url", srv.URL, "--token", token)
				logs := &syncBuffer{}
				cmd.Stderr = logs
				if err := cmd.Start(); err != nil {
					stop()
					t.Fatal(err)
				}
				closed := false
				closeApp := func() {
					if !closed {
						closed = true
						stop()
						_ = cmd.Wait()
					}
				}
				t.Cleanup(closeApp)
				re := regexp.MustCompile(`Workbench at (http://127\.0\.0\.1:1878[789])`)
				for until := time.Now().Add(10 * time.Second); time.Now().Before(until); time.Sleep(10 * time.Millisecond) {
					found := re.FindStringSubmatch(logs.String())
					if len(found) != 2 {
						continue
					}
					for _, r := range hub.ListRunners(t.Context(), user) {
						if r.Mode == protocol.RunnerModeDesktopLocal {
							if upgrade && strings.HasSuffix(found[1], "18787") {
								t.Fatal("did not use fallback")
							}
							t.Log("Desktop connected from", found[1])
							return found[1], closeApp
						}
					}
				}
				t.Fatalf("desktop registration failed: %s", strings.ReplaceAll(logs.String(), token, "[redacted]"))
				return "", nil
			}
			connect := func(srv *httptest.Server, origin string) *e2eClient {
				d := websocket.Dialer{Subprotocols: []string{"vbot.v2", "vbot.jwt." + token}}
				conn, _, err := d.Dial("ws"+strings.TrimPrefix(srv.URL, "http")+"/ws/client", http.Header{"Origin": []string{origin}})
				if err != nil {
					t.Fatal(err)
				}
				return startE2EClient(t, conn)
			}
			wait := func(label string, fn func() bool) {
				t.Helper()
				for until := time.Now().Add(10 * time.Second); time.Now().Before(until); time.Sleep(10 * time.Millisecond) {
					if fn() {
						return
					}
				}
				t.Fatal("timeout: " + label)
			}
			srv, rt, hub, stop := start(llm.NewScriptedProvider())
			origin, exit := desktop(srv, hub)
			cli := connect(srv, origin)
			sid := "s"
			if !upgrade {
				sid = cli.createEmployee(t, "报告助理", "")
			} else {
				cli.call(t, "session.subscribe", protocol.SessionSubscribeParams{SessionID: sid}, nil)
			}
			if upgrade {
				// A queued prompt from the old runtime has no authenticated
				// provenance. Review and withdraw it before the new task.
				old := cli.history(t, sid)
				if len(old.Queue) != 1 || old.Queue[0].Prompt != "待处理" {
					t.Fatalf("legacy queue %+v", old.Queue)
				}
				cli.call(t, "queue.remove", map[string]string{"session_id": sid, "inbox_id": old.Queue[0].InboxID}, nil)
			}
			input := api.TurnSubmitParams{SessionID: sid, Prompt: "云端整理报告", ClientMessageID: "offline-report-1"}
			var receipt api.TurnSubmitResult
			cli.call(t, "turn.submit", input, &receipt)
			cli.waitEvent(t, api.EventTurnFailed, &syncBuffer{})
			cli.peer.Close()
			exit()
			wait("first process quiescent", func() bool { return !rt.Running(sid) })
			stop()

			script := llm.NewScriptedProvider(
				tools(call("cloud", "Write", `{"file_path":"report.md","content":"report"}`)),
				tools(call("deliver", "deliver_file", `{"path":"report.md","note":"报告"}`), sendToUser("ready", "云端报告已就绪")),
				rest(),
				tools(call("save1", "local__write", `{"file_path":"report.md","content":"report"}`), sendToUser("ask1", "等待本机授权")),
				rest(), rest(),
				tools(call("save2", "local__write", `{"file_path":"report.md","content":"report"}`), sendToUser("ask2", "再次等待授权")),
				rest(), tools(sendToUser("saved", "已保存到本机")), rest(),
				tools(call("desk-shell", "local__bash", `{"command":"cat report.md; echo; sleep 10"}`)), rest(), rest(), rest(),
			)
			srv, rt, hub, stop = start(script)
			defer stop()
			user.RunnerID = machine
			vmToken, err := e2eAuthn.SignToken(user)
			if err != nil {
				t.Fatal(err)
			}
			vmLogs := &syncBuffer{}
			vm := exec.CommandContext(t.Context(), bin, "--connect", "ws"+strings.TrimPrefix(srv.URL, "http")+"/ws/runner", "--once", "--workspace", cloud, "--mode", "vm", "--runner-id", machine, "--token", vmToken)
			vm.Stderr = vmLogs
			if err := vm.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = vm.Process.Kill(); _ = vm.Wait() }()
			waitRunner(t, hub, machine, vmLogs)
			wait("report delivered while app closed", func() bool {
				if !rt.Running(sid) {
					items, _ := rt.Store().PendingActions(t.Context(), sid)
					for _, a := range items {
						if a.Kind == "approval" {
							t.Fatalf("cloud work needs approval: %s %s", a.ToolName, a.Reason)
						}
					}
				}
				data, _ := os.ReadFile(filepath.Join(cloud, "report.md"))
				return string(data) == "report" && !rt.Running(sid)
			})
			path := filepath.Join(desk, "report.md")
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatal("desktop touched while offline")
			}
			user.RunnerID = ""
			origin, exit = desktop(srv, hub)
			defer exit()
			cli = connect(srv, origin)
			hist := cli.history(t, sid)
			if upgrade && len(hist.PendingActions) != 2 {
				t.Fatal("missing upgraded questions")
			}
			var replay api.TurnSubmitResult
			cli.call(t, "turn.submit", input, &replay)
			if replay != receipt {
				t.Fatalf("input replay %+v != %+v", replay, receipt)
			}
			var files struct {
				Items []json.RawMessage `json:"deliverables"`
			}
			cli.call(t, "bot.deliverables.list", map[string]string{"bot_id": hist.Session.BotID}, &files)
			if len(files.Items) != 1 {
				t.Fatalf("deliverables %d", len(files.Items))
			}
			cli.call(t, "session.subscribe", protocol.SessionSubscribeParams{SessionID: sid, AfterSeq: hist.LastSeq}, nil)
			for n, decision := range []string{api.DecisionDeny, api.DecisionAllowOnce} {
				cli.call(t, "turn.submit", api.TurnSubmitParams{SessionID: sid, Prompt: "另存本机", ClientMessageID: fmt.Sprintf("save-%d", n)}, nil)
				event := cli.waitEvent(t, api.EventApprovalRequested, vmLogs)
				cli.waitEvent(t, api.EventTurnCompleted, vmLogs)
				var a api.PendingActionView
				if err := json.Unmarshal(event.Payload, &a); err != nil || a.ToolName != "local__write" {
					t.Fatal(string(event.Payload))
				}
				response := api.ApprovalRespondParams{ActionID: a.ActionID, Decision: decision}
				cli.call(t, "approval.respond", response, nil)
				if n == 0 {
					cli.waitEvent(t, api.EventTurnCompleted, vmLogs)
					if _, err := os.Stat(path); !os.IsNotExist(err) {
						t.Fatal("denied write succeeded")
					}
				} else {
					cli.peer.Close()
					cli = connect(srv, origin)
					if cli.try("approval.respond", response, nil) == nil {
						t.Fatal("replayed action accepted")
					}
				}
			}
			wait("local report", func() bool { data, _ := os.ReadFile(path); return string(data) == "report" && !rt.Running(sid) })
			events, err := rt.Store().ListEventsSince(t.Context(), sid, 0)
			if err != nil {
				t.Fatal(err)
			}
			writes := map[string]int{}
			for _, e := range events {
				if e.Kind != api.EventToolFinished {
					continue
				}
				var tool api.ToolFinished
				if err := json.Unmarshal(e.Payload, &tool); err != nil {
					t.Fatal(err)
				}
				if tool.Status == "ok" {
					writes[tool.ToolCallID]++
				}
			}
			if writes["cloud"] != 1 || writes["save1"] != 0 || writes["save2"] != 1 {
				t.Fatalf("tool executions: %v", writes)
			}
			final := cli.history(t, sid)
			if len(final.PendingActions) != len(hist.PendingActions) {
				t.Fatal("unresolved write")
			}
			seen := map[string]int{}
			for _, m := range final.Messages {
				seen[m.Text]++
			}
			for _, text := range []string{input.Prompt, "云端报告已就绪", "已保存到本机"} {
				if seen[text] != 1 {
					t.Fatalf("message counts %v", seen)
				}
			}
			if upgrade && seen["请整理报告"] != 1 {
				t.Fatal("lost legacy history")
			}
			cli.call(t, "session.subscribe", protocol.SessionSubscribeParams{SessionID: sid, AfterSeq: final.LastSeq}, nil)
			cli.call(t, "turn.submit", api.TurnSubmitParams{SessionID: sid, Prompt: "在本机检查报告", ClientMessageID: "local-shell"}, nil)
			event := cli.waitEvent(t, api.EventApprovalRequested, vmLogs)
			var approval api.PendingActionView
			if json.Unmarshal(event.Payload, &approval) != nil || approval.ToolName != "local__bash" {
				t.Fatal(string(event.Payload))
			}
			cli.waitEvent(t, api.EventTurnCompleted, vmLogs)
			cli.call(t, "approval.respond", api.ApprovalRespondParams{ActionID: approval.ActionID, Decision: api.DecisionAllowOnce}, nil)
			cli.waitEvent(t, api.EventTaskStarted, vmLogs)
			cli.waitEvent(t, api.EventTurnCompleted, vmLogs)
			tasks := cli.history(t, sid).Tasks
			if len(tasks) != 1 || tasks[0].RemoteID == "" {
				t.Fatalf("missing desktop task %+v", tasks)
			}
			var res struct {
				Cancelled bool                   `json:"cancelled"`
				Task      api.BackgroundTaskView `json:"task"`
			}
			cli.call(t, "tasks.cancel", map[string]string{"session_id": sid, "handle": tasks[0].Handle}, &res)
			if !res.Cancelled || res.Task.Status != "cancelled" || !strings.Contains(res.Task.Result, "report") {
				t.Fatalf("desktop stop: %+v", res)
			}
			item, _, err := rt.Store().FindByDedupe(t.Context(), "task:"+res.Task.Handle)
			if err != nil || !item.Taint {
				t.Fatalf("missing desktop taint: %+v %v", item, err)
			}
			wait("task notification consumed", func() bool { return !rt.Running(sid) })
			cli.peer.Close()
		})
	}
}
