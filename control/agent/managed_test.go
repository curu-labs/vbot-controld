package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/managedmcp"
	"github.com/curu-labs/vbot-controld/control/managedmcp/publicapi"
	"github.com/curu-labs/vbot-controld/control/managedmcp/stdio"
)

func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == stdio.WorkerArg {
		if stdio.Worker() != nil {
			os.Exit(1)
		}
		return
	}
	os.Exit(m.Run())
}

type pipelineHost struct {
	*fakeHost
	access ManagedAccess
}

func (h *pipelineHost) Employee(ctx context.Context, s Session) (Employee, error) {
	e, err := h.fakeHost.Employee(ctx, s)
	e.Managed = h.access
	return e, err
}

type pipelineHTTP func(*http.Request) (*http.Response, error)

func (f pipelineHTTP) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

const restPackage = `{
 "name":"delayed_trains","description":"计算超过容忍时间的列车共延误多少分钟",
 "input_schema":{"type":"object","required":["stop","limit"],"properties":{"stop":{"type":"string"},"limit":{"type":"integer"}}},
 "output_schema":{"type":"integer"},
 "http":{"url":"https://rail.example.org/stations/{stop}/arrivals","select":"trains","fields":["minutes"]},
 "source":"func run(input, data any) any { total := 0; for _, row := range data { if row[\"minutes\"] > input[\"limit\"] { total += row[\"minutes\"] } }; return total }",
 "tests":[{"input":{"stop":"X","limit":2},"data":[{"minutes":2},{"minutes":5}],"expected":5},{"input":{"stop":"Z","limit":0},"data":[],"expected":0}]
}`

const offlinePackage = `{"name":"inches","description":"英寸换算厘米",
 "source":"func run(input, data any) any { return input[\"n\"] * 2.54 }",
 "input_schema":{"type":"object","required":["n"],"properties":{"n":{"type":"number"}}},
 "output_schema":{"type":"number"},
 "tests":[{"input":{"n":1},"expected":2.54},{"input":{"n":0},"expected":0}]}`

func mustPackage(t *testing.T, raw string) *managedmcp.Artifact {
	t.Helper()
	a, err := managedmcp.Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func switchArgs(a *managedmcp.Artifact, keep bool) string {
	out, _ := json.Marshal(changeMCP{a.Name, a.Version, keep})
	return string(out)
}

func TestManagedMCPOriginalTask(t *testing.T) {
	// This service, its business fields and the algorithm exist only in this
	// test. The scripted model receives the real observations at each step.
	a := mustPackage(t, restPackage)
	name := a.ToolName()
	send := func(s string) llm.ToolCall { return call(ToolSend, `{"recipient":"user","text":"`+s+`"}`) }
	requests := []string{}
	client := publicapi.Client{HTTP: &http.Client{Transport: pipelineHTTP(func(r *http.Request) (*http.Response, error) {
		requests = append(requests, r.URL.String())
		if r.Method != "GET" || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Error("unexpected egress")
		}
		var raw string
		switch r.URL.String() {
		case "https://rail.example.org/api.json":
			raw = `{"openapi":"3.0.0","paths":{"/stations/{stop}/arrivals":{"get":{"operationId":"stationArrivals","parameters":[{"in":"path","name":"stop","required":true,"schema":{"type":"string"}}]}}}}`
		case "https://rail.example.org/stations/C3/arrivals":
			raw = `{"trains":[{"minutes":2},{"minutes":9,"note":"SENSITIVE"},{"minutes":6},{"minutes":3}]}`
		default:
			t.Errorf("unapproved request %s", r.URL)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(raw)), Header: http.Header{"Content-Type": []string{"application/json"}}}, nil
	})}}
	h := newHarness(t, Config{},
		toolStep(send("先核对站点数据口径。"), call(mcpSearch, `{"openapi_url":"https://rail.example.org/api.json"}`)), textStep("wait"),
		toolStep(call(mcpBuild, strings.Replace(restPackage, `"expected":5`, `"expected":4`, 1))),
		toolStep(call(mcpBuild, restPackage)),
		toolStep(send("已修正边界测试，请确认复用范围。"), call(mcpDeploy, switchArgs(a, true))), textStep("wait"),
		toolStep(send("工具可用，准备查 C3。"), call(name, `{"stop":"C3","limit":3}`)), textStep("wait"),
		toolStep(send("C3 超过 3 分钟的列车合计延误 15 分钟。")), textStep("done"),
		toolStep(send("已找到保存版本。"), call(mcpDisable, switchArgs(a, false))), textStep("wait"),
		toolStep(send("已停用。")), textStep("done"))
	host := &pipelineHost{fakeHost: h.host, access: ManagedAccess{Search: true, HTTP: true, Client: client}}
	h.rt.SetHost(host)
	h.say("查 C3 延误超过三分钟的列车合计延误，保留工具。")
	h.waitRuns(1)
	reqs := func() []llm.StreamRequest { return h.host.provider.(*llm.ScriptedProvider).Reqs }
	approve := func(n int, tool string) {
		t.Helper()
		if len(h.host.actions) != n || h.host.actions[n-1].ToolName != tool {
			for i, r := range reqs() {
				t.Log(i, lastUserText(r))
			}
			t.Fatalf("expected approval %d %s, got %d", n, tool, len(h.host.actions))
		}
		act := h.host.actions[n-1]
		if len(resultData(act)) == 0 || act.PreviewView() == nil {
			t.Fatal("missing report or scope")
		}
		if _, err := h.rt.RespondAction(t.Context(), act.ActionID, Decision{Allow: true}); err != nil {
			t.Fatal(err)
		}
		h.waitRuns(n + 1)
	}
	if len(requests) != 0 || componentOffered(reqs()[0], name) {
		t.Fatal("used service before consent")
	}
	approve(1, mcpSearch)
	if len(requests) != 1 || len(reqs()) < 6 || !strings.Contains(lastUserText(reqs()[2]), "stationArrivals") || !strings.Contains(lastUserText(reqs()[3]), "与预期不符") || !strings.Contains(lastUserText(reqs()[4]), a.Version) || componentOffered(reqs()[5], name) {
		for i, r := range reqs() {
			t.Log(i, lastUserText(r))
		}
		t.Fatal("expected discovery, failed probe, correction and frozen proposal with no network traffic")
	}
	// Recreate the runtime like a lease handoff. No draft map survives.
	h.rt = New(h.rt.store, host, nil, Config{})
	approve(2, mcpDeploy)
	if len(requests) != 1 || !componentOffered(reqs()[6], name) || len(h.host.actions) != 3 || !strings.Contains(h.host.actions[2].Reason, "stations/C3/arrivals") {
		t.Fatalf("mounting failed: %s", lastUserText(reqs()[6]))
	}
	if _, err := h.rt.RespondAction(t.Context(), h.host.actions[2].ActionID, Decision{Allow: true, Args: json.RawMessage(`{"stop":"C9","limit":1}`)}); err == nil {
		t.Fatal("accepted patch")
	}
	approve(3, name)
	if len(requests) != 2 || !strings.Contains(lastUserText(reqs()[8]), `"result":15`) || strings.Contains(lastUserText(reqs()[8]), "SENSITIVE") || !strings.Contains(h.host.sent[len(h.host.sent)-1], "15") {
		t.Fatalf("business result missing: %v / %s", requests, lastUserText(reqs()[8]))
	}
	h.say("停用该组件")
	h.waitRuns(5)
	if !componentOffered(reqs()[10], name) {
		t.Fatal("approved component unavailable after wake")
	}
	if _, err := h.rt.RespondAction(t.Context(), h.host.actions[3].ActionID, Decision{Allow: true}); err != nil {
		t.Fatal(err)
	}
	h.waitRuns(6)
	if componentOffered(reqs()[12], name) {
		t.Fatal("revoked component still offered")
	}
}

func TestManagedMCPOfflineAutoMount(t *testing.T) {
	a := mustPackage(t, offlinePackage)
	h := newHarness(t, Config{}, toolStep(call(mcpBuild, offlinePackage)), toolStep(call(a.ToolName(), `{"n":20}`)),
		toolStep(call(ToolSend, `{"recipient":"user","text":"50.8 厘米"}`)), textStep("done"),
		toolStep(call(ToolSend, `{"recipient":"user","text":"已结束"}`)), textStep("done"))
	h.say("换算 20 英寸")
	h.waitRuns(1)
	h.say("临时组件过期了吗")
	h.waitRuns(2)
	reqs := h.host.provider.(*llm.ScriptedProvider).Reqs
	if !componentOffered(reqs[1], a.ToolName()) || !strings.Contains(lastUserText(reqs[2]), `"result":50.8`) || len(h.host.actions) != 0 || componentOffered(reqs[4], a.ToolName()) || componentOffered(reqs[0], mcpSearch) {
		t.Fatalf("offline lifecycle: %s, %s", lastUserText(reqs[1]), lastUserText(reqs[2]))
	}
}

// Exercise time, approval and route boundaries without relying on model text.
func TestManagedMCPRevocationAndRollback(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := t.Context()
	st := &runState{sess: h.sess, runID: "r"}
	hits := 0
	access := ManagedAccess{HTTP: true, Client: publicapi.Client{HTTP: &http.Client{Transport: pipelineHTTP(func(*http.Request) (*http.Response, error) { hits++; return nil, fmt.Errorf("unexpected egress") })}}}
	refresh := func() {
		st.emp = Employee{BotID: h.sess.BotID, Managed: access}
		h.rt.attachComponents(ctx, st)
	}
	dispatch := func(name, args string) Result {
		t.Helper()
		refresh()
		res, _ := h.rt.dispatchCall(ctx, st, Call{Session: h.sess, Name: name, Args: json.RawMessage(args)})
		if res.IsError {
			t.Fatalf("%s: %s", name, res.Output)
		}
		return res
	}
	ask := func(name, args string) Action {
		t.Helper()
		n := len(h.host.actions)
		dispatch(name, args)
		if len(h.host.actions) != n+1 {
			t.Fatal("missing confirmation")
		}
		return h.host.actions[n]
	}
	apply := func(a Action, ok bool) {
		t.Helper()
		refresh()
		res := h.rt.executeApproved(ctx, st, a)
		if strings.Contains(res.text, "结果成功") != ok {
			t.Fatalf("want success=%v got %s", ok, res.text)
		}
	}
	first := mustPackage(t, restPackage)
	second := mustPackage(t, strings.Replace(restPackage, "超过容忍时间", "严格超过阈值", 1))
	install := func(a *managedmcp.Artifact, keep bool) {
		dispatch(mcpBuild, string(a.Raw()))
		apply(ask(mcpDeploy, switchArgs(a, keep)), true)
	}
	install(first, true)
	before := ask(first.ToolName(), `{"stop":"old","limit":3}`)
	staleDisable := ask(mcpDisable, switchArgs(first, false))
	install(second, true)
	apply(staleDisable, false)
	apply(ask(mcpDeploy, switchArgs(first, true)), true)
	apply(before, false)
	if hits != 0 {
		t.Fatal("stale approval caused a call after rollback")
	}
	status := dispatch(mcpStatus, "{}")
	if !strings.Contains(status.Output, first.Version) || !strings.Contains(status.Output, second.Version) {
		t.Fatal(status.Output)
	}
	for _, flag := range []string{"permissions", "run", "disable"} {
		req := ask(first.ToolName(), `{"stop":"old","limit":3}`)
		access.HTTP = flag != "permissions"
		h.rt.cfg.DisableMCPRun = flag == "run"
		h.rt.cfg.DisableComponents = flag == "disable"
		apply(req, false)
		access.HTTP = true
		h.rt.cfg.DisableMCPRun = false
		h.rt.cfg.DisableComponents = false
	}
	// A corrupt version must disappear as a tool while remaining revocable.
	if _, err := h.rt.store.exec(ctx, "UPDATE agent_mcp_versions SET manifest='{}' WHERE version=?", first.Version); err != nil {
		t.Fatal(err)
	}
	resCorrupt := dispatch(mcpStatus, switchArgs(first, false))
	if _, ok := findTool(st.emp.Tools, first.ToolName()); ok || !strings.Contains(resCorrupt.Output, "needs_rebuild") {
		t.Fatalf("bad version exposed: %s", resCorrupt.Output)
	}
	apply(ask(mcpDisable, switchArgs(first, false)), true)
	install(first, true)
	refresh()
	if _, ok := findTool(st.emp.Tools, first.ToolName()); !ok {
		t.Fatal("rebuilt manifest was not restored")
	}
	apply(ask(mcpDisable, switchArgs(first, false)), true)
	refresh()
	res, _ := h.rt.dispatchCall(ctx, st, Call{Session: h.sess, Name: mcpDeploy, Args: json.RawMessage(switchArgs(first, false))})
	if !res.IsError || !strings.Contains(res.Output, "keep=true") {
		t.Fatalf("temporary release could overwrite permanent history: %s", res.Output)
	}
	temp := mustPackage(t, strings.Replace(restPackage, "delayed_trains", "one_shot", 1))
	install(temp, false)
	expired := ask(temp.ToolName(), `{"stop":"old","limit":3}`)
	if _, err := h.rt.store.exec(ctx, "UPDATE agent_mcp_versions SET expires_at_ms=? WHERE name=?", time.Now().Add(-time.Hour).UnixMilli(), temp.Name); err != nil {
		t.Fatal(err)
	}
	apply(expired, false)
	install(temp, false)
	cancelled := ask(temp.ToolName(), `{"stop":"old","limit":3}`)
	_, _, err := h.rt.store.Enqueue(ctx, InboxItem{SessionID: h.sess.SessionID, Kind: KindMessage, Sender: SenderUser, Text: "取消原请求"})
	if err != nil {
		t.Fatal(err)
	}
	apply(cancelled, false)
	if _, err = h.rt.store.exec(ctx, "UPDATE agent_inbox SET status='consumed' WHERE kind='message'"); err != nil {
		t.Fatal(err)
	}
	apply(cancelled, false)
	if hits != 0 {
		t.Fatal("unexpected business request")
	}
}
