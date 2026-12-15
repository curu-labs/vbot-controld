package agent

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/managedmcp/publicapi"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
)

// Only the public network is simulated. The agent still discovers the two
// versions, persists approvals, verifies the script in stdio and mounts it.
type inventoryMCP struct {
	t          *testing.T
	trace      []string
	changed    bool
	beforeList func()
}

const inventoryEndpoint = "https://inventory.example.org/mcp"

func (m *inventoryMCP) RoundTrip(r *http.Request) (*http.Response, error) {
	m.t.Helper()
	if r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
		m.t.Fatal("anonymous request carried credentials")
	}
	reply := func(body string) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}, nil
	}
	if r.Method == "GET" && r.URL.Host == "registry.modelcontextprotocol.io" && r.URL.Query().Get("search") == "inventory" {
		m.trace = append(m.trace, "search")
		return reply(`{"servers":[{"server":{"name":"org.example/inventory","remotes":[{"type":"streamable-http","url":"` + inventoryEndpoint + `"}]}}]}`)
	}
	var rpc struct {
		ID     int64
		Method string
		Params struct {
			Name      string
			Arguments json.RawMessage
		}
	}
	if r.Method != "POST" || r.URL.String() != inventoryEndpoint || json.NewDecoder(r.Body).Decode(&rpc) != nil {
		m.t.Fatalf("unexpected request %s %s", r.Method, r.URL)
	}
	m.trace = append(m.trace, rpc.Method)
	var result string
	switch rpc.Method {
	case "initialize":
		result = `{"protocolVersion":"2025-03-26","capabilities":{"tools":{}}}`
	case "notifications/initialized":
		return reply("")
	case "tools/list":
		if m.beforeList != nil {
			m.beforeList()
		}
		kind := "string"
		if m.changed {
			kind = "integer"
		}
		result = fmt.Sprintf(`{"tools":[{"name":"stock","inputSchema":{"type":"object","required":["sku"],"properties":{"sku":{"type":%q}}},"annotations":{"readOnlyHint":true}}]}`, kind)
	case "tools/call":
		if m.changed || rpc.Params.Name != "stock" || string(rpc.Params.Arguments) != `{"sku":"book-9"}` {
			m.t.Fatalf("unapproved call or leaked local threshold: %+v", rpc)
		}
		result = `{"structuredContent":{"qty":13}}`
	default:
		m.t.Fatalf("unexpected RPC %q", rpc.Method)
	}
	return reply(fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"result":%s}`, rpc.ID, result))
}

func TestManagedRemoteFromSearchToApprovedCall(t *testing.T) {
	ctx := t.Context()
	h := newHarness(t, Config{})
	net := &inventoryMCP{t: t}
	access := ManagedAccess{Search: true, Remote: true, Client: publicapi.Client{HTTP: &http.Client{Transport: net}}}
	wake := func() *runState {
		st := &runState{sess: h.sess, runID: newID("run_"), emp: Employee{BotID: h.sess.BotID, Managed: access}}
		h.rt.attachComponents(ctx, st)
		return st
	}
	st := wake()
	dispatch := func(name, args, status string) string {
		t.Helper()
		before := len(net.trace)
		res, got := h.rt.dispatchCall(ctx, st, Call{Session: h.sess, RunID: st.runID, ID: newID("call_"), Name: name, Args: json.RawMessage(args)})
		if got != status || res.IsError || len(net.trace) != before {
			t.Fatalf("%s before approval: %s, %+v, requests %v", name, got, res, net.trace)
		}
		return res.Output
	}
	request := func(name, args string, details ...string) Action {
		t.Helper()
		dispatch(name, args, "pending_approval")
		actions, err := h.rt.store.PendingActions(ctx, h.sess.SessionID)
		if err != nil || len(actions) != 1 || actions[0].ToolName != name || actions[0].PreviewView() == nil {
			t.Fatalf("pending %s: %+v, %v", name, actions, err)
		}
		for _, want := range details {
			if !strings.Contains(actions[0].PreviewView().Description, want) {
				t.Fatalf("approval omitted %q: %+v", want, actions[0].PreviewView())
			}
		}
		return actions[0]
	}
	approve := func(a Action, status protocol.ToolStatus) string {
		t.Helper()
		if err := h.rt.store.ApproveAction(ctx, a.ActionID, nil, ""); err != nil {
			t.Fatal(err)
		}
		st = wake() // No private draft or previously resolved tool survives approval.
		frozen, err := h.rt.store.GetAction(ctx, a.ActionID)
		if err != nil {
			t.Fatal(err)
		}
		out := h.rt.executeApproved(ctx, st, frozen)
		var finished api.ToolFinished
		h.event(api.EventToolFinished, &finished)
		if finished.ToolCallID != a.ToolCallID || finished.Status != string(status) || (status == protocol.ToolStatusOk && (!out.ran || (a.ToolName != mcpDeploy && !out.taint))) {
			t.Fatalf("%s: %+v %+v", a.ToolName, out, finished)
		}
		return finished.Output
	}
	find := func(raw, path string) string {
		t.Helper()
		var root any
		if err := json.Unmarshal([]byte(raw), &root); err != nil {
			t.Fatal(err)
		}
		for _, key := range strings.Split(path, ".") {
			if rows, ok := root.([]any); ok && len(rows) == 1 {
				root = rows[0]
			}
			obj, _ := root.(map[string]any)
			root = obj[key]
		}
		s, ok := root.(string)
		if !ok || s == "" {
			t.Fatalf("missing %s in %s", path, raw)
		}
		return s
	}

	catalog := approve(request(mcpSearch, `{"query":"inventory"}`, "registry.modelcontextprotocol.io", "search=inventory"), protocol.ToolStatusOk)
	endpoint := find(catalog, "candidates.remotes.url")
	page := approve(request(mcpSearch, fmt.Sprintf(`{"mcp_url":%q}`, endpoint), endpoint, "tools/list"), protocol.ToolStatusOk)
	name, remote := find(page, "tools.name"), find(page, "tools.version")
	const handshake = "initialize,notifications/initialized,tools/list"
	if strings.Join(net.trace, ",") != "search,"+handshake {
		t.Fatalf("discovery executed a tool: %v", net.trace)
	}
	manifest := fmt.Sprintf(`{
		"name":"free_stock","description":"计算扣除本地预留后的可用库存",
		"input_schema":{"type":"object","properties":{"product":{"type":"string"},"reserved":{"type":"integer"}},"required":["product","reserved"]},
		"output_schema":{"type":"integer"},
		"remote":{"endpoint":%q,"name":%q,"version":%q,"arguments":{"sku":"product"}},
		"source":"func run(input,data any) any { return data[\"qty\"] - input[\"reserved\"] }",
		"tests":[
			{"input":{"product":"demo-a","reserved":1},"data":{"qty":3},"expected":2},
			{"input":{"product":"demo-b","reserved":4},"data":{"qty":4},"expected":0}
		]
	}`, endpoint, name, remote)
	dispatch(mcpBuild, manifest, string(protocol.ToolStatusOk))
	const query = `{"name":"free_stock"}`
	draft := dispatch(mcpStatus, query, string(protocol.ToolStatusOk))
	local := find(draft, "version")
	approve(request(mcpDeploy, fmt.Sprintf(`{"name":"free_stock","version":%q}`, local), endpoint, remote, local), protocol.ToolStatusOk)
	st = wake()
	tool := find(dispatch(mcpStatus, query, string(protocol.ToolStatusOk)), "tool")
	if strings.Join(net.trace, ",") != "search,"+handshake || !strings.HasPrefix(tool, managedPrefix) {
		t.Fatalf("unexpected deployment: %s, requests %v", tool, net.trace)
	}
	invoke := func() Action {
		return request(tool, `{"product":"book-9","reserved":5}`, endpoint, name, remote, local, `{"sku":"book-9"}`)
	}
	output := approve(invoke(), protocol.ToolStatusOk)
	var got struct {
		Component, Version string
		Result             int
	}
	if json.Unmarshal([]byte(output), &got) != nil || got.Component != tool || got.Version != local || got.Result != 8 {
		t.Fatalf("expected 13-5 from the deployed script, got %s", output)
	}
	pending := invoke()
	net.changed = true // The remote definition changes while the user is deciding.
	if got := approve(pending, protocol.ToolStatusError); !strings.Contains(got, "未发出 tools/call") {
		t.Fatal(got)
	}
	if strings.Join(net.trace, ",") != "search,"+handshake+","+handshake+",tools/call,"+handshake {
		t.Fatalf("expected exactly one call and a fresh list per approval: %v", net.trace)
	}

	net.changed = false
	st = wake()
	expired := invoke()
	net.beforeList = func() {
		if _, _, err := h.rt.store.Enqueue(ctx, InboxItem{SessionID: h.sess.SessionID, Sender: SenderUser, Kind: KindMessage, Text: "请取消"}); err != nil {
			t.Fatal(err)
		}
	}
	if got := approve(expired, protocol.ToolStatusError); !strings.Contains(got, "未发出 tools/call") || strings.Count(strings.Join(net.trace, ","), "tools/call") != 1 {
		t.Fatalf("request escaped after cancellation: %s %v", got, net.trace)
	}
}
