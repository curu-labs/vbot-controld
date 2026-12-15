package stdio

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == WorkerArg {
		// Assertions execute in the actual child, before untrusted code runs.
		dir, err := os.Getwd()
		env := os.Environ()
		slices.Sort(env)
		if err != nil || dir != "/" || runtime.GOMAXPROCS(0) != 1 ||
			!slices.Equal(env, []string{"GOMAXPROCS=1", "GOMEMLIMIT=64MiB", "GORACE=atexit_sleep_ms=0"}) {
			os.Exit(21)
		}
		if err := Worker(); err != nil {
			os.Exit(22)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func example() Tool {
	return Tool{
		Name: "reorder", Description: "补货数量\n基于现有库存",
		InputSchema: json.RawMessage(`{
		 "type":"object", "properties": {"min":{"type":"integer"}},"required":["min"]
		}`),
		Source: `func run(input, data any) any {
			total := 0
			for _, item := range data {
				if item["qty"] < input["min"] { total += input["min"] - item["qty"] }
			}
			return map[string]any{"total":total}
		}`,
		Version: "sha256:demo",
	}
}

func TestCallIsolatedProcess(t *testing.T) {
	t.Setenv("VBOT_TEST_SECRET", "never-passed-to-child")
	t.Setenv("PATH", "/not/a/bin/directory")
	got, err := Call(t.Context(), example(), json.RawMessage(`{"min":10}`), json.RawMessage(`[{"qty":2},{"qty":12},{"qty":7}]`))
	if err != nil || string(got) != `{"total":11}` {
		t.Fatalf("child call got=%s err=%v", got, err)
	}
	tool := example()
	tool.Source = `func run(input, data any) any { return []any{input["label"], data} }`
	got, err = Call(t.Context(), tool, json.RawMessage(`{"label":"text\nnext"}`), nil)
	if err != nil || string(got) != `["text\nnext",null]` {
		t.Fatalf("second child got=%s err=%v", got, err)
	}
}

func TestCallBeyondPipeCapacity(t *testing.T) {
	// Both pipes exceed a normal OS pipe buffer. A leaked read end or
	// inverted bootstrap order would block here until the timeout.
	tool := example()
	tool.Source = `func run(input, data any) any {return len(data[1])+len(input["parts"][0])}`
	part := `"` + strings.Repeat("X", 60000) + `"`
	data := json.RawMessage("[" + part + "," + part + "]")
	input := json.RawMessage(`{"parts":` + string(data) + "}")
	got, err := Call(t.Context(), tool, input, data)
	if err != nil || string(got) != "120000" {
		t.Fatalf("got=%s err=%v", got, err)
	}
}

func TestCallFailedInputsAndCancellation(t *testing.T) {
	tool := example()
	for _, input := range []string{"null", "[]", "true", `{"x":1}{}`, strings.Repeat(" ", 1<<20) + "{}"} {
		out, err := Call(t.Context(), tool, json.RawMessage(input), nil)
		if err == nil || len(out) > 0 {
			t.Fatal("accepted invalid argument")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Call(ctx, tool, json.RawMessage("{}"), nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel: %v", err)
	}
	tool.Source = `func run(input,data any)any{return input["secret"]*3}`
	out, err := Call(t.Context(), tool, json.RawMessage(`{"secret":"private-body"}`), nil)
	if err == nil || len(out) > 0 || strings.Contains(err.Error(), "private-body") || !strings.Contains(err.Error(), "数字") {
		t.Fatalf("invalid diagnostic: %s %v", out, err)
	}
	tool.Source = `func run(input,data any)any{return os.Getenv("private-body")}`
	if out, err := Call(t.Context(), tool, json.RawMessage("{}"), nil); err == nil || len(out) > 0 || strings.Contains(err.Error(), "private-body") {
		t.Fatalf("invalid source: %s %v", out, err)
	}
}

func TestConcurrentCallsDoNotShareData(t *testing.T) {
	tool := example()
	tool.Source = `func run(input,data any) any { return data["v"] }`
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Go(func() {
			want := fmt.Sprint(i)
			data := json.RawMessage(`{"v":` + want + "}")
			out, err := Call(t.Context(), tool, json.RawMessage("{}"), data)
			if err != nil || string(out) != want {
				t.Errorf("want=%s got=%s err=%v", want, out, err)
			}
		})
	}
	wg.Wait()
	if len(workers) != 0 {
		t.Fatal("worker slot leaked")
	}
}

func TestAdmissionRespectsDeadline(t *testing.T) {
	for range cap(workers) {
		workers <- struct{}{}
	}
	defer func() {
		for range cap(workers) {
			<-workers
		}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Millisecond)
	defer cancel()
	if _, err := Call(ctx, example(), json.RawMessage("{}"), nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
}

func TestWorkerInteroperability(t *testing.T) {
	raw := `{"jsonrpc":"2.0","id":"premature","method":"tools/list"}
{"jsonrpc":"2.0","id":"hello","method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"client","version":"1"}}}
{"jsonrpc":"2.0","id":0,"method":"tools/list"}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":1,"method":"tools/list"}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"wrong","arguments":{}}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"reorder","arguments":null}}
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"reorder","arguments":{"min":6}}}
{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"reorder","arguments":[]}}
{"jsonrpc":"2.0","id":6,"method":"unknown"}
{"jsonrpc":"2.0","id":false,"method":"tools/list"}
not-json
`
	var w bytes.Buffer
	if err := serve(strings.NewReader(raw), &w, bootstrap{example(), json.RawMessage(`[{"qty":1,"private":"private-body"}]`)}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(w.String(), "private-body") || strings.Contains(w.String(), "func run") {
		t.Fatal("private bootstrap leaked over MCP")
	}
	lines := strings.Split(strings.TrimSpace(w.String()), "\n")
	want := []int{-32600, 0, -32600, 0, -32602, -32602, 0, -32602, -32601, -32600, -32700}
	if len(lines) != len(want) {
		t.Fatalf("unexpected response count %d", len(lines))
	}
	for i, line := range lines {
		var r struct {
			ID     json.RawMessage `json:"id"`
			RPC    string          `json:"jsonrpc"`
			Result json.RawMessage `json:"result"`
			Error  rpcError        `json:"error"`
		}
		if json.Unmarshal([]byte(line), &r) != nil || r.RPC != "2.0" || r.Error.Code != want[i] {
			t.Fatalf("reply %d: %s", i, line)
		}
		switch i {
		case 1:
			if string(r.ID) != `"hello"` || !strings.Contains(string(r.Result), `"protocolVersion":"2025-03-26"`) {
				t.Fatal(line)
			}
		case 3:
			var list listing
			if json.Unmarshal(r.Result, &list) != nil || len(list.Tools) != 1 || !sameSchema(list.Tools[0].Schema, example().InputSchema) {
				t.Fatal(line)
			}
		case 6:
			var result callResult
			if json.Unmarshal(r.Result, &result) != nil || len(result.Content) != 1 || result.Content[0].Text != `{"total":5}` || result.IsError {
				t.Fatal(line)
			}
		}
	}
}

func TestClientChecksIdentityBeforeSendingInput(t *testing.T) {
	replies := `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"serverInfo":{"name":"vbot-managed-mcp","version":"sha256:demo"}}}
{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"reorder","description":"补货数量\n基于现有库存","inputSchema":{"type":"object","properties":{"min":{"type":"integer"}},"required":["min"]}}]}}
{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"true"}]}}
`
	for _, replace := range [][2]string{
		{"2025-03-26", "2024-01-01"}, {"sha256:demo", "v2"}, {"reorder", "other"}, {"integer", "string"}, {`"id":2`, `"id":20`}, {"reorder", "reorder"},
	} {
		a, b := replace[0], replace[1]
		var sent bytes.Buffer
		out, err := exchange(&sent, strings.NewReader(strings.Replace(replies, a, b, 1)), example(), json.RawMessage(`{"min":1234567}`))
		if a == b {
			if err != nil || string(out) != "true" || !strings.Contains(sent.String(), "1234567") {
				t.Fatalf("call failed: %s %v", out, err)
			}
		} else if !errors.Is(err, errProtocol) || strings.Contains(sent.String(), "1234567") {
			t.Fatalf("input sent before identity matched: %q %v", a, err)
		}
	}
}
