package managedmcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/curu-labs/vbot-controld/control/managedmcp/stdio"
)

func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == stdio.WorkerArg {
		if err := stdio.Worker(); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

const offlineSpec = `{
  "name":"available_qty","description":"在库量减去已预留的数量",
  "source":"func run(input, data any) any {return input[\"stock\"] - input[\"reserved\"]}",
  "input_schema":{"type":"object","properties":{"stock":{"type":"integer"},"reserved":{"type":"integer"}},"required":["stock","reserved"]},
  "output_schema":{"type":"integer"},
  "tests":[
    {"input":{"stock":9,"reserved":2},"expected":7},
    {"input":{"stock":5,"reserved":5},"expected":0}
  ]
}`

const remoteSpec = `{
  "name":"needs_stock","description":"对照查询结果和本地阈值判断是否缺货",
  "source":"func run(input, data any) any {return data[\"qty\"] < input[\"minimum\"]}",
  "input_schema":{"type":"object","properties":{"product":{"type":"string"},"page":{"type":"integer"},"minimum":{"type":"integer"}},"required":["product","minimum"]},
  "output_schema":{"type":"boolean"},
  "remote":{"endpoint":"https://Stock.Example.org:443/mcp","name":"get_qty","version":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","arguments":{"sku":"product","offset":"page"}},
  "tests":[
    {"input":{"product":"A","minimum":9},"data":{"qty":1},"expected":true},
    {"input":{"product":"B","minimum":5,"page":2},"data":{"qty":5},"expected":false}
  ]
}`

func parsed(t *testing.T, src string) *Artifact {
	t.Helper()
	a, err := Parse(json.RawMessage(src))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func checkRoundTrip(t *testing.T, a *Artifact) {
	t.Helper()
	raw := a.Raw()
	want := fmt.Sprintf("%x", sha256.Sum256(append([]byte(Engine+"\n"), raw...)))
	if a.Version != want || a.ToolName() != "managed__"+a.Name+"__"+want[:12] {
		t.Fatalf("version mismatch: %q %q", a.Version, a.ToolName())
	}
	again := parsed(t, string(raw))
	if again.Version != a.Version || !bytes.Equal(again.Raw(), raw) || !bytes.Equal(again.InputSchema(), a.InputSchema()) {
		t.Fatalf("definition changed on round trip: %s vs %s", raw, again.Raw())
	}
	if err := again.Verify(t.Context()); err != nil {
		t.Fatalf("verify stored version: %v", err)
	}
}

func TestOfflineArtifact(t *testing.T) {
	a := parsed(t, offlineSpec)
	if !a.Offline() {
		t.Fatal("local definition unexpectedly has a source")
	}
	checkRoundTrip(t, a)
	if !bytes.Contains(a.InputSchema(), []byte(`"additionalProperties":false`)) || bytes.Contains(a.Raw(), []byte(`"version"`)) {
		t.Fatalf("invalid stored definition: %s", a.Raw())
	}
	in := json.RawMessage(`{"stock":11,"reserved":7}`)
	req, err := a.Request(in)
	if err != nil || req.URL != "" || len(req.Args) != 0 {
		t.Fatalf("unexpected offline request: %+v, %v", req, err)
	}
	got, err := a.Execute(t.Context(), in, nil)
	if err != nil || string(got) != "4" {
		t.Fatalf("got=%s err=%v", got, err)
	}
	if _, err := a.Execute(t.Context(), in, json.RawMessage("null")); err == nil {
		t.Fatal("offline accepted injected data")
	}
	if _, err := a.Request(json.RawMessage(strings.Repeat(" ", 512<<10) + string(in))); err == nil {
		t.Fatal("accepted oversize input")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := a.Execute(ctx, in, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel: %v", err)
	}
	for _, edit := range [][2]string{
		{"在库量减去已预留的数量", "计算可用量"},
		{" - ", " + "},
		{`"expected":7`, `"expected":9`},
		{`"stock":{"type":"integer"}`, `"stock":{"type":"number"}`},
	} {
		updated := parsed(t, strings.Replace(offlineSpec, edit[0], edit[1], 1))
		if updated.Version == a.Version {
			t.Errorf("version ignored edit %q", edit[0])
		}
	}
}

// Load the exact published tutorial. URL resolution is pure; both examples
// execute with synthetic, already-projected data in real stdio children.
func TestHubManagedMCPExample(t *testing.T) {
	path := filepath.Join("..", "..", "..", "vbot-hub", "skills", "managed-mcp.md")
	doc, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		t.Skip("optional sibling vbot-hub managed-mcp skill unavailable")
	}
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(strings.ReplaceAll(string(doc), "\r\n", "\n"), "```json mcp_build\n")
	if len(parts) != 2 {
		t.Fatalf("expected one mcp_build example, got %d", len(parts)-1)
	}
	raw, _, found := strings.Cut(parts[1], "\n```")
	if !found {
		t.Fatal("unterminated mcp_build example")
	}
	a := parsed(t, raw)
	if a.Offline() || a.HTTP == nil || a.Remote != nil || len(a.Tests) != 2 {
		t.Fatal("expected one HTTP source and two samples")
	}
	if err := a.Verify(t.Context()); err != nil {
		t.Fatal(err)
	}
	checkRoundTrip(t, a)
	req, err := a.Request(a.Tests[0].Input)
	if err != nil || req.URL != "https://inventory.example.org/v1/stations/demo-a/stock" || len(req.Args) != 0 {
		t.Fatalf("unexpected data egress: %+v err=%v", req, err)
	}
	if _, err := a.Request(json.RawMessage(`{"station":"../other","minimum":10}`)); err == nil {
		t.Fatal("unsafe path allowed")
	}
	if _, err := a.Execute(t.Context(), a.Tests[0].Input, nil); err == nil {
		t.Fatal("HTTP tool ran without its snapshot")
	}
}

func TestRemoteMapping(t *testing.T) {
	a := parsed(t, remoteSpec)
	if a.Offline() || a.Remote == nil || a.HTTP != nil {
		t.Fatal("wrong source")
	}
	checkRoundTrip(t, a)
	for i, want := range []string{`{"sku":"A"}`, `{"offset":2,"sku":"B"}`} {
		req, err := a.Request(a.Tests[i].Input)
		if err != nil || req.URL != "https://stock.example.org/mcp" || string(req.Args) != want {
			t.Errorf("request %d: %+v, args=%s err=%v", i, req, req.Args, err)
		}
	}
	for _, input := range []string{
		`{"product":"A"}`,
		`{"product":"A","minimum":1,"extra":"not authorized"}`,
		`{"product":"A","product":"B","minimum":1}`,
		`{"product":1,"minimum":1}`,
		`{"product":"Bearer nonsecret-sample","minimum":1}`,
		`{"product":"` + strings.Repeat("x", 8192) + `","minimum":1}`,
	} {
		if _, err := a.Request(json.RawMessage(input)); err == nil {
			t.Errorf("accepted invalid input %.80s", input)
		}
	}
	if _, err := a.Execute(t.Context(), a.Tests[0].Input, nil); err == nil {
		t.Fatal("remote operation ran without snapshot")
	}
}

func TestDeclaredNamesAndHTTPMapping(t *testing.T) {
	// Structural keys are fixed. Business fields and query parameter names
	// may be mixed-case, including words such as "Name" and "Type".
	const src = `{
		"name":"public_count","description":"返回指定站点可用库存",
		"source":"func run(input,data any) any {return data[\"qty\"] - input[\"local\"]}",
		"input_schema":{"type":"object","properties":{"Name":{"type":"string"},"Type":{"type":"integer"},"local":{"type":"integer"}},"required":["Name","local"]},
		"output_schema":{"type":"integer"},
		"http":{"url":"https://inventory.example.org/{Name}","query":{"Category":"Type"},"fields":["qty"]},
		"tests":[
			{"input":{"Name":"A","local":2},"data":{"qty":4},"expected":2},
			{"input":{"Name":"A","Type":7,"local":1},"data":{"qty":1},"expected":0}
		]
	}`
	a := parsed(t, src)
	checkRoundTrip(t, a)
	for i, want := range []string{"https://inventory.example.org/A", "https://inventory.example.org/A?Category=7"} {
		if req, err := a.Request(a.Tests[i].Input); err != nil || req.URL != want || len(req.Args) != 0 {
			t.Fatalf("request %d: %+v, err=%v", i, req, err)
		}
	}
	if _, err := a.Request(json.RawMessage(`{"name":"A","local":0}`)); err == nil {
		t.Fatal("input silently accepted with different case")
	}
	for _, bad := range []string{
		strings.Replace(src, `"url"`, `"URL"`, 1),
		strings.Replace(src, `"Type":{"type":"integer"}`, `"Type":{"type":"object"}`, 1),
		strings.Replace(src, `"http":{`, `"http":{"headers":{},`, 1),
	} {
		if _, err := Parse(json.RawMessage(bad)); err == nil {
			t.Fatal("accepted invalid HTTP declaration")
		}
	}
}

func TestRejectInvalidPackage(t *testing.T) {
	for name, raw := range map[string]string{
		"two values":              offlineSpec + "{}",
		"too large":               offlineSpec + strings.Repeat(" ", 96<<10),
		"duplicate field":         strings.Replace(offlineSpec, `"name":`, `"name":"first","name":`, 1),
		"case alias":              strings.Replace(offlineSpec, `"name":`, `"Name":"first","name":`, 1),
		"unicode alias":           strings.Replace(offlineSpec, `"source":`, `"ſource":`, 1),
		"collapsed camel case":    strings.Replace(offlineSpec, `"type":"object"`, `"type":"object","additionalproperties":false`, 1),
		"case schema":             strings.Replace(offlineSpec, `"type":"integer"`, `"TYPE":"number","type":"integer"`, 1),
		"case remote":             strings.Replace(remoteSpec, `"endpoint":`, `"Endpoint":`, 1),
		"case sample":             strings.Replace(offlineSpec, `"expected":7`, `"Expected":7`, 1),
		"missing expected":        strings.Replace(offlineSpec, `,"expected":7`, "", 1),
		"missing input":           strings.Replace(offlineSpec, `"input":{"stock":9,"reserved":2},`, "", 1),
		"unrecognized tool field": strings.Replace(offlineSpec, `"name":`, `"command":"invalid","name":`, 1),
		"version supplied":        strings.Replace(offlineSpec, `"name":`, `"version":"forced","name":`, 1),
		"invalid name":            strings.Replace(offlineSpec, "available_qty", "Bad-Name", 1),
		"multiline":               strings.Replace(offlineSpec, "在库量", `在库量\n`, 1),
		"credential":              strings.Replace(offlineSpec, "在库量", "Bearer synthetic-marker", 1),
		"oversize source":         strings.Replace(offlineSpec, "func run", strings.Repeat("a", 16<<10), 1),
		"input type":              strings.Replace(offlineSpec, `"type":"object"`, `"type":"string"`, 1),
		"schema keyword":          strings.Replace(offlineSpec, `"type":"object"`, `"type":"object","$ref":"example"`, 1),
		"single test":             strings.Replace(offlineSpec, `{"input":{"stock":9,"reserved":2},"expected":7},`, "", 1),
		"too many samples":        strings.Replace(offlineSpec, `"tests":[`, `"tests":[`+strings.Repeat(`{"input":{},"expected":0},`, 4), 1),
		"unchecked destination":   strings.Replace(remoteSpec, "Stock.Example.org", "127.0.0.1", 1),
		"remote version":          strings.Replace(remoteSpec, strings.Repeat("a", 64), "latest", 1),
		"unmapped":                strings.Replace(remoteSpec, `"sku":"product"`, `"sku":"absent"`, 1),
		"missing arguments":       strings.Replace(remoteSpec, `,"arguments":{"sku":"product","offset":"page"}`, "", 1),
		"both sources":            strings.Replace(remoteSpec, `"remote":`, `"http":{"url":"https://example.org/"},"remote":`, 1),
		"unknown query":           strings.Replace(offlineSpec, `"tests":`, `"http":{"url":"https://stock.example.org","query":{"q":"other"}},"tests":`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			if a, err := Parse(json.RawMessage(raw)); err == nil || a != nil {
				t.Error("accepted invalid definition")
			}
		})
	}
}

func TestVerifyRejectsFailedOrRepeatedExamples(t *testing.T) {
	for name, src := range map[string]string{
		"equivalent input":     strings.Replace(offlineSpec, `{"stock":5,"reserved":5},"expected":0`, `{ "reserved":2, "stock":9 },"expected":7`, 1),
		"wrong expected value": strings.Replace(offlineSpec, `"expected":7`, `"expected":2`, 1),
		"wrong expected type":  strings.Replace(offlineSpec, `"expected":7`, `"expected":"7"`, 1),
		"missing input field":  strings.Replace(offlineSpec, `"stock":9,`, "", 1),
		"wrong output shape":   strings.Replace(offlineSpec, `return input[\"stock\"] - input[\"reserved\"]`, `return []any{7}`, 1),
		"bad script":           strings.Replace(offlineSpec, `return input[\"stock\"] - input[\"reserved\"]`, `return bad()`, 1),
		"unexpected data":      strings.Replace(offlineSpec, `"expected":7`, `"expected":7,"data":{}`, 1),
		"no remote data":       strings.Replace(remoteSpec, `"data":{"qty":1},`, "", 1),
	} {
		t.Run(name, func(t *testing.T) {
			a := parsed(t, src)
			if err := a.Verify(t.Context()); err == nil {
				t.Fatal("bad sample passed verification")
			}
		})
	}
}
