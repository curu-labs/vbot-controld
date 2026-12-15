package publicapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"

	"github.com/curu-labs/vbot-controld/control/ecosystem"
)

func TestRemoteURLAndArgs(t *testing.T) {
	for _, input := range []string{"https://u:p@books.test/", "https://books.test/mcp?", "https://books.test/mcp?q=a", "https://books.test/mcp#abc", "https://127.0.0.1/mcp", "https://books.test/{server}", "https://books.test/a/../other", "http://books.test/mcp", "https://books.test/a//mcp"} {
		if _, err := RemoteURL(input); err == nil {
			t.Errorf("accepted %q", input)
		}
	}
	if normalized, err := RemoteURL("https://BOOKS.test:443"); err != nil || normalized != "https://books.test/" {
		t.Errorf("%q %v", normalized, err)
	}
	version := strings.Repeat("a", 64)
	for _, args := range []string{"null", "[]", `{"input":{"token":"hidden"}}`, `{"q":"Bearer do-not-send"}`, `{"q":"a","q":"b"}`} {
		if err := CheckRemoteArgs("lookup", version, json.RawMessage(args)); err == nil {
			t.Fatalf("accepted arguments %s", args)
		}
	}
	for _, bad := range [][2]string{{"", version}, {"read/write", version}, {"lookup", "latest"}} {
		if err := CheckRemoteArgs(bad[0], bad[1], json.RawMessage(`{}`)); err == nil {
			t.Fatalf("accepted invalid identity %v", bad)
		}
	}
}

func TestRemoteCallListsOnceInNewSessionAndChecksFullTool(t *testing.T) {
	const endpoint = "https://books.test/mcp"
	const tool = `{"name":"lookup","description":"Get one book","inputSchema":{"type":"object","required":["id"],"additionalProperties":false,"properties":{"id":{"type":"integer"},"sort":{"enum":["asc","desc"]},"password":{"default":"not-public"}}},"annotations":{"readOnlyHint":true}}`
	args := json.RawMessage(`{"id":123}`)
	listing := tool
	result := `{"structuredContent":{"title":"Leaves","password":"not-public"},"content":[{"type":"text","text":"not-public"}]}`
	sessions, lists, calls := 0, 0, 0
	sid := ""
	var sequence []string
	jar, _ := cookiejar.New(nil)
	u, _ := url.Parse(endpoint)
	jar.SetCookies(u, []*http.Cookie{{Name: "session", Value: "not-public"}})
	client := Client{HTTP: &http.Client{Jar: jar, Transport: roundTrip(func(req *http.Request) (*http.Response, error) {
		if req.URL.String() != endpoint || req.Method != "POST" || req.Header.Get("Cookie") != "" || req.Header.Get("Authorization") != "" {
			t.Fatalf("unexpected outbound request: %s %+v", req.URL, req.Header)
		}
		if _, ok := req.Context().Deadline(); !ok {
			t.Fatal("no lifecycle deadline")
		}
		var rpc struct {
			ID     int64  `json:"id"`
			Method string `json:"method"`
			Params struct {
				Name      string          `json:"name"`
				Arguments json.RawMessage `json:"arguments"`
			} `json:"params"`
		}
		if err := json.NewDecoder(req.Body).Decode(&rpc); err != nil {
			t.Fatal(err)
		}
		sequence = append(sequence, rpc.Method)
		headers := http.Header{}
		status := 200
		if rpc.Method != "initialize" && req.Header.Get("Mcp-Session-Id") != sid {
			t.Fatal("session was not carried across handshake/list/call")
		}
		var body string
		switch rpc.Method {
		case "initialize":
			if req.Header.Get("Mcp-Session-Id") != "" {
				t.Fatal("reused a previous session")
			}
			sessions++
			sid = fmt.Sprintf("private-%d", sessions)
			headers.Set("Mcp-Session-Id", sid)
			body = fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"result":{"protocolVersion":"2025-03-26"}}`, rpc.ID)
		case "notifications/initialized":
			status = http.StatusAccepted
		case "tools/list":
			lists++
			headers.Set("Content-Type", "text/event-stream")
			body = fmt.Sprintf(`data: {"jsonrpc":"2.0","id":%d,"result":{"tools":[%s],"nextCursor":"not-public"}}`, rpc.ID, listing) + "\n\n"
		case "tools/call":
			calls++
			if rpc.Params.Name != "lookup" || string(rpc.Params.Arguments) != string(args) {
				t.Fatalf("wrong tool call %+v", rpc)
			}
			body = fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"result":%s}`, rpc.ID, result)
		default:
			t.Fatalf("unexpected method %q", rpc.Method)
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: headers}, nil
	})}}
	ctx := t.Context()
	raw, err := client.Inspect(ctx, endpoint)
	var page publicPage
	if err != nil || json.Unmarshal(raw, &page) != nil || len(page.Tools) != 1 || !page.HasMore || !page.Untrusted || strings.Contains(string(raw), "not-public") || calls != 0 || lists != 1 {
		t.Fatalf("inspect %s %v", raw, err)
	}
	version := page.Tools[0].Version
	if !digest.MatchString(version) {
		t.Fatalf("bad version %q", version)
	}
	sequence = nil
	out, err := client.Call(ctx, endpoint, "lookup", version, args)
	if err != nil || string(out) != `{"title":"Leaves"}` || calls != 1 || lists != 2 || sessions != 2 || strings.Join(sequence, ",") != "initialize,notifications/initialized,tools/list,tools/call" {
		t.Fatalf("call %s %v sequence %v", out, err, sequence)
	}
	for _, changed := range []string{strings.Replace(tool, "true", "false", 1), strings.Replace(tool, "integer", "number", 1), strings.Replace(tool, "one book", "a different record", 1)} {
		listing = changed
		if _, err := client.Call(ctx, endpoint, "lookup", version, args); !errors.Is(err, ecosystem.ErrMCPChanged) || calls != 1 {
			t.Fatalf("unexpected call after change: %v", err)
		}
	}
	listing = tool + "," + tool
	if _, err := client.Call(ctx, endpoint, "lookup", version, args); err == nil || calls != 1 {
		t.Fatal("duplicate tool name was accepted")
	}
	listing = tool
	rechecks := 0
	revoked := errors.New("approval withdrawn")
	check := func() error { rechecks++; return revoked }
	for _, invalid := range []string{`{}`, `{"id":"123"}`, `{"id":null}`, `{"id":1.00000000000000001}`, `{"id":1,"sort":"unknown"}`, `{"id":1,"unexpected":true}`} {
		before := lists
		_, err := client.CallChecked(ctx, endpoint, "lookup", version, json.RawMessage(invalid), check)
		if !errors.Is(err, ErrRemoteArguments) || calls != 1 || lists != before+1 || rechecks != 0 {
			t.Fatalf("bad argument %s: %v, calls=%d lists=%d rechecks=%d", invalid, err, calls, lists, rechecks)
		}
	}
	if _, err := client.CallChecked(ctx, endpoint, "lookup", version, args, check); !errors.Is(err, revoked) || calls != 1 || rechecks != 1 {
		t.Fatalf("missing final approval check: %v, calls=%d rechecks=%d", err, calls, rechecks)
	}
	result = `{"content":[{"type":"text","text":"[{\"id\":1}]"}]}`
	if out, err := client.Call(ctx, endpoint, "lookup", version, args); err != nil || string(out) != `[{"id":1}]` {
		t.Fatalf("JSON text: %s %v", out, err)
	}
	result = `{"content":[{"type":"text","text":"Title: Leaves\r\n价格\t12 元"}]}`
	mutable := append(json.RawMessage(nil), args...)
	out, err = client.CallChecked(ctx, endpoint, "lookup", version, mutable, func() error {
		copy(mutable, `{"id":999}`) // The transport must still receive the originally checked id.
		return nil
	})
	if err != nil || string(out) != `"Title: Leaves\n价格\t12 元"` {
		t.Fatalf("plain text: %s %v", out, err)
	}
	for _, bad := range []string{
		`{"isError":true,"structuredContent":{"key":"not-public"}}`,
		`{"isError":"true","structuredContent":{"value":"not-public"}}`,
		`{"content":[]}`,
		`{"content":[{"type":"text","text":"first"},{"type":"text","text":"not-public"}]}`,
		`{"content":[{"type":"text","text":42}]}`,
		`{"content":[{"type":"image","data":"not-public"}]}`,
		`{"content":[{"type":"text","text":"Set-Cookie: id=not-public"}]}`,
		`{"content":[{"type":"text","text":"Bearer not-public"}]}`,
		`{"content":[{"type":"text","text":"{\"secret\":\"not-public\""}]}`,
		`{"content":[{"type":"text","text":"\"session_id=not-public\""}]}`,
		`{"content":[{"type":"text","text":"{\"k\":\"not-public\",\"k\":1}"}]}`,
		`{"content":[{"type":"text","text":"not-public\u001b[31m"}]}`,
		`{"content":[{"type":"text","text":"not-public\u202e"}]}`,
		`{"content":[{"type":"text","text":"` + strings.Repeat("界", maxJSON/3+1) + `"}]}`,
	} {
		result = bad
		if out, err := client.Call(ctx, endpoint, "lookup", version, args); err == nil || out != nil || strings.Contains(err.Error(), "not-public") {
			t.Fatalf("unsafe result %s %v", out, err)
		}
	}
}

func TestRemoteInputContract(t *testing.T) {
	schema, err := DecodeJSON([]byte(`{
		"type":"object","required":["filters"],
		"properties":{
			"filters":{"type":"array","items":{"type":"object","required":["query"],"properties":{"query":{"type":["string","null"]}},"additionalProperties":false}},
			"page":{"type":"integer","enum":[1,2,300]},
			"limit":{"type":"number"},
			"normalize":{"type":"boolean","const":true},
			"mode":{"anyOf":[{"type":"string"},{"type":"null"}]},
			"scope":{"oneOf":[{"const":"global"},{"const":"local"}]},
			"state":{"allOf":[{"type":"string"},{"enum":["active","inactive"]}]}
		},
		"additionalProperties":{"type":"string"}
	}`), 4096)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args string
		want bool
	}{
		{`{"filters":[{"query":null},{"query":"a"}],"page":1.0,"limit":1.5,"normalize":true,"x":"ok"}`, true},
		{`{"filters":[],"page":3e2}`, true},
		{`{"filters":[],"mode":"short","scope":"global","state":"active"}`, true},
		{`{"filters":[],"mode":false}`, false},
		{`{"filters":[],"scope":"all"}`, false},
		{`{"filters":[],"state":"other"}`, false},
		{`{"filters":[{}]}`, false},
		{`{"filters":[{"query":"a","other":1}]}`, false},
		{`{"filters":[{"query":1}]}`, false},
		{`{"filters":{},"page":1}`, false},
		{`{"filters":[],"normalize":false}`, false},
		{`{"filters":[],"limit":"3"}`, false},
		{`{"filters":[],"x":3}`, false},
		{`{"filters":[],"page":3}`, false},
		{`{"filters":[],"page":3e999999999}`, false},
	} {
		v, err := DecodeJSON([]byte(tc.args), 4096)
		budget := 16384
		if err != nil || matchesRemoteArgs(schema, v, &budget) != tc.want {
			t.Errorf("contract mismatch %s: %v", tc.args, err)
		}
	}
	budget := 1
	if matchesRemoteArgs(schema, map[string]any{"filters": []any{}}, &budget) {
		t.Fatal("accepted arguments without enough validation budget")
	}
}
