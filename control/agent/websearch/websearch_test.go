package websearch

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestFromEnv(t *testing.T) {
	cases := []struct {
		name    string
		env     map[string]string
		backend string
		want    string // backend, or "" for disabled
		bearer  bool
	}{
		{"nothing configured", nil, "", "", false},
		{"anthropic key", map[string]string{"ANTHROPIC_API_KEY": "k"}, "", BackendAnthropic, false},
		{"gateway token wins", map[string]string{"ANTHROPIC_API_KEY": "k", "VCODER_WEBSEARCH_AUTH_TOKEN": "t"}, "", BackendAnthropic, true},
		{"brave only", map[string]string{"BRAVE_SEARCH_API_KEY": "b"}, "", BackendBrave, false},
		{"anthropic preferred", map[string]string{"BRAVE_SEARCH_API_KEY": "b", "ANTHROPIC_API_KEY": "k"}, "", BackendAnthropic, false},
		{"brave requested", map[string]string{"BRAVE_SEARCH_API_KEY": "b", "ANTHROPIC_API_KEY": "k"}, "brave", BackendBrave, false},
		{"brave requested without key", map[string]string{"ANTHROPIC_API_KEY": "k"}, "brave", "", false},
		{"disabled", map[string]string{"ANTHROPIC_API_KEY": "k", "VCODER_WEBSEARCH_ENABLED": "false"}, "", "", false},
	}
	for _, c := range cases {
		s := FromEnv(env(c.env), Config{Backend: c.backend})
		switch {
		case c.want == "" && s.Enabled():
			t.Errorf("%s: want disabled", c.name)
		case c.want != "" && (!s.Enabled() || s.cfg.Backend != c.want || s.cfg.Bearer != c.bearer):
			t.Errorf("%s: got %+v", c.name, s)
		}
	}
	if s := FromEnv(env(map[string]string{"ANTHROPIC_API_KEY": "k"}), Config{}); s.cfg.MaxResults != 8 || s.cfg.Model == "" || s.endpoint() != "https://api.anthropic.com/v1/messages" {
		t.Errorf("anthropic defaults: %+v", s.cfg)
	}
}

func TestCheck(t *testing.T) {
	s := New(Config{Backend: BackendBrave, APIKey: "b"})
	ok := func(args string) Preview {
		t.Helper()
		p, err := s.Check(json.RawMessage(args))
		if err != nil {
			t.Fatalf("%s: %v", args, err)
		}
		return p
	}
	bad := func(args string) {
		t.Helper()
		if _, err := s.Check(json.RawMessage(args)); err == nil {
			t.Fatalf("%s should be refused", args)
		}
	}
	p := ok(`{"query":"  go 1.26 release notes ","allowed_domains":["Go.dev","go.dev"," "]}`)
	if p.Query.Query != "go 1.26 release notes" || len(p.AllowedDomains) != 1 || p.AllowedDomains[0] != "go.dev" || p.Destination != braveEndpoint || p.MaxResults != 5 {
		t.Fatalf("preview: %+v", p)
	}
	bad(`{"query":"x"}`)
	bad(`{"query":"two\nlines"}`)
	bad(`{"query":"leak sk-abcdefghijklmnopqrstuvwxyz"}`)
	bad(`{"query":"token ghp_abcdefghijklmnopqrstuvwxyz0123"}`)
	bad(`{"query":"` + strings.Repeat("%$#@", 25) + `"}`)
	bad(`{"query":"news","allowed_domains":["not a domain"]}`)
	bad(`{"query":"news","allowed_domains":["a.com"],"blocked_domains":["b.com"]}`)
	var off *Search
	if _, err := off.Check(json.RawMessage(`{"query":"news"}`)); err == nil {
		t.Fatal("a disabled search must refuse")
	}
}

func TestRunAnthropic(t *testing.T) {
	var sent map[string]any
	var hdr http.Header
	client := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		hdr = r.Header
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &sent)
		body := `{"content":[
			{"type":"text","text":"Go 1.26 shipped in February."},
			{"type":"server_tool_use","id":"s1"},
			{"type":"web_search_tool_result","content":[{"title":"Go 1.26","url":"https://go.dev/doc/go1.26"},{"title":"bad","url":"javascript:alert(1)"}]}
		]}`
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	s := New(Config{Backend: BackendAnthropic, BaseURL: "https://gw/", APIKey: "t", Bearer: true, Client: client})
	out, err := s.Run(context.Background(), json.RawMessage(`{"query":"go 1.26","blocked_domains":["spam.com"]}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "Go 1.26 shipped") || !strings.Contains(out, "[Go 1.26](https://go.dev/doc/go1.26)") || strings.Contains(out, "javascript") {
		t.Fatalf("output: %s", out)
	}
	if hdr.Get("Authorization") != "Bearer t" {
		t.Fatalf("auth header: %v", hdr)
	}
	tool := sent["tools"].([]any)[0].(map[string]any)
	if tool["max_uses"] != float64(8) || tool["blocked_domains"].([]any)[0] != "spam.com" {
		t.Fatalf("tool: %v", tool)
	}
}

func TestRunBraveAndFailures(t *testing.T) {
	var query string
	status := 200
	client := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		query = r.URL.Query().Get("q")
		body := `{"web":{"results":[{"title":"A","url":"https://a.com","description":"first"},{"title":"","url":"https://b.com"},{"title":"C","url":"https://c.com"}]}}`
		return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	s := New(Config{Backend: BackendBrave, APIKey: "b", MaxResults: 1, Client: client})
	out, err := s.Run(context.Background(), json.RawMessage(`{"query":"news","allowed_domains":["a.com","c.com"]}`))
	if err != nil {
		t.Fatal(err)
	}
	if query != "news (site:a.com OR site:c.com)" || !strings.Contains(out, "[A](https://a.com)：first") || strings.Contains(out, "c.com)") {
		t.Fatalf("query %q output %s", query, out)
	}
	status = 500
	if _, err := s.Run(context.Background(), json.RawMessage(`{"query":"news"}`)); err == nil {
		t.Fatal("HTTP 500 must fail")
	}
	redirect := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 302, Header: http.Header{"Location": {"https://evil.example/"}}, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
	})}
	if _, err := New(Config{Backend: BackendBrave, APIKey: "b", Client: redirect}).Run(context.Background(), json.RawMessage(`{"query":"news"}`)); err == nil {
		t.Fatal("redirects must be refused")
	}
}

func TestSpec(t *testing.T) {
	spec := New(Config{Backend: BackendBrave, APIKey: "b"}).Spec(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
	if spec.Name != ToolName || !strings.Contains(spec.Description, "2026-12") || !json.Valid(spec.InputSchema) {
		t.Fatalf("%+v", spec)
	}
}
