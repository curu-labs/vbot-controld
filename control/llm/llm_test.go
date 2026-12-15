package llm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/control/connectors/ssrf"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// server answers every request with body and records the last request.
func server(status int, header http.Header, body string, seen *http.Request, sent *map[string]any) *http.Client {
	return &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if seen != nil {
			*seen = *r
		}
		if sent != nil {
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, sent)
		}
		if header == nil {
			header = http.Header{}
		}
		return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
}

func sse(events ...string) string {
	var b strings.Builder
	for _, e := range events {
		b.WriteString("data: " + e + "\n\n")
	}
	return b.String()
}

var req = StreamRequest{Model: "m", Messages: []Message{{Role: RoleUser, Blocks: []ContentBlock{{Type: "text", Text: "hi"}}}}}

func TestAnthropicStream(t *testing.T) {
	body := sse(
		`{"type":"message_start","message":{"usage":{"input_tokens":20,"cache_read_input_tokens":100}}}`,
		`{"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":""}}`,
		`{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"hmm"}}`,
		`{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"Let me "}}`,
		`{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"read."}}`,
		`{"type":"content_block_start","index":2,"content_block":{"type":"tool_use","id":"t1","name":"Read"}}`,
		`{"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"{\"file_path\":"}}`,
		`{"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"\"a.go\"}"}}`,
		`{"type":"content_block_stop","index":2}`,
		`{"type":"content_block_start","index":3,"content_block":{"type":"tool_use","id":"t2","name":"Bash"}}`,
		`{"type":"content_block_stop","index":3}`,
		`{"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":7}}`,
		`{"type":"message_stop"}`,
	)
	var seen http.Request
	var sent map[string]any
	p := NewAnthropic("https://gw.example/", "k")
	p.BearerAuth = true
	p.Client = server(200, nil, body, &seen, &sent)
	var deltas, thoughts []string
	var inputs []ToolInputDelta
	res, err := p.StreamTurn(context.Background(), StreamRequest{Model: "m", SystemPrompt: "sys", Messages: req.Messages, MaxTokens: 99},
		StreamCallbacks{OnTextDelta: func(d string) { deltas = append(deltas, d) }, OnThinkingDelta: func(d string) { thoughts = append(thoughts, d) },
			OnToolInputDelta: func(d ToolInputDelta) { inputs = append(inputs, d) }})
	if err != nil {
		t.Fatal(err)
	}
	if res.Text != "Let me read." || res.Thinking != "hmm" || len(deltas) != 2 || len(thoughts) != 1 {
		t.Fatalf("text/thinking: %+v %v %v", res, deltas, thoughts)
	}
	if len(res.ToolCalls) != 2 || res.ToolCalls[0].Name != "Read" || string(res.ToolCalls[0].Arguments) != `{"file_path":"a.go"}` || string(res.ToolCalls[1].Arguments) != "{}" {
		t.Fatalf("tool calls: %+v", res.ToolCalls)
	}
	if res.ToolCalls[0].Index != 2 || res.ToolCalls[1].Index != 3 || len(inputs) != 2 ||
		inputs[0] != (ToolInputDelta{Index: 2, ID: "t1", Name: "Read", Delta: `{"file_path":`}) || inputs[1].Delta != `"a.go"}` {
		t.Fatalf("tool input deltas: %+v %+v", inputs, res.ToolCalls)
	}
	if res.Usage != (Usage{InputTokens: 120, CacheReadTokens: 100, OutputTokens: 7}) || res.StopReason != "tool_use" {
		t.Fatalf("usage/stop: %+v %q", res.Usage, res.StopReason)
	}
	if seen.URL.String() != "https://gw.example/v1/messages" || seen.Header.Get("Authorization") != "Bearer k" || seen.Header.Get("x-api-key") != "" {
		t.Fatalf("request: %s %v", seen.URL, seen.Header)
	}
	if sent["system"] != "sys" || sent["max_tokens"] != float64(99) || sent["stream"] != true {
		t.Fatalf("body: %v", sent)
	}
}

func TestAnthropicMessagesMergeAndOrder(t *testing.T) {
	msgs := []Message{
		{Role: RoleUser, Blocks: []ContentBlock{{Type: "text", Text: "do it"}}},
		{Role: RoleAssistant, Blocks: []ContentBlock{{Type: "tool_use", ToolCallID: "t1", ToolName: "Read"}}},
		{Role: RoleUser, Blocks: []ContentBlock{{Type: "tool_result", ToolCallID: "t1", Content: "x"}}},
		{Role: RoleSystem, Blocks: []ContentBlock{{Type: "text", Text: "note"}}},
		{Role: RoleUser, Blocks: []ContentBlock{{Type: "text", Text: ""}}},
	}
	out := anthropicMessages(msgs)
	if len(out) != 3 {
		t.Fatalf("want 3 turns, got %d: %v", len(out), out)
	}
	if in := out[1]["content"].([]map[string]any)[0]["input"]; in == nil {
		t.Fatalf("tool_use without input must send {}")
	}
	last := out[2]["content"].([]map[string]any)
	if out[2]["role"] != "user" || len(last) != 2 || last[0]["type"] != "tool_result" || last[1]["text"] != "note" {
		t.Fatalf("merged user turn: %v", last)
	}
}

func TestOpenAIStream(t *testing.T) {
	body := sse(
		`{"choices":[{"delta":{"reasoning_content":"think"}}]}`,
		`{"choices":[{"delta":{"content":"ok"}}]}`,
		`{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"c1","function":{"name":"Re","arguments":"{\"a\":"}}]}}]}`,
		`{"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"name":"ad","arguments":"1}"}}]}}]}`,
		`{"choices":[{"finish_reason":"tool_calls","delta":{}}]}`,
		`{"choices":[],"usage":{"prompt_tokens":50,"completion_tokens":5,"prompt_tokens_details":{"cached_tokens":30}}}`,
		`[DONE]`,
	)
	var seen http.Request
	var sent map[string]any
	p := NewOpenAI("", "k")
	p.Client = server(200, nil, body, &seen, &sent)
	var inputs []ToolInputDelta
	res, err := p.StreamTurn(context.Background(), StreamRequest{Model: "m", SystemPrompt: "sys", Messages: req.Messages},
		StreamCallbacks{OnToolInputDelta: func(d ToolInputDelta) { inputs = append(inputs, d) }})
	if err != nil {
		t.Fatal(err)
	}
	if res.Text != "ok" || res.Thinking != "think" || len(res.ToolCalls) != 1 || res.ToolCalls[0].Name != "Read" || string(res.ToolCalls[0].Arguments) != `{"a":1}` {
		t.Fatalf("result: %+v", res)
	}
	if len(inputs) != 2 || inputs[0] != (ToolInputDelta{Index: 0, ID: "c1", Name: "Re", Delta: `{"a":`}) ||
		inputs[1] != (ToolInputDelta{Index: 0, ID: "c1", Name: "Read", Delta: "1}"}) {
		t.Fatalf("tool input deltas: %+v", inputs)
	}
	if res.Usage != (Usage{InputTokens: 50, CacheReadTokens: 30, OutputTokens: 5}) {
		t.Fatalf("usage: %+v", res.Usage)
	}
	if seen.URL.String() != "https://api.openai.com/v1/chat/completions" || seen.Header.Get("Authorization") != "Bearer k" {
		t.Fatalf("request: %s", seen.URL)
	}
	if msgs := sent["messages"].([]any); len(msgs) != 2 || msgs[0].(map[string]any)["role"] != "system" || sent["max_tokens"] != float64(DefaultMaxTokens) {
		t.Fatalf("body: %v", sent)
	}
}

func TestOpenAIUsageUnderAnthropicNames(t *testing.T) {
	p := NewOpenAI("http://gw", "k")
	p.Client = server(200, nil, sse(`{"choices":[{"finish_reason":"stop","delta":{"content":"x"}}],"usage":{"input_tokens":9,"output_tokens":2}}`), nil, nil)
	res, err := p.StreamTurn(context.Background(), req, StreamCallbacks{})
	if err != nil || res.Usage.InputTokens != 9 || res.Usage.OutputTokens != 2 {
		t.Fatalf("%+v %v", res.Usage, err)
	}
}

func TestOpenAIMessages(t *testing.T) {
	out := openAIMessages("", []Message{
		{Role: RoleAssistant, Blocks: []ContentBlock{{Type: "text", Text: "a"}, {Type: "tool_use", ToolCallID: "c1", ToolName: "Read"}}},
		{Role: RoleUser, Blocks: []ContentBlock{{Type: "tool_result", ToolCallID: "c1", Content: "r"}, {Type: "text", Text: "u"}}},
	})
	if len(out) != 3 || out[1]["role"] != "tool" || out[2]["role"] != "user" {
		t.Fatalf("%v", out)
	}
	call := out[0]["tool_calls"].([]map[string]any)[0]["function"].(map[string]any)
	if call["arguments"] != "{}" {
		t.Fatalf("empty tool input must be {}: %v", call)
	}
}

func TestStreamErrors(t *testing.T) {
	ctx := context.Background()
	for name, p := range map[string]Provider{
		"anthropic": &Anthropic{BaseURL: "http://x", Client: server(200, nil, sse(`{"type":"content_block_delta","delta":{"type":"text_delta","text":"cut"}}`), nil, nil)},
		"openai":    &OpenAI{BaseURL: "http://x", Client: server(200, nil, sse(`{"choices":[{"delta":{"content":"cut"}}]}`), nil, nil)},
	} {
		if _, err := p.StreamTurn(ctx, req, StreamCallbacks{}); !errors.Is(err, ErrIncomplete) {
			t.Fatalf("%s: a cut stream must be ErrIncomplete, got %v", name, err)
		}
	}
	p := &Anthropic{BaseURL: "http://x", Client: server(429, http.Header{"Retry-After": {"3"}}, "slow down", nil, nil)}
	_, err := p.StreamTurn(ctx, req, StreamCallbacks{})
	if retry, after := Retryable(err); !IsRateLimited(err) || !retry || after != 3*time.Second || !strings.Contains(err.Error(), "slow down") {
		t.Fatalf("429: %v %v %v", err, retry, after)
	}
	p.Client = server(400, nil, "bad", nil, nil)
	if _, err := p.StreamTurn(ctx, req, StreamCallbacks{}); err == nil {
		t.Fatal("400 must fail")
	} else if retry, _ := Retryable(err); retry {
		t.Fatal("400 is not retryable")
	}
	if _, err := p.StreamTurn(ctx, StreamRequest{}, StreamCallbacks{}); err == nil {
		t.Fatal("a request without a model must fail")
	}
}

func TestBlockedModelEndpointIsNotRetryable(t *testing.T) {
	client := &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
		return nil, fmt.Errorf("%w: resolved to restricted IP 198.18.0.53", ssrf.ErrSSRFBlocked)
	})}
	for _, p := range []Provider{
		&Anthropic{BaseURL: "https://example.com/anthropic", Client: client},
		&OpenAI{BaseURL: "https://example.com", Client: client},
	} {
		_, err := p.StreamTurn(context.Background(), req, StreamCallbacks{})
		err = fmt.Errorf("model gateway: %w", err)
		if retry, after := Retryable(err); !IsNetworkBlocked(err) || IsRateLimited(err) || retry || after != 0 {
			t.Errorf("%T blocked request: %v, retry=%v after=%v", p, err, retry, after)
		}
	}
}

func TestRetryable(t *testing.T) {
	cases := []struct {
		err  error
		want bool
	}{
		{nil, false},
		{context.Canceled, false},
		{ErrIncomplete, true},
		{io.ErrUnexpectedEOF, true},
		{&url.Error{Err: &net.DNSError{IsTemporary: true}}, true},
		{&statusError{code: 503}, true},
		{&statusError{code: 401}, false},
		{ssrf.ErrSSRFBlocked, false},
		{errors.New("429 " + ssrf.ErrSSRFBlocked.Error()), false},
		{errors.New("boom"), false},
	}
	for _, c := range cases {
		if got, _ := Retryable(c.err); got != c.want {
			t.Errorf("Retryable(%v) = %v", c.err, got)
		}
		if IsRateLimited(c.err) {
			t.Errorf("misclassified as HTTP 429: %v", c.err)
		}
	}
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if d := retryAfter(now.Add(5*time.Second).Format(http.TimeFormat), now); d != 5*time.Second {
		t.Errorf("http-date retry-after: %v", d)
	}
	if d := retryAfter("-1", now); d != 0 {
		t.Errorf("negative retry-after: %v", d)
	}
}

func TestModelCatalog(t *testing.T) {
	c := NewModelCatalog(Model{ID: "claude-opus-4.5", ContextWindow: 1}, Model{ID: "gpt-5"}, Model{ID: "Claude-Opus-4-5", ContextWindow: 2}, Model{ID: " "})
	if ms := c.Models(); len(ms) != 2 || ms[0].ContextWindow != 2 {
		t.Fatalf("dedupe keeps the last entry in first-seen order: %+v", ms)
	}
	if m, ok := c.Lookup("claude-opus-4-5[1m]"); !ok || m.ContextWindow != 2 {
		t.Fatalf("lookup: %+v %v", m, ok)
	}
	var nilCat *ModelCatalog
	if _, ok := nilCat.Lookup("x"); ok || nilCat.Models() != nil {
		t.Fatal("nil catalogue knows nothing")
	}
}

func TestScriptedProvider(t *testing.T) {
	p := NewScriptedProvider(func(StreamRequest) (StreamResult, error) { return StreamResult{Text: "one", Thinking: "t"}, nil })
	var got []string
	cb := StreamCallbacks{OnTextDelta: func(d string) { got = append(got, d) }, OnThinkingDelta: func(d string) { got = append(got, "~"+d) }}
	r1, _ := p.StreamTurn(context.Background(), req, cb)
	r2, _ := p.StreamTurn(context.Background(), req, cb)
	if r1.Text != "one" || r2.Text != "Done." || len(p.Reqs) != 2 || strings.Join(got, ",") != "~t,one,Done." {
		t.Fatalf("%v %v %v", r1, r2, got)
	}
}

// The tool schema reaches the model with its property order intact: the
// model writes arguments in that order, and send streams only once "to"
// precedes "text".
func TestToolSchemaKeepsPropertyOrder(t *testing.T) {
	var raw []byte
	p := NewOpenAI("http://gw", "k")
	p.Client = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		raw, _ = io.ReadAll(r.Body)
		body := sse(`{"choices":[{"finish_reason":"stop","delta":{"content":"x"}}]}`)
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	schema := `{"type":"object","properties":{"to":{"type":"string"},"text":{"type":"string"}},"required":["to","text"]}`
	if _, err := p.StreamTurn(context.Background(), StreamRequest{Model: "m", Messages: req.Messages,
		Tools: []ToolSpec{{Name: "send", InputSchema: json.RawMessage(schema)}}}, StreamCallbacks{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"properties":{"to":{"type":"string"},"text":{"type":"string"}}`) {
		t.Fatalf("schema reordered: %s", raw)
	}
}

func TestPartialUsageSurvivesIncompleteStream(t *testing.T) {
	anthropic := NewAnthropic("https://test.invalid", "test")
	anthropic.Client = server(200, nil, sse(
		`{"type":"message_start","message":{"usage":{"input_tokens":8,"cache_read_input_tokens":2,"output_tokens":1}}}`,
		`{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"c","name":"Read"}}`,
		`{"type":"content_block_stop","index":0}`,
		`{"type":"message_delta","usage":{"output_tokens":3}}`,
		`{"type":"message_delta","usage":{"output_tokens":5}}`), nil, nil)
	openai := NewOpenAI("https://test.invalid", "test")
	openai.Client = server(200, nil, sse(
		`{"choices":[{"delta":{"content":"partial"}}],"usage":{"prompt_tokens":10,"completion_tokens":5,"prompt_tokens_details":{"cached_tokens":2}}}`), nil, nil)
	for _, provider := range []Provider{anthropic, openai} {
		res, err := provider.StreamTurn(t.Context(), req, StreamCallbacks{})
		if !errors.Is(err, ErrIncomplete) || res.Usage != (Usage{InputTokens: 10, CacheReadTokens: 2, OutputTokens: 5}) || res.Text != "" || len(res.ToolCalls) > 0 {
			t.Fatalf("%T incomplete response: %+v %v", provider, res, err)
		}
	}
}
