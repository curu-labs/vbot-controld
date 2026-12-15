// Package llm is controld's model gateway: one streaming call to an
// Anthropic Messages or OpenAI-compatible Chat Completions endpoint.
package llm

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/curu-labs/vbot-controld/control/connectors/ssrf"
)

type Role string

const (
	RoleUser      Role = "user"
	RoleAssistant Role = "assistant"
	// RoleSystem marks system notes inside the conversation; providers send
	// them as user turns.
	RoleSystem Role = "system"
)

// ContentBlock is one block of a message: text, tool_use or tool_result.
type ContentBlock struct {
	Type       string          `json:"type"`
	Text       string          `json:"text,omitempty"`
	ToolCallID string          `json:"tool_call_id,omitempty"`
	ToolName   string          `json:"tool_name,omitempty"`
	Input      json.RawMessage `json:"input,omitempty"`
	Content    string          `json:"content,omitempty"`
	IsError    bool            `json:"is_error,omitempty"`
}

type Message struct {
	Role   Role           `json:"role"`
	Blocks []ContentBlock `json:"blocks"`
}

type ToolSpec struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"input_schema"`
}

type ToolCall struct {
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
	// Index is the call's position in the provider stream; it matches the
	// Index of its ToolInputDelta callbacks.
	Index int `json:"-"`
}

// ToolInputDelta is a piece of a tool call's JSON arguments as it streams.
// ID and Name are what is known of the call so far.
type ToolInputDelta struct {
	Index    int
	ID, Name string
	Delta    string
}

// Usage of one call. InputTokens is the whole prompt, its cached part included.
type Usage struct {
	InputTokens     int `json:"input_tokens"`
	CacheReadTokens int `json:"cache_read_tokens,omitempty"`
	OutputTokens    int `json:"output_tokens"`
}

type Purpose string

const (
	PurposeMain    Purpose = "main"
	PurposeCompact Purpose = "compact"
	PurposeMemory  Purpose = "memory"
)

type StreamRequest struct {
	// Purpose is local routing and accounting metadata, never a gateway parameter.
	Purpose      Purpose
	Model        string
	SystemPrompt string
	Messages     []Message
	Tools        []ToolSpec
	// MaxTokens caps the output; 0 means DefaultMaxTokens.
	MaxTokens int
}

type StreamCallbacks struct {
	OnTextDelta     func(delta string)
	OnThinkingDelta func(delta string)
	// OnToolInputDelta receives tool call arguments as they stream.
	OnToolInputDelta func(d ToolInputDelta)
}

type StreamResult struct {
	Text       string
	Thinking   string
	ToolCalls  []ToolCall
	StopReason string
	Usage      Usage
}

type Provider interface {
	StreamTurn(ctx context.Context, req StreamRequest, cb StreamCallbacks) (StreamResult, error)
}

// ConfiguredProvider reports whether a provider has credentials.
type ConfiguredProvider interface {
	IsConfigured() bool
}

const DefaultMaxTokens = 8192

func budget(req StreamRequest) (string, int, error) {
	model := strings.TrimSpace(req.Model)
	if model == "" {
		return "", 0, errors.New("llm: model is required")
	}
	if req.MaxTokens > 0 {
		return model, req.MaxTokens, nil
	}
	return model, DefaultMaxTokens, nil
}

// ── Model catalogue ─────────────────────────────────────────────────────────

type Model struct {
	ID              string `json:"id"`
	Name            string `json:"name,omitempty"`
	Tier            string `json:"tier,omitempty"` // light | standard | heavy
	ContextWindow   int    `json:"context_window,omitempty"`
	MaxOutputTokens int    `json:"max_output_tokens,omitempty"`
}

// ModelCatalog is the platform's model list. It is fixed once built.
type ModelCatalog struct{ models []Model }

// NewModelCatalog keeps the last entry of each ID, in first-seen order.
func NewModelCatalog(models ...Model) *ModelCatalog {
	c := &ModelCatalog{}
	at := map[string]int{}
	for _, m := range models {
		k := modelKey(m.ID)
		if k == "" {
			continue
		}
		if i, ok := at[k]; ok {
			c.models[i] = m
			continue
		}
		at[k] = len(c.models)
		c.models = append(c.models, m)
	}
	return c
}

func (c *ModelCatalog) Models() []Model {
	if c == nil {
		return nil
	}
	return append([]Model(nil), c.models...)
}

// Lookup matches IDs case-insensitively, treating "." and "-" alike and
// ignoring a "[…]" suffix (claude-opus-4.5[1m] is claude-opus-4-5).
func (c *ModelCatalog) Lookup(id string) (Model, bool) {
	k := modelKey(id)
	if c == nil || k == "" {
		return Model{}, false
	}
	for _, m := range c.models {
		if modelKey(m.ID) == k {
			return m, true
		}
	}
	return Model{}, false
}

func modelKey(id string) string {
	id = strings.ToLower(strings.TrimSpace(id))
	if i := strings.IndexByte(id, '['); i >= 0 {
		id = id[:i]
	}
	return strings.ReplaceAll(id, ".", "-")
}

// ── Errors ──────────────────────────────────────────────────────────────────

// ErrIncomplete: the stream ended before the model finished.
var ErrIncomplete = errors.New("llm: model stream ended before completion")

// NetworkBlockedMessage is safe to display even when a wrapped URL contains credentials.
const NetworkBlockedMessage = "模型地址被网络安全策略拦截。请检查网关地址和代理的 Fake-IP 设置，修复后再重试。"

// IsNetworkBlocked detects an endpoint policy failure through HTTP and gateway wrappers.
func IsNetworkBlocked(err error) bool {
	return errors.Is(err, ssrf.ErrSSRFBlocked)
}

type statusError struct {
	provider   string
	code       int
	body       string
	retryAfter time.Duration
}

func (e *statusError) Error() string {
	return fmt.Sprintf("%s status %d: %s", e.provider, e.code, e.body)
}

// IsRateLimited reports an actual HTTP 429 from the provider.
func IsRateLimited(err error) bool {
	var se *statusError
	return errors.As(err, &se) && se.code == http.StatusTooManyRequests
}

func newStatusError(provider string, resp *http.Response) *statusError {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	return &statusError{provider: provider, code: resp.StatusCode, body: string(body), retryAfter: retryAfter(resp.Header.Get("Retry-After"), time.Now())}
}

func retryAfter(v string, now time.Time) time.Duration {
	v = strings.TrimSpace(v)
	if secs, err := strconv.Atoi(v); err == nil {
		return time.Duration(max(secs, 0)) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil && t.After(now) {
		return t.Sub(now)
	}
	return 0
}

// Retryable reports whether a failed call is worth retrying, and how long the
// server asked to wait.
func Retryable(err error) (bool, time.Duration) {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false, 0
	}
	// net/http wraps a rejected dial in *url.Error, which also implements net.Error.
	if IsNetworkBlocked(err) {
		return false, 0
	}
	var se *statusError
	if errors.As(err, &se) {
		retry := se.code == http.StatusRequestTimeout || se.code == http.StatusTooManyRequests || se.code >= 500
		return retry, se.retryAfter
	}
	var ne net.Error
	if errors.As(err, &ne) {
		return true, 0
	}
	for _, target := range []error{ErrIncomplete, io.ErrUnexpectedEOF, io.EOF, syscall.ECONNRESET, syscall.ECONNREFUSED, syscall.EPIPE} {
		if errors.Is(err, target) {
			return true, 0
		}
	}
	return false, 0
}

// ── Shared HTTP/SSE plumbing ────────────────────────────────────────────────

func post(ctx context.Context, client *http.Client, url string, body any, header http.Header, provider string) (*http.Response, error) {
	payload, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(string(payload)))
	if err != nil {
		return nil, err
	}
	req.Header = header
	req.Header.Set("Content-Type", "application/json")
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		defer resp.Body.Close()
		return nil, newStatusError(provider, resp)
	}
	return resp, nil
}

// eachEvent calls fn with the data of every server-sent event; "[DONE]" is
// passed through.
func eachEvent(r io.Reader, fn func(data []byte)) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
	for sc.Scan() {
		line := sc.Text()
		data, ok := strings.CutPrefix(line, "data:")
		if !ok {
			continue
		}
		if data = strings.TrimSpace(data); data != "" {
			fn([]byte(data))
		}
	}
	return sc.Err()
}

func schemaOf(raw json.RawMessage) any {
	if obj, ok := rawObject(raw); ok {
		return obj
	}
	return map[string]any{"type": "object"}
}

// objectOf passes tool input on, defaulting to an empty object.
func objectOf(raw json.RawMessage) any {
	if obj, ok := rawObject(raw); ok {
		return obj
	}
	return map[string]any{}
}

// rawObject returns raw unchanged when it is a JSON object. Decoding it into a
// map would sort its keys: a schema's property order is what the model follows
// when it writes arguments, and send streams only once "to" precedes "text".
func rawObject(raw json.RawMessage) (json.RawMessage, bool) {
	var buf bytes.Buffer
	if json.Compact(&buf, raw) != nil || buf.Len() == 0 || buf.Bytes()[0] != '{' {
		return nil, false
	}
	return json.RawMessage(buf.Bytes()), true
}

func argsOrEmpty(s string) json.RawMessage {
	if s = strings.TrimSpace(s); s == "" {
		return json.RawMessage("{}")
	}
	return json.RawMessage(s)
}
