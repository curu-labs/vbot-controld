// Package websearch is the web_search service tool: the employee searches the
// web through Anthropic's server-side search or Brave.
package websearch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/telemetry"
)

const (
	ToolName = "web_search"

	BackendAnthropic = "anthropic"
	BackendBrave     = "brave"

	defaultAnthropicURL   = "https://api.anthropic.com"
	defaultAnthropicModel = "claude-haiku-4-5"
	braveEndpoint         = "https://api.search.brave.com/res/v1/web/search"
	maxResponseBytes      = 1 << 20
)

// Config of the search backend.
type Config struct {
	Backend string // anthropic | brave
	// BaseURL and Model of the Anthropic-compatible endpoint.
	BaseURL string
	Model   string
	APIKey  string
	// Bearer sends the key as "Authorization: Bearer" instead of x-api-key.
	Bearer     bool
	MaxResults int
	Client     *http.Client
}

// Search runs web searches; a nil *Search is disabled.
type Search struct {
	cfg    Config
	client *http.Client
}

// FromEnv picks the backend from explicit settings and the environment:
// VCODER_WEBSEARCH_ENABLED=false turns search off; Anthropic credentials come
// from VCODER_WEBSEARCH_AUTH_TOKEN / _API_KEY or ANTHROPIC_AUTH_TOKEN / _API_KEY;
// Brave from BRAVE_SEARCH_API_KEY. With no backend named, Anthropic wins when
// both are configured. It returns nil when nothing usable is configured.
func FromEnv(getenv func(string) string, cfg Config) *Search {
	env := func(keys ...string) string {
		for _, k := range keys {
			if v := strings.TrimSpace(getenv(k)); v != "" {
				return v
			}
		}
		return ""
	}
	switch strings.ToLower(env("VCODER_WEBSEARCH_ENABLED")) {
	case "false", "0", "no", "off":
		return nil
	}
	backend := strings.ToLower(strings.TrimSpace(cfg.Backend))
	token := env("VCODER_WEBSEARCH_AUTH_TOKEN", "ANTHROPIC_AUTH_TOKEN")
	key := env("VCODER_WEBSEARCH_API_KEY", "ANTHROPIC_API_KEY")
	brave := env("BRAVE_SEARCH_API_KEY")
	switch {
	case (backend == "" || backend == BackendAnthropic) && (token != "" || key != ""):
		cfg.Backend, cfg.APIKey, cfg.Bearer = BackendAnthropic, key, false
		if token != "" {
			cfg.APIKey, cfg.Bearer = token, true
		}
	case (backend == "" || backend == BackendBrave) && brave != "":
		cfg.Backend, cfg.APIKey = BackendBrave, brave
	default:
		return nil
	}
	return New(cfg)
}

// New fills defaults. Redirects are refused so a query never leaves for an
// unexpected host.
func New(cfg Config) *Search {
	if cfg.Backend == BackendAnthropic {
		if cfg.BaseURL == "" {
			cfg.BaseURL = defaultAnthropicURL
		}
		cfg.BaseURL = strings.TrimRight(cfg.BaseURL, "/")
		if cfg.Model == "" {
			cfg.Model = defaultAnthropicModel
		}
	}
	if cfg.MaxResults <= 0 {
		cfg.MaxResults = 5
		if cfg.Backend == BackendAnthropic {
			cfg.MaxResults = 8
		}
	}
	var client http.Client
	if cfg.Client != nil {
		client = *cfg.Client
	} else {
		client.Transport = telemetry.NewHTTPTransport(nil)
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return errors.New("web search refuses redirects") }
	return &Search{cfg: cfg, client: &client}
}

func (s *Search) Enabled() bool { return s != nil && s.cfg.APIKey != "" }

func (s *Search) endpoint() string {
	if s.cfg.Backend == BackendBrave {
		return braveEndpoint
	}
	return s.cfg.BaseURL + "/v1/messages"
}

// Spec is the tool as the model sees it.
func (s *Search) Spec(now time.Time) llm.ToolSpec {
	return llm.ToolSpec{
		Name: ToolName,
		Description: fmt.Sprintf("搜索互联网，获取最新信息（当前是 %s，搜索近期信息时用对年份）。结果是网页摘要和链接；"+
			"把搜到的内容告诉别人时，附上用到的来源链接。allowed_domains 与 blocked_domains 二选一。", now.Format("2006-01")),
		InputSchema: json.RawMessage(`{"type":"object","properties":{"query":{"type":"string","minLength":2},"allowed_domains":{"type":"array","items":{"type":"string"}},"blocked_domains":{"type":"array","items":{"type":"string"}}},"required":["query"],"additionalProperties":false}`),
	}
}

// Query is a validated search.
type Query struct {
	Query          string   `json:"query"`
	AllowedDomains []string `json:"allowed_domains,omitempty"`
	BlockedDomains []string `json:"blocked_domains,omitempty"`
}

// Preview is what leaves controld, shown on the approval card.
type Preview struct {
	Destination string `json:"destination"`
	Query
	MaxResults int `json:"max_results"`
}

var secretPatterns = []struct {
	name string
	re   *regexp.Regexp
}{
	{"api_key", regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{16,}\b`)},
	{"aws_access_key", regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)},
	{"github_token", regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9_]{20,}\b`)},
	{"bearer_token", regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{16,}`)},
	{"private_key", regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----`)},
	{"jwt", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`)},
}

var domainRE = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$`)

// Check validates the arguments: one line of 2–500 characters, no secrets,
// not mostly symbols (encoded data), well-formed domains.
func (s *Search) Check(args json.RawMessage) (Preview, error) {
	if !s.Enabled() {
		return Preview{}, errors.New("网页搜索未配置")
	}
	var q Query
	if err := json.Unmarshal(args, &q); err != nil {
		return Preview{}, fmt.Errorf("参数无效：%w", err)
	}
	q.Query = strings.TrimSpace(q.Query)
	n := len([]rune(q.Query))
	if n < 2 || n > 500 || strings.ContainsAny(q.Query, "\r\n\x00") {
		return Preview{}, errors.New("搜索词须是 2 到 500 个字符的单行文本")
	}
	for _, p := range secretPatterns {
		if p.re.MatchString(q.Query) {
			return Preview{}, fmt.Errorf("搜索词疑似包含密钥（%s），已拦截", p.name)
		}
	}
	symbols := 0
	for _, r := range q.Query {
		if !unicode.IsLetter(r) && !unicode.IsNumber(r) && !unicode.IsSpace(r) && !strings.ContainsRune(".,!?'-", r) {
			symbols++
		}
	}
	if n >= 80 && symbols*10 > n*3 {
		return Preview{}, errors.New("搜索词符号过多，疑似夹带编码数据，已拦截")
	}
	var err error
	if q.AllowedDomains, err = domains(q.AllowedDomains); err != nil {
		return Preview{}, err
	}
	if q.BlockedDomains, err = domains(q.BlockedDomains); err != nil {
		return Preview{}, err
	}
	if len(q.AllowedDomains) > 0 && len(q.BlockedDomains) > 0 {
		return Preview{}, errors.New("allowed_domains 与 blocked_domains 只能二选一")
	}
	return Preview{Destination: s.endpoint(), Query: q, MaxResults: s.cfg.MaxResults}, nil
}

func domains(in []string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, raw := range in {
		d := strings.ToLower(strings.TrimSpace(raw))
		if d == "" || seen[d] {
			continue
		}
		if !domainRE.MatchString(d) {
			return nil, fmt.Errorf("域名无效：%q", raw)
		}
		seen[d] = true
		out = append(out, d)
	}
	return out, nil
}

// Link is one search hit.
type Link struct {
	Title   string `json:"title"`
	URL     string `json:"url"`
	Snippet string `json:"snippet,omitempty"`
}

// Run searches and formats the hits for the model.
func (s *Search) Run(ctx context.Context, args json.RawMessage) (string, error) {
	p, err := s.Check(args)
	if err != nil {
		return "", err
	}
	var summary string
	var links []Link
	if s.cfg.Backend == BackendBrave {
		links, err = s.brave(ctx, p.Query)
	} else {
		summary, links, err = s.anthropic(ctx, p.Query)
	}
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "网页搜索「%s」的结果：\n", p.Query.Query)
	if summary != "" {
		b.WriteString("\n" + summary + "\n")
	}
	if len(links) == 0 {
		b.WriteString("\n没有找到链接。")
		return b.String(), nil
	}
	b.WriteString("\n来源：\n")
	for _, l := range links {
		fmt.Fprintf(&b, "- [%s](%s)", l.Title, l.URL)
		if l.Snippet != "" {
			b.WriteString("：" + l.Snippet)
		}
		b.WriteString("\n")
	}
	return strings.TrimSpace(b.String()), nil
}

func (s *Search) anthropic(ctx context.Context, q Query) (string, []Link, error) {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	tool := map[string]any{"type": "web_search_20250305", "name": "web_search", "max_uses": s.cfg.MaxResults}
	if len(q.AllowedDomains) > 0 {
		tool["allowed_domains"] = q.AllowedDomains
	}
	if len(q.BlockedDomains) > 0 {
		tool["blocked_domains"] = q.BlockedDomains
	}
	body, _ := json.Marshal(map[string]any{
		"model":      s.cfg.Model,
		"max_tokens": 4096,
		"system":     "You perform one web search and summarise the results briefly.",
		"messages":   []map[string]any{{"role": "user", "content": "Search the web for: " + q.Query}},
		"tools":      []map[string]any{tool},
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.endpoint(), strings.NewReader(string(body)))
	if err != nil {
		return "", nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("anthropic-version", "2023-06-01")
	req.Header.Set("anthropic-beta", "web-search-2025-03-05")
	if s.cfg.Bearer {
		req.Header.Set("Authorization", "Bearer "+s.cfg.APIKey)
	} else {
		req.Header.Set("x-api-key", s.cfg.APIKey)
	}
	raw, err := s.do(req)
	if err != nil {
		return "", nil, err
	}
	var resp struct {
		Content []struct {
			Type    string          `json:"type"`
			Text    string          `json:"text"`
			Content json.RawMessage `json:"content"`
		} `json:"content"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return "", nil, errors.New("搜索服务返回了无效的 JSON")
	}
	var summary strings.Builder
	var links []Link
	for _, c := range resp.Content {
		switch c.Type {
		case "text":
			summary.WriteString(c.Text)
		case "web_search_tool_result":
			var hits []Link
			if json.Unmarshal(c.Content, &hits) != nil {
				var e struct {
					ErrorCode string `json:"error_code"`
				}
				_ = json.Unmarshal(c.Content, &e)
				return "", nil, fmt.Errorf("搜索失败：%s", cmp(e.ErrorCode, "unavailable"))
			}
			links = append(links, clean(hits)...)
		}
	}
	return strings.TrimSpace(summary.String()), links, nil
}

func (s *Search) brave(ctx context.Context, q Query) ([]Link, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	text := q.Query
	if len(q.AllowedDomains) > 0 {
		sites := make([]string, len(q.AllowedDomains))
		for i, d := range q.AllowedDomains {
			sites[i] = "site:" + d
		}
		text += " (" + strings.Join(sites, " OR ") + ")"
	}
	for _, d := range q.BlockedDomains {
		text += " -site:" + d
	}
	u := braveEndpoint + "?" + url.Values{"q": {text}, "count": {fmt.Sprint(s.cfg.MaxResults)}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Subscription-Token", s.cfg.APIKey)
	raw, err := s.do(req)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Web struct {
			Results []struct {
				Title       string `json:"title"`
				URL         string `json:"url"`
				Description string `json:"description"`
			} `json:"results"`
		} `json:"web"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, errors.New("搜索服务返回了无效的 JSON")
	}
	hits := make([]Link, 0, len(resp.Web.Results))
	for _, r := range resp.Web.Results {
		hits = append(hits, Link{Title: r.Title, URL: r.URL, Snippet: r.Description})
	}
	links := clean(hits)
	if len(links) > s.cfg.MaxResults {
		links = links[:s.cfg.MaxResults]
	}
	return links, nil
}

func (s *Search) do(req *http.Request) ([]byte, error) {
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("搜索服务返回 HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxResponseBytes {
		return nil, errors.New("搜索结果过大")
	}
	return raw, nil
}

// clean keeps http(s) hits with a title and bounds their text.
func clean(hits []Link) []Link {
	out := make([]Link, 0, len(hits))
	for _, h := range hits {
		u, err := url.Parse(strings.TrimSpace(h.URL))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || strings.TrimSpace(h.Title) == "" {
			continue
		}
		out = append(out, Link{Title: clip(h.Title, 300), URL: u.String(), Snippet: clip(h.Snippet, 500)})
	}
	return out
}

func clip(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

func cmp(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
