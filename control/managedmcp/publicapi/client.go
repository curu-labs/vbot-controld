package publicapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/curu-labs/vbot-controld/control/connectors/ssrf"
)

// HTTP optionally supplies a trusted RoundTripper for in-memory tests. The
// zero value uses the SSRF-aware transport. Cookies and redirects stay off.
type Client struct{ HTTP *http.Client }

const requestTimeout = 12 * time.Second

var (
	transport = func() http.RoundTripper {
		t := ssrf.NewSafeHTTPClient(requestTimeout, false).Transport.(*http.Transport)
		// A proxy could resolve the target itself, bypassing the guarded dial.
		t.Proxy = nil
		t.MaxResponseHeaderBytes = 64 << 10
		return t
	}()
	badURL    = errors.New("只接受固定公网主机的 HTTPS 地址，不允许凭据、片段或内网地址")
	hostLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
)

func endpoint(raw string) (*url.URL, error) {
	if len(raw) > maxURL || !strings.HasPrefix(raw, "https://") || strings.ContainsAny(raw, "#\\ \t\r\n") || !publicText(raw) {
		return nil, badURL
	}
	if _, err := ssrf.ValidateExternalEndpoint(raw, false); err != nil {
		return nil, badURL
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.User != nil || u.Hostname() == "" || strings.HasSuffix(u.Host, ":") {
		return nil, badURL
	}
	if p := u.Port(); p != "" {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil || n == 0 {
			return nil, badURL
		}
	}
	host := strings.ToLower(u.Hostname())
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Zone() != "" || ssrf.IsBlockedIP(ip) || !ip.IsGlobalUnicast() {
			return nil, badURL
		}
	} else {
		if !strings.Contains(host, ".") || len(host) > 253 || strings.Trim(host, "0123456789.") == "" {
			return nil, badURL
		}
		for _, label := range strings.Split(host, ".") {
			if !hostLabel.MatchString(label) {
				return nil, badURL
			}
		}
		for _, suffix := range []string{".local", ".localhost", ".internal", ".home.arpa", ".svc", ".lan"} {
			if strings.HasSuffix(host, suffix) {
				return nil, badURL
			}
		}
	}
	if strings.Contains(strings.ToLower(u.EscapedPath()), "%2f") {
		return nil, badURL
	}
	return u, nil
}

func (c Client) getJSON(ctx context.Context, target string, limit, nodes int) (any, error) {
	if _, err := endpoint(target); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil || req.URL.String() != target {
		return nil, badURL
	}
	req.Header.Set("Accept", "application/json")
	httpClient := http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if c.HTTP != nil {
		// Even a plain http.Client can carry a proxy-enabled transport.
		// Keep the production guarded dialer for all standard transports.
		if _, standard := c.HTTP.Transport.(*http.Transport); !standard && c.HTTP.Transport != nil {
			httpClient.Transport = c.HTTP.Transport
		}
		httpClient.Timeout = c.HTTP.Timeout
	}
	res, err := httpClient.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// A URL or remote error string may contain confidential data.
		return nil, errors.New("公开 HTTPS 请求失败，请核对服务地址和可用性")
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 && res.StatusCode < 400 {
		return nil, errors.New("拒绝跟随重定向，请确认最终 HTTPS 地址")
	}
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("公开 HTTPS 请求返回 HTTP %d", res.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, int64(limit)+1))
	if err != nil {
		return nil, errors.New("公开服务响应未完整读取")
	}
	if len(body) > limit {
		return nil, fmt.Errorf("响应超过 %d KiB，请缩小数据范围", limit>>10)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return DecodeJSON(body, nodes)
}

// DecodeJSON bounds nesting and total object/array entries before
// allocating large subtrees. Duplicate fields have ambiguous semantics.
func DecodeJSON(raw []byte, nodes int) (any, error) {
	if !utf8.Valid(raw) || !json.Valid(raw) {
		return nil, errors.New("需要单个有效的 UTF-8 JSON 值")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var read func(int) (any, error)
	read = func(depth int) (any, error) {
		nodes--
		if depth > 40 || nodes < 0 {
			return nil, errors.New("JSON 层级或节点数量超限")
		}
		token, err := d.Token()
		if err != nil {
			return nil, errors.New("无法读取 JSON")
		}
		switch token {
		case json.Delim('{'):
			obj := make(map[string]any)
			for d.More() {
				key, _ := d.Token()
				name, ok := key.(string)
				if !ok || len(name) > maxURL {
					return nil, errors.New("JSON 键无效或过长")
				}
				if _, exists := obj[name]; exists {
					return nil, errors.New("JSON 存在重复键")
				}
				v, err := read(depth + 1)
				if err != nil {
					return nil, err
				}
				obj[name] = v
			}
			_, _ = d.Token()
			return obj, nil
		case json.Delim('['):
			arr := []any{}
			for d.More() {
				v, err := read(depth + 1)
				if err != nil {
					return nil, err
				}
				arr = append(arr, v)
			}
			_, _ = d.Token()
			return arr, nil
		default:
			return token, nil
		}
	}
	return read(0)
}

func lookup(value any, path string) (any, bool) {
	if path == "" {
		return value, true
	}
	for _, segment := range strings.Split(path, ".") {
		switch v := value.(type) {
		case map[string]any:
			var ok bool
			value, ok = v[segment]
			if !ok {
				return nil, false
			}
		case []any:
			index, err := strconv.Atoi(segment)
			if err != nil || index < 0 || index >= len(v) {
				return nil, false
			}
			value = v[index]
		default:
			return nil, false
		}
	}
	return value, true
}

func project(value any, fields []string) (any, error) {
	if len(fields) == 0 {
		return value, nil
	}
	row := func(v any) (map[string]any, error) {
		if _, ok := v.(map[string]any); !ok {
			return nil, errors.New("字段投影要求对象或对象数组")
		}
		out := make(map[string]any)
		for _, field := range fields {
			if val, ok := lookup(v, field); ok {
				out[field] = val
			}
		}
		return out, nil
	}
	if items, ok := value.([]any); ok {
		for i, item := range items {
			projected, err := row(item)
			if err != nil {
				return nil, err
			}
			items[i] = projected
		}
		return items, nil
	}
	return row(value)
}

func scrub(value any) any {
	switch v := value.(type) {
	case map[string]any:
		for k, x := range v {
			if credentialName.MatchString(k) || credentialValue.MatchString(k) {
				delete(v, k)
				continue
			}
			v[k] = scrub(x)
		}
	case []any:
		for i, x := range v {
			v[i] = scrub(x)
		}
	case string:
		if credentialValue.MatchString(v) {
			return "[redacted]"
		}
	}
	return value
}

// Fetch issues one public GET. The wire payload (after decompression) and
// the projected result must both fit the data budget; no partial results.
func (c Client) Fetch(ctx context.Context, source Source, input json.RawMessage) (json.RawMessage, error) {
	target, err := source.Resolve(input)
	if err != nil {
		return nil, err
	}
	data, err := c.getJSON(ctx, target, maxJSON, 8192)
	if err != nil {
		return nil, err
	}
	data, ok := lookup(data, source.Select)
	if !ok {
		return nil, errors.New("响应中没有选定的路径")
	}
	data, err = project(data, source.Fields)
	if err != nil {
		return nil, err
	}
	return safeResult(data)
}

func safeResult(data any) (json.RawMessage, error) {
	out, err := json.Marshal(scrub(data))
	if err != nil || len(out) > maxJSON {
		return nil, errors.New("投影结果超过 32 KiB，请缩小范围")
	}
	return out, nil
}
