// Package publicapi discovers publicly described services and performs a
// single credential-free JSON GET to a destination approved by the caller.
package publicapi

import (
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	maxURL      = 4096
	maxMappings = 24
	maxJSON     = 32 << 10
)

// Source is a declaration, not a general request object. Only path segments
// and named query values can vary. There are no caller-defined HTTP headers.
type Source struct {
	URL    string            `json:"url"`
	Query  map[string]string `json:"query,omitempty"`
	Select string            `json:"select,omitempty"`
	Fields []string          `json:"fields,omitempty"`
}

func SourceSchema() json.RawMessage {
	return json.RawMessage(`{
        "type":"object","required":["url"],"additionalProperties":false,
        "description":"单次公开 HTTPS GET，只接收 JSON，最多 32 KiB。不得含令牌、凭据或私密材料，不跟随重定向。",
        "properties":{
            "url":{"type":"string","pattern":"^https://","maxLength":4096,"description":"固定主机，可含固定查询参数和整段路径占位符，如 https://api.example.org/books/{id}?lang=en。占位符绑定同名顶层标量输入，必须提供。"},
            "query":{"type":"object","maxProperties":24,"description":"可变查询参数名到顶层标量输入键的映射，例如 {\"per_page\":\"count\"}，未提供则省略。固定和动态查询合计最多 24 个。","additionalProperties":{"type":"string","minLength":1,"maxLength":64}},
            "select":{"type":"string","maxLength":256,"description":"选取响应子树，点分路径最多 8 层，如 data.items。不填则取根。"},
            "fields":{"type":"array","maxItems":24,"uniqueItems":true,"items":{"type":"string","minLength":1,"maxLength":256},"description":"对对象或数组中的每一行只保留指定点分字段，输出保留原点分键名，如 user.login。"}
        }
    }`)
}

var (
	paramName       = regexp.MustCompile(`^[a-zA-Z_$][a-zA-Z0-9_$.-]{0,63}$`)
	credentialName  = regexp.MustCompile(`(?i)(token|password|passwd|secret|api[-_.]?key|private[-_.]?key|access[-_.]?key|credential|authorization|signature|cookie|session[-_.]?id|^x-(amz|goog)-|^(auth|bearer|jwt|key|sig|pwd|session|client_secret|oauth|refresh|passphrase|access_code)$)`)
	credentialValue = regexp.MustCompile(`(?i)(-----BEGIN [^-]*PRIVATE KEY|(?:bearer|basic)\s+\S+|\b(?:gh[pousr]_|github_pat_|sk-|xox[baprs]-|AKIA|AIza)[a-z0-9_-]{12,}|eyJ[a-z0-9_-]{5,}\.[a-z0-9_-]+\.[a-z0-9_-]+|(?:access[_-]?token|api[_-]?key|authorization|password|secret|signature|token|sig|private[_-]?key|[?&](?:key|auth|jwt|session|pwd))\s*[:=]\s*\S+|https?://[^/\s]+@)`)
)

func publicName(s string) bool { return paramName.MatchString(s) && !credentialName.MatchString(s) }

func publicText(s string) bool {
	return utf8.ValidString(s) && strings.IndexFunc(s, unicode.IsControl) < 0 && !credentialValue.MatchString(s)
}

func validSelector(s string) bool {
	keys := strings.Split(s, ".")
	if len(s) > 256 || len(keys) > 8 {
		return false
	}
	for _, k := range keys {
		if k == "" || len(k) > 64 || !publicText(k) || credentialName.MatchString(k) {
			return false
		}
	}
	return true
}

func (s Source) Validate() error {
	_, err := s.resolve(nil, true)
	return err
}

// Resolve is pure. Fetch uses the same code to guarantee the displayed
// destination, including its query string, is the actual request URL.
func (s Source) Resolve(input json.RawMessage) (string, error) {
	if len(input) == 0 {
		input = json.RawMessage(`{}`)
	}
	if len(input) > maxJSON {
		return "", errors.New("公开请求的输入超过 32 KiB")
	}
	value, err := DecodeJSON(input, 4096)
	fields, ok := value.(map[string]any)
	if err != nil || !ok {
		return "", errors.New("公开请求需要有效的 JSON 对象输入")
	}
	return s.resolve(fields, false)
}

func scalar(v any) (string, error) {
	var raw string
	switch x := v.(type) {
	case string:
		raw = x
	case json.Number:
		raw = x.String()
	case bool:
		if x {
			raw = "true"
		} else {
			raw = "false"
		}
	default:
		return "", errors.New("参数必须是字符串、数字或布尔值")
	}
	if len(raw) > 1024 || !publicText(raw) {
		return "", errors.New("参数过长或疑似含凭据")
	}
	return raw, nil
}

func validSegment(raw string) bool {
	return raw != "" && raw != "." && raw != ".." && !strings.ContainsAny(raw, "/\\%?#{};") && publicText(raw)
}

func (s Source) resolve(input map[string]any, checkOnly bool) (string, error) {
	if len(s.Fields) > maxMappings || len(s.Query) > maxMappings || (s.Select != "" && !validSelector(s.Select)) {
		return "", errors.New("公开数据源参数过多或选取路径无效")
	}
	seen := make(map[string]bool)
	for _, field := range s.Fields {
		if !validSelector(field) || seen[field] {
			return "", errors.New("投影字段重复、无效或涉及凭据")
		}
		seen[field] = true
	}
	u, err := endpoint(s.URL)
	if err != nil {
		return "", err
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil || len(query)+len(s.Query) > maxMappings {
		return "", errors.New("查询参数无效或超过 24 个")
	}
	for k, values := range query {
		if !publicName(k) || len(values) != 1 || !publicText(values[0]) || strings.ContainsAny(values[0], "{}") {
			return "", errors.New("固定查询参数重复、含占位符或涉及凭据")
		}
	}
	for name, key := range s.Query {
		if !publicName(name) || !publicName(key) || query.Has(name) {
			return "", errors.New("查询映射重复、名称无效或涉及凭据")
		}
		if v, ok := input[key]; ok {
			value, err := scalar(v)
			if err != nil {
				return "", err
			}
			query.Set(name, value)
		}
	}
	parts := strings.Split(u.Path, "/")
	slots := 0
	for i, part := range parts {
		if part == "" {
			continue
		}
		if !strings.HasPrefix(part, "{") || !strings.HasSuffix(part, "}") {
			if !validSegment(part) {
				return "", errors.New("URL 路径含非法段或非整段占位符")
			}
			continue
		}
		key := part[1 : len(part)-1]
		slots++
		if !publicName(key) || slots > maxMappings {
			return "", errors.New("路径参数无效、过多或涉及凭据")
		}
		if checkOnly {
			continue
		}
		v, ok := input[key]
		if !ok {
			return "", errors.New("缺少 URL 路径所需的顶层输入")
		}
		segment, err := scalar(v)
		if err != nil || !validSegment(segment) {
			return "", errors.New("路径参数必须是安全的单段标量")
		}
		parts[i] = segment
	}
	u.Path = strings.Join(parts, "/")
	u.RawPath = ""
	u.RawQuery = query.Encode()
	out := u.String()
	if len(out) > maxURL {
		return "", errors.New("请求 URL 超过 4096 字节")
	}
	return out, nil
}
