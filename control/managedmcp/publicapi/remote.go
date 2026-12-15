package publicapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/curu-labs/vbot-controld/control/ecosystem"
)

var (
	// ErrRemoteArguments means no tools/call was sent.
	ErrRemoteArguments = errors.New("远程 MCP 参数不符合工具契约，未发送业务调用。请核对必填字段、类型和允许的参数")
	toolName           = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,128}$`)
	digest             = regexp.MustCompile(`^[a-f0-9]{64}$`)
	invalidRemote      = errors.New("匿名 MCP 必须提供具名操作、有效版本和无凭据的 JSON 对象参数")
)

// RemoteURL is a concrete public destination. Neither the MCP server's
// metadata nor the tool arguments can substitute paths, queries or headers.
func RemoteURL(raw string) (string, error) {
	u, err := endpoint(raw)
	if err != nil || strings.Contains(raw, "?") || strings.Contains(u.Path, "//") {
		return "", badURL
	}
	for _, segment := range strings.Split(u.Path, "/") {
		if segment != "" && !validSegment(segment) {
			return "", badURL
		}
	}
	u.Host = strings.TrimSuffix(strings.ToLower(u.Host), ":443")
	if u.Path == "" {
		u.Path = "/"
	}
	u.RawPath = ""
	target := u.String()
	if len(target) > maxURL {
		return "", badURL
	}
	return target, nil
}

// CheckRemoteArgs can run before presenting the approval. It performs no I/O.
func CheckRemoteArgs(name, version string, args json.RawMessage) error {
	_, err := remoteArgs(name, version, args)
	return err
}

func remoteArgs(name, version string, args json.RawMessage) (map[string]any, error) {
	if !toolName.MatchString(name) || !publicText(name) || !digest.MatchString(version) || len(args) > maxJSON {
		return nil, invalidRemote
	}
	data, err := DecodeJSON(args, 4096)
	if err != nil || object(data) == nil {
		return nil, ErrRemoteArguments
	}
	original, _ := json.Marshal(data)
	clean, _ := json.Marshal(scrub(data))
	if !bytes.Equal(original, clean) {
		return nil, invalidRemote
	}
	return object(data), nil
}

// JSON Schema integers include 1.0 and 2e3. Bound the exponent before
// constructing an exact value; float64 would round some fractions to ints.
func remoteNumber(v json.Number) *big.Rat {
	s := v.String()
	if len(s) > 128 {
		return nil
	}
	if i := strings.IndexAny(s, "eE"); i >= 0 && len(s[i+1:]) > 4 {
		return nil
	}
	n, _ := new(big.Rat).SetString(s)
	return n
}

func remoteType(value any, kind string) bool {
	switch v := value.(type) {
	case json.Number:
		if kind == "integer" {
			n := remoteNumber(v)
			return n != nil && n.IsInt()
		}
		return kind == "number"
	case string:
		return kind == "string"
	case bool:
		return kind == "boolean"
	case nil:
		return kind == "null"
	case []any:
		return kind == "array"
	default:
		return kind == "object"
	}
}

// Reject mismatches in the directly declared contract. This is not a
// full schema interpreter: never resolve references or run remote regexes.
// Bound work even if one sub-schema is reused for many array elements.
func matchesRemoteArgs(schema, value any, budget *int) bool {
	*budget -= 1
	if b, ok := schema.(bool); ok {
		return *budget >= 0 && b
	}
	s := object(schema)
	types, required, enum := list(s["type"]), list(s["required"]), list(s["enum"])
	*budget -= len(types) + len(required) + len(enum)
	if s == nil || *budget < 0 {
		return false
	}
	match := func(kind any) bool { return remoteType(value, str(kind)) }
	if kind, ok := s["type"]; ok && !match(kind) && !slices.ContainsFunc(types, match) {
		return false
	}
	equal := func(literal any) bool {
		x, xnum := value.(json.Number)
		y, ynum := literal.(json.Number)
		if xnum && ynum {
			a, b := remoteNumber(x), remoteNumber(y)
			return a != nil && b != nil && a.Cmp(b) == 0
		}
		return reflect.DeepEqual(literal, value)
	}
	if literal, ok := s["const"]; ok && !equal(literal) {
		return false
	}
	if _, ok := s["enum"]; ok && !slices.ContainsFunc(enum, equal) {
		return false
	}
	// With unsupported keywords we cannot prove an exclusive match, but
	// can still reject a value when no declared alternative is possible.
	fits := func(sub any) bool { return matchesRemoteArgs(sub, value, budget) }
	for _, key := range []string{"anyOf", "oneOf"} {
		if options, ok := s[key]; ok && !slices.ContainsFunc(list(options), fits) {
			return false
		}
	}
	for _, sub := range list(s["allOf"]) {
		if !fits(sub) {
			return false
		}
	}
	switch v := value.(type) {
	case map[string]any:
		if _, ok := s["required"]; ok && required == nil {
			return false
		}
		for _, key := range required {
			k, valid := key.(string)
			if _, found := v[k]; !valid || !found {
				return false
			}
		}
		props := object(s["properties"])
		for k, x := range v {
			sub, exists := props[k]
			if !exists {
				sub, exists = s["additionalProperties"]
			}
			if exists && !matchesRemoteArgs(sub, x, budget) {
				return false
			}
		}
	case []any:
		if item, ok := s["items"]; ok {
			for _, x := range v {
				if !matchesRemoteArgs(item, x, budget) {
					return false
				}
			}
		}
	}
	return true
}

type remoteTool struct {
	Name        string         `json:"name"`
	Version     string         `json:"version"`
	Description string         `json:"description,omitempty"`
	InputSchema map[string]any `json:"inputSchema"`
}

type publicPage struct {
	Endpoint  string       `json:"endpoint"`
	Untrusted bool         `json:"untrusted"`
	HasMore   bool         `json:"has_more"`
	Tools     []remoteTool `json:"tools"`
}

// Bind the version to the normalized endpoint and the complete canonical
// definition, including annotations. Only selected metadata leaves this code.
func remotePage(endpoint string, raw json.RawMessage) (publicPage, error) {
	page := publicPage{Endpoint: endpoint, Untrusted: true, Tools: []remoteTool{}}
	value, err := DecodeJSON(raw, 20000)
	if err != nil {
		return page, err
	}
	doc := object(value)
	tools, ok := doc["tools"].([]any)
	if !ok || len(tools) > 256 {
		return page, errors.New("MCP 工具清单格式不符或超过单页限制")
	}
	page.HasMore = str(doc["nextCursor"]) != ""
	seen := make(map[string]bool)
	budget := maxListing - len(endpoint) - 256
	for _, item := range tools {
		tool := object(item)
		name := str(tool["name"])
		if !toolName.MatchString(name) || !publicText(name) || seen[name] {
			return page, errors.New("MCP 操作名无效或存在重名")
		}
		seen[name] = true
		schema := object(tool["inputSchema"])
		if schema == nil || str(schema["type"]) != "object" {
			continue
		}
		canonical, _ := json.Marshal([]any{endpoint, tool})
		revision := fmt.Sprintf("%x", sha256.Sum256(canonical))
		entry := remoteTool{Name: name, Version: revision, Description: publicSnippet(tool["description"]), InputSchema: schema}
		encoded, _ := json.Marshal(entry)
		if len(encoded)+1 > budget {
			page.HasMore = true
			continue
		}
		budget -= len(encoded) + 1
		page.Tools = append(page.Tools, entry)
	}
	return page, nil
}

// Inspect reads only the first tools/list page. It never calls a tool and
// does not create a connection in the user's application catalog.
func (c Client) Inspect(ctx context.Context, raw string) (json.RawMessage, error) {
	target, err := RemoteURL(raw)
	if err != nil {
		return nil, err
	}
	listing, err := ecosystem.PublicMCP(ctx, c.HTTP, target, "", nil, nil)
	if err != nil {
		return nil, err
	}
	page, err := remotePage(target, listing)
	if err != nil {
		return nil, err
	}
	// Redact the model's view only. Calls must check the original schema.
	for _, tool := range page.Tools {
		scrub(tool.InputSchema)
	}
	out, err := json.Marshal(page)
	if err != nil || len(out) > maxListing {
		return nil, errors.New("MCP 工具预览超过 24 KiB")
	}
	return out, nil
}

// Call always re-lists in the same anonymous lifecycle as the eventual call.
// The caller approves each invocation; readOnlyHint cannot authorize it.
func (c Client) Call(ctx context.Context, raw, name, version string, args json.RawMessage) (json.RawMessage, error) {
	return c.CallChecked(ctx, raw, name, version, args, nil)
}

// CallChecked rechecks the local approval after the network handshake,
// directly before the potentially mutating tools/call.
func (c Client) CallChecked(ctx context.Context, raw, name, version string, args json.RawMessage, recheck func() error) (json.RawMessage, error) {
	target, err := RemoteURL(raw)
	if err != nil {
		return nil, err
	}
	input, err := remoteArgs(name, version, args)
	if err != nil {
		return nil, err
	}
	// Freeze the checked bytes across the handshake and local recheck.
	args = bytes.Clone(args)
	verify := func(listing json.RawMessage) error {
		page, err := remotePage(target, listing)
		if err != nil {
			return err
		}
		for _, tool := range page.Tools {
			if tool.Name == name && tool.Version == version {
				budget := 16384
				if !matchesRemoteArgs(tool.InputSchema, input, &budget) {
					return ErrRemoteArguments
				}
				if recheck != nil {
					return recheck()
				}
				return nil
			}
		}
		return ecosystem.ErrMCPChanged
	}
	resp, err := ecosystem.PublicMCP(ctx, c.HTTP, target, name, args, verify)
	if err != nil {
		return nil, err
	}
	value, err := DecodeJSON(resp, 8192)
	if err != nil {
		return nil, err
	}
	result := object(value)
	if flag, exists := result["isError"]; exists && flag != false {
		return nil, errors.New("远端 MCP 报告执行错误，请核对结果后再决定是否继续")
	}
	if structured := result["structuredContent"]; structured != nil {
		return safeResult(structured)
	}
	parts := list(result["content"])
	if len(parts) != 1 || str(object(parts[0])["type"]) != "text" {
		return nil, errors.New("远端 MCP 未返回结构化结果或单个文本块")
	}
	text, ok := object(parts[0])["text"].(string)
	if !ok || len(text) > maxJSON {
		return nil, errors.New("远端 MCP 文本无效或超过 32 KiB")
	}
	// A valid JSON document that failed the duplicate/complexity checks
	// must never fall back to the more permissive plain text path.
	rawText := []byte(text)
	if json.Valid(rawText) {
		data, err := DecodeJSON(rawText, 8192)
		if err != nil {
			return nil, err
		}
		if s, ok := data.(string); ok {
			text = s
		} else {
			return safeResult(data)
		}
	}
	text = strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\r", "\n")
	if strings.IndexFunc(text, unsafeFormat) >= 0 || credentialValue.MatchString(text) || sensitiveText.MatchString(text) {
		return nil, errors.New("远端 MCP 文本含疑似凭据或不安全控制字符，已拦截")
	}
	return safeResult(text)
}

// Free text has no reliable field boundaries. Withhold the entire block
// when it resembles credentials, including headers and quoted key/value pairs.
var sensitiveText = regexp.MustCompile(`(?i)(?:\b(?:authorization|bearer|cookie|token|passwd|password|passphrase|secret|credential|jwt|(?:api|access|private)[-_. ]?key)\b|(?:token|secret|password|cookie|session[-_]?id|auth|pwd|sig|key)["']?\s*[:=]|私钥|密码|密钥|令牌|^[a-z0-9+/_=-]{32,}$)`)

func unsafeFormat(r rune) bool {
	return (unicode.IsControl(r) && r != '\n' && r != '\t') || unicode.In(r, unicode.Cf)
}
