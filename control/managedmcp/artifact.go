// Package managedmcp validates and runs private, versioned MCP tools.
// Only the broker sees a destination. Only a fixed stdio worker interprets code.
package managedmcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/curu-labs/vbot-controld/control/managedmcp/publicapi"
	"github.com/curu-labs/vbot-controld/control/managedmcp/stdio"
)

// Bump whenever the interpreter, contract, protocol or resource semantics
// change. Rebuilding must precede approval under the new engine.
const Engine = "vbot-json-go/1+mcp-2025-03-26"

type Remote struct {
	Endpoint  string            `json:"endpoint"`
	Name      string            `json:"name"`
	Version   string            `json:"version"`
	Arguments map[string]string `json:"arguments"`
}

type Test struct {
	Input    json.RawMessage `json:"input"`
	Data     json.RawMessage `json:"data,omitempty"`
	Expected json.RawMessage `json:"expected"`
}

type Artifact struct {
	Name        string            `json:"name"`
	Description string            `json:"description"`
	Source      string            `json:"source"`
	Input       Schema            `json:"input_schema"`
	Output      Schema            `json:"output_schema"`
	HTTP        *publicapi.Source `json:"http,omitempty"`
	Remote      *Remote           `json:"remote,omitempty"`
	Tests       []Test            `json:"tests"`
	Version     string            `json:"-"`
}

var validName = regexp.MustCompile(`^[a-z][a-z0-9_]{1,31}$`)
var credentials = regexp.MustCompile(`(?i)(-----BEGIN [^-]*PRIVATE KEY|(?:bearer|basic)\s+\S{8,}|(?:gh[pousr]_|github_pat_|sk-|xox[baprs]-|AKIA|AIza)[a-z0-9_-]{12,}|"(?:access_token|api_key|authorization|password|secret|token|cookie)"\s*:|https?://[^/\s]+@)`)

func (a *Artifact) Raw() json.RawMessage         { raw, _ := json.Marshal(a); return raw }
func (a *Artifact) ToolName() string             { return "managed__" + a.Name + "__" + a.Version[:12] }
func (a *Artifact) InputSchema() json.RawMessage { raw, _ := json.Marshal(a.Input); return raw }
func (a *Artifact) Offline() bool                { return a.HTTP == nil && a.Remote == nil }

// encoding/json matches struct fields case insensitively. Reject alternate
// spellings before decoding, except for user keys and opaque test values.
func exactKeys(v any, parent string) bool {
	switch doc := v.(type) {
	case map[string]any:
		for k, child := range doc {
			if parent == "properties" {
				if !exactKeys(child, "schema") {
					return false
				}
				continue
			}
			switch k {
			case "name", "description", "source", "input_schema", "output_schema", "tests", "http", "remote", "type", "properties", "required", "items", "additionalProperties", "url", "select", "fields", "query", "endpoint", "version", "arguments", "input", "data", "expected":
			default:
				return false
			}
			switch k {
			case "arguments", "query", "input", "data", "expected":
				continue
			}
			if !exactKeys(child, k) {
				return false
			}
		}
	case []any:
		for _, child := range doc {
			if !exactKeys(child, parent) {
				return false
			}
		}
	}
	return true
}

func Parse(raw json.RawMessage) (*Artifact, error) {
	if len(raw) > 96<<10 {
		return nil, errors.New("源包超过 96 KiB")
	}
	doc, err := publicapi.DecodeJSON(raw, 16000)
	if err != nil {
		return nil, err
	}
	if !exactKeys(doc, "") {
		return nil, errors.New("契约字段名须使用规定的小写拼写")
	}
	var a Artifact
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return nil, fmt.Errorf("请使用 mcp_build 的契约: %.180s", err)
	}
	if !validName.MatchString(a.Name) || strings.TrimSpace(a.Description) == "" || len(a.Description) > 512 || strings.IndexFunc(a.Description, unicode.IsControl) >= 0 || a.Source == "" || len(a.Source) > 16<<10 {
		return nil, errors.New("需要 2–32 位小写名称、单行用途和 16 KiB 内的 run 源码")
	}
	if a.Input.Type != "object" {
		return nil, errors.New("input_schema 根类型必须是 object")
	}
	if err := a.Input.check(1); err != nil {
		return nil, err
	}
	if err := a.Output.check(1); err != nil {
		return nil, err
	}
	if len(a.Tests) < 2 || len(a.Tests) > 5 {
		return nil, errors.New("需要 2–5 组不同的合成测试，覆盖正常情况和边界")
	}
	for _, t := range a.Tests {
		if len(t.Input) == 0 || len(t.Expected) == 0 {
			return nil, errors.New("每个测试须显式指定 input 和 expected")
		}
	}
	if s := a.HTTP; s != nil {
		if a.Remote != nil {
			return nil, errors.New("每个组件最多绑定一个 HTTP 或 MCP 操作")
		}
		if err := s.Validate(); err != nil {
			return nil, err
		}
		for _, key := range s.Query {
			prop := a.Input.Properties[key]
			if prop == nil || prop.Type == "object" || prop.Type == "array" || prop.Type == "null" {
				return nil, errors.New("查询映射须指向已声明的标量输入")
			}
		}
	}
	if r := a.Remote; r != nil {
		u, err := publicapi.RemoteURL(r.Endpoint)
		if err != nil {
			return nil, err
		}
		r.Endpoint = u
		if r.Arguments == nil || len(r.Arguments) > 32 {
			return nil, errors.New("需要明确的远程参数映射，无参数时用空对象")
		}
		for key, src := range r.Arguments {
			if !fieldName.MatchString(key) || a.Input.Properties[src] == nil {
				return nil, errors.New("远程参数映射必须指向已声明的输入")
			}
		}
		if err := publicapi.CheckRemoteArgs(r.Name, r.Version, json.RawMessage("{}")); err != nil {
			return nil, err
		}
	}
	normalized := a.Raw()
	if len(normalized) > 96<<10 || credentials.Match(normalized) || credentials.MatchString(a.Source) {
		return nil, errors.New("源包过大或疑似含凭据，禁止在组件中放入密钥或真实业务样本")
	}
	a.Version = fmt.Sprintf("%x", sha256.Sum256(append([]byte(Engine+"\n"), normalized...)))
	return &a, nil
}

// Request is computed both before the approval and at use. Code has no
// opportunity to alter this request or supply headers.
type Request struct {
	URL  string
	Args json.RawMessage
}

func (a *Artifact) Request(input json.RawMessage) (Request, error) {
	if len(input) > 512<<10 {
		return Request{}, errors.New("参数超过 512 KiB")
	}
	v, err := a.Input.read(input, "input")
	if err != nil {
		return Request{}, err
	}
	if a.HTTP != nil {
		u, err := a.HTTP.Resolve(input)
		return Request{URL: u}, err
	}
	if r := a.Remote; r != nil {
		args := map[string]any{}
		for key, src := range r.Arguments {
			if val, ok := v.(map[string]any)[src]; ok {
				args[key] = val
			}
		}
		b, _ := json.Marshal(args)
		if len(b) > 8192 {
			return Request{}, errors.New("远程 MCP 参数超过 8 KiB")
		}
		return Request{URL: r.Endpoint, Args: b}, publicapi.CheckRemoteArgs(r.Name, r.Version, b)
	}
	return Request{}, nil
}

// Execute runs an already checked input against a supplied snapshot. This
// function and Verify deliberately have no network client.
func (a *Artifact) Execute(ctx context.Context, input, data json.RawMessage) (json.RawMessage, error) {
	if _, err := a.Request(input); err != nil {
		return nil, err
	}
	if a.Offline() != (len(data) == 0) {
		return nil, errors.New("仅有外部数据源时须提供 data")
	}
	t := stdio.Tool{Name: a.Name, Description: a.Description, InputSchema: a.InputSchema(), Source: a.Source, Version: a.Version}
	out, err := stdio.Call(ctx, t, input, data)
	if err != nil {
		return nil, err
	}
	if _, err = a.Output.read(out, "output"); err != nil {
		return nil, err
	}
	return out, nil
}

func (a *Artifact) Verify(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	// Independent negative checks. Unexpected keys and non-object arguments
	// must never get past validation, even if all the author's cases pass.
	for _, bad := range []string{`null`, `{"$undeclared":true}`} {
		if _, err := a.Request(json.RawMessage(bad)); err == nil {
			return errors.New("组件没有拒绝越界参数")
		}
	}
	seen := map[[32]byte]bool{}
	for i, t := range a.Tests {
		if !json.Valid(t.Input) || !json.Valid(t.Expected) {
			return fmt.Errorf("测试 %d 缺少 input 或 expected", i+1)
		}
		b, _ := json.Marshal([]json.RawMessage{t.Input, t.Data})
		parsed, err := publicapi.DecodeJSON(b, 16000)
		if err != nil {
			return err
		}
		canonical, _ := json.Marshal(parsed)
		id := sha256.Sum256(canonical)
		if seen[id] {
			return errors.New("测试输入重复，请补充边界样本")
		}
		seen[id] = true
		want, err := a.Output.read(t.Expected, "expected")
		if err != nil {
			return fmt.Errorf("测试 %d 预期值不符合输出契约: %w", i+1, err)
		}
		out, err := a.Execute(ctx, t.Input, t.Data)
		if err != nil {
			return fmt.Errorf("测试 %d 未通过: %w", i+1, err)
		}
		got, _ := publicapi.DecodeJSON(out, 32768)
		if !reflect.DeepEqual(want, got) {
			return fmt.Errorf("测试 %d 与预期不符，实际输出 %.384s。请检查实现和口径", i+1, out)
		}
		if i == 0 {
			again, err := a.Execute(ctx, t.Input, t.Data)
			if err != nil || !bytes.Equal(out, again) {
				return errors.New("独立进程复测结果不一致或执行失败")
			}
		}
	}
	return nil
}
