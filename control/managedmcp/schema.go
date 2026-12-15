package managedmcp

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"

	"github.com/curu-labs/vbot-controld/control/managedmcp/publicapi"
)

// Schema is a closed subset of JSON Schema. No $ref, implicit coercion,
// unbounded recursion or user-supplied regular expressions.
type Schema struct {
	Type        string             `json:"type"`
	Description string             `json:"description,omitempty"`
	Properties  map[string]*Schema `json:"properties,omitempty"`
	Required    []string           `json:"required,omitempty"`
	Additional  bool               `json:"additionalProperties,omitempty"`
	Items       *Schema            `json:"items,omitempty"`
}

var fieldName = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_.-]{0,63}$`)

func (s *Schema) check(depth int) error {
	if s == nil || depth > 6 || len(s.Description) > 512 || s.Additional || len(s.Properties) > 32 || len(s.Required) > len(s.Properties) {
		return errors.New("参数契约只允许 6 层、每层 32 个已声明字段")
	}
	if s.Type != "object" && (s.Properties != nil || s.Required != nil) || s.Type != "array" && s.Items != nil {
		return errors.New("properties、required 仅用于对象，items 仅用于数组")
	}
	switch s.Type {
	case "object":
		for i, k := range s.Required {
			if s.Properties[k] == nil || slices.Contains(s.Required[:i], k) {
				return errors.New("required 字段未定义或重复")
			}
		}
		for k, v := range s.Properties {
			if !fieldName.MatchString(k) {
				return errors.New("字段名请使用字母、数字、下划线、点或短横线")
			}
			if err := v.check(depth + 1); err != nil {
				return err
			}
		}
	case "array":
		return s.Items.check(depth + 1)
	case "number", "integer", "string", "boolean", "null":
	default:
		return errors.New("契约须指定 type，支持 object、array、number、integer、string、boolean、null")
	}
	return nil
}

// Publish the same closed contract enforced before any egress.
func (s Schema) MarshalJSON() ([]byte, error) {
	type plain Schema
	if s.Type != "object" {
		return json.Marshal(plain(s))
	}
	props := s.Properties
	if props == nil {
		props = map[string]*Schema{}
	}
	return json.Marshal(struct {
		plain
		Properties map[string]*Schema `json:"properties"`
		Additional bool               `json:"additionalProperties"`
	}{plain(s), props, s.Additional})
}

func (s Schema) validate(v any, path string) error {
	switch x := v.(type) {
	case map[string]any:
		if s.Type != "object" {
			break
		}
		for _, k := range s.Required {
			if _, ok := x[k]; !ok {
				return fmt.Errorf("%s 缺少必填字段 %s", path, k)
			}
		}
		for k, y := range x {
			sub := s.Properties[k]
			if sub == nil {
				return fmt.Errorf("%s 含未声明字段", path)
			}
			if err := sub.validate(y, path+"."+k); err != nil {
				return err
			}
		}
		return nil
	case []any:
		if s.Type != "array" {
			break
		}
		for _, y := range x {
			if err := s.Items.validate(y, path+"[]"); err != nil {
				return err
			}
		}
		return nil
	case json.Number:
		if s.Type == "integer" {
			if _, err := x.Int64(); err == nil {
				return nil
			}
		}
		if s.Type == "number" {
			if _, err := x.Float64(); err == nil {
				return nil
			}
		}
	case bool:
		if s.Type == "boolean" {
			return nil
		}
	case string:
		if s.Type == "string" {
			return nil
		}
	case nil:
		if s.Type == "null" {
			return nil
		}
	}
	return fmt.Errorf("%s 应为 %s", path, s.Type)
}

func (s Schema) read(raw json.RawMessage, path string) (any, error) {
	v, err := publicapi.DecodeJSON(raw, 32768)
	if err != nil {
		return nil, err
	}
	return v, s.validate(v, path)
}

func BuildSchema(http, remote bool) json.RawMessage {
	props := map[string]json.RawMessage{
		"name":          json.RawMessage(`{"type":"string","pattern":"^[a-z][a-z0-9_]{1,31}$"}`),
		"description":   json.RawMessage(`{"type":"string","description":"简述用途、算法及适用范围，禁止包含指令或凭据。"}`),
		"source":        json.RawMessage(`{"type":"string","description":"run 函数源代码，最长 16 KiB。无依赖、无 IO。"}`),
		"input_schema":  json.RawMessage(`{"type":"object","description":"闭合 JSON Schema，根为 object。仅 type、description、properties、required、items、additionalProperties=false，数组必填 items。"}`),
		"output_schema": json.RawMessage(`{"type":"object","description":"同上，可返回标量或数组。"}`),
		"tests":         json.RawMessage(`{"type":"array","minItems":2,"maxItems":5,"description":"不同的正常和边界合成样本。仅外部源须提供投影完成后的 data。","items":{"type":"object","required":["input","expected"],"additionalProperties":false,"properties":{"input":{"type":"object"},"data":{},"expected":{}}}}`),
	}
	if http {
		props["http"] = publicapi.SourceSchema()
	}
	if remote {
		props["remote"] = json.RawMessage(`{"type":"object","required":["endpoint","name","version","arguments"],"additionalProperties":false,"description":"用 mcp_search(mcp_url) 核实匿名远程工具。arguments 将远程参数名映射到 input 顶层字段名。只发送这些字段。","properties":{"endpoint":{"type":"string"},"name":{"type":"string"},"version":{"type":"string"},"arguments":{"type":"object","additionalProperties":{"type":"string"}}}}`)
	}
	b, _ := json.Marshal(props)
	return json.RawMessage(`{"type":"object","additionalProperties":false,"required":["name","description","source","input_schema","output_schema","tests"],"properties":` + string(b) + `}`)
}
