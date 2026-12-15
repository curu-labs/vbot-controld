package component

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

// Schema describes the declaration accepted by Compile, not the rows passed
// to Run. Returning a fresh slice prevents callers from mutating the schema.
func Schema() json.RawMessage {
	return json.RawMessage(`{
  "type":"object","additionalProperties":false,
  "description":"仅对调用时给出的 JSON 行数组做离线计算。定义限 32 KiB。字段为顶层键。合成测试必须命中数据，不填真实业务数据或凭据。",
  "required":["name","description","group_by","sample"],
  "properties":{
    "name":{"type":"string","pattern":"^[a-z][a-z0-9]*(_[a-z0-9]+)*$","maxLength":32},
    "description":{"type":"string","minLength":1,"maxLength":240,"description":"一行说明输入字段及统计口径"},
    "filters":{"type":"array","maxItems":12,"description":"按顺序全部满足。missing 包括缺失和 null。其他比较要求字段非空，必要时先用 exists。日期为 YYYY-MM-DD（UTC）或 RFC3339，左闭右开。",
      "items":{"type":"object","additionalProperties":false,"required":["field","op"],
        "properties":{"field":{"type":"string","minLength":1,"maxLength":64},
          "op":{"type":"string","enum":["missing","exists","eq","ne","date_gte","date_lt"]},
          "value":{"type":["string","integer","boolean"]}},
        "oneOf":[
          {"properties":{"op":{"enum":["missing","exists"]}},"not":{"required":["value"]}},
          {"properties":{"op":{"enum":["eq","ne"]}},"required":["value"]},
          {"properties":{"op":{"enum":["date_gte","date_lt"]},"value":{"type":"string"}},"required":["value"]}
        ]
      }},
    "dedupe_by":{"type":"string","minLength":1,"maxLength":64,"description":"筛选后按该字段去重，保留首条。键须为非空字符串、整数或布尔值"},
    "group_by":{"type":"string","minLength":1,"maxLength":64,"description":"按字符串、整数或布尔字段分组，缺失归 null。最多 128 组，按 count 降序，同数按首次出现排序"},
    "project":{"type":"array","maxItems":8,"uniqueItems":true,"items":{"type":"string","minLength":1,"maxLength":64},"description":"示例只返回指定标量字段，无此选项不返回示例"},
    "examples":{"type":"integer","minimum":1,"maximum":5,"default":2,"description":"每组保留前几条示例"},
    "age_days":{"type":"object","additionalProperties":false,"required":["field","as_of"],
      "description":"从 field 到固定截止时间 as_of，每满 24 小时算一天。按组返回 min_days、max_days、avg_days",
      "properties":{"field":{"type":"string","minLength":1,"maxLength":64},"as_of":{"type":"string","description":"YYYY-MM-DD（UTC）或 RFC3339"}}},
    "sample":{"type":"object","additionalProperties":false,"required":["rows","expected"],
      "properties":{
        "rows":{"type":"array","minItems":1,"maxItems":32,"items":{"type":"object","maxProperties":64}},
        "expected":{"type":"array","minItems":1,"maxItems":32,"description":"合成输入的全部非空分组及各组条数，无需填写示例或天数",
          "items":{"type":"object","additionalProperties":false,"required":["key","count"],
            "properties":{"key":{"type":["string","integer","boolean","null"]},"count":{"type":"integer","minimum":1,"maximum":32}}}}
      }}
  }
}`)
}

// Preflight before decoding into structs or maps. encoding/json otherwise
// silently merges duplicate keys, accepts case aliases and treats null as
// absent for non-pointer fields. Row keys are data and case-sensitive.
func decode(raw json.RawMessage, limit int, dst any) error {
	if len(raw) > limit {
		return fmt.Errorf("超过 %d 字节上限", limit)
	}
	if !utf8.Valid(raw) || !json.Valid(raw) {
		return errors.New("需要合法的 UTF-8 JSON")
	}
	scan := json.NewDecoder(bytes.NewReader(raw))
	scan.UseNumber()
	budget := 100_000
	if err := checkValue(scan, 0, limit == maxDefinition, "", &budget); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return errors.New("含未声明的字段或字段类型不符")
	}
	return nil
}

func checkValue(d *json.Decoder, depth int, declaration bool, field string, budget *int) error {
	*budget--
	if depth > 8 || *budget < 0 {
		return errors.New("JSON 层级或值的总数超限")
	}
	tok, err := d.Token()
	if err != nil {
		return errors.New("JSON 格式错误")
	}
	switch tok {
	case json.Delim('{'):
		keys := make(map[string]bool)
		for d.More() {
			name, err := d.Token()
			k, ok := name.(string)
			if err != nil || !ok || keys[k] || len(keys) >= 64 || len(k) > 256 {
				return errors.New("对象字段重复、过多或字段名过长")
			}
			if declaration && strings.IndexFunc(k, func(r rune) bool { return r != '_' && (r < 'a' || r > 'z') }) >= 0 {
				return errors.New("声明字段必须使用小写英文字母与下划线")
			}
			keys[k] = true
			if err := checkValue(d, depth+1, declaration && k != "rows", k, budget); err != nil {
				return err
			}
		}
	case json.Delim('['):
		for i := 0; d.More(); i++ {
			if i >= maxRows {
				return fmt.Errorf("单个数组最多 %d 项", maxRows)
			}
			if err := checkValue(d, depth+1, declaration, field, budget); err != nil {
				return err
			}
		}
	default:
		if n, ok := tok.(json.Number); ok {
			if _, err := n.Float64(); err != nil || len(n) > 64 {
				return errors.New("数值超过支持的范围")
			}
		}
		if declaration && ((tok == nil && field != "key") || (field == "dedupe_by" && tok == "")) {
			return errors.New("可选字段不适用时请省略，不要填空值")
		}
		return nil
	}
	_, err = d.Token()
	return err
}
