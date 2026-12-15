// Package component evaluates bounded, declarative aggregations on a supplied
// JSON snapshot. A program has no access to the clock, files, network or tools.
package component

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	maxDefinition = 32 << 10
	maxInput      = 1 << 20
	maxOutput     = 64 << 10
	maxRows       = 5000
	maxGroups     = 128
)

type row map[string]any

type filter struct {
	Field string `json:"field"`
	Op    string `json:"op"`
	Value any    `json:"value"`
	date  time.Time
}

type ageDays struct {
	Field string `json:"field"`
	AsOf  string `json:"as_of"`
	end   time.Time
}

type definition struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Filters     []filter `json:"filters"`
	DedupeBy    string   `json:"dedupe_by"`
	GroupBy     string   `json:"group_by"`
	Project     []string `json:"project"`
	Examples    int      `json:"examples"`
	AgeDays     *ageDays `json:"age_days"`
}

// Program is immutable and safe to share. Neither sample rows nor input
// snapshots are retained.
type Program struct{ spec definition }

func (p *Program) Name() string        { return p.spec.Name }
func (p *Program) Description() string { return p.spec.Description }

// CheckInput checks a known source's projection and sampling requirements
// before the user is asked to approve a read. A local snapshot has no such
// contract and can use any valid set of column names.
func (p *Program) CheckInput(columns []string, uniqueKey, excludeMarker string) error {
	valid := make(map[string]bool, len(columns))
	for _, name := range columns {
		valid[name] = true
	}
	s := p.spec
	fields := append([]string{s.GroupBy}, s.Project...)
	if s.AgeDays != nil {
		fields = append(fields, s.AgeDays.Field)
	}
	if uniqueKey != "" && s.DedupeBy != uniqueKey {
		return fmt.Errorf("此数据源需要按 %s 去重，请设置 dedupe_by", uniqueKey)
	}
	if s.DedupeBy != "" {
		fields = append(fields, s.DedupeBy)
	}
	excluded := excludeMarker == ""
	for _, f := range s.Filters {
		fields = append(fields, f.Field)
		if f.Op == "missing" && f.Field == excludeMarker {
			excluded = true
		}
	}
	if !excluded {
		return fmt.Errorf("请添加 %s 的 missing 筛选条件，排除混入的其他记录", excludeMarker)
	}
	for _, field := range fields {
		if !valid[field] {
			return fmt.Errorf("数据源没有字段 %q，请对照 source 的字段说明", field)
		}
	}
	return nil
}

var namePattern = regexp.MustCompile(`^[a-z][a-z0-9]*(_[a-z0-9]+)*$`)

func validText(s string, size int) bool {
	return s != "" && strings.TrimSpace(s) == s && utf8.RuneCountInString(s) <= size && strings.IndexFunc(s, unicode.IsControl) < 0
}

// Compile requires a positive synthetic example. Check the complete set of
// keys and counts, independent of the order used to write the expectations.
func Compile(raw json.RawMessage) (*Program, error) {
	var d struct {
		definition
		Sample struct {
			Rows     []row `json:"rows"`
			Expected []struct {
				Key   json.RawMessage `json:"key"`
				Count int             `json:"count"`
			} `json:"expected"`
		} `json:"sample"`
	}
	d.Examples = 2
	if err := decode(raw, maxDefinition, &d); err != nil {
		return nil, fmt.Errorf("组件声明无效：%w", err)
	}
	if len(d.Name) > 32 || !namePattern.MatchString(d.Name) || !validText(d.Description, 240) {
		return nil, errors.New("组件名须为 1–32 位小写蛇形标识，说明须为 1–240 个字符的单行文字")
	}
	if !validText(d.GroupBy, 64) || (d.DedupeBy != "" && !validText(d.DedupeBy, 64)) {
		return nil, errors.New("group_by 必填，字段名限 1–64 个字符")
	}
	if len(d.Project) > 8 || d.Examples < 1 || d.Examples > 5 {
		return nil, errors.New("project 最多 8 个字段，examples 必须在 1–5 之间")
	}
	fields := map[string]bool{}
	for _, field := range d.Project {
		if !validText(field, 64) || fields[field] {
			return nil, errors.New("project 字段名无效或重复")
		}
		fields[field] = true
	}
	if len(d.Filters) > 12 {
		return nil, errors.New("最多允许 12 个筛选条件")
	}
	for i := range d.Filters {
		f := &d.Filters[i]
		if !validText(f.Field, 64) {
			return nil, fmt.Errorf("filters 第 %d 项字段名无效", i+1)
		}
		switch f.Op {
		case "missing", "exists":
			if f.Value != nil {
				return nil, errors.New("missing、exists 不接受 value")
			}
		case "eq", "ne":
			if !isKey(f.Value) {
				return nil, errors.New("eq、ne 的 value 须为字符串、整数或布尔值")
			}
		case "date_gte", "date_lt":
			t, err := parseDate(f.Value)
			if err != nil {
				return nil, fmt.Errorf("filters 第 %d 项：%w", i+1, err)
			}
			f.date = t
		default:
			return nil, fmt.Errorf("filters 第 %d 项操作不支持", i+1)
		}
	}
	if a := d.AgeDays; a != nil {
		end, err := parseDate(a.AsOf)
		if err != nil || !validText(a.Field, 64) {
			return nil, errors.New("age_days 须提供有效的 field 和 as_of 日期")
		}
		a.end = end
	}
	test := d.Sample
	if len(test.Rows) < 1 || len(test.Rows) > 32 || len(test.Expected) < 1 || len(test.Expected) > 32 {
		return nil, errors.New("请提供 1–32 条合成样本和至少一组非空预期结果")
	}
	p := &Program{spec: d.definition}
	got, err := p.aggregate(test.Rows)
	if err != nil {
		return nil, fmt.Errorf("合成样本执行失败：%w", err)
	}
	if _, err := got.encode(); err != nil {
		return nil, fmt.Errorf("合成样本执行失败：%w", err)
	}
	counts := make(map[any]int, len(got.Groups))
	for _, g := range got.Groups {
		counts[g.Key] = g.Count
	}
	for _, want := range test.Expected {
		var key any
		dec := json.NewDecoder(bytes.NewReader(want.Key))
		dec.UseNumber()
		if dec.Decode(&key) != nil || (key != nil && !isKey(key)) || want.Count <= 0 || counts[key] != want.Count {
			return nil, errors.New("合成样本未通过，请核对筛选、去重、分组与 expected 中的 key 和 count")
		}
		delete(counts, key)
	}
	if len(counts) != 0 {
		return nil, errors.New("合成样本未通过，expected 遗漏了分组")
	}
	return p, nil
}

// Run applies filters in order, keeps the first matching row for each dedupe
// key, then counts groups. Output is all-or-error: no silent truncation.
func (p *Program) Run(rows json.RawMessage) (json.RawMessage, error) {
	if p == nil || p.spec.Name == "" {
		return nil, errors.New("组件尚未验证")
	}
	var data []row
	if err := decode(rows, maxInput, &data); err != nil {
		return nil, fmt.Errorf("rows 必须为 JSON 对象数组：%w", err)
	}
	if data == nil || len(data) > maxRows {
		return nil, fmt.Errorf("请提供最多 %d 条记录的数组", maxRows)
	}
	res, err := p.aggregate(data)
	if err != nil {
		return nil, err
	}
	return res.encode()
}

type result struct {
	InputCount int      `json:"input_count"`
	Count      int      `json:"count"`
	Groups     []*group `json:"groups"`
}

func (r result) encode() (json.RawMessage, error) {
	out, err := json.Marshal(r)
	if err != nil || len(out) > maxOutput {
		return nil, errors.New("结果超过 64 KiB，请减少投影字段或示例数量")
	}
	return out, nil
}

type group struct {
	Key      any   `json:"key"`
	Count    int   `json:"count"`
	Examples []row `json:"examples,omitempty"`
	*ages
}

type ages struct {
	Min int     `json:"min_days"`
	Max int     `json:"max_days"`
	Avg float64 `json:"avg_days"`
	sum int64
}

func (p *Program) aggregate(rows []row) (result, error) {
	s := p.spec
	seen := make(map[any]bool)
	groups := make(map[any]*group)
	out := result{InputCount: len(rows), Groups: []*group{}}
	for i, r := range rows {
		if r == nil {
			return result{}, fmt.Errorf("第 %d 行须为对象", i+1)
		}
		match, err := matches(r, s.Filters)
		if err != nil {
			return result{}, fmt.Errorf("第 %d 行：%w", i+1, err)
		}
		if !match {
			continue
		}
		if s.DedupeBy != "" {
			id := r[s.DedupeBy]
			if !isKey(id) || id == "" {
				return result{}, fmt.Errorf("第 %d 行缺少有效的去重键", i+1)
			}
			if seen[id] {
				continue
			}
			seen[id] = true
		}
		key := r[s.GroupBy]
		if key != nil && !isKey(key) {
			return result{}, fmt.Errorf("第 %d 行分组值须为字符串、整数、布尔值或 null", i+1)
		}
		g := groups[key]
		if g == nil {
			if len(out.Groups) >= maxGroups {
				return result{}, fmt.Errorf("超过 %d 组，请选用更粗的分组字段", maxGroups)
			}
			g = &group{Key: key}
			groups[key] = g
			out.Groups = append(out.Groups, g)
		}
		out.Count++
		g.Count++
		if a := s.AgeDays; a != nil {
			start, err := parseDate(r[a.Field])
			if err != nil || start.After(a.end) {
				return result{}, fmt.Errorf("第 %d 行等待起点缺失、格式错误或晚于截止日期", i+1)
			}
			// A duration over 292 years overflows time.Duration.
			seconds := a.end.Unix() - start.Unix()
			if a.end.Nanosecond() < start.Nanosecond() {
				seconds--
			}
			days := int(seconds / 86400)
			if g.ages == nil {
				g.ages = &ages{Min: days}
			}
			g.Min, g.Max = min(g.Min, days), max(g.Max, days)
			g.sum += int64(days)
			g.Avg = float64(g.sum) / float64(g.Count)
		}
		if len(s.Project) != 0 && len(g.Examples) < s.Examples {
			example := make(row, len(s.Project))
			for _, field := range s.Project {
				switch r[field].(type) {
				case nil, string, bool, json.Number:
					example[field] = r[field]
				default:
					return result{}, fmt.Errorf("第 %d 行示例字段须为标量", i+1)
				}
			}
			g.Examples = append(g.Examples, example)
		}
	}
	// Ties retain first occurrence, as do the representative examples.
	sort.SliceStable(out.Groups, func(i, j int) bool { return out.Groups[i].Count > out.Groups[j].Count })
	return out, nil
}

// Keep integer tokens exact, including identifiers beyond IEEE-754 precision.
func isKey(v any) bool {
	switch x := v.(type) {
	case bool, string:
		return true
	case json.Number:
		return x != "-0" && !strings.ContainsAny(string(x), ".eE")
	}
	return false
}

func matches(r row, filters []filter) (bool, error) {
	for i, f := range filters {
		v := r[f.Field]
		var ok bool
		switch f.Op {
		case "exists":
			ok = v != nil
		case "missing":
			ok = v == nil
		case "eq", "ne":
			if !isKey(v) {
				return false, fmt.Errorf("筛选条件 %d 的字段缺失或类型错误，可先用 exists 过滤空值", i+1)
			}
			ok = v == f.Value
			if f.Op == "ne" {
				ok = !ok
			}
		case "date_gte", "date_lt":
			t, err := parseDate(v)
			if err != nil {
				return false, fmt.Errorf("筛选条件 %d：%w", i+1, err)
			}
			ok = t.Before(f.date)
			if f.Op == "date_gte" {
				ok = !ok
			}
		}
		if !ok {
			return false, nil
		}
	}
	return true, nil
}

// The standard parser also accepts out-of-range zone offsets and silently
// truncates extra fractional digits. Both can change half-open boundaries.
var timestamp = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?(Z|[+-]([01][0-9]|2[0-3]):[0-5][0-9])$`)

func parseDate(v any) (time.Time, error) {
	s, _ := v.(string)
	if len(s) == len(time.DateOnly) || timestamp.MatchString(s) {
		layout := time.RFC3339Nano
		if len(s) == len(time.DateOnly) {
			layout = time.DateOnly
		}
		if t, err := time.ParseInLocation(layout, s, time.UTC); err == nil {
			return t, nil
		}
	}
	return time.Time{}, errors.New("日期须为 YYYY-MM-DD（UTC）或带时区的 RFC3339 时间")
}
