package component

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

const byTeam = `{"name":"by_team","description":"按团队统计","group_by":"team","sample":{"rows":[{"team":"A"}],"expected":[{"key":"A","count":1}]}}`

const backlog = `{
 "name":"open_by_topic","description":"按主题统计未关闭的问题",
 "filters":[
  {"field":"pull_request","op":"missing"},
  {"field":"state","op":"eq","value":"open"},
  {"field":"created_at","op":"date_gte","value":"2026-06-01"},
  {"field":"created_at","op":"date_lt","value":"2026-12-01"}
 ],
 "dedupe_by":"id","group_by":"topic","project":["id","url"],
 "age_days":{"field":"created_at","as_of":"2026-12-01"},
 "sample":{
  "rows":[{"id":99,"state":"open","topic":"A","created_at":"2026-11-29","url":"/99"}],
  "expected":[{"key":"A","count":1}]
 }
}`

func compile(t *testing.T, def string) *Program {
	t.Helper()
	p, err := Compile(json.RawMessage(def))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func check(t *testing.T, p *Program, input, want string) {
	t.Helper()
	out, err := p.Run(json.RawMessage(input))
	if err != nil {
		t.Fatal(err)
	}
	var a, b any
	if json.Unmarshal(out, &a) != nil || json.Unmarshal([]byte(want), &b) != nil || !reflect.DeepEqual(a, b) {
		t.Fatalf("got %s, want %s", out, want)
	}
}

// §9.5: the caller supplies both authorized page snapshots. No fetching is
// possible here, so input_count describes only the supplied rows.
func TestBacklogFromTwoPages(t *testing.T) {
	p := compile(t, backlog)
	if p.Name() != "open_by_topic" || p.Description() != "按主题统计未关闭的问题" {
		t.Fatal("wrong tool metadata")
	}
	first := `
  {"id":1,"state":"open","topic":"登录","created_at":"2026-06-01T08:00:00+08:00","url":"/1","other":"private"},
  {"id":2,"state":"open","topic":"登录","created_at":"2026-11-30T00:00:00.001Z","url":"/2"},
  {"id":3,"state":"closed","topic":"支付","created_at":"2026-11-01","url":"/3"},
  {"id":4,"state":"open","topic":"支付","created_at":"2026-11-02","url":"/4","pull_request":{"url":"/pr/4"}}`
	second := `
  {"id":2,"state":"open","topic":"登录","created_at":"2026-11-30T00:00:00.001Z","url":"/duplicate"},
  {"id":5,"state":"open","topic":"支付","created_at":"2026-11-20","url":"/5","pull_request":null},
  {"id":6,"state":"open","topic":"支付","created_at":"2026-05-31T23:59:59Z","url":"/6"}`
	login := `{"key":"登录","count":2,"min_days":0,"max_days":183,"avg_days":91.5,
  "examples":[{"id":1,"url":"/1"},{"id":2,"url":"/2"}]}`
	pay := `{"key":"支付","count":1,"min_days":11,"max_days":11,"avg_days":11,
  "examples":[{"id":5,"url":"/5"}]}`
	check(t, p, "["+first+","+second+"]", `{"input_count":7,"count":3,"groups":[`+login+","+pay+"]}")
	check(t, p, "["+first+"]", `{"input_count":4,"count":2,"groups":[`+login+"]}")
	check(t, p, `[{"state":"open","created_at":"2026-12-01T00:00:00Z"}]`, `{"input_count":1,"count":0,"groups":[]}`)
	check(t, p, `[]`, `{"input_count":0,"count":0,"groups":[]}`)
}

// E3: the same operators apply to an unrelated export, including opaque
// identifiers, absent categories, scalar values and non-English field names.
func TestOfflineExport(t *testing.T) {
	p := compile(t, `{
  "name":"inventory_v2","description":"库存差异",
  "filters":[{"field":"可售","op":"exists"},{"field":"可售","op":"ne","value":false}],
  "group_by":"类别","dedupe_by":"货号","examples":1,"project":["金额","单号"],
  "sample":{"rows":[{"可售":true,"货号":1},{"可售":true,"货号":2,"类别":"X"}],
   "expected":[{"key":"X","count":1},{"key":null,"count":1}]}
 }`)
	check(t, p, `[
  {"可售":true,"货号":42,"类别":"床品","金额":2.5},
  {"可售":true,"货号":9007199254740992,"类别":"办公","单号":"W-1"},
  {"可售":true,"货号":9007199254740993,"类别":"办公","单号":"W-2"},
  {"可售":false,"货号":1,"类别":"不计"},
  {"可售":null},{"其他":true},
  {"可售":true,"货号":"42","金额":1}
 ]`, `{"input_count":7,"count":4,"groups":[
  {"key":"办公","count":2,"examples":[{"单号":"W-1","金额":null}]},
  {"key":"床品","count":1,"examples":[{"单号":null,"金额":2.5}]},
  {"key":null,"count":1,"examples":[{"单号":null,"金额":1}]}
 ]}`)
}

func TestRejectInvalidDefinitions(t *testing.T) {
	if _, err := new(Program).Run(json.RawMessage("[]")); err == nil {
		t.Error("unverified definition ran")
	}
	bad := []string{
		"", "null", byTeam + "{}", strings.Repeat(" ", maxDefinition) + byTeam,
		`{"name":"test","description":"test","group_by":"x"}`,
	}
	for _, pair := range [][2]string{
		{"by_team", "Bad_Name"}, {"by_team", strings.Repeat("a", 33)}, {"by_team", "a__b"},
		{"按团队统计", "  "}, {`"name"`, `"Name"`}, {`"name"`, `"name":"x","name"`},
		{`"sample"`, `"ſample"`},
		{`{"team":"A"}`, `null`},
		{`{"team":"A"}`, `{"team":"B"}`},
		{`{"team":"A"}`, `{"team":"A"},{"team":"B"}`},
		{`{"team":"A"}`, strings.Repeat(`{"team":"A"},`, 32) + `{"team":"A"}`},
		{`"count":1`, `"count":2`},
		{`"key":"A",`, ``},
		{`"key":"A"`, `"key":[]`},
		{`{"key":"A","count":1}`, `{"key":"A","count":1},{"key":"A","count":1}`},
	} {
		bad = append(bad, strings.Replace(byTeam, pair[0], pair[1], 1))
	}
	for _, field := range []string{
		`"code":"run"`, `"examples":0`, `"examples":6`, `"examples":null`,
		`"project":["x","x"]`, `"dedupe_by":""`, `"dedupe_by":"id"`,
		`"age_days":{"field":"x","as_of":"now"}`,
		`"age_days":{"field":"team","as_of":"2026-11-30"}`,
		`"project":["x"],"examples":1,"description":"x"`,
		`"filters":[{"field":"","op":"missing"}]`,
		`"filters":[` + strings.Repeat(`{"field":"team","op":"exists"},`, 12) + `{"field":"team","op":"exists"}]`,
		`"filters":[{"field":"team","op":"eval"}]`,
		`"filters":[{"field":"team","op":"exists","value":true}]`,
		`"filters":[{"field":"team","op":"eq"}]`,
		`"filters":[{"field":"team","op":"eq","value":{}}]`,
		`"filters":[{"field":"team","op":"date_lt","value":"yesterday"}]`,
	} {
		bad = append(bad, "{"+field+","+byTeam[1:])
	}
	for i, raw := range bad {
		if p, err := Compile(json.RawMessage(raw)); p != nil || err == nil {
			t.Errorf("accepted invalid definition %d", i)
		}
	}
}

func TestSnapshotGuardrails(t *testing.T) {
	p := compile(t, backlog)
	for _, input := range []string{
		"null", "{}", "[null]", "[1]", "[] []", "[{}]", `[{"state":"open","created_at":"2026-11-01"}]`,
		`[{"state":"open","state":"closed"}]`,
		`[{"state":"open","created_at":"2026-11-31","id":1}]`,
		`[{"state":"open","created_at":"2026-11-30T00:00:00+24:00","id":1}]`,
		`[{"state":"open","created_at":"2026-11-30T00:00:00.1234567899Z","id":1}]`,
		`[{"state":"open","created_at":"2026-11-30","id":1,"url":1e1000}]`,
		`[{"state":"open","created_at":"2026-11-01","id":1,"topic":[]}]`,
		`[{"state":"open","created_at":"2026-11-01","id":1,"url":{"secret":"hidden"}}]`,
		strings.Repeat("[", 100) + strings.Repeat("]", 100),
		strings.Repeat(" ", maxInput) + "[]", "[" + strings.Repeat("{},", maxRows) + "{}]",
	} {
		if out, err := p.Run(json.RawMessage(input)); out != nil || err == nil || strings.Contains(err.Error(), "hidden") {
			t.Errorf("expected sanitized rejection for input of size %d", len(input))
		}
	}
	p = compile(t, byTeam)
	groups := make([]string, maxGroups+1)
	for i := range groups {
		groups[i] = fmt.Sprintf(`{"team":%d}`, i)
	}
	if _, err := p.Run(json.RawMessage("[" + strings.Join(groups, ",") + "]")); err == nil {
		t.Error("too many groups")
	}
	if _, err := p.Run(json.RawMessage(`[{"team":"` + strings.Repeat("x", maxOutput) + `"}]`)); err == nil {
		t.Error("oversize result")
	}
}

func TestSchema(t *testing.T) {
	a := Schema()
	var s struct {
		Properties map[string]any `json:"properties"`
	}
	if err := json.Unmarshal(a, &s); err != nil || len(s.Properties) != 9 {
		t.Fatalf("bad declaration schema %v", err)
	}
	a[0] = '!'
	if !json.Valid(Schema()) {
		t.Fatal("caller mutated a shared schema")
	}
}

func TestProgramConcurrentReuse(t *testing.T) {
	p := compile(t, byTeam)
	for i := range 8 {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			t.Parallel()
			check(t, p, fmt.Sprintf(`[{"team":%d}]`, i),
				fmt.Sprintf(`{"input_count":1,"count":1,"groups":[{"key":%d,"count":1}]}`, i))
		})
	}
}
