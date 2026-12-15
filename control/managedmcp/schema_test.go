package managedmcp

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestBuildSchemaReflectsOfferedSources(t *testing.T) {
	for _, http := range []bool{false, true} {
		for _, remote := range []bool{false, true} {
			var spec struct {
				Properties map[string]json.RawMessage `json:"properties"`
				Required   []string                   `json:"required"`
				Additional *bool                      `json:"additionalProperties"`
			}
			if err := json.Unmarshal(BuildSchema(http, remote), &spec); err != nil {
				t.Fatal(err)
			}
			if spec.Additional == nil || *spec.Additional || len(spec.Required) != 6 ||
				(spec.Properties["http"] != nil) != http || (spec.Properties["remote"] != nil) != remote {
				t.Fatalf("incorrect build contract for http=%v remote=%v", http, remote)
			}
			for _, name := range spec.Required {
				if spec.Properties[name] == nil {
					t.Errorf("missing required property %s", name)
				}
			}
		}
	}
}

func TestSchemaBoundaries(t *testing.T) {
	boundary := &Schema{Type: "object", Properties: map[string]*Schema{}}
	for i := 0; i < 32; i++ {
		boundary.Properties[fmt.Sprintf("field_%02d", i)] = &Schema{Type: "integer"}
	}
	if err := boundary.check(1); err != nil {
		t.Fatal(err)
	}
	boundary.Properties["one_too_many"] = &Schema{Type: "string"}
	deep := &Schema{Type: "string"}
	for i := 0; i < 5; i++ {
		deep = &Schema{Type: "array", Items: deep}
	}
	if err := deep.check(1); err != nil {
		t.Fatal(err)
	}
	for _, s := range []*Schema{
		nil, {}, boundary, {Type: "array", Items: deep}, {Type: "array"}, {Type: "unknown"},
		{Type: "object", Additional: true}, {Type: "object", Properties: map[string]*Schema{"a": nil}},
		{Type: "object", Properties: map[string]*Schema{"a b": {Type: "number"}}},
		{Type: "object", Properties: map[string]*Schema{"x": {Type: "integer"}}, Required: []string{"other"}},
		{Type: "object", Properties: map[string]*Schema{"x": {Type: "integer"}, "y": {Type: "integer"}}, Required: []string{"x", "x"}},
		{Type: "string", Properties: map[string]*Schema{}}, {Type: "string", Description: strings.Repeat("x", 513)},
		{Type: "number", Items: &Schema{Type: "integer"}},
	} {
		if err := s.check(1); err == nil {
			t.Errorf("accepted invalid schema %+v", s)
		}
	}
}

func TestClosedNestedOutput(t *testing.T) {
	var shape Schema
	raw := `{"type":"array","items":{"type":"object","properties":{
		"id":{"type":"integer"},"cost":{"type":"number"},"optional":{"type":"null"},"ok":{"type":"boolean"},"title":{"type":"string"}
	},"required":["id","title"]}}`
	if err := json.Unmarshal([]byte(raw), &shape); err != nil {
		t.Fatal(err)
	}
	if err := shape.check(1); err != nil {
		t.Fatal(err)
	}
	published, err := json.Marshal(shape)
	if err != nil || !strings.Contains(string(published), `"additionalProperties":false`) {
		t.Fatalf("published=%s err=%v", published, err)
	}
	for _, value := range []string{`[]`, `[{"id":9007199254740993,"cost":1.5,"optional":null,"ok":false,"title":"x"}]`} {
		if _, err := shape.read(json.RawMessage(value), "output"); err != nil {
			t.Fatal(err)
		}
	}
	for _, bad := range []string{
		`{}`, `[null]`, `[{}]`, `[{"id":"9","title":"a"}]`, `[{"id":9.5,"title":"a"}]`,
		`[{"id":1,"title":"a","extra":"undeclared"}]`, `[{"id":1,"title":"a","title":"b"}]`,
		`[{"id":1,"title":true}]`, `[{"id":1,"title":"a","optional":1}]`, `[{"id":1,"title":"a","cost":1e999}]`,
	} {
		if _, err := shape.read(json.RawMessage(bad), "output"); err == nil {
			t.Errorf("accepted invalid nested output %s", bad)
		}
	}
}

func TestExplicitNullExpectedIsDifferentFromMissing(t *testing.T) {
	def := `{
		"name":"empty_result","description":"为空时返回空值","source":"func run(input, data any) any { return nil }",
		"input_schema":{"type":"object","properties":{"field":{"type":"integer"}}},"output_schema":{"type":"null"},
		"tests":[{"input":{},"expected":null},{"input":{"field":0},"expected":null}]
	}`
	checkRoundTrip(t, parsed(t, def))
	if _, err := Parse(json.RawMessage(strings.Replace(def, `,"expected":null`, "", 1))); err == nil {
		t.Fatal("missing expected could become a successful null test after serialization")
	}
}
