package plugins

import (
	"reflect"
	"strings"
	"testing"
)

func TestJSONPathGet(t *testing.T) {
	doc := map[string]any{
		"number": 42.0,
		"user":   map[string]any{"login": "alice", "id": 7.0},
		"items": []any{
			map[string]any{"title": "first"},
			map[string]any{"title": "second"},
		},
		"empty": nil,
	}
	cases := []struct {
		path string
		want any
	}{
		{"$", doc},
		{"$.number", 42.0},
		{"$.user.login", "alice"},
		{"$.items[1].title", "second"},
		{"$.items[*]", []any{map[string]any{"title": "first"}, map[string]any{"title": "second"}}},
		{"$['user']['id']", 7.0},
		{"$.missing", nil},
		{"$.items[9]", nil},
		{"$.empty", nil},
	}
	for _, tc := range cases {
		got, err := jsonPathGet(doc, tc.path)
		if err != nil {
			t.Fatalf("jsonPathGet(%q) failed: %v", tc.path, err)
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Fatalf("jsonPathGet(%q) = %#v, want %#v", tc.path, got, tc.want)
		}
	}
}

func TestJSONPathGet_WildcardOnNonArray(t *testing.T) {
	doc := map[string]any{"user": map[string]any{"login": "alice"}}
	got, err := jsonPathGet(doc, "$.user[*]")
	if err != nil {
		t.Fatalf("wildcard over object should not error, got %v", err)
	}
	if arr, ok := got.([]any); !ok || len(arr) != 0 {
		t.Fatalf("expected empty list, got %#v", got)
	}
}

func TestJSONPathGet_Errors(t *testing.T) {
	doc := map[string]any{"user": map[string]any{"login": "alice"}, "n": 1.0}
	cases := []struct {
		path string
		want string
	}{
		{"", "empty JSONPath"},
		{"user.login", "must start with $"},
		{"$.", "trailing dot"},
		{"$..a", "empty key"},
		{"$.user[", "missing ]"},
		{"$.user[x]", "bad index"},
		{"$.n.login", "expected object"},
		{"$.user[0]", "expected array"},
		{"$user", `unexpected character "u"`},
	}
	for _, tc := range cases {
		_, err := jsonPathGet(doc, tc.path)
		if err == nil {
			t.Fatalf("expected error for %q", tc.path)
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("jsonPathGet(%q) error = %q, want substring %q", tc.path, err.Error(), tc.want)
		}
	}
}

func TestJSONPathGetAll(t *testing.T) {
	doc := map[string]any{"items": []any{1.0, 2.0}}
	got, err := jsonPathGetAll(doc, "$.items[*]")
	if err != nil || len(got) != 2 {
		t.Fatalf("jsonPathGetAll failed: %v %#v", err, got)
	}
	// A non-list path is wrapped into a single-element list.
	got, err = jsonPathGetAll(doc, "$.items[0]")
	if err != nil || len(got) != 1 || got[0] != 1.0 {
		t.Fatalf("scalar wrap failed: %v %#v", err, got)
	}
}
