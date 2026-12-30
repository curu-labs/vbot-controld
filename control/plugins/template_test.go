package plugins

import (
	"strings"
	"testing"
)

func TestRenderTemplate(t *testing.T) {
	vars := mapVars{"repo": "team/svc", "limit": 30.0, "name": "alice", "flag": true}
	cases := []struct {
		tpl  string
		want string
	}{
		{"{repo}/pulls", "team/svc/pulls"},
		{"limit={limit}", "limit=30"},
		{"user={name}!", "user=alice!"},
		{"flag={flag}", "flag=true"},
		{"{{missing|fallback}}", "fallback"},
		{"{{name|x}}", "alice"},
		{"{missing|dflt}", "dflt"}, // single-brace form also honours |default
		{"{limit|30}", "30"},       // present variable ignores the default
		{"no vars", "no vars"},
		{"${secret:forge.token}", "${secret:forge.token}"}, // passed through untouched
	}
	for _, tc := range cases {
		got, err := renderTemplate(tc.tpl, vars)
		if err != nil {
			t.Fatalf("renderTemplate(%q) failed: %v", tc.tpl, err)
		}
		if got != tc.want {
			t.Fatalf("renderTemplate(%q) = %q, want %q", tc.tpl, got, tc.want)
		}
	}
}

func TestRenderTemplate_Errors(t *testing.T) {
	vars := mapVars{"a": "x", "n": nil}
	cases := []struct {
		tpl  string
		want string
	}{
		{"{missing}", "unknown or null template variable"},
		{"{n}", "unknown or null template variable"},
		{"{a", "unterminated {"},
		{"{{a", "unterminated {{"},
		{"${secret:nodot}", "must be <alias>.<field>"},
		{"${secret:.f}", "empty alias"},
		{"${secret:a.f", "unterminated secret ref"},
	}
	for _, tc := range cases {
		_, err := renderTemplate(tc.tpl, vars)
		if err == nil {
			t.Fatalf("expected error for %q", tc.tpl)
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("renderTemplate(%q) error = %q, want substring %q", tc.tpl, err.Error(), tc.want)
		}
	}
}

func TestRenderValue_Recursive(t *testing.T) {
	vars := mapVars{"repo": "team/svc", "line": 42.0}
	in := map[string]any{
		"path":   "{repo}/main.go",
		"nested": map[string]any{"n": "{line}"},
		"list":   []any{"{repo}", 1.0},
		"num":    7.0,
	}
	got, err := renderValue(in, vars)
	if err != nil {
		t.Fatal(err)
	}
	m := got.(map[string]any)
	if m["path"] != "team/svc/main.go" || m["nested"].(map[string]any)["n"] != "42" || m["list"].([]any)[0] != "team/svc" || m["num"] != 7.0 {
		t.Fatalf("recursive render wrong: %#v", m)
	}
}

func TestRenderPath_EscapesSegments(t *testing.T) {
	vars := mapVars{"repo": "team/svc?x=1", "n": 2.0}
	got, err := renderPath("/repos/{repo}/pulls/{n}", vars)
	if err != nil {
		t.Fatal(err)
	}
	// PathEscape leaves "=" unescaped: it is a legal pchar and only meaningful
	// in the query component, so a path segment containing it stays unambiguous.
	want := "/repos/team%2Fsvc%3Fx=1/pulls/2"
	if got != want {
		t.Fatalf("renderPath = %q, want %q", got, want)
	}
	if _, err := renderPath("/repos/{missing}", vars); err == nil {
		t.Fatal("expected error for unknown path var")
	}
}

func TestRenderQuery_SortedAndEncoded(t *testing.T) {
	vars := mapVars{"q": "a b", "state": "open"}
	got, err := renderQuery(map[string]string{"state": "{state}", "q": "{q}"}, vars)
	if err != nil {
		t.Fatal(err)
	}
	if got != "q=a+b&state=open" {
		t.Fatalf("renderQuery = %q", got)
	}
	empty, err := renderQuery(nil, vars)
	if err != nil || empty != "" {
		t.Fatalf("nil query should be empty, got %q err=%v", empty, err)
	}
}

func TestStringify(t *testing.T) {
	cases := []struct {
		in   any
		want string
	}{
		{float64(30), "30"},
		{float64(2.5), "2.5"},
		{true, "true"},
		{false, "false"},
		{nil, ""},
		{"s", "s"},
	}
	for _, tc := range cases {
		if got := stringify(tc.in); got != tc.want {
			t.Fatalf("stringify(%v) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
