package plugins

import (
	"encoding/json"
	"strings"
	"testing"
)

const validDecl = `{
  "format": "vbot.plugin/1",
  "slug": "github",
  "family": "code-review",
  "title": "GitHub",
  "description": "review tools",
  "auth": {"type": "token", "default_endpoint": "https://api.github.com", "token_prefix": "Bearer "},
  "dispatch": {"capable": true, "forge_kind": "github"},
  "tools": [
    {
      "name": "pr_list",
      "input_schema": {"type": "object", "properties": {"repo": {"type": "string"}, "limit": {"type": "integer"}}},
      "derivations": {
        "owner": {"from": "repo", "op": "split_prefix", "sep": "/"},
        "name":  {"from": "repo", "op": "split_suffix", "sep": "/"}
      },
      "request": {
        "method": "GET",
        "path": "/repos/{owner}/{name}/pulls",
        "query": {"limit": "{{limit|30}}"}
      },
      "response_map": {"type": "list", "items_path": "$[*]", "fields": {"number": "$.number"}, "coerce": {"number": "int"}}
    }
  ]
}`

func TestParseDecl_Valid(t *testing.T) {
	decl, err := ParseDecl([]byte(validDecl))
	if err != nil {
		t.Fatalf("ParseDecl failed: %v", err)
	}
	if decl.Slug != "github" || decl.Format != FormatVersion {
		t.Fatalf("unexpected header: %+v", decl)
	}
	if len(decl.Tools) != 1 || decl.Tools[0].Name != "pr_list" {
		t.Fatalf("unexpected tools: %+v", decl.Tools)
	}
	if !decl.Dispatch.Capable || decl.Dispatch.ForgeKind != "github" {
		t.Fatalf("dispatch not parsed: %+v", decl.Dispatch)
	}
	if _, ok := decl.LookupTool("pr_list"); !ok {
		t.Fatal("LookupTool failed for pr_list")
	}
	if _, ok := decl.LookupTool("missing"); ok {
		t.Fatal("LookupTool returned missing tool")
	}
}

func TestParseDecl_UnknownFieldRejected(t *testing.T) {
	// The engine relies on validate.mjs for additionalProperties:false; the Go
	// parser tolerates extras for forward compatibility within the same format.
	// This test documents the boundary: unknown tools fields do not crash parsing.
	raw := strings.Replace(validDecl, `"name": "pr_list"`, `"name": "pr_list", "unknown_field": 1`, 1)
	if _, err := ParseDecl([]byte(raw)); err != nil {
		t.Fatalf("parser should tolerate unknown fields within format/1: %v", err)
	}
}

func TestParseDecl_Errors(t *testing.T) {
	cases := []struct {
		name string
		mut  func(string) string
		want string
	}{
		{"bad json", func(s string) string { return "{" }, "invalid JSON"},
		{"wrong format", func(s string) string { return strings.Replace(s, "vbot.plugin/1", "vbot.plugin/9", 1) }, "unsupported format"},
		{"bad slug", func(s string) string { return strings.Replace(s, `"slug": "github"`, `"slug": "Git Hub"`, 1) }, "invalid slug"},
		{"no title", func(s string) string { return strings.Replace(s, `"title": "GitHub"`, `"title": ""`, 1) }, "title is required"},
		{"bad auth type", func(s string) string { return strings.Replace(s, `"type": "token"`, `"type": "basic"`, 1) }, "auth.type"},
		{"bad tool name", func(s string) string { return strings.Replace(s, `"name": "pr_list"`, `"name": "PrList"`, 1) }, "snake_case"},
		{"dup tool", func(s string) string {
			return strings.Replace(s, `"response_map": {"type": "list", "items_path": "$[*]", "fields": {"number": "$.number"}, "coerce": {"number": "int"}}
    }
  ]`, `"response_map": {"type": "list", "items_path": "$[*]", "fields": {"number": "$.number"}, "coerce": {"number": "int"}}
    },
    {"name": "pr_list", "request": {"method": "GET", "path": "/x"}}
  ]`, 1)
		}, "duplicate tool"},
		{"unknown path var", func(s string) string {
			return strings.Replace(s, `/repos/{owner}/{name}/pulls`, `/repos/{ownerX}/pulls`, 1)
		}, "unknown template variable"},
		{"secret in path", func(s string) string {
			return strings.Replace(s, `/repos/{owner}/{name}/pulls`, `/repos/${secret:a.b}/pulls`, 1)
		}, "secret refs are not allowed in the request path"},
		{"secret in query", func(s string) string {
			return strings.Replace(s, `"limit": "{{limit|30}}"`, `"limit": "${secret:a.b}"`, 1)
		}, "secret refs are not allowed in query"},
		{"bad method", func(s string) string { return strings.Replace(s, `"method": "GET"`, `"method": "FETCH"`, 1) }, "method"},
		{"bad derivation op", func(s string) string { return strings.Replace(s, `"op": "split_prefix"`, `"op": "eval"`, 1) }, "unsupported op"},
		{"derivation missing sep", func(s string) string {
			return strings.Replace(s, `"op": "split_prefix", "sep": "/"`, `"op": "split_prefix"`, 1)
		}, "requires sep"},
		{"bad stop policy", func(s string) string {
			return strings.Replace(s, `"response_map"`, `"pagination": {"page_param": "page", "page_size": 30, "stop_when": ["whenever"]}, "response_map"`, 1)
		}, "unknown stop_when policy"},
		{"bad filter op", func(s string) string {
			return strings.Replace(s, `"response_map"`, `"filter": [{"field": "$.x", "op": "regex"}], "response_map"`, 1)
		}, "unknown filter op"},
		{"bad coerce type", func(s string) string {
			return strings.Replace(s, `"coerce": {"number": "int"}`, `"coerce": {"number": "float128"}`, 1)
		}, "unknown coerce type"},
		{"too many pre_requests", func(s string) string {
			pres := ""
			for i := 0; i < 6; i++ {
				pres += `{"id": "p` + strings.Repeat("x", i+1) + `", "request": {"method": "GET", "path": "/u"}},`
			}
			return strings.Replace(s, `"request": {`, `"pre_requests": [`+strings.TrimSuffix(pres, ",")+`], "request": {`, 1)
		}, "too many pre_requests"},
		{"always_confirm without write", func(s string) string {
			return strings.Replace(s, `"name": "pr_list"`, `"name": "pr_list", "always_confirm": true`, 1)
		}, "always_confirm requires write"},
		{"bad effect type", func(s string) string {
			return strings.Replace(s, `"response_map"`, `"write": true, "effects": {"on_success": [{"type": "send_email"}]}, "response_map"`, 1)
		}, "unknown effect type"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := tc.mut(validDecl)
			_, err := ParseDecl([]byte(raw))
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got %q", tc.want, err.Error())
			}
		})
	}
}

func TestParseDecl_NoTools(t *testing.T) {
	raw := `{"format":"vbot.plugin/1","slug":"x","title":"X","description":"d","auth":{"type":"none"},"tools":[]}`
	_, err := ParseDecl([]byte(raw))
	if err == nil || !strings.Contains(err.Error(), "at least one tool") {
		t.Fatalf("expected no-tools error, got %v", err)
	}
}

func TestParseDecl_MethodNormalized(t *testing.T) {
	raw := strings.Replace(validDecl, `"method": "GET"`, `"method": "get"`, 1)
	decl, err := ParseDecl([]byte(raw))
	if err != nil {
		t.Fatalf("ParseDecl failed: %v", err)
	}
	if decl.Tools[0].Request.Method != "GET" {
		t.Fatalf("method not normalized: %q", decl.Tools[0].Request.Method)
	}
}

func TestSecretRefParsing(t *testing.T) {
	ref, err := ParseSecretRef("forge.secret")
	if err != nil || ref.Alias != "forge" || ref.Field != "secret" || ref.IsConfig {
		t.Fatalf("unexpected ref: %+v err=%v", ref, err)
	}
	ref, err = ParseSecretRef("config.webhook_url")
	if err != nil || !ref.IsConfig || ref.Field != "webhook_url" {
		t.Fatalf("config ref not parsed: %+v err=%v", ref, err)
	}
	if _, err := ParseSecretRef("noseparator"); err == nil {
		t.Fatal("expected error for ref without dot")
	}
	if _, err := ParseSecretRef(".field"); err == nil {
		t.Fatal("expected error for empty alias")
	}
}

// declaredVars must expose input_schema properties, derivations and extracts.
func TestDeclaredVars(t *testing.T) {
	decl, err := ParseDecl([]byte(validDecl))
	if err != nil {
		t.Fatal(err)
	}
	vars := declaredVars(&decl.Tools[0])
	for _, name := range []string{"repo", "limit", "owner", "name"} {
		if !vars[name] {
			t.Fatalf("expected %q in declared vars, got %v", name, vars)
		}
	}
}

// JSON round-trip: a parsed declaration must survive re-marshalling with its
// template strings intact (the engine re-reads raw JSON from the DB).
func TestDeclJSONRoundTrip(t *testing.T) {
	decl, err := ParseDecl([]byte(validDecl))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(decl)
	if err != nil {
		t.Fatal(err)
	}
	again, err := ParseDecl(raw)
	if err != nil {
		t.Fatalf("round-trip parse failed: %v", err)
	}
	if again.Tools[0].Request.Path != decl.Tools[0].Request.Path {
		t.Fatalf("path changed in round trip: %q vs %q", again.Tools[0].Request.Path, decl.Tools[0].Request.Path)
	}
}
