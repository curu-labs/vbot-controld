package plugins

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

// fakeResolver implements SecretResolver for tests.
type fakeResolver struct {
	conn map[string]map[string]string // alias -> field -> value
	cfg  map[string]string
	err  error
}

func (f *fakeResolver) ResolveConnection(alias, field string) (string, error) {
	if f.err != nil {
		return "", f.err
	}
	if m, ok := f.conn[alias]; ok {
		return m[field], nil
	}
	return "", validationErrf("connection alias %q not found", alias)
}

func (f *fakeResolver) ResolveConfig(key string) (string, error) {
	if f.err != nil {
		return "", f.err
	}
	return f.cfg[key], nil
}

// recordingServer captures the last request for assertions.
type recordingServer struct {
	srv      *httptest.Server
	requests []*http.Request
	bodies   []map[string]any
}

func newRecordingServer(t *testing.T, handler func(w http.ResponseWriter, r *http.Request, call int)) *recordingServer {
	t.Helper()
	rs := &recordingServer{}
	rs.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rs.requests = append(rs.requests, r)
		if r.Body != nil && r.ContentLength != 0 {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			rs.bodies = append(rs.bodies, body)
		} else {
			rs.bodies = append(rs.bodies, nil)
		}
		handler(w, r, len(rs.requests))
	}))
	t.Cleanup(rs.srv.Close)
	return rs
}

func decodeList(t *testing.T, out any) []map[string]any {
	t.Helper()
	arr, ok := out.([]any)
	if !ok {
		t.Fatalf("expected list output, got %#v", out)
	}
	rows := make([]map[string]any, len(arr))
	for i, item := range arr {
		rows[i] = item.(map[string]any)
	}
	return rows
}

func TestExecute_SingleRequestWithMapping(t *testing.T) {
	srv := newRecordingServer(t, func(w http.ResponseWriter, r *http.Request, _ int) {
		if r.URL.Path != "/repos/team/svc/pulls" {
			http.NotFound(w, r)
			return
		}
		if got := r.Header.Get("Authorization"); got != "Bearer gh_token" {
			t.Errorf("missing token header, got %q", got)
		}
		if got := r.URL.Query().Get("limit"); got != "30" {
			t.Errorf("limit query = %q, want 30", got)
		}
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{"number": 1.0, "title": "first", "user": map[string]any{"login": "alice"}},
			{"number": 2.0, "title": "second", "user": map[string]any{"login": "bob"}},
		})
	})
	decl := &PluginDecl{
		Format: FormatVersion, Slug: "github", Title: "GitHub",
		Tools: []ToolDecl{{
			Name: "pr_list",
			Derivations: map[string]Derivation{
				"owner": {From: "repo", Op: "split_prefix", Sep: "/"},
				"name":  {From: "repo", Op: "split_suffix", Sep: "/"},
			},
			Request: RequestDecl{
				Method: "GET",
				Path:   "/repos/{owner}/{name}/pulls",
				Query:  map[string]string{"limit": "{{limit|30}}"},
			},
			ResponseMap: &ResponseMapDecl{
				Type:   "list",
				Fields: map[string]string{"number": "$.number", "title": "$.title", "user": "$.user.login"},
				Coerce: map[string]string{"number": "int"},
			},
		}},
	}
	tool, _ := decl.LookupTool("pr_list")
	res, err := Execute(context.Background(), srv.srv.Client(), decl, tool, ConnectionInfo{
		EndpointURL: srv.srv.URL, AuthHeader: "Authorization", AuthPrefix: "Bearer ", Token: "gh_token",
	}, map[string]any{"repo": "team/svc"}, nil)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	rows := decodeList(t, res.Output)
	if len(rows) != 2 || rows[0]["number"] != int64(1) || rows[1]["user"] != "bob" {
		t.Fatalf("mapped output wrong: %#v", rows)
	}
}

func TestExecute_PreRequestsExtractIntoVars(t *testing.T) {
	srv := newRecordingServer(t, func(w http.ResponseWriter, r *http.Request, _ int) {
		switch r.URL.Path {
		case "/user":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 77.0, "login": "me"})
		case "/repos/search":
			if got := r.URL.Query().Get("uid"); got != "77" {
				t.Errorf("uid query = %q, want 77", got)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]any{{"full_name": "a/b"}}})
		default:
			http.NotFound(w, r)
		}
	})
	decl := &PluginDecl{
		Format: FormatVersion, Slug: "gitea", Title: "Gitea",
		Tools: []ToolDecl{{
			Name: "repo_list",
			PreRequests: []PreRequest{{
				ID:      "me",
				Request: RequestDecl{Method: "GET", Path: "/user"},
				Extract: map[string]string{"uid": "$.id"},
			}},
			Request:       RequestDecl{Method: "GET", Path: "/repos/search", Query: map[string]string{"uid": "{{me.uid}}"}},
			ResponseMap:   &ResponseMapDecl{Type: "list", ItemsPath: "$.data", Fields: map[string]string{"full_name": "$.full_name"}},
		}},
	}
	tool, _ := decl.LookupTool("repo_list")
	res, err := Execute(context.Background(), srv.srv.Client(), decl, tool, ConnectionInfo{EndpointURL: srv.srv.URL}, map[string]any{}, nil)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	rows := decodeList(t, res.Output)
	if len(rows) != 1 || rows[0]["full_name"] != "a/b" {
		t.Fatalf("pre_request extract failed: %#v", rows)
	}
	if len(srv.requests) != 2 || srv.requests[0].URL.Path != "/user" {
		t.Fatalf("expected /user then /repos/search, got %d requests", len(srv.requests))
	}
}

func TestExecute_PreRequestExtractMissingFails(t *testing.T) {
	srv := newRecordingServer(t, func(w http.ResponseWriter, r *http.Request, _ int) {
		_ = json.NewEncoder(w).Encode(map[string]any{"login": "me"}) // no id
	})
	decl := &PluginDecl{
		Format: FormatVersion, Slug: "gitea", Title: "Gitea",
		Tools: []ToolDecl{{
			Name: "repo_list",
			PreRequests: []PreRequest{{
				ID:      "me",
				Request: RequestDecl{Method: "GET", Path: "/user"},
				Extract: map[string]string{"uid": "$.id"},
			}},
			Request: RequestDecl{Method: "GET", Path: "/repos/search"},
		}},
	}
	tool, _ := decl.LookupTool("repo_list")
	_, err := Execute(context.Background(), srv.srv.Client(), decl, tool, ConnectionInfo{EndpointURL: srv.srv.URL}, map[string]any{}, nil)
	if err == nil || !strings.Contains(err.Error(), "yielded no value") {
		t.Fatalf("expected extract error, got %v", err)
	}
}

func TestExecute_Pagination(t *testing.T) {
	srv := newRecordingServer(t, func(w http.ResponseWriter, r *http.Request, call int) {
		if got := r.URL.Query().Get("page"); got != fmtInt(call) {
			t.Errorf("page query = %q on call %d", got, call)
		}
		if call == 1 {
			_ = json.NewEncoder(w).Encode([]map[string]any{{"n": 1.0}, {"n": 2.0}})
			return
		}
		_ = json.NewEncoder(w).Encode([]map[string]any{{"n": 3.0}})
	})
	decl := &PluginDecl{
		Format: FormatVersion, Slug: "x", Title: "X",
		Tools: []ToolDecl{{
			Name:       "list",
			Request:    RequestDecl{Method: "GET", Path: "/items"},
			Pagination: &PaginationDecl{PageParam: "page", PageSize: 2, MaxFetch: 10},
			ResponseMap: &ResponseMapDecl{
				Type:   "list",
				Fields: map[string]string{"n": "$.n"},
				Coerce: map[string]string{"n": "int"},
			},
		}},
	}
	tool, _ := decl.LookupTool("list")
	res, err := Execute(context.Background(), srv.srv.Client(), decl, tool, ConnectionInfo{EndpointURL: srv.srv.URL}, map[string]any{}, nil)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	rows := decodeList(t, res.Output)
	if len(rows) != 3 || rows[2]["n"] != int64(3) {
		t.Fatalf("pagination output wrong: %#v", rows)
	}
}

func TestExecute_PaginationRespectsMaxFetch(t *testing.T) {
	srv := newRecordingServer(t, func(w http.ResponseWriter, r *http.Request, _ int) {
		_ = json.NewEncoder(w).Encode([]map[string]any{{"n": 1.0}, {"n": 2.0}})
	})
	decl := &PluginDecl{
		Format: FormatVersion, Slug: "x", Title: "X",
		Tools: []ToolDecl{{
			Name:       "list",
			Request:    RequestDecl{Method: "GET", Path: "/items"},
			Pagination: &PaginationDecl{PageParam: "page", PageSize: 2, MaxFetch: 3},
			ResponseMap: &ResponseMapDecl{
				Type:   "list",
				Fields: map[string]string{"n": "$.n"},
			},
		}},
	}
	tool, _ := decl.LookupTool("list")
	res, err := Execute(context.Background(), srv.srv.Client(), decl, tool, ConnectionInfo{EndpointURL: srv.srv.URL}, map[string]any{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	rows := decodeList(t, res.Output)
	if len(rows) > 3 {
		t.Fatalf("max_fetch not respected: %d items", len(rows))
	}
}

func fmtInt(n int) string {
	return strconv.Itoa(n)
}

func TestExecute_Filters(t *testing.T) {
	srv := newRecordingServer(t, func(w http.ResponseWriter, r *http.Request, _ int) {
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{"title": "Fix login", "user": map[string]any{"login": "alice"}},
			{"title": "Add docs", "user": map[string]any{"login": "bob"}},
			{"title": "Fix logout", "user": map[string]any{"login": "ALICE"}},
		})
	})
	decl := &PluginDecl{
		Format: FormatVersion, Slug: "x", Title: "X",
		Tools: []ToolDecl{{
			Name:    "list",
			Request: RequestDecl{Method: "GET", Path: "/items"},
			Filter: []FilterRule{
				{Field: "$.user.login", Op: "eq_ignore_case", Arg: "{{author}}", Optional: true},
				{Field: "$.title", Op: "contains", Arg: "{{query}}", Optional: true},
			},
			ResponseMap: &ResponseMapDecl{Type: "list", Fields: map[string]string{"title": "$.title"}},
		}},
	}
	tool, _ := decl.LookupTool("list")

	// author filter only
	res, err := Execute(context.Background(), srv.srv.Client(), decl, tool, ConnectionInfo{EndpointURL: srv.srv.URL}, map[string]any{"author": "alice"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rows := decodeList(t, res.Output); len(rows) != 2 {
		t.Fatalf("eq_ignore_case filter wrong: %#v", rows)
	}

	// both filters
	res, err = Execute(context.Background(), srv.srv.Client(), decl, tool, ConnectionInfo{EndpointURL: srv.srv.URL}, map[string]any{"author": "alice", "query": "login"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rows := decodeList(t, res.Output); len(rows) != 1 {
		t.Fatalf("combined filter wrong: %#v", rows)
	}

	// no filters passed -> optional rules skip
	res, err = Execute(context.Background(), srv.srv.Client(), decl, tool, ConnectionInfo{EndpointURL: srv.srv.URL}, map[string]any{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rows := decodeList(t, res.Output); len(rows) != 3 {
		t.Fatalf("optional skip wrong: %#v", rows)
	}
}

func TestExecute_BodyList(t *testing.T) {
	srv := newRecordingServer(t, func(w http.ResponseWriter, r *http.Request, _ int) {
		_ = json.NewEncoder(w).Encode(map[string]any{"id": 9.0})
	})
	decl := &PluginDecl{
		Format: FormatVersion, Slug: "github", Title: "GitHub",
		Tools: []ToolDecl{{
			Name:  "pr_comment",
			Write: true,
			Request: RequestDecl{Method: "POST", Path: "/repos/{owner}/{name}/pulls/{pr_number}/reviews", Body: map[string]any{
				"event": "COMMENT",
			}},
			BodyList: &BodyListDecl{
				From:         "comments",
				Item:         map[string]any{"path": "{path}", "line": "{line}", "side": "RIGHT", "body": "{body}"},
				ItemRequired: []string{"path", "line", "body"},
				SkipInvalid:  true,
			},
		}},
	}
	tool, _ := decl.LookupTool("pr_comment")
	args := map[string]any{
		"pr_number": 19.0,
		"comments": []any{
			map[string]any{"path": "a.go", "line": 1.0, "body": "ok"},
			map[string]any{"path": "", "line": 2.0, "body": "skipped"}, // missing path
			map[string]any{"path": "b.go", "line": 3.0, "body": "good"},
		},
	}
	// derivations for owner/name
	decl.Tools[0].Derivations = map[string]Derivation{
		"owner": {From: "repo", Op: "split_prefix", Sep: "/"},
		"name":  {From: "repo", Op: "split_suffix", Sep: "/"},
	}
	args["repo"] = "team/svc"
	tool, _ = decl.LookupTool("pr_comment")

	if _, err := Execute(context.Background(), srv.srv.Client(), decl, tool, ConnectionInfo{EndpointURL: srv.srv.URL}, args, nil); err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	body := srv.bodies[0]
	list, ok := body["comments"].([]any)
	if !ok || len(list) != 2 {
		t.Fatalf("body_list wrong: %#v", body)
	}
	first := list[0].(map[string]any)
	if first["path"] != "a.go" || first["side"] != "RIGHT" {
		t.Fatalf("item template wrong: %#v", first)
	}
	if body["event"] != "COMMENT" {
		t.Fatalf("static body field lost: %#v", body)
	}
}

func TestExecute_SecretRefInBody(t *testing.T) {
	srv := newRecordingServer(t, func(w http.ResponseWriter, r *http.Request, _ int) {
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	})
	decl := &PluginDecl{
		Format: FormatVersion, Slug: "vcoder-cloud", Title: "VC",
		SecretBindings: map[string]string{"forge": "github", "coder": "coder"},
		Tools: []ToolDecl{{
			Name: "dispatch",
			Request: RequestDecl{Method: "POST", Path: "/v1/tasks", Body: map[string]any{
				"forge_kind":  "${secret:forge.kind}",
				"forge_token": "${secret:forge.secret}",
				"coder_url":   "${secret:coder.endpoint}",
				"webhook":     "${secret:config.webhook_url}",
			}},
		}},
	}
	tool, _ := decl.LookupTool("dispatch")
	resolver := &fakeResolver{
		conn: map[string]map[string]string{
			"forge": {"kind": "github", "secret": "gh_tok", "endpoint": "https://api.github.com"},
			"coder": {"endpoint": "http://coder.svc"},
		},
		cfg: map[string]string{"webhook_url": "http://cb/hook"},
	}
	if _, err := Execute(context.Background(), srv.srv.Client(), decl, tool, ConnectionInfo{EndpointURL: srv.srv.URL}, map[string]any{}, resolver); err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	body := srv.bodies[0]
	if body["forge_kind"] != "github" || body["forge_token"] != "gh_tok" || body["coder_url"] != "http://coder.svc" || body["webhook"] != "http://cb/hook" {
		t.Fatalf("secret refs not resolved: %#v", body)
	}
}

func TestExecute_SecretRefUndeclaredAliasFails(t *testing.T) {
	srv := newRecordingServer(t, func(w http.ResponseWriter, r *http.Request, _ int) {})
	decl := &PluginDecl{
		Format: FormatVersion, Slug: "x", Title: "X",
		Tools: []ToolDecl{{
			Name:    "t",
			Request: RequestDecl{Method: "POST", Path: "/x", Body: map[string]any{"a": "${secret:nobody.secret}"}},
		}},
	}
	tool, _ := decl.LookupTool("t")
	_, err := Execute(context.Background(), srv.srv.Client(), decl, tool, ConnectionInfo{EndpointURL: srv.srv.URL}, map[string]any{}, &fakeResolver{})
	if err == nil || !strings.Contains(err.Error(), "not declared in secret_bindings") {
		t.Fatalf("expected undeclared alias error, got %v", err)
	}
}

func TestExecute_SecretRefResolverFailureIsExplicit(t *testing.T) {
	srv := newRecordingServer(t, func(w http.ResponseWriter, r *http.Request, _ int) {})
	decl := &PluginDecl{
		Format: FormatVersion, Slug: "x", Title: "X",
		SecretBindings: map[string]string{"forge": "github"},
		Tools: []ToolDecl{{
			Name:    "t",
			Request: RequestDecl{Method: "POST", Path: "/x", Body: map[string]any{"a": "${secret:forge.secret}"}},
		}},
	}
	tool, _ := decl.LookupTool("t")
	_, err := Execute(context.Background(), srv.srv.Client(), decl, tool, ConnectionInfo{EndpointURL: srv.srv.URL}, map[string]any{}, &fakeResolver{err: validationErrf("vault sealed")})
	if err == nil || !strings.Contains(err.Error(), "vault sealed") {
		t.Fatalf("expected resolver error to surface, got %v", err)
	}
}

func TestExecute_NoResolverFailsFast(t *testing.T) {
	decl := &PluginDecl{
		Format: FormatVersion, Slug: "x", Title: "X",
		SecretBindings: map[string]string{"forge": "github"},
		Tools: []ToolDecl{{
			Name:    "t",
			Request: RequestDecl{Method: "POST", Path: "/x", Body: map[string]any{"a": "${secret:forge.secret}"}},
		}},
	}
	tool, _ := decl.LookupTool("t")
	_, err := Execute(context.Background(), http.DefaultClient, decl, tool, ConnectionInfo{EndpointURL: "http://127.0.0.1:1"}, map[string]any{}, nil)
	if err == nil || !strings.Contains(err.Error(), "require a resolver") {
		t.Fatalf("expected no-resolver error, got %v", err)
	}
}

func TestExecute_HTTPErrorSurfaces(t *testing.T) {
	srv := newRecordingServer(t, func(w http.ResponseWriter, r *http.Request, _ int) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"denied"}`))
	})
	decl := &PluginDecl{
		Format: FormatVersion, Slug: "x", Title: "X",
		Tools: []ToolDecl{{Name: "t", Request: RequestDecl{Method: "GET", Path: "/x"}}},
	}
	tool, _ := decl.LookupTool("t")
	_, err := Execute(context.Background(), srv.srv.Client(), decl, tool, ConnectionInfo{EndpointURL: srv.srv.URL}, map[string]any{}, nil)
	if err == nil || !strings.Contains(err.Error(), "HTTP 403") {
		t.Fatalf("expected HTTP error, got %v", err)
	}
}

func TestExecute_TaintAndSuccessText(t *testing.T) {
	srv := newRecordingServer(t, func(w http.ResponseWriter, r *http.Request, _ int) {
		_ = json.NewEncoder(w).Encode(map[string]any{"task_id": "vct_1", "title": "fix"})
	})
	decl := &PluginDecl{
		Format: FormatVersion, Slug: "x", Title: "X",
		Tools: []ToolDecl{{
			Name:       "t",
			Taint:      true,
			Request:    RequestDecl{Method: "POST", Path: "/x"},
			SuccessText: "task {task_id} created",
		}},
	}
	tool, _ := decl.LookupTool("t")
	res, err := Execute(context.Background(), srv.srv.Client(), decl, tool, ConnectionInfo{EndpointURL: srv.srv.URL}, map[string]any{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Taint {
		t.Fatal("taint flag not propagated")
	}
	if res.Success != "task vct_1 created" {
		t.Fatalf("success text = %q", res.Success)
	}
}
