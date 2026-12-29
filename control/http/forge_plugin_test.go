package controlhttp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	controldb "github.com/curu-labs/vbot-controld/control/db"
)

// testForgeAliases 是测试 hub 里 github / gitea 插件的工具别名（保持原工具名）。
const testForgeAliases = `{"repo_list":"repo_list","pr_list":"pr_list","pr_fetch":"pr_fetch","pr_comment":"pr_comment","pr_resolve_thread":"pr_resolve_thread"}`

// startTestForgeMCP 在进程内起一个 MCP 测试替身（完整实现的 forge-mcp 已独立部署，不在本仓库），
// 并把目录里 github / gitea 插件的工具服务地址指向它。
// 替身只实现 controld 测试用到的 5 个工具，并按 X-Upstream-* 请求头去调各测试自己起的假 GitHub / Gitea。
func startTestForgeMCP(t *testing.T, cp *ControlPlane) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(testForgeMCPHandler(t)))
	t.Cleanup(srv.Close)
	plugin := `{"version":1,"tool_service_url":"` + srv.URL + `/mcp","tool_aliases":` + testForgeAliases + `,"always_confirm":["pr_comment","pr_resolve_thread"]}`
	if err := cp.GDB.Model(&controldb.AppCatalogRecord{}).
		Where("slug IN ?", []string{"github", "gitea"}).
		Update("plugin_json", plugin).Error; err != nil {
		t.Fatal(err)
	}
	return srv
}

func testForgeMCPHandler(t *testing.T) http.HandlerFunc {
	tools := []map[string]any{
		{"name": "repo_list", "description": "列出可访问的代码仓库", "annotations": map[string]any{"readOnlyHint": true, "destructiveHint": false},
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{"limit": map[string]any{"type": "integer"}}}},
		{"name": "pr_list", "description": "列出仓库的 Pull Request", "annotations": map[string]any{"readOnlyHint": true, "destructiveHint": false},
			"inputSchema": map[string]any{"type": "object", "required": []string{"repo"}, "properties": map[string]any{"repo": map[string]any{"type": "string"}}}},
		{"name": "pr_fetch", "description": "拉取 PR 详情与历史未解决线程", "annotations": map[string]any{"readOnlyHint": true, "destructiveHint": false},
			"inputSchema": map[string]any{"type": "object", "required": []string{"repo", "pr_number"}, "properties": map[string]any{
				"repo": map[string]any{"type": "string"}, "pr_number": map[string]any{"type": "integer"},
			}}},
		{"name": "pr_comment", "description": "提交 PR 评审意见", "annotations": map[string]any{"readOnlyHint": false, "destructiveHint": false},
			"inputSchema": map[string]any{"type": "object", "required": []string{"repo", "pr_number"}, "properties": map[string]any{
				"repo": map[string]any{"type": "string"}, "pr_number": map[string]any{"type": "integer"},
				"event": map[string]any{"type": "string"}, "body": map[string]any{"type": "string"},
			}}},
		{"name": "pr_resolve_thread", "description": "标记评审线程已解决", "annotations": map[string]any{"readOnlyHint": false, "destructiveHint": false},
			"inputSchema": map[string]any{"type": "object", "required": []string{"repo", "pr_number", "thread_id"}, "properties": map[string]any{
				"repo": map[string]any{"type": "string"}, "pr_number": map[string]any{"type": "integer"},
				"thread_id": map[string]any{"type": "string"}, "note": map[string]any{"type": "string"},
			}}},
	}
	reply := func(w http.ResponseWriter, id json.RawMessage, result any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
	}
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		switch req.Method {
		case "initialize":
			reply(w, req.ID, map[string]any{
				"protocolVersion": "2025-03-26",
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "forge-mcp-test", "version": "test"},
			})
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			reply(w, req.ID, map[string]any{"tools": tools})
		case "tools/call":
			var p struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
			}
			_ = json.Unmarshal(req.Params, &p)
			text, err := testForgeCall(r, p.Name, p.Arguments)
			if err != nil {
				reply(w, req.ID, map[string]any{
					"isError": true,
					"content": []map[string]any{{"type": "text", "text": err.Error()}},
				})
				return
			}
			reply(w, req.ID, map[string]any{"content": []map[string]any{{"type": "text", "text": text}}, "isError": false})
		default:
			reply(w, req.ID, map[string]any{})
		}
	}
}

// testForgeUpstream 是测试替身调上游（假 GitHub / 假 Gitea）用的最小客户端。
type testForgeUpstream struct {
	kind  string
	base  string
	token string
}

func newTestForgeUpstream(r *http.Request) (*testForgeUpstream, error) {
	kind := strings.TrimSpace(r.Header.Get("X-Upstream-Kind"))
	endpoint := strings.TrimRight(strings.TrimSpace(r.Header.Get("X-Upstream-Endpoint")), "/")
	token := strings.TrimSpace(r.Header.Get("X-Upstream-Token"))
	if kind == "" || endpoint == "" {
		return nil, fmt.Errorf("missing upstream headers")
	}
	base := endpoint
	prefix := "Bearer "
	if kind == "gitea" {
		if !strings.HasSuffix(base, "/api/v1") {
			base += "/api/v1"
		}
		prefix = "token "
	}
	return &testForgeUpstream{kind: kind, base: base, token: prefix + token}, nil
}

func (u *testForgeUpstream) do(method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, u.base+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", u.token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return fmt.Errorf("%s %s %s: HTTP %d: %s", u.kind, method, path, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if out != nil && len(raw) > 0 {
		return json.Unmarshal(raw, out)
	}
	return nil
}

func argStr(args map[string]any, key string) string {
	v, _ := args[key].(string)
	return strings.TrimSpace(v)
}

func argInt(args map[string]any, key string) int {
	switch v := args[key].(type) {
	case float64:
		return int(v)
	case string:
		n, _ := strconv.Atoi(v)
		return n
	}
	return 0
}

func testForgeCall(r *http.Request, name string, args map[string]any) (string, error) {
	u, err := newTestForgeUpstream(r)
	if err != nil {
		return "", err
	}
	if args == nil {
		args = map[string]any{}
	}
	repo := argStr(args, "repo")
	switch name {
	case "repo_list":
		return u.listRepos()
	case "pr_list":
		return u.listPulls(repo)
	case "pr_fetch":
		return u.fetchPull(repo, argInt(args, "pr_number"))
	case "pr_comment":
		return u.commentPull(repo, argInt(args, "pr_number"), argStr(args, "event"), argStr(args, "body"))
	case "pr_resolve_thread":
		return u.resolveThread(repo, argInt(args, "pr_number"), argStr(args, "thread_id"), argStr(args, "note"))
	default:
		return "", fmt.Errorf("unknown tool %q", name)
	}
}

func requireRepo(repo string) error {
	if repo == "" {
		return fmt.Errorf("repo is required")
	}
	return nil
}

func (u *testForgeUpstream) listRepos() (string, error) {
	var repos []map[string]any
	if u.kind == "gitea" {
		var me map[string]any
		if err := u.do(http.MethodGet, "/user", nil, &me); err != nil {
			return "", err
		}
		uid, _ := me["id"].(float64)
		var wrap struct {
			Data []map[string]any `json:"data"`
		}
		if err := u.do(http.MethodGet, fmt.Sprintf("/repos/search?uid=%d&private=true&limit=50&page=1", int(uid)), nil, &wrap); err != nil {
			return "", err
		}
		repos = wrap.Data
	} else if err := u.do(http.MethodGet, "/user/repos?per_page=50&page=1", nil, &repos); err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "在 [%s] 下找到最近更新的 %d 个代码仓库：\n", u.kind, len(repos))
	for _, r := range repos {
		full, _ := r["full_name"].(string)
		priv, _ := r["private"].(bool)
		def, _ := r["default_branch"].(string)
		fmt.Fprintf(&b, "- %s (%s, 默认分支: %s)\n", full, map[bool]string{true: "private", false: "public"}[priv], def)
	}
	return b.String(), nil
}

func (u *testForgeUpstream) listPulls(repo string) (string, error) {
	if err := requireRepo(repo); err != nil {
		return "", err
	}
	var pulls []map[string]any
	path := "/repos/" + repo + "/pulls?state=open&per_page=20&page=1"
	if u.kind == "gitea" {
		path = "/repos/" + repo + "/pulls?state=open&limit=20&page=1"
	}
	if err := u.do(http.MethodGet, path, nil, &pulls); err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "仓库 %s 的开放 PR（%d 个）：\n", repo, len(pulls))
	for _, p := range pulls {
		author := ""
		if v, ok := p["user"].(map[string]any); ok {
			author, _ = v["login"].(string)
		}
		num, _ := p["number"].(float64)
		fmt.Fprintf(&b, "#%d %v [%v] by %s %v\n", int(num), p["title"], p["state"], author, p["html_url"])
	}
	return b.String(), nil
}

func (u *testForgeUpstream) fetchPull(repo string, number int) (string, error) {
	if err := requireRepo(repo); err != nil {
		return "", err
	}
	var pr map[string]any
	if err := u.do(http.MethodGet, fmt.Sprintf("/repos/%s/pulls/%d", repo, number), nil, &pr); err != nil {
		return "", err
	}
	prior := []map[string]any{}
	if u.kind == "gitea" {
		var reviews []map[string]any
		if err := u.do(http.MethodGet, fmt.Sprintf("/repos/%s/pulls/%d/reviews", repo, number), nil, &reviews); err == nil {
			for _, rv := range reviews {
				id := argInt(rv, "id")
				if id <= 0 {
					continue
				}
				var comments []map[string]any
				if err := u.do(http.MethodGet, fmt.Sprintf("/repos/%s/pulls/%d/reviews/%d/comments", repo, number, id), nil, &comments); err != nil {
					continue
				}
				for _, c := range comments {
					if c["resolver"] != nil || strings.TrimSpace(fmt.Sprint(c["body"])) == "" {
						continue
					}
					prior = append(prior, map[string]any{
						"thread_id": strconv.Itoa(argInt(c, "id")),
						"path":      c["path"],
						"line":      c["position"],
						"body":      c["body"],
					})
				}
			}
		}
	} else {
		var comments []map[string]any
		if err := u.do(http.MethodGet, fmt.Sprintf("/repos/%s/pulls/%d/comments", repo, number), nil, &comments); err == nil {
			for _, c := range comments {
				if strings.TrimSpace(fmt.Sprint(c["body"])) == "" {
					continue
				}
				author := ""
				if v, ok := c["user"].(map[string]any); ok {
					author, _ = v["login"].(string)
				}
				prior = append(prior, map[string]any{
					"thread_id": strconv.Itoa(argInt(c, "id")),
					"path":      c["path"],
					"line":      c["line"],
					"author":    author,
					"body":      c["body"],
				})
			}
		}
	}
	raw, _ := json.MarshalIndent(map[string]any{"pr": pr, "prior_threads": prior}, "", "  ")
	return string(raw), nil
}

func (u *testForgeUpstream) commentPull(repo string, number int, event, body string) (string, error) {
	if err := requireRepo(repo); err != nil {
		return "", err
	}
	if event == "" {
		event = "COMMENT"
	}
	if err := u.do(http.MethodPost, fmt.Sprintf("/repos/%s/pulls/%d/reviews", repo, number),
		map[string]any{"body": body, "event": event}, nil); err != nil {
		return "", err
	}
	return fmt.Sprintf("已向 %s PR #%d 提交评审意见", u.kind, number), nil
}

func (u *testForgeUpstream) resolveThread(repo string, number int, threadID, note string) (string, error) {
	if err := requireRepo(repo); err != nil {
		return "", err
	}
	if u.kind == "gitea" {
		if err := u.do(http.MethodPost, fmt.Sprintf("/repos/%s/pulls/comments/%s/resolve", repo, threadID), map[string]any{}, nil); err != nil {
			return "", err
		}
		return fmt.Sprintf("已将 Gitea PR #%d 的评审线程 %s 标记为已解决", number, threadID), nil
	}
	if strings.TrimSpace(note) == "" {
		note = "✅ Verified fixed in latest commit."
	}
	if err := u.do(http.MethodPost, fmt.Sprintf("/repos/%s/pulls/%d/comments/%s/replies", repo, number, threadID),
		map[string]any{"body": note}, nil); err != nil {
		return "", err
	}
	return fmt.Sprintf("已在 GitHub PR #%d 评审线程 %s 回复确认修复", number, threadID), nil
}
