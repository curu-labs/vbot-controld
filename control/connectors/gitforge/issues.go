package gitforge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/curu-labs/vbot-controld/control/ecosystem"
)

const (
	issuePageBytes = 8 << 20
	issueRowsBytes = 1 << 20 // component input limit
)

// IssueSnapshot contains only the approved columns. Complete refers to
// pagination of the open-issues query, not a transactionally frozen count.
type IssueSnapshot struct {
	Rows     json.RawMessage `json:"rows"`
	Pages    int             `json:"pages"`
	Complete bool            `json:"complete"`
	Gap      string          `json:"gap,omitempty"`
}

type issueRow struct {
	ID          int64   `json:"id"`
	Title       string  `json:"title"`
	State       string  `json:"state"`
	CreatedAt   string  `json:"created_at"`
	URL         string  `json:"url"`
	Topic       *string `json:"topic"`
	PullRequest bool    `json:"pull_request,omitempty"`
}

// IssueSnapshot reads only GET /repos/{owner}/{repo}/issues. The caller
// authorizes the connection and repository, and may revalidate that decision
// before each page. Never follow a server-supplied URL or return raw errors.
func (c *Client) IssueSnapshot(ctx context.Context, conn ecosystem.AppConnection, secret, repo string, maxPages int, recheck ...func(context.Context) error) (IssueSnapshot, error) {
	if maxPages < 1 || maxPages > 5 || len(recheck) > 1 {
		return IssueSnapshot{}, errors.New("GitHub Issue 查询限 1–5 页，最多提供一次授权检查回调")
	}
	owner, name, err := ValidateRepoSlug(repo)
	if err != nil || len(owner) > 100 || len(name) > 100 || owner == "." || name == "." || repo != owner+"/"+name {
		return IssueSnapshot{}, errors.New("GitHub 仓库名无效，应为 owner/repo")
	}
	base, err := url.Parse(resolveAPIBase(conn))
	if err != nil || conn.Kind != ecosystem.ConnKindGitHub || base.Hostname() == "" || base.User != nil ||
		base.RawQuery != "" || base.ForceQuery || base.Fragment != "" || base.RawPath != "" ||
		(base.Path != "" && base.Path != "/api/v3") ||
		(base.Scheme != "https" && !(base.Scheme == "http" && net.ParseIP(base.Hostname()).IsLoopback())) {
		return IssueSnapshot{}, errors.New("GitHub API 地址无效")
	}
	prefix := conn.AuthPrefix
	if prefix == "" {
		prefix = "Bearer "
	}
	if (conn.AuthHeader != "" && !strings.EqualFold(conn.AuthHeader, "Authorization")) ||
		(!strings.EqualFold(prefix, "Bearer ") && !strings.EqualFold(prefix, "token ")) ||
		secret == "" || strings.ContainsAny(secret, "\r\n") {
		return IssueSnapshot{}, fmt.Errorf("GitHub 凭据不可用：%w", fs.ErrPermission)
	}
	// Keep the SSRF-protected transport. A local client copy avoids mutating
	// the redirect policy for concurrent calls on the same forge client.
	client := *c.httpClient
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	path := base.String() + "/repos/" + repo + "/issues?state=open&sort=created&direction=desc&per_page=100&page="
	out := IssueSnapshot{Rows: json.RawMessage("[]")}
	var rows []issueRow
	for page := 1; page <= maxPages; page++ {
		if ctx.Err() != nil {
			return out.incomplete(page, ctx.Err())
		}
		if len(recheck) == 1 && recheck[0] != nil && recheck[0](ctx) != nil {
			return IssueSnapshot{}, fmt.Errorf("GitHub 授权无法核实，已停止读取：%w", fs.ErrPermission)
		}
		items, links, err := readIssuePage(ctx, &client, path+strconv.Itoa(page), prefix+secret, repo, base.Scheme+"://"+base.Host)
		if err != nil {
			return out.incomplete(page, err)
		}
		if len(items) != 0 {
			for _, row := range items {
				if strings.Contains(row.Title, secret) || (row.Topic != nil && strings.Contains(*row.Topic, secret)) {
					return IssueSnapshot{}, errors.New("GitHub 返回了敏感内容，已丢弃快照")
				}
			}
			rows = append(rows, items...)
			encoded, err := json.Marshal(rows)
			if err != nil || len(encoded) > issueRowsBytes {
				return out.incomplete(page, errors.New("Issue 快照超过 1 MiB"))
			}
			out.Rows = encoded
		}
		out.Pages = page
		next, valid := issueNextPage(links)
		if !valid {
			out.Gap = "GitHub 分页信息无法核实，可能仍有后续记录"
			return out, nil
		}
		if !next {
			out.Complete = true
			return out, nil
		}
	}
	out.Gap = "已达到本次授权的页数上限，仍有后续记录"
	return out, nil
}

func (s IssueSnapshot) incomplete(page int, cause error) (IssueSnapshot, error) {
	if s.Pages == 0 {
		return IssueSnapshot{}, cause
	}
	s.Gap = fmt.Sprintf("第 %d 页未读取完成，仅包含前 %d 页（%s）", page, s.Pages, cause)
	return s, nil
}

// Only the relation is meaningful. GitHub may use a different href host,
// path or query. Even a valid next link never changes our request template.
var issueLink = regexp.MustCompile(`(?i)^\s*<[^<>]+>\s*;\s*rel\s*=\s*("[a-z]+"|[a-z]+)\s*(?:,|$)`)

func issueNextPage(links []string) (next, valid bool) {
	for _, line := range links {
		if len(line) > 8192 || line == "" {
			return false, false
		}
		for line != "" {
			parts := issueLink.FindStringSubmatch(line)
			if parts == nil {
				return false, false
			}
			switch strings.ToLower(strings.Trim(parts[1], `"`)) {
			case "next":
				next = true
			case "first", "last", "prev":
			default:
				return false, false
			}
			line = line[len(parts[0]):]
		}
	}
	return next, true
}

func readIssuePage(ctx context.Context, client *http.Client, endpoint, auth, repo, origin string) ([]issueRow, []string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, nil, errors.New("GitHub Issue 请求参数无效")
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Authorization", auth)
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, issueReadError(ctx, err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusForbidden, http.StatusUnauthorized:
		return nil, nil, fmt.Errorf("GitHub 拒绝访问（HTTP %d）：%w", resp.StatusCode, fs.ErrPermission)
	default:
		return nil, nil, fmt.Errorf("GitHub Issue 请求失败（HTTP %d）", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, issuePageBytes+1))
	if err != nil {
		return nil, nil, issueReadError(ctx, err)
	}
	if len(data) > issuePageBytes || !utf8.Valid(data) || !json.Valid(data) {
		return nil, nil, errors.New("GitHub Issue 页面过大或不是有效 JSON")
	}
	rows, err := decodeIssuePage(data, repo, origin)
	return rows, resp.Header.Values("Link"), err
}

func issueReadError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	return errors.New("无法读取 GitHub Issue 页面")
}

func decodeIssuePage(data []byte, repo, origin string) ([]issueRow, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	if start, _ := dec.Token(); start != json.Delim('[') {
		return nil, errors.New("GitHub Issue 页面应为数组")
	}
	var rows []issueRow
	for dec.More() {
		if len(rows) == 100 {
			return nil, errors.New("GitHub Issue 每页超过 100 条")
		}
		var item struct {
			Number      int64           `json:"number"`
			Title       string          `json:"title"`
			State       string          `json:"state"`
			CreatedAt   string          `json:"created_at"`
			HTMLURL     string          `json:"html_url"`
			Labels      json.RawMessage `json:"labels"`
			PullRequest *struct{}       `json:"pull_request"`
		}
		if err := dec.Decode(&item); err != nil || item.Number <= 0 ||
			(item.State != "open" && item.State != "closed") || !issueText(item.Title, 512) {
			return nil, errors.New("GitHub Issue 字段缺失或无效")
		}
		if _, err := time.Parse(time.RFC3339Nano, item.CreatedAt); err != nil || len(item.CreatedAt) > 35 {
			return nil, errors.New("GitHub Issue 创建时间无效")
		}
		isPR := item.PullRequest != nil
		kind := "/issues/"
		if isPR {
			kind = "/pull/"
		}
		path := "/" + repo + kind + strconv.FormatInt(item.Number, 10)
		if !strings.EqualFold(item.HTMLURL, "https://github.com"+path) && !strings.EqualFold(item.HTMLURL, origin+path) {
			return nil, errors.New("GitHub Issue 链接与仓库或编号不符")
		}
		row := issueRow{ID: item.Number, Title: item.Title, State: item.State, CreatedAt: item.CreatedAt, URL: item.HTMLURL, PullRequest: isPR}
		// Only materialize the first label. The response may contain
		// arbitrarily many additional labels within its byte limit.
		if len(item.Labels) != 0 && !bytes.Equal(item.Labels, []byte("null")) {
			labels := json.NewDecoder(bytes.NewReader(item.Labels))
			var first struct {
				Name string `json:"name"`
			}
			if start, _ := labels.Token(); start != json.Delim('[') || (labels.More() && labels.Decode(&first) != nil) {
				return nil, errors.New("GitHub Issue 标签无效")
			}
			if first.Name != "" {
				if !issueText(first.Name, 100) {
					return nil, errors.New("GitHub Issue 标签无效")
				}
				row.Topic = &first.Name
			}
		}
		rows = append(rows, row)
	}
	return rows, nil
}

func issueText(value string, limit int) bool {
	return strings.TrimSpace(value) != "" && utf8.RuneCountInString(value) <= limit && strings.IndexFunc(value, unicode.IsControl) < 0
}
