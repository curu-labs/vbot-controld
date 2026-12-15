package gitforge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/curu-labs/vbot-controld/control/component"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
)

const (
	issueTestSecret = "test-secret-should-not-appear"
	issueTestRepo   = "team/work"
)

// Keep the real net/http redirect logic while making all fixtures offline.
type issueTransport func(*http.Request) (*http.Response, error)

func (f issueTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func issueClient(fn issueTransport) (*Client, ecosystem.AppConnection) {
	c := NewClient(true)
	c.httpClient.Transport = fn
	return c, ecosystem.AppConnection{Kind: ecosystem.ConnKindGitHub, EndpointURL: "http://127.0.0.1:1234"}
}

func issueReply(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}
}

func fixtureIssue(id int, topic, date string) string {
	state, kind, pr := "open", "issues", "null"
	if id == 3 {
		state = "closed"
	}
	if id == 4 {
		kind, pr = "pull", `{"url":"ignored"}`
	}
	return fmt.Sprintf(`{"id":123456,"number":%d,"title":"case","state":%q,"created_at":%q,
		"html_url":"https://github.com/team/work/%s/%d","labels":[{"name":%q},{"name":"ignored"}],
		"body":"private text","pull_request":%s}`, id, state, date, kind, id, topic, pr)
}

func TestIssueSnapshotBacklogAndTimeout(t *testing.T) {
	// §9.5. The adapter preserves duplicates, PRs and dates. Selection and
	// aggregation belong to the separately verified component.
	p, err := component.Compile(json.RawMessage(`{
		"name":"open_by_topic","description":"按主题统计","group_by":"topic","dedupe_by":"id","project":["id","url"],
		"filters":[{"field":"pull_request","op":"missing"},{"field":"state","op":"eq","value":"open"},
			{"field":"created_at","op":"date_gte","value":"2026-06-01"},{"field":"created_at","op":"date_lt","value":"2026-12-01"}],
		"sample":{"rows":[{"id":99,"state":"open","topic":"A","created_at":"2026-11-01"}],"expected":[{"key":"A","count":1}]}
	}`))
	if err != nil {
		t.Fatal(err)
	}
	duplicate := fixtureIssue(2, "登录", "2026-11-30T23:59:59Z")
	first := "[" + strings.Join([]string{
		fixtureIssue(1, "登录", "2026-06-01T08:00:00+08:00"), duplicate,
		fixtureIssue(3, "支付", "2026-11-01T14:00:00Z"), fixtureIssue(4, "支付", "2026-11-02T10:00:00Z"),
	}, ",") + "]"
	second := "[" + strings.Join([]string{
		duplicate, fixtureIssue(5, "支付", "2026-11-20T12:00:00Z"), fixtureIssue(6, "支付", "2026-05-31T23:59:59Z"),
	}, ",") + "]"
	for _, timeout := range []bool{false, true} {
		t.Run(fmt.Sprintf("timeout=%v", timeout), func(t *testing.T) {
			calls, checks := 0, 0
			c, conn := issueClient(func(r *http.Request) (*http.Response, error) {
				calls++
				want := "http://127.0.0.1:1234/repos/team/work/issues?state=open&sort=created&direction=desc&per_page=100&page=" + strconv.Itoa(calls)
				if r.Method != http.MethodGet || r.URL.String() != want || calls > 2 || calls != checks ||
					r.Header.Get("Authorization") != "Bearer "+issueTestSecret || r.Header.Get("X-HTTP-Method-Override") != "" {
					t.Fatalf("unexpected request or missing recheck on page %d", calls)
				}
				if calls == 1 {
					resp := issueReply(200, first)
					resp.Header.Add("Link", `<https://untrusted.example/elsewhere?page=8>; rel="next", <https://another.invalid/>; rel="last"`)
					return resp, nil
				}
				if timeout {
					return nil, context.DeadlineExceeded
				}
				resp := issueReply(200, second)
				resp.Header.Add("Link", `<https://another.invalid/>; rel="prev"`)
				return resp, nil
			})
			conn.Headers = map[string]string{"X-HTTP-Method-Override": "DELETE"}
			got, err := c.IssueSnapshot(t.Context(), conn, issueTestSecret, issueTestRepo, 5, func(context.Context) error {
				checks++
				return nil
			})
			if err != nil || got.Complete == timeout || (got.Gap != "") != timeout || checks != 2 || calls != 2 {
				t.Fatalf("snapshot=%+v err=%v checks=%d calls=%d", got, err, checks, calls)
			}
			for _, key := range []string{"ignored", "private text", "123456", issueTestSecret} {
				if strings.Contains(string(got.Rows), key) {
					t.Fatalf("unselected value %q leaked", key)
				}
			}
			out, err := p.Run(got.Rows)
			if err != nil {
				t.Fatal(err)
			}
			login := `{"key":"登录","count":2,"examples":[{"id":1,"url":"https://github.com/team/work/issues/1"},{"id":2,"url":"https://github.com/team/work/issues/2"}]}`
			pay := `{"key":"支付","count":1,"examples":[{"id":5,"url":"https://github.com/team/work/issues/5"}]}`
			pages, expected := 2, `{"input_count":7,"count":3,"groups":[`+login+","+pay+"]}"
			if timeout {
				pages, expected = 1, `{"input_count":4,"count":2,"groups":[`+login+"]}"
			}
			var a, b any
			if got.Pages != pages || json.Unmarshal(out, &a) != nil || json.Unmarshal([]byte(expected), &b) != nil || !reflect.DeepEqual(a, b) {
				t.Fatalf("pages=%d result=%s want=%s", got.Pages, out, expected)
			}
		})
	}
}

func TestIssueSnapshotBoundsAndRevocation(t *testing.T) {
	row := fixtureIssue(1, "", "2026-06-01T00:00:00Z")
	calls, checks := 0, 0
	c, conn := issueClient(func(r *http.Request) (*http.Response, error) {
		calls++
		resp := issueReply(200, "["+row+"]")
		resp.Header.Set("Link", `<https://invalid.example/>; rel=next`)
		return resp, nil
	})
	for _, repo := range []string{".", "./repo", "org/.", "../repo", "org/team/repo", "org/team?state=all", "org/%2F", " org/repo"} {
		if _, err := c.IssueSnapshot(t.Context(), conn, issueTestSecret, repo, 1); err == nil {
			t.Errorf("accepted invalid repo %s", repo)
		}
	}
	for _, limit := range []int{-1, 0, 6} {
		if _, err := c.IssueSnapshot(t.Context(), conn, issueTestSecret, issueTestRepo, limit); err == nil {
			t.Errorf("accepted invalid limit %d", limit)
		}
	}
	for _, bad := range []string{"http://api.github.com", "https://u:p@api.github.com", "https://github.com?x=1", "https://github.com/../admin"} {
		mismatch := conn
		mismatch.EndpointURL = bad
		if _, err := c.IssueSnapshot(t.Context(), mismatch, issueTestSecret, issueTestRepo, 1); err == nil {
			t.Errorf("accepted invalid URL %s", bad)
		}
	}
	if calls != 0 {
		t.Fatal("invalid request performed I/O")
	}
	got, err := c.IssueSnapshot(t.Context(), conn, issueTestSecret, issueTestRepo, 5)
	if err != nil || got.Complete || got.Gap == "" || got.Pages != 5 || calls != 5 || !strings.Contains(string(got.Rows), `"topic":null`) {
		t.Fatalf("limit not respected: %+v, %v", got, err)
	}
	calls = 0
	got, err = c.IssueSnapshot(t.Context(), conn, issueTestSecret, issueTestRepo, 5, func(context.Context) error {
		checks++
		if checks == 2 {
			return errors.New(issueTestSecret)
		}
		return nil
	})
	if !errors.Is(err, fs.ErrPermission) || calls != 1 || checks != 2 || len(got.Rows) != 0 || strings.Contains(err.Error(), issueTestSecret) {
		t.Fatalf("revoked approval: snapshot=%+v err=%v checks=%d calls=%d", got, err, checks, calls)
	}
}

func TestIssueSnapshotRejectsBadResponseWithoutLeak(t *testing.T) {
	row := fixtureIssue(1, "A", "2026-06-01T00:00:00Z")
	for _, tc := range []struct {
		status int
		body   string
	}{
		{302, issueTestSecret}, {403, issueTestSecret}, {500, issueTestSecret},
		{200, `null`}, {200, `[]{}`}, {200, `[{}]`},
		{200, "[" + strings.Replace(row, "/issues/1", "/issues/2", 1) + "]"},
		{200, "[" + strings.Replace(row, "github.com", "bad.example", 1) + "]"},
		{200, "[" + strings.Replace(row, "2026-06-01", "unknown", 1) + "]"},
		{200, "[" + strings.Replace(row, "case", issueTestSecret, 1) + "]"},
		{200, "[" + strings.Repeat(row+",", 100) + row + "]"},
		{200, "[]" + strings.Repeat(" ", issuePageBytes)},
	} {
		calls := 0
		c, conn := issueClient(func(*http.Request) (*http.Response, error) {
			calls++
			resp := issueReply(tc.status, tc.body)
			resp.Header.Set("Location", "https://untrusted.example/"+issueTestSecret)
			return resp, nil
		})
		got, err := c.IssueSnapshot(t.Context(), conn, issueTestSecret, issueTestRepo, 5)
		if calls != 1 || err == nil || len(got.Rows) > 0 || strings.Contains(err.Error(), issueTestSecret) {
			t.Errorf("unsafe response accepted or leaked, HTTP %d calls=%d err=%v", tc.status, calls, err)
		}
	}
}

func TestIssueSnapshotNeverMarksTruncatedRowsComplete(t *testing.T) {
	row := strings.Replace(fixtureIssue(1, "A", "2026-06-01T00:00:00Z"), "case", strings.Repeat("<", 512), 1)
	body := "[" + strings.Repeat(row+",", 99) + row + "]"
	calls := 0
	c, conn := issueClient(func(*http.Request) (*http.Response, error) {
		calls++
		resp := issueReply(200, body)
		resp.Header.Set("Link", `<https://unused.invalid/>; rel="next"`)
		return resp, nil
	})
	got, err := c.IssueSnapshot(t.Context(), conn, issueTestSecret, issueTestRepo, 5)
	var rows []issueRow
	if err != nil || got.Complete || got.Gap == "" || calls != 4 || got.Pages != 3 ||
		len(got.Rows) > issueRowsBytes || json.Unmarshal(got.Rows, &rows) != nil || len(rows) != 300 {
		t.Fatalf("pages=%d calls=%d rows=%d len=%d err=%v", got.Pages, calls, len(rows), len(got.Rows), err)
	}
}

func TestIssueSnapshotEmptyAndUncertainPagination(t *testing.T) {
	for _, malformed := range []bool{false, true} {
		c, conn := issueClient(func(*http.Request) (*http.Response, error) {
			resp := issueReply(200, "[]")
			if malformed {
				resp.Header.Set("Link", "unrecognized pagination")
			}
			return resp, nil
		})
		got, err := c.IssueSnapshot(t.Context(), conn, issueTestSecret, issueTestRepo, 1)
		if err != nil || got.Pages != 1 || got.Complete == malformed || (got.Gap != "") != malformed || string(got.Rows) != "[]" {
			t.Fatalf("snapshot=%+v err=%v", got, err)
		}
	}
}
