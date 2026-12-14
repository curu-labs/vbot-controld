package gitforge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/control/connectors/ssrf"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
)

var repoFormatRe = regexp.MustCompile(`^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$`)

type PullRequestFile struct {
	Filename  string `json:"filename"`
	Status    string `json:"status"`
	Additions int    `json:"additions"`
	Deletions int    `json:"deletions"`
	Patch     string `json:"patch,omitempty"`
}

type PullRequestView struct {
	Number       int                 `json:"number"`
	Title        string              `json:"title"`
	State        string              `json:"state"`
	HTMLURL      string              `json:"html_url"`
	Author       string              `json:"author"`
	BaseBranch   string              `json:"base_branch"`
	HeadBranch   string              `json:"head_branch"`
	Body         string              `json:"body"`
	Files        []PullRequestFile   `json:"files"`
	PriorThreads []PriorReviewThread `json:"prior_threads,omitempty"`
}

type InlineReviewComment struct {
	Path string `json:"path"`
	Line int    `json:"line"`
	Body string `json:"body"`
}

type CreateReviewInput struct {
	Repo     string                `json:"repo"` // owner/repo
	PRNumber int                   `json:"pr_number"`
	Event    string                `json:"event"` // COMMENT | REQUEST_CHANGES | APPROVE
	Body     string                `json:"body"`
	Comments []InlineReviewComment `json:"comments,omitempty"`
}

func ValidateRepoSlug(repo string) (string, string, error) {
	trimmed := strings.TrimSpace(repo)
	if !repoFormatRe.MatchString(trimmed) || strings.Contains(trimmed, "..") {
		return "", "", fmt.Errorf("invalid repo %q (expected owner/repo)", repo)
	}
	parts := strings.SplitN(trimmed, "/", 2)
	return parts[0], parts[1], nil
}

type Client struct {
	httpClient *http.Client
}

func NewClient(allowPrivate bool) *Client {
	return &Client{
		httpClient: ssrf.NewSafeHTTPClient(45*time.Second, allowPrivate),
	}
}

func resolveAPIBase(conn ecosystem.AppConnection) string {
	u := strings.TrimRight(strings.TrimSpace(conn.EndpointURL), "/")
	if conn.Kind == ecosystem.ConnKindGitea && !strings.HasSuffix(u, "/api/v1") {
		return u + "/api/v1"
	}
	if u == "" {
		return "https://api.github.com"
	}
	return u
}

func (c *Client) doJSON(ctx context.Context, conn ecosystem.AppConnection, secret, method, fullURL string, reqBody any, out any) error {
	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, fullURL, bodyReader)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range conn.Headers {
		if !ecosystem.IsReservedHeader(k) {
			req.Header.Set(k, v)
		}
	}
	if secret != "" {
		hdr := conn.AuthHeader
		if hdr == "" {
			hdr = "Authorization"
		}
		prefix := conn.AuthPrefix
		if prefix == "" && conn.Kind == ecosystem.ConnKindGitea {
			prefix = "token "
		} else if prefix == "" {
			prefix = "Bearer "
		}
		req.Header.Set(hdr, prefix+secret)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	limited := io.LimitReader(resp.Body, 8<<20)
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(limited, 2048))
		return fmt.Errorf("%s API %s %s failed (HTTP %d): %s", conn.Kind, method, fullURL, resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	if out != nil {
		return json.NewDecoder(limited).Decode(out)
	}
	return nil
}

// FetchPullRequest retrieves PR metadata and changed files/patches strictly from the Control Plane.
func (c *Client) FetchPullRequest(ctx context.Context, conn ecosystem.AppConnection, secret, repo string, prNumber int) (PullRequestView, error) {
	owner, name, err := ValidateRepoSlug(repo)
	if err != nil {
		return PullRequestView{}, err
	}
	if prNumber <= 0 {
		return PullRequestView{}, errors.New("pr_number must be > 0")
	}
	base := resolveAPIBase(conn)

	var prResp struct {
		Number  int    `json:"number"`
		Title   string `json:"title"`
		State   string `json:"state"`
		HTMLURL string `json:"html_url"`
		Body    string `json:"body"`
		User    struct {
			Login string `json:"login"`
		} `json:"user"`
		Base struct {
			Ref string `json:"ref"`
		} `json:"base"`
		Head struct {
			Ref string `json:"ref"`
		} `json:"head"`
	}
	prURL := fmt.Sprintf("%s/repos/%s/%s/pulls/%d", base, url.PathEscape(owner), url.PathEscape(name), prNumber)
	if err := c.doJSON(ctx, conn, secret, http.MethodGet, prURL, nil, &prResp); err != nil {
		return PullRequestView{}, err
	}

	var filesResp []PullRequestFile
	filesURL := fmt.Sprintf("%s/repos/%s/%s/pulls/%d/files", base, url.PathEscape(owner), url.PathEscape(name), prNumber)
	_ = c.doJSON(ctx, conn, secret, http.MethodGet, filesURL, nil, &filesResp)

	priorThreads, _ := c.ListUnresolvedReviewThreads(ctx, conn, secret, repo, prNumber)

	return PullRequestView{
		Number:       prResp.Number,
		Title:        prResp.Title,
		State:        prResp.State,
		HTMLURL:      prResp.HTMLURL,
		Author:       prResp.User.Login,
		BaseBranch:   prResp.Base.Ref,
		HeadBranch:   prResp.Head.Ref,
		Body:         prResp.Body,
		Files:        filesResp,
		PriorThreads: priorThreads,
	}, nil
}

// SubmitReview posts a Pull Request review (`COMMENT` / `REQUEST_CHANGES` / `APPROVE`) via GitHub or Gitea API.
func (c *Client) SubmitReview(ctx context.Context, conn ecosystem.AppConnection, secret string, in CreateReviewInput) (string, error) {
	owner, name, err := ValidateRepoSlug(in.Repo)
	if err != nil {
		return "", err
	}
	if in.PRNumber <= 0 {
		return "", errors.New("pr_number must be > 0")
	}
	event := strings.ToUpper(strings.TrimSpace(in.Event))
	if event == "" {
		event = "COMMENT"
	}
	switch event {
	case "COMMENT", "REQUEST_CHANGES", "APPROVE":
	default:
		return "", fmt.Errorf("unsupported review event %q", in.Event)
	}

	base := resolveAPIBase(conn)
	revURL := fmt.Sprintf("%s/repos/%s/%s/pulls/%d/reviews", base, url.PathEscape(owner), url.PathEscape(name), in.PRNumber)
	payload := map[string]any{
		"event": event,
		"body":  in.Body,
	}
	if len(in.Comments) > 0 {
		comments := make([]map[string]any, 0, len(in.Comments))
		for _, ic := range in.Comments {
			if strings.TrimSpace(ic.Path) == "" || strings.TrimSpace(ic.Body) == "" || ic.Line <= 0 {
				continue
			}
			if conn.Kind == ecosystem.ConnKindGitea {
				comments = append(comments, map[string]any{
					"path":         ic.Path,
					"new_position": ic.Line,
					"body":         ic.Body,
				})
			} else {
				comments = append(comments, map[string]any{
					"path": ic.Path,
					"line": ic.Line,
					"side": "RIGHT",
					"body": ic.Body,
				})
			}
		}
		if len(comments) > 0 {
			payload["comments"] = comments
		}
	}

	var out struct {
		ID      int64  `json:"id"`
		HTMLURL string `json:"html_url"`
	}
	if err := c.doJSON(ctx, conn, secret, http.MethodPost, revURL, payload, &out); err != nil {
		return "", err
	}
	if out.HTMLURL != "" {
		return out.HTMLURL, nil
	}
	return fmt.Sprintf("%s/pulls/%d#pullrequestreview-%d", strings.TrimSuffix(base, "/api/v1"), in.PRNumber, out.ID), nil
}
