package service

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// 下载、解压的上限（docs/design/hub-remote-sync.md §3.1、§3.2）。
const (
	hubDownloadTimeout  = 60 * time.Second
	hubArchiveHost      = "codeload.github.com"
	hubMaxArchiveBytes  = 10 << 20 // 压缩包本身
	hubMaxUnpackedBytes = 50 << 20 // 解压后的总量（含被忽略的文件）
	hubMaxKeptBytes     = 10 << 20 // 实际解出的文件合计
	hubMaxFileBytes     = 2 << 20
	hubMaxEntries       = 5000
)

// hubArchivePathRE 是解压白名单：只认这几个目录下的一层文件，`../`、绝对路径天然进不来。
var hubArchivePathRE = regexp.MustCompile(`^(catalog\.json|bots/[^/]+\.json|skills/[^/]+\.md|mcp/[^/]+\.json|mcp/icons/[^/]+\.svg|plugins/[^/]+\.json)$`)

// hubSettings is the effective hub source (token already decrypted).
type hubSettings struct {
	Repo, Ref, Token string
	PollIntervalSec  int
}

// hubSnapshot is one downloaded and extracted hub archive.
type hubSnapshot struct {
	Dir            string // 临时目录，用完由调用方删除
	Commit         string // 从压缩包文件头读出的提交编号
	TokenExpiresAt string // GitHub 返回的令牌过期时间（只有配了令牌才有）
}

// hubArchiveURL：没配令牌直接走 codeload；配了令牌走 API，由 GitHub 跳转到 codeload 的临时地址。
func hubArchiveURL(s hubSettings) string {
	if s.Token != "" {
		return "https://api.github.com/repos/" + s.Repo + "/tarball/" + s.Ref
	}
	return "https://" + hubArchiveHost + "/" + s.Repo + "/tar.gz/" + s.Ref
}

// downloadHub fetches the archive for the configured repo/ref and extracts the whitelisted files into a temp dir.
func (cp *ControlPlane) downloadHub(ctx context.Context, s hubSettings) (snap hubSnapshot, err error) {
	rt := cp.HubTransport
	if rt == nil {
		rt = http.DefaultTransport.(*http.Transport).Clone()
	}
	client := &http.Client{
		Transport: rt,
		Timeout:   hubDownloadTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > 2 || req.URL.Scheme != "https" || req.URL.Host != hubArchiveHost {
				return fmt.Errorf("拒绝跳转到 %s", req.URL.Host)
			}
			// Go 跳转到其他域名时会自动去掉 Authorization，令牌不会发给 codeload。
			snap.TokenExpiresAt = req.Response.Header.Get("github-authentication-token-expiration")
			return nil
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, hubArchiveURL(s), nil)
	if err != nil {
		return snap, err
	}
	if s.Token != "" {
		req.Header.Set("Authorization", "Bearer "+s.Token)
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	}
	resp, err := client.Do(req)
	if err != nil {
		return snap, redactURLError(err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return snap, fmt.Errorf("下载 %s@%s 失败：仓库或分支不存在（私有仓库需要配置令牌）", s.Repo, s.Ref)
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return snap, fmt.Errorf("下载 %s@%s 失败：HTTP %d，令牌无效、过期或没有读取权限", s.Repo, s.Ref, resp.StatusCode)
	case resp.StatusCode != http.StatusOK:
		return snap, fmt.Errorf("下载 %s@%s 失败：HTTP %d", s.Repo, s.Ref, resp.StatusCode)
	}
	dir, err := os.MkdirTemp("", "vbot-hub-")
	if err != nil {
		return snap, err
	}
	commit, err := extractHubArchive(http.MaxBytesReader(nil, resp.Body, hubMaxArchiveBytes), dir)
	if err != nil {
		_ = os.RemoveAll(dir)
		return snap, fmt.Errorf("解压 %s@%s 失败：%w", s.Repo, s.Ref, redactURLError(err))
	}
	snap.Dir, snap.Commit = dir, commit
	return snap, nil
}

// extractHubArchive unpacks whitelisted regular files from a GitHub tar.gz into dir, stripping the
// top-level `<owner>-<repo>-<sha>/` folder, and returns the commit sha from the pax global header.
func extractHubArchive(r io.Reader, dir string) (string, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return "", err
	}
	defer gz.Close()
	tr := tar.NewReader(http.MaxBytesReader(nil, io.NopCloser(gz), hubMaxUnpackedBytes))
	var commit string
	var kept int64
	for entries := 0; ; entries++ {
		if entries > hubMaxEntries {
			return "", fmt.Errorf("压缩包条目超过 %d 个", hubMaxEntries)
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return commit, nil
		}
		if err != nil {
			return "", err
		}
		if hdr.Typeflag == tar.TypeXGlobalHeader {
			commit = hdr.PAXRecords["comment"]
			continue
		}
		_, name, _ := strings.Cut(hdr.Name, "/")
		if !hubArchivePathRE.MatchString(name) {
			continue
		}
		if hdr.Typeflag != tar.TypeReg {
			return "", fmt.Errorf("%s 不是普通文件", name)
		}
		if hdr.Size > hubMaxFileBytes {
			return "", fmt.Errorf("%s 超过 %d 字节", name, hubMaxFileBytes)
		}
		if kept += hdr.Size; kept > hubMaxKeptBytes {
			return "", fmt.Errorf("解出的文件合计超过 %d 字节", hubMaxKeptBytes)
		}
		raw, err := io.ReadAll(tr)
		if err != nil {
			return "", err
		}
		dst := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return "", err
		}
		if err := os.WriteFile(dst, raw, 0o644); err != nil {
			return "", err
		}
	}
}

// redactURLError drops the query string from URLs in errors: GitHub's redirect to codeload carries a one-time credential.
func redactURLError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		if u, perr := url.Parse(ue.URL); perr == nil {
			u.RawQuery = ""
			ue.URL = u.String()
		}
	}
	return err
}
