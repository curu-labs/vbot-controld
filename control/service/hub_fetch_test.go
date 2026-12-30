package service

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type tarEntry struct {
	name string
	body string
	typ  byte // 0 = regular file
}

func buildHubTarball(t *testing.T, commit string, entries ...tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if commit != "" {
		if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeXGlobalHeader, Name: "pax_global_header", PAXRecords: map[string]string{"comment": commit}}); err != nil {
			t.Fatal(err)
		}
	}
	for _, e := range entries {
		typ := e.typ
		if typ == 0 {
			typ = tar.TypeReg
		}
		hdr := &tar.Header{Typeflag: typ, Name: "org-hub-abc1234/" + e.name, Mode: 0o644}
		if typ == tar.TypeReg {
			hdr.Size = int64(len(e.body))
		} else {
			hdr.Linkname = "/etc/passwd"
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if typ == tar.TypeReg {
			_, _ = tw.Write([]byte(e.body))
		}
	}
	_ = tw.Close()
	_ = gz.Close()
	return buf.Bytes()
}

// fakeGitHub answers by URL; every request (including redirect hops) is recorded.
type fakeGitHub struct {
	handle func(req *http.Request) *http.Response
	seen   []*http.Request
}

func (f *fakeGitHub) RoundTrip(req *http.Request) (*http.Response, error) {
	f.seen = append(f.seen, req)
	return f.handle(req), nil
}

func httpResp(req *http.Request, status int, body []byte, hdr map[string]string) *http.Response {
	h := http.Header{}
	for k, v := range hdr {
		h.Set(k, v)
	}
	return &http.Response{StatusCode: status, Header: h, Body: io.NopCloser(bytes.NewReader(body)), Request: req}
}

func TestDownloadHubExtractsOnlyWhitelistedFiles(t *testing.T) {
	tarball := buildHubTarball(t, "3e01202355c866b0aef85d17c6965613e1866076",
		tarEntry{name: "catalog.json", body: "{}"},
		tarEntry{name: "bots/a.json", body: "{}"},
		tarEntry{name: "skills/s.md", body: "x"},
		tarEntry{name: "mcp/m.json", body: "{}"},
		tarEntry{name: "mcp/icons/m.svg", body: "<svg/>"},
		tarEntry{name: "plugins/p.json", body: "{}"},
		// 以下都不在白名单里，必须被忽略而不是报错或写出去。
		tarEntry{name: "README.md", body: "hi"},
		tarEntry{name: "bots/sub/deep.json", body: "{}"},
		tarEntry{name: "../escape.json", body: "{}"},
		tarEntry{name: "scripts/validate.mjs", body: "x"},
		tarEntry{name: "bots/link.txt", typ: tar.TypeSymlink},
	)
	gh := &fakeGitHub{handle: func(req *http.Request) *http.Response { return httpResp(req, 200, tarball, nil) }}
	cp := &ControlPlane{HubTransport: gh}
	snap, err := cp.downloadHub(context.Background(), hubSettings{Repo: "org/hub", Ref: "main"})
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(snap.Dir)
	if got := gh.seen[0].URL.String(); got != "https://codeload.github.com/org/hub/tar.gz/main" {
		t.Fatalf("url = %s", got)
	}
	if gh.seen[0].Header.Get("Authorization") != "" {
		t.Fatal("anonymous download must not send Authorization")
	}
	if snap.Commit != "3e01202355c866b0aef85d17c6965613e1866076" {
		t.Fatalf("commit = %q", snap.Commit)
	}
	var got []string
	_ = filepath.WalkDir(snap.Dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			rel, _ := filepath.Rel(snap.Dir, p)
			got = append(got, filepath.ToSlash(rel))
		}
		return nil
	})
	if strings.Join(got, ",") != "bots/a.json,catalog.json,mcp/icons/m.svg,mcp/m.json,plugins/p.json,skills/s.md" {
		t.Fatalf("extracted = %v", got)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(snap.Dir), "escape.json")); err == nil {
		t.Fatal("path traversal entry was written")
	}
}

func TestExtractHubArchiveLimits(t *testing.T) {
	cases := map[string][]tarEntry{
		"白名单路径上是软链接": {{name: "bots/a.json", typ: tar.TypeSymlink}},
		"单个文件过大":     {{name: "bots/a.json", body: strings.Repeat("x", hubMaxFileBytes+1)}},
	}
	for name, entries := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if _, err := extractHubArchive(bytes.NewReader(buildHubTarball(t, "c", entries...)), dir); err == nil {
				t.Fatal("expected rejection")
			}
		})
	}
	t.Run("文件合计过大", func(t *testing.T) {
		var entries []tarEntry
		for i := 0; i < 6; i++ {
			entries = append(entries, tarEntry{name: "skills/" + string(rune('a'+i)) + ".md", body: strings.Repeat("x", hubMaxFileBytes)})
		}
		if _, err := extractHubArchive(bytes.NewReader(buildHubTarball(t, "c", entries...)), t.TempDir()); err == nil {
			t.Fatal("expected total size rejection")
		}
	})
	t.Run("条目太多", func(t *testing.T) {
		var entries []tarEntry
		for i := 0; i <= hubMaxEntries+1; i++ {
			entries = append(entries, tarEntry{name: "docs/x", body: ""})
		}
		if _, err := extractHubArchive(bytes.NewReader(buildHubTarball(t, "c", entries...)), t.TempDir()); err == nil {
			t.Fatal("expected entry count rejection")
		}
	})
	t.Run("不是 gzip", func(t *testing.T) {
		if _, err := extractHubArchive(strings.NewReader("not a tarball"), t.TempDir()); err == nil {
			t.Fatal("expected gzip error")
		}
	})
}

func TestDownloadHubWithTokenRedirectsWithoutLeakingIt(t *testing.T) {
	tarball := buildHubTarball(t, "c", tarEntry{name: "catalog.json", body: "{}"})
	const secret = "ghp_super_secret_token_value_123456"
	gh := &fakeGitHub{handle: func(req *http.Request) *http.Response {
		if req.URL.Host == "api.github.com" {
			return httpResp(req, http.StatusFound, nil, map[string]string{
				"Location":                               "https://codeload.github.com/org/hub/legacy.tar.gz/main?token=ONE_TIME",
				"github-authentication-token-expiration": "2027-01-01 00:00:00 UTC",
			})
		}
		return httpResp(req, 200, tarball, nil)
	}}
	cp := &ControlPlane{HubTransport: gh}
	snap, err := cp.downloadHub(context.Background(), hubSettings{Repo: "org/hub", Ref: "main", Token: secret})
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(snap.Dir)
	if len(gh.seen) != 2 || gh.seen[0].URL.String() != "https://api.github.com/repos/org/hub/tarball/main" {
		t.Fatalf("requests = %v", gh.seen)
	}
	if gh.seen[0].Header.Get("Authorization") != "Bearer "+secret {
		t.Fatal("API request should carry the token")
	}
	if gh.seen[1].Header.Get("Authorization") != "" {
		t.Fatal("the token must not follow the redirect to codeload")
	}
	if snap.TokenExpiresAt != "2027-01-01 00:00:00 UTC" {
		t.Fatalf("expiry = %q", snap.TokenExpiresAt)
	}
}

func TestDownloadHubRefusesForeignRedirectAndHidesOneTimeCredential(t *testing.T) {
	gh := &fakeGitHub{handle: func(req *http.Request) *http.Response {
		return httpResp(req, http.StatusFound, nil, map[string]string{"Location": "https://evil.example/steal?token=ONE_TIME"})
	}}
	cp := &ControlPlane{HubTransport: gh}
	_, err := cp.downloadHub(context.Background(), hubSettings{Repo: "org/hub", Ref: "main", Token: "tok"})
	if err == nil || len(gh.seen) != 1 {
		t.Fatalf("redirect to another host must be refused: err=%v requests=%d", err, len(gh.seen))
	}

	// 跳转后的下载失败，报错里不能带一次性凭据（query 里的 token）。
	gh = &fakeGitHub{handle: func(req *http.Request) *http.Response {
		if req.URL.Host == "api.github.com" {
			return httpResp(req, http.StatusFound, nil, map[string]string{"Location": "https://codeload.github.com/org/hub/legacy.tar.gz/main?token=ONE_TIME"})
		}
		return httpResp(req, 200, []byte("garbage"), nil)
	}}
	cp = &ControlPlane{HubTransport: gh}
	_, err = cp.downloadHub(context.Background(), hubSettings{Repo: "org/hub", Ref: "main", Token: "tok"})
	if err == nil {
		t.Fatal("garbage archive must fail")
	}
	if strings.Contains(err.Error(), "ONE_TIME") {
		t.Fatalf("error leaks the one-time credential: %v", err)
	}
}

func TestDownloadHubHTTPErrorsAreExplained(t *testing.T) {
	for status, want := range map[int]string{404: "不存在", 401: "令牌", 403: "令牌", 500: "HTTP 500"} {
		gh := &fakeGitHub{handle: func(req *http.Request) *http.Response { return httpResp(req, status, nil, nil) }}
		cp := &ControlPlane{HubTransport: gh}
		_, err := cp.downloadHub(context.Background(), hubSettings{Repo: "org/hub", Ref: "main"})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("status %d: err = %v, want mention of %q", status, err, want)
		}
	}
}
