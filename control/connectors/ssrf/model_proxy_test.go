package ssrf

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestParseModelProxy(t *testing.T) {
	if p, err := ParseModelProxy("", ""); err != nil || p != nil {
		t.Fatal("must be disabled by default")
	}
	const local = "http://127.0.0.1:7890"
	for _, u := range []string{"", "https://127.0.0.1:7890", "http://localhost:7890", "http://192.168.1.1:3128", "http://127.0.0.1:0", "http://user:secret@127.0.0.1:7890", local + "/path", local + "?secret"} {
		if _, err := ParseModelProxy(u, "llm.example.org"); err == nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("invalid proxy address accepted or disclosed: %q", u)
		}
	}
	for _, host := range []string{"", "*", "*.example.org", "localhost", "test.local", "test.internal", "127.0.0.1", "198.18.0.53", "https://example.org", "example.org:443", "example.org,", "a..com"} {
		if _, err := ParseModelProxy(local, host); err == nil {
			t.Errorf("invalid proxy host accepted: %q", host)
		}
	}
	p, err := ParseModelProxy("http://[::1]:7890/", "LLM.example.org, api.example.org")
	if err != nil || !p.hosts["llm.example.org"] || !p.hosts["api.example.org"] {
		t.Fatalf("valid configuration rejected: %v", err)
	}
}

func TestModelProxyScope(t *testing.T) {
	p, err := ParseModelProxy("http://127.0.0.1:7890", "llm.example.org")
	if err != nil {
		t.Fatal(err)
	}
	c := NewModelHTTPClient(time.Second, false, p)
	tr := c.Transport.(*modelTransport)
	const host = "llm.example.org"
	const target = "https://" + host
	fake := netip.MustParseAddr("198.18.0.53")
	if !IsBlockedIP(fake) {
		t.Fatal("Fake-IP must remain blocked by the general policy")
	}
	for _, tt := range []struct {
		url, override string
		answers       []string
		want          *http.Transport
	}{
		{target, "", []string{"198.18.0.53"}, tr.tunnel},
		{target + ":443/anthropic/v1/messages", "", []string{"::ffff:198.19.0.2"}, tr.tunnel},
		{target, "", []string{"8.8.8.8"}, tr.direct},
		{target, "", []string{"198.18.0.53", "169.254.169.254"}, nil},
		{target, "", []string{"127.0.0.1"}, nil},
		{target, "", []string{"::1", "198.18.0.53"}, nil},
		{target + ":8080", "", nil, nil},
		{"http://" + host, "", nil, nil},
		{"https://user@" + host, "", nil, nil},
		{target, "other.example.org", nil, nil},
		{target + ".evil.example.org", "", nil, tr.direct},
		{"https://sub." + host, "", nil, tr.direct},
		{"https://198.18.0.53", "", nil, tr.direct},
	} {
		tr.lookup = func(_ context.Context, _, name string) ([]netip.Addr, error) {
			if name != host || tt.answers == nil {
				t.Fatalf("unexpected lookup for %q (%q)", name, tt.url)
			}
			var addrs []netip.Addr
			for _, a := range tt.answers {
				addrs = append(addrs, netip.MustParseAddr(a))
			}
			return addrs, nil
		}
		req := httptest.NewRequest(http.MethodGet, tt.url, nil)
		if tt.override != "" {
			req.Host = tt.override
		}
		got, err := tr.route(req)
		if got != tt.want || (tt.want == nil && !errors.Is(err, ErrSSRFBlocked)) || (tt.want != nil && err != nil) {
			t.Errorf("route %s (%v): transport=%p want %p, err=%v", tt.url, tt.answers, got, tt.want, err)
		}
	}
	if _, err := tr.tunnel.DialContext(context.Background(), "tcp", "127.0.0.1:80"); !errors.Is(err, ErrSSRFBlocked) {
		t.Errorf("proxy socket not pinned: %v", err)
	}
}

func TestModelProxyConnectByName(t *testing.T) {
	seen := make(chan string, 2)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-api-key") != "" || r.Header.Get("Authorization") != "" {
			t.Error("model credentials in CONNECT headers")
		}
		seen <- r.Method + " " + r.Host
		http.Error(w, "test refusal", http.StatusForbidden)
	}))
	defer proxy.Close()
	p, err := ParseModelProxy(proxy.URL, "llm.example.org")
	if err != nil {
		t.Fatal(err)
	}
	c := NewModelHTTPClient(2*time.Second, false, p)
	c.Transport.(*modelTransport).lookup = func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("198.18.0.53")}, nil
	}
	for method, path := range map[string]string{"GET": "models", "POST": "messages"} {
		req, _ := http.NewRequest(method, "https://llm.example.org/anthropic/v1/"+path, nil)
		req.Header.Set("x-api-key", "test-key")
		if resp, err := c.Do(req); err == nil {
			resp.Body.Close()
			t.Fatal("proxy refused CONNECT but request succeeded")
		}
		select {
		case got := <-seen:
			if got != "CONNECT llm.example.org:443" {
				t.Errorf("unexpected tunnel destination %q", got)
			}
		default:
			t.Fatal("did not use local proxy")
		}
	}
}

func TestModelClientRedirectOrigin(t *testing.T) {
	c := NewModelHTTPClient(time.Second, false, nil)
	via := []*http.Request{httptest.NewRequest("GET", "https://llm.example.org/start", nil)}
	for _, target := range []string{"https://else.example.org", "http://llm.example.org", "https://llm.example.org:8443"} {
		if err := c.CheckRedirect(httptest.NewRequest("GET", target, nil), via); !errors.Is(err, ErrSSRFBlocked) {
			t.Errorf("cross-origin redirect %q: %v", target, err)
		}
	}
	if err := c.CheckRedirect(httptest.NewRequest("GET", "https://llm.example.org/v1/models", nil), via); err != nil {
		t.Errorf("same-origin redirect: %v", err)
	}
}
