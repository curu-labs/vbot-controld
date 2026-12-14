package ssrf

import (
	"errors"
	"net/netip"
	"testing"
)

func TestIsBlockedIP(t *testing.T) {
	blocked := []string{"127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254",
		"100.64.0.1", "0.0.0.0", "224.0.0.1", "::1", "fc00::1", "fe80::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1"}
	for _, s := range blocked {
		if !IsBlockedIP(netip.MustParseAddr(s)) {
			t.Errorf("%s should be blocked", s)
		}
	}
	for _, s := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"} {
		if IsBlockedIP(netip.MustParseAddr(s)) {
			t.Errorf("%s should be allowed", s)
		}
	}
}

func TestValidateExternalEndpoint(t *testing.T) {
	for _, bad := range []string{"", "ftp://example.com", "https://user:pw@example.com", "https://",
		"http://localhost:8080", "http://a.localhost", "http://svc.internal", "http://169.254.169.254/latest",
		"http://127.0.0.1", "http://[::1]:80"} {
		if _, err := ValidateExternalEndpoint(bad, false); err == nil {
			t.Errorf("%q should be rejected", bad)
		}
	}
	if _, err := ValidateExternalEndpoint("http://127.0.0.1:9", false); !errors.Is(err, ErrSSRFBlocked) {
		t.Errorf("loopback error should wrap ErrSSRFBlocked, got %v", err)
	}
	if got, err := ValidateExternalEndpoint(" https://api.example.com/mcp ", false); err != nil || got != "https://api.example.com/mcp" {
		t.Errorf("public https = %q, %v", got, err)
	}
	if _, err := ValidateExternalEndpoint("http://127.0.0.1:9", true); err != nil {
		t.Errorf("allowPrivate should permit loopback: %v", err)
	}
}

func TestSafeClientBlocksLoopbackDial(t *testing.T) {
	c := NewSafeHTTPClient(0, false)
	resp, err := c.Get("http://127.0.0.1:1/")
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("dial to loopback must be blocked")
	}
	if !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("want ErrSSRFBlocked, got %v", err)
	}
}
