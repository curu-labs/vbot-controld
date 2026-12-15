package transport

import (
	"net/http/httptest"
	"testing"
)

func TestRequestOriginFromContext(t *testing.T) {
	cases := []struct {
		name    string
		host    string
		headers map[string]string
		want    string
	}{
		{"直连", "127.0.0.1:8787", nil, "http://127.0.0.1:8787"},
		{"经代理", "internal:8787", map[string]string{"X-Forwarded-Host": "vbot.example.com", "X-Forwarded-Proto": "https"}, "https://vbot.example.com"},
		{"非法主机", "bad host/x", nil, ""},
	}
	for _, c := range cases {
		r := httptest.NewRequest("GET", "/ws/client", nil)
		r.Host = c.host
		for k, v := range c.headers {
			r.Header.Set(k, v)
		}
		ctx := withRequestOrigin(r.Context(), r)
		if got := requestOriginFrom(ctx); got != c.want {
			t.Errorf("%s: got %q want %q", c.name, got, c.want)
		}
	}
	if got := requestOriginFrom(httptest.NewRequest("GET", "/", nil).Context()); got != "" {
		t.Errorf("没写入来源时应为空，得到 %q", got)
	}
}
