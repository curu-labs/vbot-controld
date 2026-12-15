package ssrf

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// ModelProxy is a server-side policy, never supplied by a model, user or tool.
// The local proxy resolves the CONNECT hostname. TLS remains end-to-end.
type ModelProxy struct {
	address string
	hosts   map[string]bool
}

var (
	fakeIPRange  = netip.MustParsePrefix("198.18.0.0/15")
	modelDNSName = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

// ParseModelProxy requires both settings or neither. Do not print malformed
// URLs in errors: they may contain credentials.
func ParseModelProxy(rawURL, rawHosts string) (*ModelProxy, error) {
	rawURL, rawHosts = strings.TrimSpace(rawURL), strings.TrimSpace(rawHosts)
	if rawURL == "" && rawHosts == "" {
		return nil, nil
	}
	address, ok := strings.CutPrefix(strings.TrimSuffix(rawURL, "/"), "http://")
	endpoint, err := netip.ParseAddrPort(address)
	if !ok || err != nil || endpoint.Port() == 0 || endpoint.Addr().Zone() != "" || !endpoint.Addr().IsLoopback() {
		return nil, errors.New("VBOT_LLM_FAKE_IP_PROXY requires http://<loopback IP>:<port>")
	}
	p := &ModelProxy{address: endpoint.String(), hosts: make(map[string]bool)}
	for _, raw := range strings.Split(rawHosts, ",") {
		host := strings.ToLower(strings.TrimSpace(raw))
		if len(host) > 253 || !modelDNSName.MatchString(host) || strings.HasSuffix(host, ".local") ||
			strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".internal") {
			return nil, errors.New("VBOT_LLM_FAKE_IP_HOSTS requires comma-separated exact public DNS names")
		}
		p.hosts[host] = true
	}
	return p, nil
}

// NewModelHTTPClient scopes the exception to BYOK probes and inference. Only
// the tunnel transport can dial the configured socket, never a user URL.
func NewModelHTTPClient(timeout time.Duration, allowPrivate bool, p *ModelProxy) *http.Client {
	c := NewSafeHTTPClient(timeout, allowPrivate)
	check := c.CheckRedirect
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		// Go can forward x-api-key across origins on redirects.
		first := via[0].URL
		if req.URL.Scheme != first.Scheme || !strings.EqualFold(req.URL.Host, first.Host) || req.URL.User != nil {
			return ErrSSRFBlocked
		}
		return check(req, via)
	}
	if p == nil {
		return c
	}
	direct := c.Transport.(*http.Transport)
	tunnel := direct.Clone()
	tunnel.Proxy = http.ProxyURL(&url.URL{Scheme: "http", Host: p.address})
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	tunnel.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != p.address {
			return nil, ErrSSRFBlocked
		}
		return dialer.DialContext(ctx, network, p.address)
	}
	c.Transport = &modelTransport{policy: p, direct: direct, tunnel: tunnel, lookup: net.DefaultResolver.LookupNetIP}
	return c
}

type modelTransport struct {
	policy         *ModelProxy
	direct, tunnel *http.Transport
	lookup         func(context.Context, string, string) ([]netip.Addr, error)
}

func (t *modelTransport) CloseIdleConnections() {
	t.direct.CloseIdleConnections()
	t.tunnel.CloseIdleConnections()
}

func (t *modelTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	transport, err := t.route(req)
	if err != nil {
		if req.Body != nil {
			req.Body.Close()
		}
		return nil, err
	}
	return transport.RoundTrip(req)
}

func (t *modelTransport) route(req *http.Request) (*http.Transport, error) {
	u := req.URL
	host := strings.ToLower(u.Hostname())
	if !t.policy.hosts[host] {
		return t.direct, nil
	}
	authority := strings.ToLower(u.Host)
	if u.Scheme != "https" || (authority != host && authority != host+":443") ||
		u.User != nil || u.Opaque != "" || (req.Host != "" && !strings.EqualFold(req.Host, u.Host)) {
		return nil, ErrSSRFBlocked
	}
	ips, err := t.lookup(req.Context(), "ip", host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, errors.New("no IP addresses resolved for model gateway")
	}
	useProxy := false
	for _, ip := range ips {
		if fakeIPRange.Contains(ip.Unmap()) {
			useProxy = true
		} else if IsBlockedIP(ip) {
			return nil, ErrSSRFBlocked
		}
	}
	if useProxy {
		return t.tunnel, nil
	}
	// Public DNS continues through the ordinary IP checks at dial time.
	return t.direct, nil
}
