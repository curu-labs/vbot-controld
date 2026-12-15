package ecosystem

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/control/connectors/ssrf"
)

const anonymousBodyLimit = 256 << 10

// The public transport and the stored-connection transport must not share
// credentials, sessions, cookies or proxy policy. Use a smaller body budget
// than the authenticated client, including for chunked and SSE responses.
type boundedMCPTransport struct{ http.RoundTripper }

func (t boundedMCPTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.RoundTripper.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if resp.ContentLength > anonymousBodyLimit {
		resp.Body.Close()
		return nil, ErrMCPUnavailable
	}
	limited := io.LimitReader(resp.Body, anonymousBodyLimit+1)
	if strings.HasPrefix(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream") {
		resp.Body = struct {
			io.Reader
			io.Closer
		}{limited, resp.Body}
		return resp, nil
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(limited)
	if err != nil || len(raw) > anonymousBodyLimit {
		return nil, ErrMCPUnavailable
	}
	resp.Body = io.NopCloser(bytes.NewReader(raw))
	return resp, nil
}

// PublicMCP starts a fresh anonymous session. With no tool it returns the
// first list page. Otherwise verify must authorize that exact page before
// the single tools/call. No retry or automatic pagination is performed.
// A custom nonstandard RoundTripper is reserved for in-memory tests.
func PublicMCP(ctx context.Context, client *http.Client, endpoint, name string, args json.RawMessage, verify func(json.RawMessage) error) (json.RawMessage, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.User != nil || strings.ContainsAny(endpoint, "?#") {
		return nil, ErrMCPUnavailable
	}
	if _, err := ssrf.ValidateExternalEndpoint(endpoint, false); err != nil {
		return nil, ErrMCPUnavailable
	}
	if name != "" && (verify == nil || len(args) > 32<<10 || !json.Valid(args) || bytes.TrimSpace(args)[0] != '{') {
		return nil, ErrMCPNotGranted
	}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	h := ssrf.NewSafeHTTPClient(12*time.Second, false)
	transport := h.Transport.(*http.Transport)
	transport.Proxy = nil
	transport.MaxResponseHeaderBytes = 64 << 10
	defer transport.CloseIdleConnections()
	if client != nil && client.Transport != nil {
		if _, standard := client.Transport.(*http.Transport); !standard {
			h.Transport = client.Transport
		}
	}
	h.Transport = boundedMCPTransport{h.Transport}
	store := &AppStore{httpClient: h}
	session := &streamableMcpSession{url: endpoint}
	fail := func(err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if errors.Is(err, ErrMCPCredentials) {
			return ErrMCPCredentials
		}
		return ErrMCPUnavailable
	}
	if err := store.ensureInitialized(ctx, session, nil); err != nil {
		return nil, fail(err)
	}
	listing, err := store.postStreamableRPC(ctx, session, nil, "tools/list", nil, false)
	if err != nil {
		return nil, fail(err)
	}
	if name == "" {
		return listing, nil
	}
	if err := verify(listing); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	result, err := store.postStreamableRPC(ctx, session, nil, "tools/call", map[string]any{"name": name, "arguments": args}, false)
	if err != nil {
		return nil, fail(err)
	}
	return result, nil
}
