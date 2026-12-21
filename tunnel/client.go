package tunnel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/hashicorp/yamux"
)

const (
	// DefaultDesktopTunnelPath is the WebSocket endpoint path on controld for desktop reverse tunnels.
	DefaultDesktopTunnelPath = "/ws/desktop-tunnel"
	defaultTargetDialTimeout = 5 * time.Second
	minReconnectBackoff      = 500 * time.Millisecond
	maxReconnectBackoff      = 15 * time.Second
	authErrorBackoff         = 2 * time.Minute
)

type dialStatusError struct {
	StatusCode int
	Err        error
}

func (e *dialStatusError) Error() string {
	return fmt.Sprintf("dial desktop tunnel (status=%d): %v", e.StatusCode, e.Err)
}

func (e *dialStatusError) Unwrap() error {
	return e.Err
}

func isAuthRejection(err error) bool {
	var se *dialStatusError
	if errors.As(err, &se) {
		return se.StatusCode == http.StatusUnauthorized || se.StatusCode == http.StatusForbidden
	}
	return false
}

// jitteredDuration applies ±25% random jitter to d to avoid thundering-herd reconnects.
func jitteredDuration(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	factor := 0.75 + rand.Float64()*0.5
	return time.Duration(float64(d) * factor)
}

// ClientConfig configures the inside-sandbox reverse tunnel client.
type ClientConfig struct {
	TunnelURL  string
	SandboxID  string
	Token      string
	TargetAddr string
	Dialer     *websocket.Dialer
}

// DeriveTunnelURL derives the desktop tunnel WebSocket URL from a control-plane
// runner WebSocket URL (e.g. ws://controld:8787/ws/runner -> ws://controld:8787/ws/desktop-tunnel).
func DeriveTunnelURL(controlWSURL string) string {
	raw := strings.TrimSpace(controlWSURL)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	u.Path = DefaultDesktopTunnelPath
	u.RawPath = ""
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

// RunClient maintains a persistent reverse tunnel from sandboxd to controld,
// reconnecting with jittered exponential backoff until ctx is cancelled.
func RunClient(ctx context.Context, cfg ClientConfig) {
	if strings.TrimSpace(cfg.TunnelURL) == "" || strings.TrimSpace(cfg.SandboxID) == "" {
		return
	}
	if strings.TrimSpace(cfg.TargetAddr) == "" {
		cfg.TargetAddr = "127.0.0.1:6080"
	}

	backoff := minReconnectBackoff
	for {
		if ctx.Err() != nil {
			return
		}
		start := time.Now()
		err := runOnce(ctx, cfg)
		if ctx.Err() != nil {
			return
		}
		// Reset backoff if the tunnel stayed up for a reasonable duration.
		if time.Since(start) > 10*time.Second {
			backoff = minReconnectBackoff
		}

		var wait time.Duration
		if isAuthRejection(err) {
			wait = jitteredDuration(authErrorBackoff)
			slog.Error("desktop tunnel authentication rejected, backing off",
				"sandbox_id", cfg.SandboxID,
				"backoff", wait.String(),
				"error", err,
			)
		} else {
			wait = jitteredDuration(backoff)
			slog.Warn("desktop tunnel disconnected, reconnecting",
				"sandbox_id", cfg.SandboxID,
				"target", cfg.TargetAddr,
				"backoff", wait.String(),
				"error", err,
			)
			backoff *= 2
			if backoff > maxReconnectBackoff {
				backoff = maxReconnectBackoff
			}
		}

		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func runOnce(ctx context.Context, cfg ClientConfig) error {
	u, err := url.Parse(strings.TrimSpace(cfg.TunnelURL))
	if err != nil {
		return fmt.Errorf("parse tunnel url: %w", err)
	}
	q := u.Query()
	q.Set("sandbox_id", strings.TrimSpace(cfg.SandboxID))
	u.RawQuery = q.Encode()

	hdr := http.Header{}
	if tok := strings.TrimSpace(cfg.Token); tok != "" {
		if strings.HasPrefix(strings.ToLower(tok), "bearer ") {
			hdr.Set("Authorization", tok)
		} else {
			hdr.Set("Authorization", "Bearer "+tok)
		}
	}

	dialer := cfg.Dialer
	if dialer == nil {
		dialer = &websocket.Dialer{
			Proxy:            http.ProxyFromEnvironment,
			HandshakeTimeout: 15 * time.Second,
		}
	}

	ws, resp, err := dialer.DialContext(ctx, u.String(), hdr)
	if err != nil {
		if resp != nil {
			if resp.Body != nil {
				_ = resp.Body.Close()
			}
			return &dialStatusError{StatusCode: resp.StatusCode, Err: err}
		}
		return fmt.Errorf("dial desktop tunnel: %w", err)
	}
	defer ws.Close()

	sess, err := yamux.Server(WrapWSConn(ws), YamuxConfig())
	if err != nil {
		return fmt.Errorf("init yamux server: %w", err)
	}
	defer sess.Close()

	slog.Info("desktop tunnel connected",
		"tunnel_url", strings.TrimSpace(cfg.TunnelURL),
		"sandbox_id", cfg.SandboxID,
		"target", cfg.TargetAddr,
	)

	go func() {
		select {
		case <-ctx.Done():
			_ = sess.Close()
		case <-sess.CloseChan():
		}
	}()

	for {
		stream, err := sess.AcceptStream()
		if err != nil {
			return err
		}
		go proxyStream(stream, cfg.TargetAddr)
	}
}

func proxyStream(stream net.Conn, targetAddr string) {
	defer stream.Close()

	upstream, err := net.DialTimeout("tcp", targetAddr, defaultTargetDialTimeout)
	if err != nil {
		slog.Warn("desktop tunnel local dial failed", "target", targetAddr, "error", err)
		return
	}
	defer upstream.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upstream, stream)
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(stream, upstream)
		_ = stream.Close()
	}()
	wg.Wait()
}
