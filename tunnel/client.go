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
	// DefaultDesktopTargetAddr is the default local noVNC/websockify address inside the sandbox.
	DefaultDesktopTargetAddr = "127.0.0.1:6080"
	defaultTargetDialTimeout = 5 * time.Second
	targetProbeTimeout       = 2 * time.Second
	minReconnectBackoff      = 500 * time.Millisecond
	maxReconnectBackoff      = 15 * time.Second
	authErrorBackoff         = 2 * time.Minute
)

var (
	halfCloseDrainTimeout = 2 * time.Second
	reconnectMinBackoff   = minReconnectBackoff
)

type targetUnavailableError struct {
	Target string
	Err    error
}

func (e *targetUnavailableError) Error() string {
	return fmt.Sprintf("local desktop target %s unavailable: %v", e.Target, e.Err)
}

func (e *targetUnavailableError) Unwrap() error {
	return e.Err
}

func isTargetUnavailable(err error) bool {
	var te *targetUnavailableError
	return errors.As(err, &te)
}

func probeTarget(ctx context.Context, targetAddr string) error {
	probeCtx, cancel := context.WithTimeout(ctx, targetProbeTimeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(probeCtx, "tcp", targetAddr)
	if err != nil {
		return &targetUnavailableError{Target: targetAddr, Err: err}
	}
	_ = conn.Close()
	return nil
}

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

// RunClient maintains a persistent reverse tunnel from sandboxd to controld,
// reconnecting with jittered exponential backoff until ctx is cancelled.
func RunClient(ctx context.Context, cfg ClientConfig) {
	if strings.TrimSpace(cfg.TunnelURL) == "" || strings.TrimSpace(cfg.SandboxID) == "" {
		return
	}
	if strings.TrimSpace(cfg.TargetAddr) == "" {
		cfg.TargetAddr = DefaultDesktopTargetAddr
	}

	backoff := reconnectMinBackoff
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
			backoff = reconnectMinBackoff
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
			if isTargetUnavailable(err) {
				slog.Warn("desktop tunnel local target unavailable, retrying",
					"sandbox_id", cfg.SandboxID,
					"target", cfg.TargetAddr,
					"backoff", wait.String(),
					"error", err,
				)
			} else {
				slog.Warn("desktop tunnel disconnected, reconnecting",
					"sandbox_id", cfg.SandboxID,
					"target", cfg.TargetAddr,
					"backoff", wait.String(),
					"error", err,
				)
			}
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
	if err := probeTarget(ctx, cfg.TargetAddr); err != nil {
		return err
	}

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
		go proxyStream(stream, cfg.TargetAddr, sess.CloseChan(), func() {
			_ = sess.Close()
		})
	}
}

func proxyStream(stream net.Conn, targetAddr string, sessionDone <-chan struct{}, onTargetUnreachable func()) {
	defer stream.Close()

	dialCtx, cancelDial := context.WithTimeout(context.Background(), defaultTargetDialTimeout)
	dialDone := make(chan struct{})
	go func() {
		select {
		case <-sessionDone:
			cancelDial()
		case <-dialDone:
		}
	}()
	upstream, err := (&net.Dialer{}).DialContext(dialCtx, "tcp", targetAddr)
	close(dialDone)
	cancelDial()
	if err != nil {
		slog.Warn("desktop tunnel local dial failed", "target", targetAddr, "error", err)
		select {
		case <-sessionDone:
		default:
			if onTargetUnreachable != nil {
				onTargetUnreachable()
			}
		}
		return
	}
	defer upstream.Close()

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-sessionDone:
			_ = upstream.Close()
			_ = stream.Close()
		case <-done:
		}
	}()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, err := io.Copy(upstream, stream)
		if err != nil {
			_ = upstream.Close()
			return
		}
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		_ = upstream.SetReadDeadline(time.Now().Add(halfCloseDrainTimeout))
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(stream, upstream)
		_ = stream.Close()
		// yamux.Stream.Close() only half-closes the write side (streamLocalClose) and does
		// not unblock a concurrent stream.Read(); expire the read deadline so the reverse
		// copy exits promptly once upstream is done.
		_ = stream.SetReadDeadline(time.Now())
	}()
	wg.Wait()
}
