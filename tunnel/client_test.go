package tunnel

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/hashicorp/yamux"
)

func newYamuxPair(t *testing.T) (client, server *yamux.Session) {
	t.Helper()
	c1, c2 := net.Pipe()
	t.Cleanup(func() {
		_ = c1.Close()
		_ = c2.Close()
	})
	var err error
	client, err = yamux.Client(c1, YamuxConfig())
	if err != nil {
		t.Fatalf("yamux.Client: %v", err)
	}
	server, err = yamux.Server(c2, YamuxConfig())
	if err != nil {
		t.Fatalf("yamux.Server: %v", err)
	}
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	return client, server
}

func startSilentTCPServer(t *testing.T) (addr string, accepted <-chan net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	ch := make(chan net.Conn, 4)
	t.Cleanup(func() {
		_ = ln.Close()
		for {
			select {
			case c := <-ch:
				_ = c.Close()
			default:
				return
			}
		}
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			ch <- c
		}
	}()
	return ln.Addr().String(), ch
}

func TestProxyStreamReleasesSilentUpstreamOnSessionClose(t *testing.T) {
	origDrain := halfCloseDrainTimeout
	halfCloseDrainTimeout = 5 * time.Second
	t.Cleanup(func() { halfCloseDrainTimeout = origDrain })

	addr, accepted := startSilentTCPServer(t)
	client, server := newYamuxPair(t)

	proxyDone := make(chan struct{})
	go func() {
		stream, err := server.AcceptStream()
		if err != nil {
			return
		}
		proxyStream(stream, addr, server.CloseChan(), nil)
		close(proxyDone)
	}()

	clientStream, err := client.OpenStream()
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer clientStream.Close()

	// Wait until proxyStream has established the local TCP connection.
	select {
	case srvConn := <-accepted:
		defer srvConn.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for local TCP accept")
	}

	// Closing the yamux session must abort the silent upstream immediately (well under halfCloseDrainTimeout).
	_ = server.Close()

	select {
	case <-proxyDone:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("proxyStream hung after yamux session close with silent upstream")
	}
}

func TestProxyStreamDrainsAndReleasesSilentUpstreamOnStreamEOF(t *testing.T) {
	origDrain := halfCloseDrainTimeout
	halfCloseDrainTimeout = 100 * time.Millisecond
	t.Cleanup(func() { halfCloseDrainTimeout = origDrain })

	addr, accepted := startSilentTCPServer(t)
	client, server := newYamuxPair(t)

	proxyDone := make(chan struct{})
	go func() {
		stream, err := server.AcceptStream()
		if err != nil {
			return
		}
		proxyStream(stream, addr, server.CloseChan(), nil)
		close(proxyDone)
	}()

	clientStream, err := client.OpenStream()
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}

	select {
	case srvConn := <-accepted:
		defer srvConn.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for local TCP accept")
	}

	// Close only the single stream while keeping the yamux session alive.
	_ = clientStream.Close()

	select {
	case <-proxyDone:
	case <-time.After(1 * time.Second):
		t.Fatal("proxyStream hung after single stream close with silent upstream")
	}
}

func TestProxyStreamDrainsInFlightResponseOnHalfClose(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer ln.Close()

	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 4)
		_, _ = io.ReadFull(c, buf)
		_, _ = c.Write([]byte("tail-ok"))
	}()

	client, server := newYamuxPair(t)
	proxyDone := make(chan struct{})
	go func() {
		stream, err := server.AcceptStream()
		if err != nil {
			return
		}
		proxyStream(stream, ln.Addr().String(), server.CloseChan(), nil)
		close(proxyDone)
	}()

	clientStream, err := client.OpenStream()
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer clientStream.Close()

	if _, err := clientStream.Write([]byte("ping")); err != nil {
		t.Fatalf("write: %v", err)
	}
	reply, err := io.ReadAll(clientStream)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(reply) != "tail-ok" {
		t.Fatalf("expected tail-ok, got %q", string(reply))
	}

	select {
	case <-proxyDone:
	case <-time.After(2 * time.Second):
		t.Fatal("proxyStream did not exit after response completed")
	}
}

func TestRunClientWaitsForLocalTargetBeforeRegistering(t *testing.T) {
	origBackoff := reconnectMinBackoff
	reconnectMinBackoff = 40 * time.Millisecond
	t.Cleanup(func() { reconnectMinBackoff = origBackoff })

	// Reserve a local port and immediately close it so the target is unreachable initially.
	tmpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	targetAddr := tmpLn.Addr().String()
	_ = tmpLn.Close()

	var tunnelDials atomic.Int32
	connectedCh := make(chan struct{}, 1)
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tunnelDials.Add(1)
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()
		sess, err := yamux.Client(WrapWSConn(ws), YamuxConfig())
		if err != nil {
			return
		}
		defer sess.Close()
		select {
		case connectedCh <- struct{}{}:
		default:
		}
		<-sess.CloseChan()
	}))
	t.Cleanup(srv.Close)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go RunClient(ctx, ClientConfig{
		TunnelURL:  "ws" + strings.TrimPrefix(srv.URL, "http") + DefaultDesktopTunnelPath,
		SandboxID:  "vbot-sandbox-probe-test",
		TargetAddr: targetAddr,
	})

	// While local target is not listening, RunClient must not dial /ws/desktop-tunnel.
	time.Sleep(180 * time.Millisecond)
	if n := tunnelDials.Load(); n != 0 {
		t.Fatalf("expected 0 tunnel dials while local target is unreachable, got %d", n)
	}

	// Start listening on targetAddr -> RunClient should now dial and register the tunnel.
	targetLn, err := net.Listen("tcp", targetAddr)
	if err != nil {
		t.Fatalf("re-listen targetAddr %s: %v", targetAddr, err)
	}
	defer targetLn.Close()
	go func() {
		for {
			c, err := targetLn.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	select {
	case <-connectedCh:
	case <-time.After(3 * time.Second):
		t.Fatal("expected RunClient to register tunnel once local target became available")
	}
}
