package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/curu-labs/vbot-controld/sandbox"
	"github.com/curu-labs/vbot-controld/telemetry"
	"github.com/curu-labs/vbot-controld/tunnel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:9330", "Local loopback HTTP listen address inside persistent Machine")
	cdpURL := flag.String("cdp-url", "http://127.0.0.1:9222", "Default Chromium remote debugging base URL when -manage-desktops=false")
	workspace := flag.String("workspace", "/workspace", "Machine persistent workspace directory")
	display := flag.String("display", ":10", "Default X11/Xvnc display number")
	autoLaunchBrowser := flag.Bool("auto-chromium", os.Getenv("VBOT_AUTO_CHROMIUM") == "1", "Automatically launch single Chromium when -manage-desktops=false")
	manageDesktops := flag.Bool("manage-desktops", os.Getenv("VBOT_MANAGE_DESKTOPS") == "1", "Manage per-Bot Xvnc + Chromium desktops with persistent profiles and idle reaping")
	maxDesktops := flag.Int("max-desktops", 4, "Maximum concurrent per-Bot Xvnc desktops inside the Machine")
	idleTTL := flag.Duration("desktop-idle-ttl", 30*time.Minute, "Idle TTL before unviewed Bot desktops are reaped")
	defaultTunnelURL := strings.TrimSpace(os.Getenv("VBOT_DESKTOP_TUNNEL_WS"))
	if defaultTunnelURL == "" {
		defaultTunnelURL = tunnel.DeriveTunnelURL(os.Getenv("VBOT_CONTROL_WS"))
	}
	tunnelURL := flag.String("tunnel-url", defaultTunnelURL, "Control-plane WebSocket URL for the reverse desktop tunnel")
	sandboxID := flag.String("sandbox-id", strings.TrimSpace(os.Getenv("VBOT_RUNNER_ID")), "Sandbox identifier used to register the reverse desktop tunnel")
	tunnelToken := flag.String("tunnel-token", strings.TrimSpace(os.Getenv("VBOT_RUNNER_TOKEN")), "Device token for authenticating the reverse desktop tunnel")
	desktopTarget := flag.String("desktop-target", "127.0.0.1:6080", "Local noVNC/websockify TCP target address inside the sandbox")
	flag.Parse()

	// Strip the device token from the process environment so child desktop/browser processes do not inherit it.
	_ = os.Unsetenv("VBOT_RUNNER_TOKEN")

	appCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	trimmedTunnelURL := strings.TrimSpace(*tunnelURL)
	trimmedSandboxID := strings.TrimSpace(*sandboxID)
	trimmedTarget := strings.TrimSpace(*desktopTarget)
	if trimmedTunnelURL != "" && trimmedSandboxID != "" {
		slog.Info("desktop tunnel client starting",
			"tunnel_url", trimmedTunnelURL,
			"sandbox_id", trimmedSandboxID,
			"target", trimmedTarget,
		)
		go tunnel.RunClient(appCtx, tunnel.ClientConfig{
			TunnelURL:  trimmedTunnelURL,
			SandboxID:  trimmedSandboxID,
			Token:      strings.TrimSpace(*tunnelToken),
			TargetAddr: trimmedTarget,
		})
	} else {
		slog.Info("desktop tunnel client disabled",
			"has_tunnel_url", trimmedTunnelURL != "",
			"has_sandbox_id", trimmedSandboxID != "",
		)
	}

	shutdownTelemetry, err := telemetry.Init(appCtx, telemetry.ConfigFromEnv("sandboxd"))
	if err != nil {
		slog.Error("init telemetry failed", "error", err)
		os.Exit(1)
	}

	var deskMgr *sandbox.DesktopManager
	if *manageDesktops {
		deskMgr = sandbox.NewDesktopManager(*workspace, *maxDesktops, *idleTTL)
		defer deskMgr.Close()
	}

	defaultCtrl := sandbox.NewController(*cdpURL, *workspace)
	var browserMu sync.Mutex
	var chromiumProc *exec.Cmd
	botCtrls := make(map[string]*sandbox.Controller)

	resolveController := func(botKey string) (*sandbox.Controller, error) {
		if deskMgr != nil {
			botCDP, err := deskMgr.Browser(botKey)
			if err != nil {
				return nil, err
			}
			browserMu.Lock()
			c := botCtrls[botCDP]
			if c == nil {
				c = sandbox.NewController(botCDP, *workspace)
				botCtrls[botCDP] = c
			}
			browserMu.Unlock()
			return c, nil
		}

		if *autoLaunchBrowser {
			browserMu.Lock()
			if chromiumProc == nil || chromiumProc.ProcessState != nil {
				bin := "chromium"
				if _, err := exec.LookPath(bin); err != nil {
					bin = "chromium-browser"
				}
				cmd := exec.Command(
					bin,
					"--no-sandbox",
					"--disable-dev-shm-usage",
					"--remote-debugging-address=127.0.0.1",
					"--remote-debugging-port=9222",
					"--window-size=1280,800",
					"about:blank",
				)
				cmd.Env = append(os.Environ(), "DISPLAY="+*display)
				if err := cmd.Start(); err == nil {
					chromiumProc = cmd
				}
			}
			browserMu.Unlock()
		}
		return defaultCtrl, nil
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("/v1/browser/do", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			BotID string             `json:"bot_id"`
			Op    string             `json:"op"`
			Args  sandbox.ActionArgs `json:"args"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		ctx := telemetry.WithAttrs(r.Context(), telemetry.BotID(req.BotID))
		if span := trace.SpanFromContext(ctx); span.IsRecording() {
			span.SetAttributes(
				attribute.String("bot_id", req.BotID),
				attribute.String("op", req.Op),
			)
		}
		ctrl, err := resolveController(req.BotID)
		w.Header().Set("Content-Type", "application/json")
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		res, err := ctrl.Execute(ctx, req.Op, req.Args)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		_ = json.NewEncoder(w).Encode(res)
	})
	mux.HandleFunc("/v1/desktop/ensure", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || deskMgr == nil {
			http.Error(w, "desktop manager disabled", http.StatusNotImplemented)
			return
		}
		var req struct {
			BotID string `json:"bot_id"`
			View  bool   `json:"view"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if span := trace.SpanFromContext(r.Context()); span.IsRecording() {
			span.SetAttributes(attribute.String("bot_id", req.BotID))
		}
		d, err := deskMgr.Ensure(req.BotID, req.View)
		w.Header().Set("Content-Type", "application/json")
		if err != nil {
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		_ = json.NewEncoder(w).Encode(sandbox.DesktopStatus{
			Key:     d.Key,
			Display: d.Display(),
			VNCAddr: d.VNCAddr(),
			CDPURL:  d.CDPURL(),
		})
	})
	mux.HandleFunc("/v1/desktop/release", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || deskMgr == nil {
			http.Error(w, "desktop manager disabled", http.StatusNotImplemented)
			return
		}
		var req struct {
			BotID string `json:"bot_id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if span := trace.SpanFromContext(r.Context()); span.IsRecording() {
			span.SetAttributes(attribute.String("bot_id", req.BotID))
		}
		deskMgr.Release(req.BotID)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})

	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           telemetry.HTTPMiddleware("sandboxd", mux),
		ReadHeaderTimeout: 15 * time.Second,
	}
	go func() {
		<-appCtx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
	}()

	slog.Info("sandboxd listening", "addr", *addr, "manage_desktops", *manageDesktops, "workspace", *workspace)
	if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		slog.Error("sandboxd exited", "error", err)
		os.Exit(1)
	}
	flushCtx, flushCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer flushCancel()
	_ = shutdownTelemetry(flushCtx)
	slog.Info("sandboxd shutdown complete")
}
