package ginmw_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/curu-labs/vbot-controld/telemetry"
	"github.com/curu-labs/vbot-controld/telemetry/ginmw"
	"github.com/gin-gonic/gin"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func TestGinMiddlewareTraceRequestIDAccessLogAndRecovery(t *testing.T) {
	gin.SetMode(gin.TestMode)

	exporter := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
	defer func() { _ = tp.Shutdown(context.Background()) }()
	otel.SetTracerProvider(tp)
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{},
		propagation.Baggage{},
	))

	var logBuf bytes.Buffer
	logger, err := telemetry.NewLogger(&logBuf, telemetry.Config{
		ServiceName: "controld",
		LogLevel:    "info",
		LogFormat:   "json",
	})
	if err != nil {
		t.Fatal(err)
	}
	prev := slog.Default()
	slog.SetDefault(logger)
	defer slog.SetDefault(prev)

	r := gin.New()
	r.Use(
		ginmw.Trace("controld"),
		ginmw.RequestID(),
		ginmw.AccessLog(),
		ginmw.Recovery(func(c *gin.Context, _ any) {
			c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{"error": "boom"})
		}),
	)

	r.GET("/healthz", func(c *gin.Context) { c.String(http.StatusOK, "ok") })
	r.GET("/api/v1/sessions/:id/events", func(c *gin.Context) { c.String(http.StatusOK, "sse") })
	r.GET("/api/v1/bots/:id", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"req_id": telemetry.RequestIDFromContext(c.Request.Context())})
	})
	r.GET("/api/v1/panic", func(c *gin.Context) { panic("unexpected nil") })

	// 1. Normal REST route: should create span + echo X-Trace-ID & X-Request-ID.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/bots/bot_1", nil)
	req.Header.Set(telemetry.HeaderRequestID, "req-gin-1")
	r.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if rec.Header().Get(telemetry.HeaderRequestID) != "req-gin-1" {
		t.Fatalf("X-Request-ID = %q", rec.Header().Get(telemetry.HeaderRequestID))
	}
	if len(rec.Header().Get(telemetry.HeaderTraceID)) != 32 {
		t.Fatalf("expected 32-hex X-Trace-ID, got %q", rec.Header().Get(telemetry.HeaderTraceID))
	}

	// 2. Probe and SSE routes: must be skipped by otelgin filter (no spans).
	for _, path := range []string{"/healthz", "/api/v1/sessions/sess_1/events"} {
		rec = httptest.NewRecorder()
		r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s status = %d", path, rec.Code)
		}
		if rec.Header().Get(telemetry.HeaderTraceID) != "" {
			t.Fatalf("%s should not create server span, got X-Trace-ID=%q", path, rec.Header().Get(telemetry.HeaderTraceID))
		}
	}

	// 3. Panic route: Recovery returns 500 AND AccessLog still logs 500.
	logBuf.Reset()
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/panic", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("panic status = %d, want 500", rec.Code)
	}

	lines := strings.Split(strings.TrimSpace(logBuf.String()), "\n")
	if len(lines) < 2 {
		t.Fatalf("expected panic log + access log, got %d lines: %s", len(lines), logBuf.String())
	}
	var sawAccessLog bool
	for _, line := range lines {
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("invalid json log: %v (%s)", err, line)
		}
		if entry["msg"] == "http request" && entry["http.status"] == float64(500) {
			sawAccessLog = true
		}
	}
	if !sawAccessLog {
		t.Fatalf("expected AccessLog entry for 500 panic request, logs:\n%s", logBuf.String())
	}

	// Verify only /api/v1/bots/:id and /api/v1/panic generated spans (2 total).
	spans := exporter.GetSpans()
	if len(spans) != 2 {
		t.Fatalf("expected 2 spans, got %d", len(spans))
	}
	if spans[0].Name != "GET /api/v1/bots/:id" {
		t.Fatalf("span[0].Name = %q, want GET /api/v1/bots/:id", spans[0].Name)
	}
}
