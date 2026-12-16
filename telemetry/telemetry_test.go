package telemetry_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/telemetry"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func TestInitNoEndpointGeneratesValidTraceIDAndLogsJSON(t *testing.T) {
	ctx := context.Background()
	shutdown, err := telemetry.Init(ctx, telemetry.Config{
		ServiceName: "controld-test",
		PodID:       "pod-1",
		LogLevel:    "info",
		LogFormat:   "json",
		SampleRatio: 1.0,
	})
	if err != nil {
		t.Fatalf("Init failed: %v", err)
	}
	defer func() {
		if err := shutdown(ctx); err != nil {
			t.Errorf("Shutdown failed: %v", err)
		}
	}()

	var buf bytes.Buffer
	logger, err := telemetry.NewLogger(&buf, telemetry.Config{
		ServiceName: "controld-test",
		PodID:       "pod-1",
		LogLevel:    "info",
		LogFormat:   "json",
	})
	if err != nil {
		t.Fatalf("NewLogger failed: %v", err)
	}

	spanCtx, span := telemetry.Tracer("test").Start(ctx, "op")
	defer span.End()

	spanCtx = telemetry.WithAttrs(spanCtx,
		telemetry.RequestID("req-123"),
		telemetry.OrgID("org-1"),
		telemetry.UserID("usr-9"),
		telemetry.SessionID("sess-7"),
	)
	// Overwrite session_id to ensure fixed-struct value copy prevents duplicate JSON keys.
	spanCtx = telemetry.WithAttrs(spanCtx, telemetry.SessionID("sess-8"))

	logger.InfoContext(spanCtx, "hello world", "extra", "ok")

	var rec map[string]any
	if err := json.Unmarshal(buf.Bytes(), &rec); err != nil {
		t.Fatalf("unmarshal log json: %v (raw=%s)", err, buf.String())
	}
	traceID, _ := rec["trace_id"].(string)
	spanID, _ := rec["span_id"].(string)
	if len(traceID) != 32 {
		t.Fatalf("expected 32-hex trace_id, got %q", traceID)
	}
	if len(spanID) != 16 {
		t.Fatalf("expected 16-hex span_id, got %q", spanID)
	}
	if rec["service"] != "controld-test" || rec["pod_id"] != "pod-1" {
		t.Fatalf("unexpected static attrs: %+v", rec)
	}
	if rec["request_id"] != "req-123" || rec["org_id"] != "org-1" || rec["user_id"] != "usr-9" || rec["session_id"] != "sess-8" {
		t.Fatalf("unexpected trace attrs: %+v", rec)
	}
	if _, exists := rec["bot_id"]; exists {
		t.Fatalf("empty bot_id should not be emitted: %+v", rec)
	}
}

func TestTraceparentRoundTripAndSpanLink(t *testing.T) {
	exporter := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
	defer func() { _ = tp.Shutdown(context.Background()) }()
	otel.SetTracerProvider(tp)
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{},
		propagation.Baggage{},
	))

	pCtx, pSpan := telemetry.Tracer("producer").Start(context.Background(), "http.post")
	tpHeader := telemetry.ExtractTraceparent(pCtx)
	pSpan.End()

	if tpHeader == "" {
		t.Fatal("expected non-empty traceparent")
	}
	link, ok := telemetry.LinkFromTraceparent(tpHeader)
	if !ok {
		t.Fatalf("LinkFromTraceparent failed for %q", tpHeader)
	}
	if link.SpanContext.TraceID() != pSpan.SpanContext().TraceID() {
		t.Fatalf("trace ID mismatch: got %s want %s", link.SpanContext.TraceID(), pSpan.SpanContext().TraceID())
	}

	_, cSpan := telemetry.Tracer("consumer").Start(context.Background(), "agent.run")
	cSpan.AddLink(link)
	cSpan.End()

	spans := exporter.GetSpans()
	if len(spans) != 2 {
		t.Fatalf("expected 2 spans, got %d", len(spans))
	}
	if len(spans[1].Links) != 1 || spans[1].Links[0].SpanContext.TraceID() != pSpan.SpanContext().TraceID() {
		t.Fatalf("expected consumer span to hold link to producer trace, got %+v", spans[1].Links)
	}
}

func TestHTTPMiddlewareAndOutboundTransportPropagation(t *testing.T) {
	exporter := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
	defer func() { _ = tp.Shutdown(context.Background()) }()
	otel.SetTracerProvider(tp)
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{},
		propagation.Baggage{},
	))

	var downstreamTraceID, downstreamReqID string
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/browser/do", func(w http.ResponseWriter, r *http.Request) {
		downstreamTraceID = telemetry.TraceIDFromContext(r.Context())
		downstreamReqID = telemetry.RequestIDFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	srv := httptest.NewServer(telemetry.HTTPMiddleware("sandboxd", mux))
	defer srv.Close()

	// Outbound client using telemetry.NewHTTPTransport
	client := &http.Client{
		Transport: telemetry.NewHTTPTransport(nil),
		Timeout:   5 * time.Second,
	}

	ctx, rootSpan := telemetry.Tracer("controld").Start(context.Background(), "tool.execute")
	ctx = telemetry.WithAttrs(ctx, telemetry.RequestID("req-prop-1"))

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/v1/browser/do", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	rootSpan.End()

	wantTraceID := rootSpan.SpanContext().TraceID().String()
	if downstreamTraceID != wantTraceID {
		t.Fatalf("downstream trace_id = %q, want %q", downstreamTraceID, wantTraceID)
	}
	if downstreamReqID != "req-prop-1" {
		t.Fatalf("downstream request_id = %q, want req-prop-1", downstreamReqID)
	}
	if resp.Header.Get(telemetry.HeaderTraceID) != wantTraceID {
		t.Fatalf("response X-Trace-ID = %q, want %q", resp.Header.Get(telemetry.HeaderTraceID), wantTraceID)
	}
	if resp.Header.Get(telemetry.HeaderRequestID) != "req-prop-1" {
		t.Fatalf("response X-Request-ID = %q, want req-prop-1", resp.Header.Get(telemetry.HeaderRequestID))
	}

	// Verify InjectHeaders whitelist rejects shell metacharacters.
	unsafeCtx := telemetry.WithAttrs(ctx, telemetry.RequestID("bad;rm -rf /"))
	hdrs := telemetry.InjectHeaders(unsafeCtx)
	if _, ok := hdrs[telemetry.HeaderRequestID]; ok {
		t.Fatalf("unsafe X-Request-ID should be filtered out, got %+v", hdrs)
	}
	if hdrs["traceparent"] == "" {
		t.Fatalf("valid traceparent should be kept, got %+v", hdrs)
	}

	// Keep slog quiet if debug is enabled elsewhere.
	_ = slog.Default()
}
