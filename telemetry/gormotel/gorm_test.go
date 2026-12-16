package gormotel_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/telemetry"
	"github.com/curu-labs/vbot-controld/telemetry/gormotel"
	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"gorm.io/gorm"
)

func TestGormLoggerSlowAndErrorWithTraceID(t *testing.T) {
	exporter := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
	defer func() { _ = tp.Shutdown(context.Background()) }()
	otel.SetTracerProvider(tp)

	var buf bytes.Buffer
	logger, err := telemetry.NewLogger(&buf, telemetry.Config{
		ServiceName: "controld",
		LogLevel:    "debug",
		LogFormat:   "json",
	})
	if err != nil {
		t.Fatal(err)
	}
	prev := slog.Default()
	slog.SetDefault(logger)
	defer slog.SetDefault(prev)

	ctx, span := telemetry.Tracer("test").Start(context.Background(), "db.test")
	defer span.End()

	gl := gormotel.NewLogger("sqlite", false, 10*time.Millisecond)

	// RecordNotFound should not log error in default mode.
	gl.Trace(ctx, time.Now(), func() (string, int64) {
		return "SELECT * FROM bots WHERE bot_id = 'b1'", 0
	}, gorm.ErrRecordNotFound)
	if buf.Len() != 0 {
		t.Fatalf("ErrRecordNotFound should be ignored, got %s", buf.String())
	}

	// Slow query should log WARN with trace_id, db.operation, db.table.
	gl.Trace(ctx, time.Now().Add(-50*time.Millisecond), func() (string, int64) {
		return "SELECT * FROM agent_inbox WHERE session_id = 's1'", 3
	}, nil)

	// Non-RecordNotFound error should log ERROR.
	gl.Trace(ctx, time.Now(), func() (string, int64) {
		return "UPDATE agent_sessions SET status = 'idle'", 0
	}, errors.New("database is locked"))

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 log lines, got %d: %s", len(lines), buf.String())
	}

	var slowRec, errRec map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &slowRec); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(lines[1]), &errRec); err != nil {
		t.Fatal(err)
	}
	wantTraceID := span.SpanContext().TraceID().String()
	if slowRec["level"] != "WARN" || slowRec["trace_id"] != wantTraceID || slowRec["db.operation"] != "SELECT" || slowRec["db.table"] != "agent_inbox" {
		t.Fatalf("unexpected slow query log: %+v", slowRec)
	}
	if errRec["level"] != "ERROR" || errRec["trace_id"] != wantTraceID || errRec["db.operation"] != "UPDATE" || errRec["db.table"] != "agent_sessions" {
		t.Fatalf("unexpected error query log: %+v", errRec)
	}

	// Verify plugin constructor succeeds.
	if p := gormotel.NewPlugin("sqlite"); p == nil {
		t.Fatal("expected non-nil gorm plugin")
	}
}
