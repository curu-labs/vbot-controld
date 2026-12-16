package telemetry

import (
	"context"
	"io"
	"log/slog"
	"time"

	"go.opentelemetry.io/otel/trace"
)

// ContextHandler wraps a slog.Handler to automatically inject OTel trace_id,
// span_id, and non-empty TraceAttrs from ctx into every log record.
type ContextHandler struct {
	inner slog.Handler
}

// NewContextHandler wraps inner with automatic context attribute extraction.
func NewContextHandler(inner slog.Handler) *ContextHandler {
	return &ContextHandler{inner: inner}
}

// NewLogger creates a structured slog.Logger writing RFC3339Nano UTC logs to w.
func NewLogger(w io.Writer, cfg Config) (*slog.Logger, error) {
	level, err := ParseLogLevel(cfg.LogLevel)
	if err != nil {
		return nil, err
	}
	opts := &slog.HandlerOptions{
		Level: level,
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if a.Key == slog.TimeKey && a.Value.Kind() == slog.KindTime {
				a.Value = slog.StringValue(a.Value.Time().UTC().Format(time.RFC3339Nano))
			}
			return a
		},
	}

	var base slog.Handler
	if cfg.LogFormat == "text" {
		base = slog.NewTextHandler(w, opts)
	} else {
		base = slog.NewJSONHandler(w, opts)
	}

	staticAttrs := make([]slog.Attr, 0, 2)
	if cfg.ServiceName != "" {
		staticAttrs = append(staticAttrs, slog.String("service", cfg.ServiceName))
	}
	if cfg.PodID != "" {
		staticAttrs = append(staticAttrs, slog.String("pod_id", cfg.PodID))
	}
	if len(staticAttrs) > 0 {
		base = base.WithAttrs(staticAttrs)
	}
	return slog.New(NewContextHandler(base)), nil
}

func (h *ContextHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.inner.Enabled(ctx, level)
}

func (h *ContextHandler) Handle(ctx context.Context, r slog.Record) error {
	if ctx != nil {
		var extra [11]slog.Attr
		attrs := extra[:0]

		if sc := trace.SpanContextFromContext(ctx); sc.IsValid() {
			attrs = append(attrs,
				slog.String("trace_id", sc.TraceID().String()),
				slog.String("span_id", sc.SpanID().String()),
			)
		}
		attrs = appendNonEmptyAttrs(attrs, AttrsFromContext(ctx))
		if len(attrs) > 0 {
			r = r.Clone()
			r.AddAttrs(attrs...)
		}
	}
	return h.inner.Handle(ctx, r)
}

func (h *ContextHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &ContextHandler{inner: h.inner.WithAttrs(attrs)}
}

func (h *ContextHandler) WithGroup(name string) slog.Handler {
	return &ContextHandler{inner: h.inner.WithGroup(name)}
}
