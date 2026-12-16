package telemetry

import (
	"context"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.34.0"
	"go.opentelemetry.io/otel/trace"
)

var dbSlowThresholdNanos atomic.Int64

func init() {
	dbSlowThresholdNanos.Store(int64(DefaultDBSlowThreshold))
}

// DBSlowThreshold returns the configured GORM slow-query threshold (defaults to 200ms).
func DBSlowThreshold() time.Duration {
	if ns := dbSlowThresholdNanos.Load(); ns > 0 {
		return time.Duration(ns)
	}
	return DefaultDBSlowThreshold
}

// Init initializes global structured logging (slog), OpenTelemetry TracerProvider,
// and W3C TraceContext + Baggage propagators.
//
// When cfg.OTLPEndpoint is empty, a local TracerProvider is still installed so
// valid 32-hex trace_id / 16-hex span_id values are generated and propagated
// across services and logs without any remote export overhead.
//
// Init intentionally does NOT mutate http.DefaultTransport.
func Init(ctx context.Context, cfg Config) (func(context.Context) error, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	dbSlowThresholdNanos.Store(int64(cfg.DBSlowThreshold))

	logger, err := NewLogger(os.Stdout, cfg)
	if err != nil {
		return nil, err
	}
	slog.SetDefault(logger)

	resAttrs := []attribute.KeyValue{
		semconv.ServiceName(cfg.ServiceName),
	}
	if cfg.PodID != "" {
		resAttrs = append(resAttrs, semconv.ServiceInstanceID(cfg.PodID))
	}
	res := resource.NewWithAttributes(semconv.SchemaURL, resAttrs...)

	sampler := sdktrace.ParentBased(sdktrace.TraceIDRatioBased(cfg.SampleRatio))
	tpOpts := []sdktrace.TracerProviderOption{
		sdktrace.WithResource(res),
		sdktrace.WithSampler(sampler),
	}

	if endpoint := strings.TrimSpace(cfg.OTLPEndpoint); endpoint != "" {
		expOpts, err := buildOTLPHTTPOptions(endpoint, cfg.OTLPHeaders, cfg.OTLPInsecure)
		if err != nil {
			return nil, err
		}
		exp, err := otlptracehttp.New(ctx, expOpts...)
		if err != nil {
			return nil, fmt.Errorf("telemetry: init otlp/http exporter: %w", err)
		}
		tpOpts = append(tpOpts, sdktrace.WithBatcher(exp))
	}

	tp := sdktrace.NewTracerProvider(tpOpts...)
	otel.SetTracerProvider(tp)
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{},
		propagation.Baggage{},
	))

	return tp.Shutdown, nil
}

func buildOTLPHTTPOptions(endpoint string, headers map[string]string, insecure bool) ([]otlptracehttp.Option, error) {
	var opts []otlptracehttp.Option
	if strings.Contains(endpoint, "://") {
		u, err := url.Parse(endpoint)
		if err != nil {
			return nil, fmt.Errorf("telemetry: invalid OTEL_EXPORTER_OTLP_ENDPOINT %q: %w", endpoint, err)
		}
		if u.Host == "" {
			return nil, fmt.Errorf("telemetry: OTEL_EXPORTER_OTLP_ENDPOINT %q missing host", endpoint)
		}
		opts = append(opts, otlptracehttp.WithEndpoint(u.Host))
		if p := strings.TrimSpace(u.Path); p != "" && p != "/" {
			opts = append(opts, otlptracehttp.WithURLPath(p))
		}
		if strings.EqualFold(u.Scheme, "http") || insecure {
			opts = append(opts, otlptracehttp.WithInsecure())
		}
	} else {
		opts = append(opts, otlptracehttp.WithEndpoint(endpoint))
		if insecure {
			opts = append(opts, otlptracehttp.WithInsecure())
		}
	}
	if len(headers) > 0 {
		opts = append(opts, otlptracehttp.WithHeaders(headers))
	}
	return opts, nil
}

// Tracer returns an OTel tracer scoped to the given instrumentation name.
func Tracer(name string) trace.Tracer {
	return otel.Tracer(name)
}

// TraceIDFromContext returns the active 32-hex trace ID from ctx, or "" if invalid.
func TraceIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if sc := trace.SpanContextFromContext(ctx); sc.IsValid() {
		return sc.TraceID().String()
	}
	return ""
}

// ExtractTraceparent serializes the active W3C traceparent header value from ctx.
// Returns "" if ctx has no valid span context.
func ExtractTraceparent(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	carrier := propagation.MapCarrier{}
	propagation.TraceContext{}.Inject(ctx, carrier)
	return carrier.Get("traceparent")
}

// LinkFromTraceparent parses a persisted W3C traceparent header into an OTel trace.Link.
// Returns ok=false if traceparent is empty or malformed.
func LinkFromTraceparent(traceparent string, attrs ...attribute.KeyValue) (trace.Link, bool) {
	traceparent = strings.TrimSpace(traceparent)
	if traceparent == "" {
		return trace.Link{}, false
	}
	carrier := propagation.MapCarrier{"traceparent": traceparent}
	parentCtx := propagation.TraceContext{}.Extract(context.Background(), carrier)
	sc := trace.SpanContextFromContext(parentCtx)
	if !sc.IsValid() {
		return trace.Link{}, false
	}
	return trace.Link{SpanContext: sc, Attributes: attrs}, true
}
