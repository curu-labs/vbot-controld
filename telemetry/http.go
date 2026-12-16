package telemetry

import (
	"context"
	"log/slog"
	"net/http"
	"runtime/debug"
	"strings"
	"time"

	"github.com/google/uuid"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
)

// NewHTTPTransport wraps base (defaulting to http.DefaultTransport) with otelhttp
// instrumentation and automatic X-Request-ID propagation from the request context.
func NewHTTPTransport(base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	return &requestIDTransport{
		inner: otelhttp.NewTransport(base),
	}
}

type requestIDTransport struct {
	inner http.RoundTripper
}

func (t *requestIDTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if reqID := RequestIDFromContext(req.Context()); reqID != "" && req.Header.Get(HeaderRequestID) == "" {
		req = req.Clone(req.Context())
		req.Header.Set(HeaderRequestID, reqID)
	}
	return t.inner.RoundTrip(req)
}

// InjectHeaders returns safe HTTP headers (traceparent, X-Request-ID) extracted
// from ctx whose values match the strict [A-Za-z0-9._-] whitelist (safe for shell/curl).
func InjectHeaders(ctx context.Context) map[string]string {
	if ctx == nil {
		return nil
	}
	out := make(map[string]string, 2)
	carrier := propagation.MapCarrier{}
	propagation.TraceContext{}.Inject(ctx, carrier)
	if tp := carrier.Get("traceparent"); isSafeHeaderValue(tp) {
		out["traceparent"] = tp
	}
	if reqID := RequestIDFromContext(ctx); isSafeHeaderValue(reqID) {
		out[HeaderRequestID] = reqID
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// IsSafeHeaderValue reports whether s is non-empty and consists solely of [A-Za-z0-9._-].
func isSafeHeaderValue(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

// HTTPMiddleware wraps a standard net/http handler (such as sandboxd's ServeMux)
// with otelhttp tracing, X-Request-ID / X-Trace-ID propagation, structured access
// logging, and panic recovery.
func HTTPMiddleware(serviceName string, next http.Handler) http.Handler {
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()

		reqID := strings.TrimSpace(r.Header.Get(HeaderRequestID))
		if reqID == "" || len(reqID) > 128 {
			reqID = uuid.NewString()
		}
		ctx := WithAttrs(r.Context(), RequestID(reqID))
		r = r.WithContext(ctx)

		w.Header().Set(HeaderRequestID, reqID)
		if tid := TraceIDFromContext(ctx); tid != "" {
			w.Header().Set(HeaderTraceID, tid)
		}

		sw := &statusResponseWriter{ResponseWriter: w, status: http.StatusOK}
		defer func() {
			if rec := recover(); rec != nil {
				if span := trace.SpanFromContext(r.Context()); span.IsRecording() {
					span.SetStatus(codes.Error, "panic")
				}
				slog.ErrorContext(r.Context(), "http panic recovered",
					"service", serviceName,
					"http.method", r.Method,
					"http.path", r.URL.Path,
					"panic", rec,
					"stack", string(debug.Stack()),
				)
				if !sw.wroteHeader {
					http.Error(sw, "internal server error", http.StatusInternalServerError)
				}
			}

			durationMs := float64(time.Since(start).Microseconds()) / 1000.0
			level := slog.LevelInfo
			switch {
			case r.URL.Path == "/healthz" || r.URL.Path == "/readyz":
				level = slog.LevelDebug
			case sw.status >= http.StatusInternalServerError:
				level = slog.LevelError
			case sw.status >= http.StatusBadRequest:
				level = slog.LevelWarn
			}
			slog.Log(r.Context(), level, "http request",
				"http.method", r.Method,
				"http.route", r.URL.Path,
				"http.path", r.URL.Path,
				"http.status", sw.status,
				"duration_ms", durationMs,
				"client_ip", r.RemoteAddr,
				"bytes_out", sw.bytesOut,
			)
		}()

		next.ServeHTTP(sw, r)
	})

	return otelhttp.NewHandler(
		inner,
		serviceName,
		otelhttp.WithFilter(func(r *http.Request) bool {
			return r.URL.Path != "/healthz" && r.URL.Path != "/readyz"
		}),
		otelhttp.WithSpanNameFormatter(func(_ string, r *http.Request) string {
			return r.Method + " " + r.URL.Path
		}),
	)
}

type statusResponseWriter struct {
	http.ResponseWriter
	status      int
	bytesOut    int
	wroteHeader bool
}

func (w *statusResponseWriter) WriteHeader(code int) {
	if !w.wroteHeader {
		w.status = code
		w.wroteHeader = true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusResponseWriter) Write(b []byte) (int, error) {
	if !w.wroteHeader {
		w.wroteHeader = true
	}
	n, err := w.ResponseWriter.Write(b)
	w.bytesOut += n
	return n, err
}

func (w *statusResponseWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}
