// Package ginmw provides shared Gin observability middleware (OpenTelemetry tracing,
// RequestID propagation, structured access logging, and panic recovery) for
// controld and provisionerd.
package ginmw

import (
	"fmt"
	"log/slog"
	"net/http"
	"runtime/debug"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/telemetry"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"go.opentelemetry.io/contrib/instrumentation/github.com/gin-gonic/gin/otelgin"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

const (
	// ContextRequestID is the Gin context key holding the propagated request ID.
	ContextRequestID = "request_id"
	// SSEEventsRoute is the Gin route template for the long-lived session SSE stream.
	SSEEventsRoute = "/api/v1/sessions/:id/events"
)

// isLongLivedOrProbe reports whether path should skip HTTP server span creation
// (health probes, WebSocket upgrade, or long-lived SSE event streams).
func isLongLivedOrProbe(path string) bool {
	if path == "/healthz" || path == "/readyz" || path == "/ws/runner" || path == "/ws/desktop-tunnel" {
		return true
	}
	return isSSERoutePath(path)
}

func isSSERoutePath(path string) bool {
	return strings.HasPrefix(path, "/api/v1/sessions/") && strings.HasSuffix(path, "/events")
}

// Trace installs otelgin tracing (skipping probes and long-lived WS/SSE streams)
// and writes the active X-Trace-ID response header when a valid span exists.
func Trace(serviceName string) gin.HandlerFunc {
	otelMW := otelgin.Middleware(
		serviceName,
		otelgin.WithGinFilter(func(c *gin.Context) bool {
			if route := c.FullPath(); route != "" {
				if route == "/healthz" || route == "/readyz" || route == "/ws/runner" || route == "/ws/desktop-tunnel" || route == SSEEventsRoute {
					return false
				}
			}
			return !isLongLivedOrProbe(c.Request.URL.Path)
		}),
		otelgin.WithSpanNameFormatter(func(c *gin.Context) string {
			route := c.FullPath()
			if route == "" {
				route = c.Request.URL.Path
			}
			return c.Request.Method + " " + route
		}),
	)

	return func(c *gin.Context) {
		otelMW(c)
	}
}

// WriteTraceIDHeader writes the active OTel trace ID onto the X-Trace-ID response header.
// It is called automatically inside RequestID (which runs immediately after Trace).
func WriteTraceIDHeader(c *gin.Context) {
	if tid := telemetry.TraceIDFromContext(c.Request.Context()); tid != "" {
		c.Header(telemetry.HeaderTraceID, tid)
	}
}

// RequestID propagates an incoming X-Request-ID header or generates a UUIDv4,
// writes it into Gin context, r.Context() (TraceAttrs), and X-Request-ID response header,
// and echoes X-Trace-ID when an active span is present.
func RequestID() gin.HandlerFunc {
	return func(c *gin.Context) {
		reqID := strings.TrimSpace(c.GetHeader(telemetry.HeaderRequestID))
		if reqID == "" || len(reqID) > 128 {
			reqID = uuid.NewString()
		}
		c.Set(ContextRequestID, reqID)
		c.Header(telemetry.HeaderRequestID, reqID)
		WriteTraceIDHeader(c)

		ctx := telemetry.WithAttrs(c.Request.Context(), telemetry.RequestID(reqID))
		c.Request = c.Request.WithContext(ctx)
		c.Next()
	}
}

// AccessLog emits one structured slog entry per HTTP request with standard fields
// (http.method, http.route, http.path, http.status, duration_ms, client_ip, bytes_out).
// Probes (/healthz, /readyz) log at DEBUG; 4xx at WARN; 5xx at ERROR.
// Long-lived SSE streams are exempt from ordinary slow-request warnings.
func AccessLog() gin.HandlerFunc {
	return func(c *gin.Context) {
		start := time.Now()
		c.Next()

		route := c.FullPath()
		path := c.Request.URL.Path
		if route == "" {
			route = path
		}
		status := c.Writer.Status()
		bytesOut := c.Writer.Size()
		if bytesOut < 0 {
			bytesOut = 0
		}
		durationMs := float64(time.Since(start).Microseconds()) / 1000.0

		isProbe := path == "/healthz" || path == "/readyz"
		isSSE := route == SSEEventsRoute || isSSERoutePath(path)

		level := slog.LevelInfo
		switch {
		case isProbe:
			level = slog.LevelDebug
		case status >= http.StatusInternalServerError:
			level = slog.LevelError
		case status >= http.StatusBadRequest:
			level = slog.LevelWarn
		}

		attrs := []any{
			"http.method", c.Request.Method,
			"http.route", route,
			"http.path", path,
			"http.status", status,
			"duration_ms", durationMs,
			"client_ip", c.ClientIP(),
			"bytes_out", bytesOut,
		}
		if isSSE {
			attrs = append(attrs, "http.stream", "sse")
		}
		slog.Log(c.Request.Context(), level, "http request", attrs...)
	}
}

// PanicHandler writes the service-specific HTTP 500 response when a panic is recovered
// and the response header has not yet been written.
type PanicHandler func(c *gin.Context, rec any)

// Recovery catches panics in downstream handlers, logs the error and stack trace via
// slog.ErrorContext, records the error on the active OTel span, and invokes onPanic.
func Recovery(onPanic PanicHandler) gin.HandlerFunc {
	return func(c *gin.Context) {
		defer func() {
			if rec := recover(); rec != nil {
				ctx := c.Request.Context()
				if span := trace.SpanFromContext(ctx); span.IsRecording() {
					span.RecordError(fmt.Errorf("panic: %v", rec))
					span.SetStatus(codes.Error, "panic")
				}
				slog.ErrorContext(ctx, "http panic recovered",
					"http.method", c.Request.Method,
					"http.route", c.FullPath(),
					"http.path", c.Request.URL.Path,
					"panic", rec,
					"stack", string(debug.Stack()),
				)
				if !c.Writer.Written() {
					if onPanic != nil {
						onPanic(c, rec)
					} else {
						c.AbortWithStatus(http.StatusInternalServerError)
					}
				} else {
					c.Abort()
				}
			}
		}()
		c.Next()
	}
}
