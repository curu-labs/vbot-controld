package telemetry

import (
	"context"
	"log/slog"
)

// TraceAttrs holds fixed structured correlation fields propagated through context.Context.
// Using a value-copied fixed struct avoids map allocations and duplicate JSON keys.
type TraceAttrs struct {
	RequestID   string
	OrgID       string
	UserID      string
	SessionID   string
	BotID       string
	RunID       string
	RunnerID    string
	SandboxID   string
	ExecutionID string
}

type traceAttrsKey struct{}

// AttrOption updates a single field on TraceAttrs.
type AttrOption func(*TraceAttrs)

func RequestID(v string) AttrOption   { return func(a *TraceAttrs) { a.RequestID = v } }
func OrgID(v string) AttrOption       { return func(a *TraceAttrs) { a.OrgID = v } }
func UserID(v string) AttrOption      { return func(a *TraceAttrs) { a.UserID = v } }
func SessionID(v string) AttrOption   { return func(a *TraceAttrs) { a.SessionID = v } }
func BotID(v string) AttrOption       { return func(a *TraceAttrs) { a.BotID = v } }
func RunID(v string) AttrOption       { return func(a *TraceAttrs) { a.RunID = v } }
func RunnerID(v string) AttrOption    { return func(a *TraceAttrs) { a.RunnerID = v } }
func SandboxID(v string) AttrOption   { return func(a *TraceAttrs) { a.SandboxID = v } }
func ExecutionID(v string) AttrOption { return func(a *TraceAttrs) { a.ExecutionID = v } }

// WithAttrs returns a derived context with the provided non-empty fields merged into TraceAttrs.
func WithAttrs(ctx context.Context, opts ...AttrOption) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(opts) == 0 {
		return ctx
	}
	cur := AttrsFromContext(ctx)
	for _, opt := range opts {
		if opt != nil {
			opt(&cur)
		}
	}
	return context.WithValue(ctx, traceAttrsKey{}, cur)
}

// AttrsFromContext retrieves the TraceAttrs stored in ctx (or zero value if absent).
func AttrsFromContext(ctx context.Context) TraceAttrs {
	if ctx == nil {
		return TraceAttrs{}
	}
	if v, ok := ctx.Value(traceAttrsKey{}).(TraceAttrs); ok {
		return v
	}
	return TraceAttrs{}
}

// RequestIDFromContext returns the request_id attached to ctx, if any.
func RequestIDFromContext(ctx context.Context) string {
	return AttrsFromContext(ctx).RequestID
}

func appendNonEmptyAttrs(dst []slog.Attr, a TraceAttrs) []slog.Attr {
	if a.RequestID != "" {
		dst = append(dst, slog.String("request_id", a.RequestID))
	}
	if a.OrgID != "" {
		dst = append(dst, slog.String("org_id", a.OrgID))
	}
	if a.UserID != "" {
		dst = append(dst, slog.String("user_id", a.UserID))
	}
	if a.SessionID != "" {
		dst = append(dst, slog.String("session_id", a.SessionID))
	}
	if a.BotID != "" {
		dst = append(dst, slog.String("bot_id", a.BotID))
	}
	if a.RunID != "" {
		dst = append(dst, slog.String("run_id", a.RunID))
	}
	if a.RunnerID != "" {
		dst = append(dst, slog.String("runner_id", a.RunnerID))
	}
	if a.SandboxID != "" {
		dst = append(dst, slog.String("sandbox_id", a.SandboxID))
	}
	if a.ExecutionID != "" {
		dst = append(dst, slog.String("execution_id", a.ExecutionID))
	}
	return dst
}
