// Package gormotel provides a structured slog GORM logger (with trace_id correlation
// and slow-query detection) and OpenTelemetry SQL tracing plugin registration for
// control/db and sandbox-provider/db.
package gormotel

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/telemetry"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
	"gorm.io/plugin/opentelemetry/tracing"
)

// NewPlugin returns the official GORM OpenTelemetry tracing plugin configured for
// the given database system ("postgresql" or "sqlite").
func NewPlugin(dbSystem string) gorm.Plugin {
	opts := []tracing.Option{
		tracing.WithoutMetrics(),
	}
	if s := strings.TrimSpace(dbSystem); s != "" {
		opts = append(opts, tracing.WithDBSystem(s))
	}
	return tracing.NewPlugin(opts...)
}

// Logger implements gorm.io/gorm/logger.Interface on top of slog.Default().
// By default (logQueries=false) it logs at Warn level (slow queries and errors
// other than gorm.ErrRecordNotFound). When logQueries=true it logs all SQL queries
// at Debug level.
type Logger struct {
	dbSystem      string
	level         gormlogger.LogLevel
	slowThreshold time.Duration
}

// NewLogger builds a GORM slog logger. If slowThreshold <= 0, it falls back to
// telemetry.DBSlowThreshold() (default 200ms).
func NewLogger(dbSystem string, logQueries bool, slowThreshold time.Duration) *Logger {
	lvl := gormlogger.Warn
	if logQueries {
		lvl = gormlogger.Info
	}
	if slowThreshold <= 0 {
		slowThreshold = telemetry.DBSlowThreshold()
	}
	return &Logger{
		dbSystem:      dbSystem,
		level:         lvl,
		slowThreshold: slowThreshold,
	}
}

func (l *Logger) LogMode(level gormlogger.LogLevel) gormlogger.Interface {
	cp := *l
	cp.level = level
	return &cp
}

func (l *Logger) Info(ctx context.Context, msg string, data ...any) {
	if l.level >= gormlogger.Info {
		slog.InfoContext(ctx, fmt.Sprintf(msg, data...), "db.system", l.dbSystem)
	}
}

func (l *Logger) Warn(ctx context.Context, msg string, data ...any) {
	if l.level >= gormlogger.Warn {
		slog.WarnContext(ctx, fmt.Sprintf(msg, data...), "db.system", l.dbSystem)
	}
}

func (l *Logger) Error(ctx context.Context, msg string, data ...any) {
	if l.level >= gormlogger.Error {
		slog.ErrorContext(ctx, fmt.Sprintf(msg, data...), "db.system", l.dbSystem)
	}
}

func (l *Logger) Trace(ctx context.Context, begin time.Time, fc func() (sql string, rowsAffected int64), err error) {
	if l.level <= gormlogger.Silent {
		return
	}
	elapsed := time.Since(begin)
	threshold := l.slowThreshold
	if threshold <= 0 {
		threshold = telemetry.DBSlowThreshold()
	}
	durationMs := float64(elapsed.Microseconds()) / 1000.0

	switch {
	case err != nil && l.level >= gormlogger.Error && !errors.Is(err, gorm.ErrRecordNotFound):
		sqlStr, rows := fc()
		op, table := parseSQLMeta(sqlStr)
		slog.ErrorContext(ctx, "db query error",
			"db.system", l.dbSystem,
			"db.operation", op,
			"db.table", table,
			"duration_ms", durationMs,
			"rows", rows,
			"error", err.Error(),
		)
	case elapsed > threshold && l.level >= gormlogger.Warn:
		sqlStr, rows := fc()
		op, table := parseSQLMeta(sqlStr)
		slog.WarnContext(ctx, "db slow query",
			"db.system", l.dbSystem,
			"db.operation", op,
			"db.table", table,
			"duration_ms", durationMs,
			"slow_threshold_ms", threshold.Milliseconds(),
			"rows", rows,
		)
	case l.level >= gormlogger.Info:
		sqlStr, rows := fc()
		op, table := parseSQLMeta(sqlStr)
		slog.DebugContext(ctx, "db query",
			"db.system", l.dbSystem,
			"db.operation", op,
			"db.table", table,
			"duration_ms", durationMs,
			"rows", rows,
			"db.statement", sqlStr,
		)
	}
}

// parseSQLMeta extracts a best-effort SQL operation (SELECT/INSERT/UPDATE/DELETE)
// and target table name without logging bound parameter values.
func parseSQLMeta(sqlStr string) (op, table string) {
	fields := strings.Fields(sqlStr)
	if len(fields) == 0 {
		return "", ""
	}
	op = strings.ToUpper(fields[0])
	switch op {
	case "SELECT", "DELETE":
		for i := 1; i+1 < len(fields); i++ {
			if strings.EqualFold(fields[i], "FROM") {
				return op, cleanIdent(fields[i+1])
			}
		}
	case "INSERT":
		for i := 1; i+1 < len(fields); i++ {
			if strings.EqualFold(fields[i], "INTO") {
				return op, cleanIdent(fields[i+1])
			}
		}
	case "UPDATE":
		if len(fields) >= 2 {
			return op, cleanIdent(fields[1])
		}
	}
	return op, ""
}

func cleanIdent(s string) string {
	s = strings.TrimRight(s, "(;,")
	s = strings.Trim(s, `"`+"`")
	return s
}
