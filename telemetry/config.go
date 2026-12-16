// Package telemetry provides unified structured logging (`log/slog`) and
// OpenTelemetry distributed tracing for controld, provisionerd, and sandboxd.
package telemetry

import (
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultLogLevel        = "info"
	DefaultLogFormat       = "json"
	DefaultSampleRatio     = 1.0
	DefaultDBSlowThreshold = 200 * time.Millisecond

	HeaderRequestID = "X-Request-ID"
	HeaderTraceID   = "X-Trace-ID"
)

// Config controls structured logging, OTLP/HTTP trace export, and DB slow query thresholds.
type Config struct {
	ServiceName     string
	PodID           string
	LogLevel        string
	LogFormat       string
	OTLPEndpoint    string
	OTLPHeaders     map[string]string
	OTLPInsecure    bool
	SampleRatio     float64
	DBSlowThreshold time.Duration
}

// ConfigFromEnv populates Config from standard environment variables with defaults.
// Callers may override individual fields from CLI flags before calling Init.
func ConfigFromEnv(defaultServiceName string) Config {
	cfg := Config{
		ServiceName:     envOrDefault("OTEL_SERVICE_NAME", defaultServiceName),
		PodID:           strings.TrimSpace(os.Getenv("POD_ID")),
		LogLevel:        envOrDefault("LOG_LEVEL", DefaultLogLevel),
		LogFormat:       envOrDefault("LOG_FORMAT", DefaultLogFormat),
		OTLPEndpoint:    strings.TrimSpace(os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT")),
		OTLPHeaders:     ParseOTLPHeaders(os.Getenv("OTEL_EXPORTER_OTLP_HEADERS")),
		OTLPInsecure:    envBool("OTEL_EXPORTER_OTLP_INSECURE"),
		SampleRatio:     DefaultSampleRatio,
		DBSlowThreshold: DefaultDBSlowThreshold,
	}
	if cfg.PodID == "" {
		cfg.PodID = strings.TrimSpace(os.Getenv("VBOT_POD_ID"))
	}
	if raw := strings.TrimSpace(os.Getenv("OTEL_TRACES_SAMPLER_ARG")); raw != "" {
		if f, err := strconv.ParseFloat(raw, 64); err == nil {
			cfg.SampleRatio = f
		}
	}
	if raw := strings.TrimSpace(os.Getenv("DB_SLOW_THRESHOLD")); raw != "" {
		if d, err := time.ParseDuration(raw); err == nil && d > 0 {
			cfg.DBSlowThreshold = d
		}
	}
	return cfg
}

// Validate normalizes defaults and checks configuration bounds.
func (c *Config) Validate() error {
	c.ServiceName = strings.TrimSpace(c.ServiceName)
	if c.ServiceName == "" {
		c.ServiceName = "vbot"
	}
	c.LogLevel = strings.ToLower(strings.TrimSpace(c.LogLevel))
	if c.LogLevel == "" {
		c.LogLevel = DefaultLogLevel
	}
	if _, err := ParseLogLevel(c.LogLevel); err != nil {
		return err
	}
	c.LogFormat = strings.ToLower(strings.TrimSpace(c.LogFormat))
	if c.LogFormat == "" {
		c.LogFormat = DefaultLogFormat
	}
	if c.LogFormat != "json" && c.LogFormat != "text" {
		return fmt.Errorf("telemetry: unsupported LOG_FORMAT %q (want json or text)", c.LogFormat)
	}
	if c.SampleRatio < 0 || c.SampleRatio > 1 {
		return fmt.Errorf("telemetry: OTEL_TRACES_SAMPLER_ARG must be between 0.0 and 1.0, got %v", c.SampleRatio)
	}
	if c.DBSlowThreshold <= 0 {
		c.DBSlowThreshold = DefaultDBSlowThreshold
	}
	return nil
}

// ParseLogLevel converts a level string ("debug", "info", "warn", "error") to slog.Level.
func ParseLogLevel(s string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "info":
		return slog.LevelInfo, nil
	case "debug":
		return slog.LevelDebug, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return slog.LevelInfo, fmt.Errorf("telemetry: unsupported LOG_LEVEL %q (want debug, info, warn, error)", s)
	}
}

// ParseOTLPHeaders parses comma-separated "k1=v1,k2=v2" OTLP header specifications.
func ParseOTLPHeaders(raw string) map[string]string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	out := make(map[string]string)
	for _, pair := range strings.Split(raw, ",") {
		k, v, ok := strings.Cut(pair, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if k != "" {
			out[k] = v
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envBool(key string) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	return v == "1" || v == "true" || v == "yes"
}
