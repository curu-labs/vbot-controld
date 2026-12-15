// Package response provides JSON and error response helpers for the `control/transport` Gin HTTP layer.
package response

import (
	"encoding/json"
	"net/http"

	"github.com/gin-gonic/gin"
)

const (
	HeaderRequestID  = "X-Request-ID"
	ContextRequestID = "request_id"
)

// RequestID extracts the trace ID attached to the Gin context.
func RequestID(c *gin.Context) string {
	if v, ok := c.Get(ContextRequestID); ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

// WriteJSON encodes `v` as `application/json` onto a standard `http.ResponseWriter`.
func WriteJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// WriteErrorJSON writes a `{"error": msg}` JSON response with the given HTTP status code.
func WriteErrorJSON(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// AbortErrorJSON aborts the Gin middleware chain with a `{"error": msg}` JSON payload.
func AbortErrorJSON(c *gin.Context, status int, msg string) {
	c.AbortWithStatusJSON(status, gin.H{"error": msg})
}

// AbortPlainError aborts the Gin middleware chain with a plain-text HTTP error response.
func AbortPlainError(c *gin.Context, status int, msg string) {
	c.Abort()
	http.Error(c.Writer, msg, status)
}
