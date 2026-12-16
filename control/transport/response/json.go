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

	CodeInvalidArgument = "invalid_argument"
	CodeUnauthorized    = "unauthorized"
	CodeForbidden       = "forbidden"
	CodeNotFound        = "not_found"
	CodeConflict        = "conflict"
	CodeQuotaExceeded   = "quota_exceeded"
	CodeInternalError   = "internal_error"
)

// ErrorBody is the uniform JSON error payload returned on 4xx/5xx responses.
type ErrorBody struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	RequestID string `json:"request_id,omitempty"`
}

// CodeForStatus maps an HTTP status code to its standard error body code.
func CodeForStatus(status int) string {
	switch status {
	case http.StatusBadRequest, http.StatusRequestEntityTooLarge:
		return CodeInvalidArgument
	case http.StatusUnauthorized:
		return CodeUnauthorized
	case http.StatusForbidden:
		return CodeForbidden
	case http.StatusNotFound, http.StatusMethodNotAllowed:
		return CodeNotFound
	case http.StatusConflict:
		return CodeConflict
	case http.StatusTooManyRequests:
		return CodeQuotaExceeded
	default:
		return CodeInternalError
	}
}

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

// WriteErrorJSON writes an `ErrorBody` JSON response with the given HTTP status code.
func WriteErrorJSON(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(ErrorBody{
		Code:    CodeForStatus(status),
		Message: msg,
	})
}

// AbortCodeJSON aborts the Gin chain with an explicit HTTP status and error code.
func AbortCodeJSON(c *gin.Context, status int, code, msg string) {
	if code == "" {
		code = CodeForStatus(status)
	}
	c.AbortWithStatusJSON(status, ErrorBody{
		Code:      code,
		Message:   msg,
		RequestID: RequestID(c),
	})
}

// AbortErrorJSON aborts the Gin middleware chain with a standard `ErrorBody` JSON payload.
func AbortErrorJSON(c *gin.Context, status int, msg string) {
	AbortCodeJSON(c, status, CodeForStatus(status), msg)
}

// AbortPlainError aborts the Gin middleware chain with a plain-text HTTP error response.
func AbortPlainError(c *gin.Context, status int, msg string) {
	c.Abort()
	http.Error(c.Writer, msg, status)
}
