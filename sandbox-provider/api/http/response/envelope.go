package response

import (
	"errors"
	"net/http"

	"github.com/curu-labs/vbot-controld/sandbox-provider/model"
	"github.com/gin-gonic/gin"
)

const (
	CodeOK               = "ok"
	CodeInvalidArgument  = "invalid_argument"
	CodeUnauthorized     = "unauthorized"
	CodeNotFound         = "not_found"
	CodeMethodNotAllowed = "method_not_allowed"
	CodePayloadTooLarge  = "payload_too_large"
	CodeQuotaExceeded    = "quota_exceeded"
	CodeInternalError    = "internal_error"

	HeaderRequestID  = "X-Request-ID"
	ContextRequestID = "request_id"
)

// Envelope is the standard JSON envelope returned by all `provisionerd` HTTP endpoints.
type Envelope[T any] struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	Data      T      `json:"data,omitempty"`
	RequestID string `json:"request_id,omitempty"`
}

// HealthStatus describes the liveness/readiness payload of `provisionerd`.
type HealthStatus struct {
	Status string `json:"status"`
	Driver string `json:"driver"`
}

// RequestID extracts the request trace ID attached to the Gin context.
func RequestID(c *gin.Context) string {
	if v, ok := c.Get(ContextRequestID); ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

// OK writes a 200 JSON envelope carrying `data`.
func OK[T any](c *gin.Context, data T) {
	c.JSON(http.StatusOK, Envelope[T]{
		Code:      CodeOK,
		Message:   "ok",
		Data:      data,
		RequestID: RequestID(c),
	})
}

// Fail writes an error JSON envelope and aborts the Gin middleware chain.
func Fail(c *gin.Context, status int, code, message string) {
	c.AbortWithStatusJSON(status, Envelope[any]{
		Code:      code,
		Message:   message,
		RequestID: RequestID(c),
	})
}

// FailFromError maps domain errors from `model` onto canonical HTTP status codes and envelope error codes.
func FailFromError(c *gin.Context, err error) {
	if err == nil {
		return
	}
	var maxBytesErr *http.MaxBytesError
	switch {
	case errors.As(err, &maxBytesErr):
		Fail(c, http.StatusRequestEntityTooLarge, CodePayloadTooLarge, "request body exceeds size limit")
	case errors.Is(err, model.ErrRuntimeAbsent), errors.Is(err, model.ErrSandboxNotFound):
		Fail(c, http.StatusNotFound, CodeNotFound, err.Error())
	case errors.Is(err, model.ErrSandboxQuotaExceeded):
		Fail(c, http.StatusTooManyRequests, CodeQuotaExceeded, err.Error())
	default:
		Fail(c, http.StatusInternalServerError, CodeInternalError, err.Error())
	}
}
