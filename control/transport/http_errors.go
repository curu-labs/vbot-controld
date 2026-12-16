package transport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/devices"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
	localauth "github.com/curu-labs/vbot-controld/control/identity/local"
	"github.com/curu-labs/vbot-controld/control/transport/middleware"
	"github.com/curu-labs/vbot-controld/control/transport/response"
	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/gin-gonic/gin"
)

// httpError represents a structured C2 v3 HTTP error (status + code + message).
type httpError struct {
	Status  int
	Code    string
	Message string
}

func (e *httpError) Error() string {
	if e == nil {
		return ""
	}
	return e.Message
}

func badRequestErr(msg string) *httpError {
	return &httpError{Status: http.StatusBadRequest, Code: response.CodeInvalidArgument, Message: msg}
}

func unauthorizedErr(msg string) *httpError {
	return &httpError{Status: http.StatusUnauthorized, Code: response.CodeUnauthorized, Message: msg}
}

func forbiddenErr(msg string) *httpError {
	return &httpError{Status: http.StatusForbidden, Code: response.CodeForbidden, Message: msg}
}

func notFoundErr(msg string) *httpError {
	return &httpError{Status: http.StatusNotFound, Code: response.CodeNotFound, Message: msg}
}

func conflictErr(msg string) *httpError {
	return &httpError{Status: http.StatusConflict, Code: response.CodeConflict, Message: msg}
}

func internalErr(msg string) *httpError {
	return &httpError{Status: http.StatusInternalServerError, Code: response.CodeInternalError, Message: msg}
}

func domainHTTPError(err error) *httpError {
	if err == nil {
		return nil
	}
	var he *httpError
	if errors.As(err, &he) {
		return he
	}
	switch {
	case errors.Is(err, tenant.ErrUnauthorized):
		return &httpError{Status: http.StatusUnauthorized, Code: response.CodeUnauthorized, Message: err.Error()}
	case errors.Is(err, tenant.ErrForbidden):
		return &httpError{Status: http.StatusForbidden, Code: response.CodeForbidden, Message: err.Error()}
	case errors.Is(err, tenant.ErrQuotaExceeded), errors.Is(err, bot.ErrBotDailyBudgetExceeded):
		return &httpError{Status: http.StatusTooManyRequests, Code: response.CodeQuotaExceeded, Message: err.Error()}
	case errors.Is(err, agent.ErrSessionNotFound), errors.Is(err, agent.ErrActionNotFound), errors.Is(err, agent.ErrTaskNotFound),
		errors.Is(err, bot.ErrBotNotFound), errors.Is(err, bot.ErrMemoryNotFound), errors.Is(err, bot.ErrDeliverableInvalid):
		return &httpError{Status: http.StatusNotFound, Code: response.CodeNotFound, Message: err.Error()}
	case errors.Is(err, agent.ErrActionDecided), errors.Is(err, devices.ErrChanged),
		errors.Is(err, bot.ErrMemoryAlreadyUndone), errors.Is(err, bot.ErrMemoryUndoNotUndoable),
		errors.Is(err, localauth.ErrLocalUserExists):
		return &httpError{Status: http.StatusConflict, Code: response.CodeConflict, Message: err.Error()}
	case ecosystem.IsValidationError(err), localauth.IsValidationError(err),
		errors.Is(err, bot.ErrMemorySecretBlocked), errors.Is(err, bot.ErrTeamMemoryForbidden),
		errors.Is(err, bot.ErrGroupMemoryUnavailable), errors.Is(err, bot.ErrMemoryTooLong),
		errors.Is(err, bot.ErrInvalidUsageRange):
		return &httpError{Status: http.StatusBadRequest, Code: response.CodeInvalidArgument, Message: err.Error()}
	default:
		return &httpError{Status: http.StatusInternalServerError, Code: response.CodeInternalError, Message: err.Error()}
	}
}

func abortHTTPError(c *gin.Context, err *httpError) {
	if err == nil {
		return
	}
	response.AbortCodeJSON(c, err.Status, err.Code, err.Message)
}

func abortDomainError(c *gin.Context, err error) {
	abortHTTPError(c, domainHTTPError(err))
}

func requestContext(c *gin.Context) (context.Context, tenant.Principal) {
	caller, _ := middleware.Principal(c)
	return tenant.WithPrincipal(c.Request.Context(), caller), caller
}

// bindOptionalJSON decodes an optional JSON request body into dst.
// Empty bodies are allowed and leave dst unchanged.
func bindOptionalJSON(c *gin.Context, dst any) error {
	if c.Request.Body == nil {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(c.Request.Body, 16<<20))
	if err != nil {
		return err
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return nil
	}
	if err := json.Unmarshal([]byte(trimmed), dst); err != nil {
		return fmt.Errorf("invalid JSON request body: %w", err)
	}
	return nil
}

// bindJSON decodes a JSON request body into dst (empty body treated as `{}`).
func bindJSON(c *gin.Context, dst any) error {
	return bindOptionalJSON(c, dst)
}
