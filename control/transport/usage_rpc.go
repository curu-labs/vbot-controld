package transport

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/control/transport/middleware"
	"github.com/curu-labs/vbot-controld/control/transport/response"
	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/gin-gonic/gin"
)

// serveUserUsageHTTP serves `GET /api/usage?range=24h|7d|30d|custom&from=YYYY-MM-DD&to=YYYY-MM-DD&tz=480` (`bot-lite` `myUsage` parity, VBOT-7).
func (cp *ControlPlane) serveUserUsageHTTP(c *gin.Context) {
	caller, _ := middleware.Principal(c)
	bots := cp.Bots
	if bots == nil {
		response.AbortPlainError(c, http.StatusServiceUnavailable, "bot store unavailable")
		return
	}
	tzMin := 0
	if rawTZ := c.Query("tz"); rawTZ != "" {
		if parsed, terr := strconv.Atoi(rawTZ); terr == nil {
			tzMin = parsed
		}
	}
	rep, err := bots.QueryUserUsage(c.Request.Context(), caller, c.Query("range"), c.Query("from"), c.Query("to"), tzMin, time.Now())
	if err != nil {
		if errors.Is(err, bot.ErrInvalidUsageRange) {
			response.AbortErrorJSON(c, http.StatusBadRequest, err.Error())
			return
		}
		response.AbortPlainError(c, http.StatusInternalServerError, err.Error())
		return
	}
	c.JSON(http.StatusOK, rep)
}

func (cp *ControlPlane) handleUserUsageRPC(ctx context.Context, caller tenant.Principal, method string, params json.RawMessage) (any, *protocol.RpcError, bool) {
	if method != "user.usage.summary" {
		return nil, nil, false
	}
	bots := cp.Bots
	if bots == nil {
		return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "bot store unavailable"}, true
	}
	var p struct {
		Range string `json:"range"`
		From  string `json:"from"`
		To    string `json:"to"`
		TZ    int    `json:"tz"`
	}
	if len(params) > 0 {
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: err.Error()}, true
		}
	}
	rep, err := bots.QueryUserUsage(ctx, caller, p.Range, p.From, p.To, p.TZ, time.Now())
	if err != nil {
		if errors.Is(err, bot.ErrInvalidUsageRange) {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: err.Error()}, true
		}
		return nil, mapDomainError(err), true
	}
	return rep, nil, true
}
