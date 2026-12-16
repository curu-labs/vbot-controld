package transport

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/transport/middleware"
	"github.com/curu-labs/vbot-controld/control/transport/response"
	"github.com/gin-gonic/gin"
)

// serveUserUsageHTTP serves `GET /api/v1/user/usage?range=24h|7d|30d|custom&from=YYYY-MM-DD&to=YYYY-MM-DD&tz=480`.
func (cp *ControlPlane) serveUserUsageHTTP(c *gin.Context) {
	caller, _ := middleware.Principal(c)
	bots := cp.Bots
	if bots == nil {
		response.AbortErrorJSON(c, http.StatusServiceUnavailable, "bot store unavailable")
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
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, rep)
}
