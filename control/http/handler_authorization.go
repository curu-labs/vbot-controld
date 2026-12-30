package controlhttp

import (
	"context"
	"net/http"
	"strings"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/service"
	"github.com/gin-gonic/gin"
)

func (cp *Server) handleBotAuthorizationsList(c *gin.Context) {
	ctx, caller := requestContext(c)
	botID := strings.TrimSpace(c.Param("botID"))
	if botID == "" {
		abortHTTPError(c, badRequestErr("missing bot_id"))
		return
	}
	items, scopes, err := cp.ListBotAuthorizations(ctx, caller, botID)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"authorizations": items, "available_scopes": scopes})
}

func (cp *Server) handleBotAuthorizationsSave(c *gin.Context) {
	ctx, caller := requestContext(c)
	botID := strings.TrimSpace(c.Param("botID"))
	var p struct {
		BotID string                  `json:"bot_id"`
		Items []service.Authorization `json:"authorizations"`
	}
	if err := bindJSON(c, &p); err != nil {
		abortHTTPError(c, badRequestErr("missing bot_id"))
		return
	}
	if botID != "" {
		p.BotID = botID
	}
	if p.BotID == "" {
		abortHTTPError(c, badRequestErr("missing bot_id"))
		return
	}
	allowed, _, err := cp.ResolveBotAuthScopes(ctx, caller, p.BotID)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	if p.Items == nil {
		abortHTTPError(c, badRequestErr("authorizations must be an array"))
		return
	}
	for _, a := range p.Items {
		if !allowed[a] {
			abortHTTPError(c, badRequestErr("unavailable authorization scope"))
			return
		}
		delete(allowed, a)
	}
	if err := cp.SaveAuthorizations(ctx, caller, p.BotID, p.Items); err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"authorizations": p.Items})
}

func (cp *Server) rememberApproval(ctx context.Context, p auth.Principal, a agent.Action, scope string) (agent.RememberApproval, *httpError) {
	fn, err := cp.BuildRememberApproval(ctx, p, a, scope)
	if err != nil {
		if service.IsRememberBadRequest(err) {
			return nil, badRequestErr(err.Error())
		}
		return nil, domainHTTPError(err)
	}
	return fn, nil
}
