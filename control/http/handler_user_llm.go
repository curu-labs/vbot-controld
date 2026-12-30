package controlhttp

import (
	"net/http"
	"strings"

	"github.com/curu-labs/vbot-controld/control/models"
	"github.com/gin-gonic/gin"
)

type userLLMView struct {
	models.UserLLMConfig
	Ready bool `json:"llm_ready"`
}

func (cp *Server) handleUserLLMGet(c *gin.Context) {
	ctx, caller := requestContext(c)
	ms := cp.Models
	if ms == nil {
		c.JSON(http.StatusOK, userLLMView{UserLLMConfig: models.UserLLMConfig{UserID: caller.UserID}, Ready: cp.LLMReady(ctx, caller)})
		return
	}
	cfg, err := ms.GetUserLLMConfig(ctx, caller)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, userLLMView{UserLLMConfig: cfg, Ready: cp.LLMReady(ctx, caller)})
}

func (cp *Server) handleLLMModels(c *gin.Context) {
	c.JSON(http.StatusOK, cp.ModelCatalog())
}

func (cp *Server) handleUserLLMSave(c *gin.Context) {
	ctx, caller := requestContext(c)
	ms := cp.Models
	if ms == nil {
		abortHTTPError(c, internalErr("model store unavailable"))
		return
	}
	var in models.SaveUserLLMInput
	if err := bindJSON(c, &in); err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	if in.ContextWindow != nil && (*in.ContextWindow < 0 || *in.ContextWindow > 2147483647) {
		abortHTTPError(c, badRequestErr("invalid context_window"))
		return
	}
	ownGateway := in.Enabled != nil && *in.Enabled
	if in.Enabled == nil {
		ownGateway = cp.UsesOwnGateway(ctx, caller) || (in.APIKey != nil && strings.TrimSpace(*in.APIKey) != "")
	}
	if !ownGateway {
		model, err := cp.CatalogModel(in.DefaultModel)
		if err != nil {
			abortHTTPError(c, badRequestErr(err.Error()))
			return
		}
		in.DefaultModel = model
	}
	cfg, err := ms.SaveUserLLMConfig(ctx, caller, in)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	cp.ResumePendingOnboarding(ctx, caller)
	c.JSON(http.StatusOK, userLLMView{UserLLMConfig: cfg, Ready: cp.LLMReady(ctx, caller)})
}

func (cp *Server) handleUserLLMProbe(c *gin.Context) {
	ctx, caller := requestContext(c)
	ms := cp.Models
	if ms == nil {
		abortHTTPError(c, internalErr("model store unavailable"))
		return
	}
	var p struct {
		ProviderKind string `json:"provider_kind"`
		BaseURL      string `json:"base_url"`
		APIKey       string `json:"api_key"`
	}
	_ = bindJSON(c, &p)
	foundModels, err := ms.ProbeLLMModels(ctx, caller, p.ProviderKind, p.BaseURL, p.APIKey)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"models": foundModels})
}
