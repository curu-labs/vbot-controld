package controlhttp

import (
	"context"
	"net/http"
	"strings"

	"github.com/curu-labs/vbot-controld/control/models"
	"github.com/curu-labs/vbot-controld/control/service"
	"github.com/danielgtaylor/huma/v2"
)

// UserLLMView combines the user's persisted BYOK LLM settings with live readiness.
type UserLLMView struct {
	models.UserLLMConfig
	Ready bool `json:"llm_ready"`
}

type userLLMOutput struct {
	Body UserLLMView
}

type saveUserLLMInput struct {
	Body models.SaveUserLLMInput
}

type ProbeUserLLMRequest struct {
	ProviderKind string `json:"provider_kind,omitempty" enum:"anthropic,openai"`
	BaseURL      string `json:"base_url,omitempty"`
	APIKey       string `json:"api_key,omitempty"`
}

type probeUserLLMInput struct {
	Body *ProbeUserLLMRequest
}

type ProbeUserLLMResponse struct {
	Models []string `json:"models"`
}

type probeUserLLMOutput struct {
	Body ProbeUserLLMResponse
}

type modelCatalogOutput struct {
	Body service.ModelCatalogResult
}

func (cp *Server) registerUserLLMHumaRoutes(authed huma.API) {
	huma.Register(authed, huma.Operation{
		OperationID: "getUserLLM",
		Method:      http.MethodGet,
		Path:        "/user/llm",
		Summary:     "获取用户个人 LLM 网关配置与就绪状态",
		Tags:        []string{"User"},
	}, cp.humaUserLLMGet)

	huma.Register(authed, huma.Operation{
		OperationID: "saveUserLLM",
		Method:      http.MethodPut,
		Path:        "/user/llm",
		Summary:     "保存用户个人 LLM 网关配置",
		Tags:        []string{"User"},
	}, cp.humaUserLLMSave)

	huma.Register(authed, huma.Operation{
		OperationID: "probeUserLLMModels",
		Method:      http.MethodPost,
		Path:        "/user/llm/probe",
		Summary:     "探测个人 LLM 网关可用模型列表",
		Tags:        []string{"User"},
	}, cp.humaUserLLMProbe)

	huma.Register(authed, huma.Operation{
		OperationID: "listLLMModels",
		Method:      http.MethodGet,
		Path:        "/llm/models",
		Summary:     "获取平台模型目录与默认模型",
		Tags:        []string{"User"},
	}, cp.humaLLMModels)
}

func (cp *Server) humaUserLLMGet(ctx context.Context, _ *struct{}) (*userLLMOutput, error) {
	caller := humaCaller(ctx)
	ms := cp.Models
	if ms == nil {
		return &userLLMOutput{Body: UserLLMView{UserLLMConfig: models.UserLLMConfig{UserID: caller.UserID}, Ready: cp.LLMReady(ctx, caller)}}, nil
	}
	cfg, err := ms.GetUserLLMConfig(ctx, caller)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	return &userLLMOutput{Body: UserLLMView{UserLLMConfig: cfg, Ready: cp.LLMReady(ctx, caller)}}, nil
}

func (cp *Server) humaLLMModels(_ context.Context, _ *struct{}) (*modelCatalogOutput, error) {
	res := cp.ModelCatalog()
	if res.Models == nil {
		res.Models = []service.CatalogModel{}
	}
	return &modelCatalogOutput{Body: res}, nil
}

func (cp *Server) humaUserLLMSave(ctx context.Context, in *saveUserLLMInput) (*userLLMOutput, error) {
	caller := humaCaller(ctx)
	ms := cp.Models
	if ms == nil {
		return nil, humaHTTPError(ctx, internalErr("model store unavailable"))
	}
	p := in.Body
	if p.ContextWindow != nil && (*p.ContextWindow < 0 || *p.ContextWindow > 2147483647) {
		return nil, humaHTTPError(ctx, badRequestErr("invalid context_window"))
	}
	ownGateway := p.Enabled != nil && *p.Enabled
	if p.Enabled == nil {
		ownGateway = cp.UsesOwnGateway(ctx, caller) || (p.APIKey != nil && strings.TrimSpace(*p.APIKey) != "")
	}
	if !ownGateway {
		model, err := cp.CatalogModel(p.DefaultModel)
		if err != nil {
			return nil, humaHTTPError(ctx, badRequestErr(err.Error()))
		}
		p.DefaultModel = model
	}
	cfg, err := ms.SaveUserLLMConfig(ctx, caller, p)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	cp.ResumePendingOnboarding(ctx, caller)
	return &userLLMOutput{Body: UserLLMView{UserLLMConfig: cfg, Ready: cp.LLMReady(ctx, caller)}}, nil
}

func (cp *Server) humaUserLLMProbe(ctx context.Context, in *probeUserLLMInput) (*probeUserLLMOutput, error) {
	caller := humaCaller(ctx)
	ms := cp.Models
	if ms == nil {
		return nil, humaHTTPError(ctx, internalErr("model store unavailable"))
	}
	var providerKind, baseURL, apiKey string
	if in.Body != nil {
		providerKind = in.Body.ProviderKind
		baseURL = in.Body.BaseURL
		apiKey = in.Body.APIKey
	}
	foundModels, err := ms.ProbeLLMModels(ctx, caller, providerKind, baseURL, apiKey)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	if foundModels == nil {
		foundModels = []string{}
	}
	return &probeUserLLMOutput{Body: ProbeUserLLMResponse{Models: foundModels}}, nil
}
