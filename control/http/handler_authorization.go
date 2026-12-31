package controlhttp

import (
	"context"
	"net/http"
	"strings"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/service"
	"github.com/danielgtaylor/huma/v2"
)

// --- Huma Typed Request / Response Contracts for Bot Authorizations ---

type botAuthPathInput struct {
	BotID string `path:"botID" doc:"员工 ID"`
}

// BotAuthorizationItem represents a remembered per-bot authorization entry.
type BotAuthorizationItem struct {
	ActionKind string `json:"action_kind"`
	Scope      string `json:"scope"`
}

// AvailableAuthorizationScope represents an authorization scope eligible for a bot.
type AvailableAuthorizationScope struct {
	ActionKind string `json:"action_kind"`
	Scope      string `json:"scope"`
	Label      string `json:"label"`
}

type BotAuthorizationListBody struct {
	Authorizations  []BotAuthorizationItem        `json:"authorizations"`
	AvailableScopes []AvailableAuthorizationScope `json:"available_scopes"`
}

type listBotAuthorizationsOutput struct {
	Body BotAuthorizationListBody
}

type SaveBotAuthorizationsRequest struct {
	Authorizations []BotAuthorizationItem `json:"authorizations"`
}

type saveBotAuthorizationsInput struct {
	BotID string `path:"botID" doc:"员工 ID"`
	Body  SaveBotAuthorizationsRequest
}

type BotAuthorizationsBody struct {
	Authorizations []BotAuthorizationItem `json:"authorizations"`
}

type saveBotAuthorizationsOutput struct {
	Body BotAuthorizationsBody
}

func (cp *Server) registerAuthorizationHumaRoutes(authed huma.API) {
	huma.Register(authed, huma.Operation{
		OperationID: "listBotAuthorizations",
		Method:      http.MethodGet,
		Path:        "/bots/{botID}/authorizations",
		Summary:     "查询员工入职免审授权及可授权范围",
		Tags:        []string{"Bots"},
	}, cp.humaBotAuthorizationsList)

	huma.Register(authed, huma.Operation{
		OperationID: "saveBotAuthorizations",
		Method:      http.MethodPut,
		Path:        "/bots/{botID}/authorizations",
		Summary:     "保存员工入职免审授权（全量替换）",
		Tags:        []string{"Bots"},
	}, cp.humaBotAuthorizationsSave)
}

func (cp *Server) humaBotAuthorizationsList(ctx context.Context, in *botAuthPathInput) (*listBotAuthorizationsOutput, error) {
	caller := humaCaller(ctx)
	botID := strings.TrimSpace(in.BotID)
	if botID == "" {
		return nil, humaHTTPError(ctx, badRequestErr("missing bot_id"))
	}
	items, scopes, err := cp.ListBotAuthorizations(ctx, caller, botID)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	authItems := make([]BotAuthorizationItem, 0, len(items))
	for _, it := range items {
		authItems = append(authItems, BotAuthorizationItem{ActionKind: it.Kind, Scope: it.Scope})
	}
	availScopes := make([]AvailableAuthorizationScope, 0, len(scopes))
	for _, sc := range scopes {
		availScopes = append(availScopes, AvailableAuthorizationScope{
			ActionKind: sc.Kind,
			Scope:      sc.Scope,
			Label:      sc.Label,
		})
	}
	return &listBotAuthorizationsOutput{
		Body: BotAuthorizationListBody{
			Authorizations:  authItems,
			AvailableScopes: availScopes,
		},
	}, nil
}

func (cp *Server) humaBotAuthorizationsSave(ctx context.Context, in *saveBotAuthorizationsInput) (*saveBotAuthorizationsOutput, error) {
	caller := humaCaller(ctx)
	botID := strings.TrimSpace(in.BotID)
	if botID == "" {
		return nil, humaHTTPError(ctx, badRequestErr("missing bot_id"))
	}
	allowed, _, err := cp.ResolveBotAuthScopes(ctx, caller, botID)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	if in.Body.Authorizations == nil {
		return nil, humaHTTPError(ctx, badRequestErr("authorizations must be an array"))
	}
	svcItems := make([]service.Authorization, 0, len(in.Body.Authorizations))
	for _, item := range in.Body.Authorizations {
		a := service.Authorization{Kind: item.ActionKind, Scope: item.Scope}
		if !allowed[a] {
			return nil, humaHTTPError(ctx, badRequestErr("unavailable authorization scope"))
		}
		delete(allowed, a)
		svcItems = append(svcItems, a)
	}
	if err := cp.SaveAuthorizations(ctx, caller, botID, svcItems); err != nil {
		return nil, humaDomainError(ctx, err)
	}
	return &saveBotAuthorizationsOutput{
		Body: BotAuthorizationsBody{Authorizations: in.Body.Authorizations},
	}, nil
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
