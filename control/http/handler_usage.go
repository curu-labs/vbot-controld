package controlhttp

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/http/response"
	"github.com/danielgtaylor/huma/v2"
)

type getUserUsageInput struct {
	Range string `query:"range" enum:"24h,7d,30d,custom"`
	From  string `query:"from" doc:"自定义起始日期（YYYY-MM-DD）"`
	To    string `query:"to" doc:"自定义结束日期（YYYY-MM-DD）"`
	TZ    int    `query:"tz" doc:"时区偏移（分钟）"`
}

type userUsageOutput struct {
	Body bot.UserUsageReport
}

type UserFactsListBody struct {
	Facts []bot.UserFact `json:"facts"`
}

type listUserFactsOutput struct {
	Body UserFactsListBody
}

type SetUserFactRequest struct {
	Key   string `json:"key"`
	Value string `json:"value,omitempty"`
}

type setUserFactInput struct {
	Body SetUserFactRequest
}

type PendingActionsBody struct {
	Items []api.PendingActionItem `json:"items"`
}

type listPendingActionsOutput struct {
	Body PendingActionsBody
}

type botUsagePathInput struct {
	BotID string `path:"botID" doc:"员工 ID"`
}

type SetBotUsageLimitRequest struct {
	DailyTokenLimit int64 `json:"daily_token_limit" minimum:"0"`
}

type setBotUsageLimitInput struct {
	BotID string `path:"botID" doc:"员工 ID"`
	Body  SetBotUsageLimitRequest
}

type botUsageOutput struct {
	Body bot.BotUsageSummary
}

func (cp *Server) registerUserUsageAndFactsHumaRoutes(authed huma.API) {
	huma.Register(authed, huma.Operation{
		OperationID: "getUserUsage",
		Method:      http.MethodGet,
		Path:        "/user/usage",
		Summary:     "查询用户用量汇总（按 purpose 分类）",
		Tags:        []string{"User"},
	}, cp.humaUserUsageGet)

	huma.Register(authed, huma.Operation{
		OperationID: "listUserFacts",
		Method:      http.MethodGet,
		Path:        "/user/facts",
		Summary:     "获取用户档案事实",
		Tags:        []string{"User"},
	}, cp.humaUserFactsList)

	huma.Register(authed, huma.Operation{
		OperationID: "setUserFacts",
		Method:      http.MethodPut,
		Path:        "/user/facts",
		Summary:     "更新用户档案事实",
		Tags:        []string{"User"},
	}, cp.humaUserFactsSet)

	huma.Register(authed, huma.Operation{
		OperationID: "listPendingActions",
		Method:      http.MethodGet,
		Path:        "/pending",
		Summary:     "聚合当前用户全部员工的待处理待办（approval / question / takeover）",
		Tags:        []string{"Sessions"},
	}, cp.humaPendingList)

	huma.Register(authed, huma.Operation{
		OperationID: "getBotUsage",
		Method:      http.MethodGet,
		Path:        "/bots/{botID}/usage",
		Summary:     "查询员工 Token 用量与预算",
		Tags:        []string{"Bots"},
	}, cp.humaBotUsageGet)

	huma.Register(authed, huma.Operation{
		OperationID: "setBotUsageLimit",
		Method:      http.MethodPut,
		Path:        "/bots/{botID}/usage/limit",
		Summary:     "设置员工日 Token 预算上限",
		Tags:        []string{"Bots"},
	}, cp.humaBotUsageSetLimit)
}

func (cp *Server) humaUserUsageGet(ctx context.Context, in *getUserUsageInput) (*userUsageOutput, error) {
	caller := humaCaller(ctx)
	bots := cp.Bots
	if bots == nil {
		return nil, humaHTTPError(ctx, &httpError{Status: http.StatusServiceUnavailable, Code: response.CodeInternalError, Message: "bot store unavailable"})
	}
	rep, err := bots.QueryUserUsage(ctx, caller, in.Range, in.From, in.To, in.TZ, time.Now())
	if err != nil {
		if errors.Is(err, bot.ErrInvalidUsageRange) {
			return nil, humaHTTPError(ctx, badRequestErr(err.Error()))
		}
		return nil, humaDomainError(ctx, err)
	}
	if rep.ByTime == nil {
		rep.ByTime = []bot.UsageRow{}
	}
	if rep.ByModel == nil {
		rep.ByModel = []bot.UsageRow{}
	}
	if rep.ByPurpose == nil {
		rep.ByPurpose = []bot.UsageRow{}
	}
	if rep.ByBot == nil {
		rep.ByBot = []bot.UsageRow{}
	}
	if rep.Cells == nil {
		rep.Cells = []bot.UsageCell{}
	}
	return &userUsageOutput{Body: rep}, nil
}

func (cp *Server) humaUserFactsList(ctx context.Context, _ *struct{}) (*listUserFactsOutput, error) {
	caller := humaCaller(ctx)
	facts, err := cp.Bots.ListUserFacts(ctx, caller)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	if facts == nil {
		facts = []bot.UserFact{}
	}
	return &listUserFactsOutput{Body: UserFactsListBody{Facts: facts}}, nil
}

func (cp *Server) humaUserFactsSet(ctx context.Context, in *setUserFactInput) (*okOutput, error) {
	caller := humaCaller(ctx)
	if strings.TrimSpace(in.Body.Key) == "" {
		return nil, humaHTTPError(ctx, badRequestErr("invalid user.facts.set"))
	}
	if err := cp.Bots.SetUserFact(ctx, caller, in.Body.Key, in.Body.Value); err != nil {
		return nil, humaDomainError(ctx, err)
	}
	return &okOutput{Body: OkResponse{OK: true}}, nil
}

func (cp *Server) humaPendingList(ctx context.Context, _ *struct{}) (*listPendingActionsOutput, error) {
	caller := humaCaller(ctx)
	items := []api.PendingActionItem{}
	botBySession := make(map[string]bot.Bot)
	if st := cp.Bots; st != nil {
		if bots, err := st.ListBots(ctx, caller); err == nil {
			for _, b := range bots {
				botBySession[b.SessionID] = b
			}
		}
	}
	if cp.Agent != nil {
		acts, err := cp.Agent.Store().PendingActionsForUser(ctx, caller.UserID)
		if err != nil {
			return nil, humaDomainError(ctx, err)
		}
		for _, a := range acts {
			item := api.PendingActionItem{PendingActionView: a.View()}
			if b, ok := botBySession[a.SessionID]; ok {
				item.BotID, item.BotName, item.BotAvatar = b.BotID, b.Name, b.Avatar
			}
			items = append(items, item)
		}
	}
	return &listPendingActionsOutput{Body: PendingActionsBody{Items: items}}, nil
}

func (cp *Server) humaBotUsageGet(ctx context.Context, in *botUsagePathInput) (*botUsageOutput, error) {
	caller := humaCaller(ctx)
	st := cp.Bots
	if st == nil {
		return &botUsageOutput{Body: bot.BotUsageSummary{RecentDays: []bot.BotDailyUsage{}}}, nil
	}
	botID := strings.TrimSpace(in.BotID)
	if botID == "" {
		return nil, humaHTTPError(ctx, badRequestErr("missing bot_id"))
	}
	sum, err := st.GetBotUsageSummary(ctx, caller, botID, time.Now())
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	if sum.RecentDays == nil {
		sum.RecentDays = []bot.BotDailyUsage{}
	}
	return &botUsageOutput{Body: sum}, nil
}

func (cp *Server) humaBotUsageSetLimit(ctx context.Context, in *setBotUsageLimitInput) (*botUsageOutput, error) {
	caller := humaCaller(ctx)
	st := cp.Bots
	if st == nil {
		return nil, humaHTTPError(ctx, internalErr("bot store unavailable"))
	}
	botID := strings.TrimSpace(in.BotID)
	if botID == "" {
		return nil, humaHTTPError(ctx, badRequestErr("missing bot_id"))
	}
	if err := st.SetDailyTokenLimit(ctx, caller, botID, in.Body.DailyTokenLimit); err != nil {
		return nil, humaDomainError(ctx, err)
	}
	sum, err := st.GetBotUsageSummary(ctx, caller, botID, time.Now())
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	if sum.RecentDays == nil {
		sum.RecentDays = []bot.BotDailyUsage{}
	}
	return &botUsageOutput{Body: sum}, nil
}
