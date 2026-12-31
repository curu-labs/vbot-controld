package controlhttp

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/danielgtaylor/huma/v2"
)

// --- Huma Typed Request / Response Contracts for Bot Schedules & Deliverables ---

type botOpsPathInput struct {
	BotID string `path:"botID" doc:"员工 ID"`
}

type botSchedulePathInput struct {
	BotID      string `path:"botID" doc:"员工 ID"`
	ScheduleID string `path:"scheduleID"`
}

type BotScheduleListBody struct {
	Schedules []bot.Schedule     `json:"schedules"`
	Reminders []api.ReminderView `json:"reminders"`
}

type listBotSchedulesOutput struct {
	Body BotScheduleListBody
}

// SaveScheduleInput is the HTTP request body for PUT /api/v1/bots/{botID}/schedules.
type SaveScheduleInput struct {
	ScheduleID      string `json:"schedule_id,omitempty"`
	Name            string `json:"name,omitempty"`
	CronExpr        string `json:"cron_expr,omitempty"`
	IntervalMinutes int    `json:"interval_minutes,omitempty"`
	OnceAtMs        int64  `json:"once_at_ms,omitempty"`
	Prompt          string `json:"prompt"`
	Enabled         *bool  `json:"enabled,omitempty"`
}

type saveBotScheduleInput struct {
	BotID string `path:"botID" doc:"员工 ID"`
	Body  SaveScheduleInput
}

type botScheduleOutput struct {
	Body bot.Schedule
}

type BotScheduleRunBody struct {
	TurnID    string `json:"turn_id"`
	Queued    bool   `json:"queued"`
	MessageID string `json:"message_id"`
	SessionID string `json:"session_id"`
}

type runBotScheduleOutput struct {
	Body BotScheduleRunBody
}

type BotDeliverableListBody struct {
	Deliverables []bot.Deliverable `json:"deliverables"`
}

type listBotDeliverablesOutput struct {
	Body BotDeliverableListBody
}

type deleteDeliverableInput struct {
	ID    string `path:"id"`
	BotID string `query:"bot_id"`
}

func (cp *Server) registerBotOpsHumaRoutes(authed huma.API) {
	huma.Register(authed, huma.Operation{
		OperationID: "listBotSchedules",
		Method:      http.MethodGet,
		Path:        "/bots/{botID}/schedules",
		Summary:     "查询员工例行任务与未来提醒",
		Tags:        []string{"Bots"},
	}, cp.humaBotSchedulesList)

	huma.Register(authed, huma.Operation{
		OperationID: "saveBotSchedule",
		Method:      http.MethodPut,
		Path:        "/bots/{botID}/schedules",
		Summary:     "创建或更新员工例行任务",
		Tags:        []string{"Bots"},
	}, cp.humaBotSchedulesSave)

	huma.Register(authed, huma.Operation{
		OperationID: "deleteBotSchedule",
		Method:      http.MethodDelete,
		Path:        "/bots/{botID}/schedules/{scheduleID}",
		Summary:     "删除员工例行任务",
		Tags:        []string{"Bots"},
	}, cp.humaBotSchedulesDelete)

	huma.Register(authed, huma.Operation{
		OperationID: "runBotScheduleNow",
		Method:      http.MethodPost,
		Path:        "/bots/{botID}/schedules/{scheduleID}/run",
		Summary:     "立即触发执行一次例行任务",
		Tags:        []string{"Bots"},
	}, cp.humaBotSchedulesRunNow)

	huma.Register(authed, huma.Operation{
		OperationID: "listBotDeliverables",
		Method:      http.MethodGet,
		Path:        "/bots/{botID}/deliverables",
		Summary:     "列出员工交付物",
		Tags:        []string{"Bots"},
	}, cp.humaBotDeliverablesList)

	huma.Register(authed, huma.Operation{
		OperationID: "deleteDeliverable",
		Method:      http.MethodDelete,
		Path:        "/deliverables/{id}",
		Summary:     "删除交付物",
		Tags:        []string{"Bots"},
	}, cp.humaBotDeliverablesDelete)
}

func (cp *Server) humaBotSchedulesList(ctx context.Context, in *botOpsPathInput) (*listBotSchedulesOutput, error) {
	caller := humaCaller(ctx)
	botID := strings.TrimSpace(in.BotID)
	if botID == "" {
		return nil, humaHTTPError(ctx, badRequestErr("missing bot_id"))
	}
	scheds, err := cp.Bots.ListSchedules(ctx, caller, botID)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	if scheds == nil {
		scheds = []bot.Schedule{}
	}
	reminders := []api.ReminderView{}
	if b, err := cp.Bots.GetBot(ctx, caller, botID); err == nil && b.SessionID != "" && cp.Agent != nil {
		if items, err := cp.Agent.Store().PendingInbox(ctx, b.SessionID); err == nil {
			now := time.Now().UnixMilli()
			for _, it := range items {
				if it.Kind == agent.KindReminder && it.DeliverAtMs > now {
					reminders = append(reminders, it.ReminderView())
				}
			}
		}
	}
	return &listBotSchedulesOutput{
		Body: BotScheduleListBody{Schedules: scheds, Reminders: reminders},
	}, nil
}

func (cp *Server) humaBotSchedulesSave(ctx context.Context, in *saveBotScheduleInput) (*botScheduleOutput, error) {
	caller := humaCaller(ctx)
	botID := strings.TrimSpace(in.BotID)
	if botID == "" {
		return nil, humaHTTPError(ctx, badRequestErr("invalid bot.schedules.save"))
	}
	sc, err := cp.Bots.SaveSchedule(ctx, caller, bot.SaveScheduleInput{
		ScheduleID:      in.Body.ScheduleID,
		BotID:           botID,
		Name:            in.Body.Name,
		CronExpr:        in.Body.CronExpr,
		IntervalMinutes: in.Body.IntervalMinutes,
		OnceAtMs:        in.Body.OnceAtMs,
		Prompt:          in.Body.Prompt,
		Enabled:         in.Body.Enabled,
	}, time.Now())
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	return &botScheduleOutput{Body: sc}, nil
}

func (cp *Server) humaBotSchedulesDelete(ctx context.Context, in *botSchedulePathInput) (*deletedOutput, error) {
	caller := humaCaller(ctx)
	botID := strings.TrimSpace(in.BotID)
	scheduleID := strings.TrimSpace(in.ScheduleID)
	if botID == "" || scheduleID == "" {
		return nil, humaHTTPError(ctx, badRequestErr("invalid bot.schedules.delete"))
	}
	if err := cp.Bots.DeleteSchedule(ctx, caller, botID, scheduleID); err != nil {
		return nil, humaDomainError(ctx, err)
	}
	return &deletedOutput{Body: DeletedResponse{Deleted: true}}, nil
}

func (cp *Server) humaBotSchedulesRunNow(ctx context.Context, in *botSchedulePathInput) (*runBotScheduleOutput, error) {
	caller := humaCaller(ctx)
	st := cp.Bots
	if st == nil {
		return nil, humaHTTPError(ctx, internalErr("bot store unavailable"))
	}
	botID := strings.TrimSpace(in.BotID)
	scheduleID := strings.TrimSpace(in.ScheduleID)
	if botID == "" || scheduleID == "" {
		return nil, humaHTTPError(ctx, badRequestErr("bot_id and schedule_id are required"))
	}
	b, err := st.GetBot(ctx, caller, botID)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	sc, err := st.GetSchedule(ctx, caller, botID, scheduleID)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	it, err := cp.Agent.Deliver(ctx, agent.InboxItem{
		SessionID: b.SessionID,
		Kind:      agent.KindReminder,
		Text:      fmt.Sprintf("例行任务「%s」试跑（用户手动触发）：\n%s", sc.Name, sc.Prompt),
	})
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	return &runBotScheduleOutput{
		Body: BotScheduleRunBody{
			TurnID:    "",
			Queued:    true,
			MessageID: it.ID,
			SessionID: b.SessionID,
		},
	}, nil
}

func (cp *Server) humaBotDeliverablesList(ctx context.Context, in *botOpsPathInput) (*listBotDeliverablesOutput, error) {
	caller := humaCaller(ctx)
	st := cp.Bots
	if st == nil {
		return &listBotDeliverablesOutput{Body: BotDeliverableListBody{Deliverables: []bot.Deliverable{}}}, nil
	}
	botID := strings.TrimSpace(in.BotID)
	if botID == "" {
		return nil, humaHTTPError(ctx, badRequestErr("missing bot_id"))
	}
	list, err := st.ListDeliverables(ctx, caller, botID)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	if list == nil {
		list = []bot.Deliverable{}
	}
	return &listBotDeliverablesOutput{Body: BotDeliverableListBody{Deliverables: list}}, nil
}

func (cp *Server) humaBotDeliverablesDelete(ctx context.Context, in *deleteDeliverableInput) (*deletedOutput, error) {
	caller := humaCaller(ctx)
	st := cp.Bots
	if st == nil {
		return nil, humaHTTPError(ctx, internalErr("bot store unavailable"))
	}
	botID := strings.TrimSpace(in.BotID)
	deliverableID := strings.TrimSpace(in.ID)
	if botID == "" || deliverableID == "" {
		return nil, humaHTTPError(ctx, badRequestErr("bot_id and deliverable_id are required"))
	}
	if err := st.DeleteDeliverable(ctx, caller, botID, deliverableID); err != nil {
		return nil, humaDomainError(ctx, err)
	}
	return &deletedOutput{Body: DeletedResponse{Deleted: true}}, nil
}
