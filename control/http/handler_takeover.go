package controlhttp

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/devices"
	"github.com/danielgtaylor/huma/v2"
)

var takeoverUnavailable = internalErr("desktop takeover unavailable")

// --- Huma Typed Request / Response Contracts for Takeover Leases ---

type takeoverBotPathInput struct {
	BotID string `path:"botID" doc:"员工 ID"`
}

type takeoverLeaseOutput struct {
	Body api.TakeoverLeaseView
}

type AcquireTakeoverRequest struct {
	BotID     string `json:"bot_id,omitempty"`
	ConnID    string `json:"conn_id"`
	TargetURL string `json:"target_url,omitempty"`
}

type acquireTakeoverInput struct {
	BotID string `path:"botID" doc:"员工 ID"`
	Body  AcquireTakeoverRequest
}

type TouchTakeoverRequest struct {
	BotID  string `json:"bot_id,omitempty"`
	ConnID string `json:"conn_id"`
}

type touchTakeoverInput struct {
	BotID string `path:"botID" doc:"员工 ID"`
	Body  TouchTakeoverRequest
}

type TouchTakeoverBody struct {
	OK           bool  `json:"ok"`
	LeaseUntilMs int64 `json:"lease_until_ms"`
}

type touchTakeoverOutput struct {
	Body TouchTakeoverBody
}

type ReleaseTakeoverRequest struct {
	BotID  string `json:"bot_id,omitempty"`
	ConnID string `json:"conn_id"`
	Note   string `json:"note,omitempty"`
}

type releaseTakeoverInput struct {
	BotID string `path:"botID" doc:"员工 ID"`
	Body  ReleaseTakeoverRequest
}

type ReleaseTakeoverBody struct {
	Released          bool     `json:"released"`
	ResolvedActionIDs []string `json:"resolved_action_ids"`
}

type releaseTakeoverOutput struct {
	Body ReleaseTakeoverBody
}

func takeoverLeaseView(l devices.Lease) api.TakeoverLeaseView {
	return api.TakeoverLeaseView{
		BotID:        l.BotID,
		ConnID:       l.ConnID,
		TargetURL:    l.TargetURL,
		Active:       l.Active,
		TakenAtMs:    l.TakenAtMs,
		LastTouchMs:  l.LastTouchMs,
		LeaseUntilMs: l.LeaseUntilMs,
	}
}

func (cp *Server) registerTakeoverHumaRoutes(authed huma.API) {
	huma.Register(authed, huma.Operation{
		OperationID: "getTakeoverStatus",
		Method:      http.MethodGet,
		Path:        "/bots/{botID}/takeover",
		Summary:     "查询远程桌面接管租约状态",
		Tags:        []string{"Infrastructure"},
	}, cp.humaTakeoverStatus)

	huma.Register(authed, huma.Operation{
		OperationID: "acquireTakeover",
		Method:      http.MethodPost,
		Path:        "/bots/{botID}/takeover/acquire",
		Summary:     "获取远程桌面接管租约",
		Tags:        []string{"Infrastructure"},
	}, cp.humaTakeoverAcquire)

	huma.Register(authed, huma.Operation{
		OperationID: "touchTakeover",
		Method:      http.MethodPost,
		Path:        "/bots/{botID}/takeover/touch",
		Summary:     "续期远程桌面接管租约",
		Tags:        []string{"Infrastructure"},
	}, cp.humaTakeoverTouch)

	huma.Register(authed, huma.Operation{
		OperationID: "releaseTakeover",
		Method:      http.MethodPost,
		Path:        "/bots/{botID}/takeover/release",
		Summary:     "交还远程桌面控制权并完成 `takeover` 待办",
		Tags:        []string{"Infrastructure"},
	}, cp.humaTakeoverRelease)
}

func (cp *Server) humaTakeoverStatus(ctx context.Context, in *takeoverBotPathInput) (*takeoverLeaseOutput, error) {
	caller := humaCaller(ctx)
	botID := strings.TrimSpace(in.BotID)
	if botID == "" {
		return nil, humaHTTPError(ctx, badRequestErr("missing bot_id"))
	}
	if bots := cp.Bots; bots != nil {
		if _, err := bots.GetBot(ctx, caller, botID); err != nil {
			return nil, humaDomainError(ctx, err)
		}
	}
	tk := cp.Takeovers
	if tk == nil {
		return nil, humaHTTPError(ctx, takeoverUnavailable)
	}
	return &takeoverLeaseOutput{Body: takeoverLeaseView(tk.Status(ctx, botID, time.Now()))}, nil
}

func (cp *Server) humaTakeoverAcquire(ctx context.Context, in *acquireTakeoverInput) (*takeoverLeaseOutput, error) {
	caller := humaCaller(ctx)
	botID := strings.TrimSpace(in.BotID)
	if botID == "" {
		botID = strings.TrimSpace(in.Body.BotID)
	}
	connID := strings.TrimSpace(in.Body.ConnID)
	if botID == "" || connID == "" {
		return nil, humaHTTPError(ctx, badRequestErr("missing bot_id or conn_id"))
	}
	bots := cp.Bots
	tk := cp.Takeovers
	if bots == nil || tk == nil {
		return nil, humaHTTPError(ctx, takeoverUnavailable)
	}
	b, err := bots.GetBot(ctx, caller, botID)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	lease, err := tk.Acquire(ctx, b.BotID, b.SessionID, connID, in.Body.TargetURL, time.Now())
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	cp.EmitEvent(ctx, b.SessionID, "", api.EventDesktopTaken, api.DesktopTakeover{BotID: b.BotID, ConnID: lease.ConnID})
	return &takeoverLeaseOutput{Body: takeoverLeaseView(lease)}, nil
}

func (cp *Server) humaTakeoverTouch(ctx context.Context, in *touchTakeoverInput) (*touchTakeoverOutput, error) {
	caller := humaCaller(ctx)
	botID := strings.TrimSpace(in.BotID)
	if botID == "" {
		botID = strings.TrimSpace(in.Body.BotID)
	}
	if botID == "" {
		return nil, humaHTTPError(ctx, badRequestErr("missing bot_id"))
	}
	if bots := cp.Bots; bots != nil {
		if _, err := bots.GetBot(ctx, caller, botID); err != nil {
			return nil, humaDomainError(ctx, err)
		}
	}
	tk := cp.Takeovers
	if tk == nil {
		return nil, humaHTTPError(ctx, takeoverUnavailable)
	}
	lease, ok, err := tk.Touch(ctx, botID, in.Body.ConnID, time.Now())
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	return &touchTakeoverOutput{Body: TouchTakeoverBody{OK: ok, LeaseUntilMs: lease.LeaseUntilMs}}, nil
}

func (cp *Server) humaTakeoverRelease(ctx context.Context, in *releaseTakeoverInput) (*releaseTakeoverOutput, error) {
	caller := humaCaller(ctx)
	botID := strings.TrimSpace(in.BotID)
	if botID == "" {
		botID = strings.TrimSpace(in.Body.BotID)
	}
	connID := strings.TrimSpace(in.Body.ConnID)
	if botID == "" || connID == "" {
		return nil, humaHTTPError(ctx, badRequestErr("missing bot_id or conn_id"))
	}
	bots := cp.Bots
	tk := cp.Takeovers
	if bots == nil || tk == nil {
		return nil, humaHTTPError(ctx, takeoverUnavailable)
	}
	b, err := bots.GetBot(ctx, caller, botID)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	released, err := tk.Release(ctx, b.BotID, connID)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	resolved := []string{}
	if !released {
		return &releaseTakeoverOutput{Body: ReleaseTakeoverBody{Released: false, ResolvedActionIDs: resolved}}, nil
	}
	cp.EmitEvent(ctx, b.SessionID, "", api.EventDesktopReleased, api.DesktopTakeover{BotID: b.BotID, ConnID: connID, Reason: "manual"})
	if cp.Agent != nil {
		if pending, perr := cp.Agent.Store().PendingActions(ctx, b.SessionID); perr == nil {
			for _, a := range pending {
				if a.Kind != agent.ActionTakeover {
					continue
				}
				if cp.respondAction(ctx, a.ActionID, agent.Decision{Allow: true, Via: api.ViaDesktop, Feedback: in.Body.Note}) == nil {
					resolved = append(resolved, a.ActionID)
				}
			}
		}
	}
	return &releaseTakeoverOutput{Body: ReleaseTakeoverBody{Released: released, ResolvedActionIDs: resolved}}, nil
}
