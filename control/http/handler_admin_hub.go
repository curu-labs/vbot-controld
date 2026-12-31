package controlhttp

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/curu-labs/vbot-controld/control/service"
	"github.com/danielgtaylor/huma/v2"
)

// --- Huma Typed Request / Response Contracts for Admin Hub ---

type HubSettings struct {
	Repo            string `json:"repo" doc:"远程仓库 owner/name，空表示未启用"`
	Ref             string `json:"ref" doc:"分支或版本号"`
	PollIntervalSec int    `json:"poll_interval_sec" doc:"自动拉取间隔（秒），0 表示只能手动同步"`
	TokenConfigured bool   `json:"token_configured"`
}

func hubSettingsFrom(v service.HubSettingsView) HubSettings {
	return HubSettings{
		Repo:            v.Repo,
		Ref:             v.Ref,
		PollIntervalSec: v.PollIntervalSec,
		TokenConfigured: v.TokenConfigured,
	}
}

type SaveHubSettingsRequest struct {
	Repo            string `json:"repo,omitempty" doc:"owner/name，空表示停用"`
	Ref             string `json:"ref,omitempty" doc:"空表示 main"`
	PollIntervalSec int    `json:"poll_interval_sec,omitempty" doc:"0 或 60..86400"`
	Token           string `json:"token,omitempty" doc:"只读令牌（只写不读）；非空表示更换，空表示不变"`
	ClearToken      bool   `json:"clear_token,omitempty"`
}

type adminHubStatusOutput struct {
	Body service.HubSyncStatus
}

type adminHubSettingsOutput struct {
	Body HubSettings
}

type adminHubSettingsSaveInput struct {
	Body SaveHubSettingsRequest
}

func (cp *Server) registerAdminHubHumaRoutes(admin huma.API) {
	huma.Register(admin, huma.Operation{
		OperationID: "getAdminHubStatus",
		Method:      http.MethodGet,
		Path:        "/hub",
		Summary:     "获取 Hub 远程同步状态",
		Tags:        []string{"Admin"},
	}, cp.humaAdminHubStatus)

	huma.Register(admin, huma.Operation{
		OperationID: "syncAdminHub",
		Method:      http.MethodPost,
		Path:        "/hub/sync",
		Summary:     "立即从远程仓库拉取 Hub 并同步（内容未变化也会执行；并发同步冲突返回 409，未配置仓库返回 400）",
		Tags:        []string{"Admin"},
	}, cp.humaAdminHubSync)

	huma.Register(admin, huma.Operation{
		OperationID: "getAdminHubSettings",
		Method:      http.MethodGet,
		Path:        "/hub/settings",
		Summary:     "获取 Hub 远程同步设置（令牌只返回是否已配置）",
		Tags:        []string{"Admin"},
	}, cp.humaAdminHubSettingsGet)

	huma.Register(admin, huma.Operation{
		OperationID: "saveAdminHubSettings",
		Method:      http.MethodPut,
		Path:        "/hub/settings",
		Summary:     "保存 Hub 远程同步设置（立即生效；更换仓库时自动清除旧令牌）",
		Tags:        []string{"Admin"},
	}, cp.humaAdminHubSettingsSave)
}

func (cp *Server) humaAdminHubStatus(_ context.Context, _ *struct{}) (*adminHubStatusOutput, error) {
	return &adminHubStatusOutput{Body: cp.GetHubSyncStatus()}, nil
}

func (cp *Server) humaAdminHubSync(ctx context.Context, _ *struct{}) (*adminHubStatusOutput, error) {
	caller := humaCaller(ctx)
	st, err := cp.SyncHub(ctx, true)
	if err == nil && !st.Configured {
		return nil, humaHTTPError(ctx, badRequestErr("请先在 hub 设置里填写仓库"))
	}
	detail := map[string]any{
		"repo":              st.Repo,
		"ref":               st.Ref,
		"commit":            st.Commit,
		"templates_updated": st.TemplatesUpdated,
		"skills_updated":    st.SkillsUpdated,
		"apps_updated":      st.AppsUpdated,
		"templates_removed": st.TemplatesRemoved,
		"skills_removed":    st.SkillsRemoved,
		"apps_removed":      st.AppsRemoved,
	}
	if err != nil {
		// 下载失败时 st 是上一次的结果，仓库以当前设置为准。
		detail = map[string]any{"error": err.Error()}
		if s, serr := cp.GetHubSettings(ctx); serr == nil {
			detail["repo"], detail["ref"] = s.Repo, s.Ref
		}
	}
	cp.RecordAdminAudit(ctx, caller.UserID, "hub.sync", "hub", "default", detail)
	switch {
	case errors.Is(err, service.ErrHubSyncBusy), errors.Is(err, service.ErrHubSettingsChanged):
		return nil, humaHTTPError(ctx, conflictErr(err.Error()))
	case err != nil:
		return nil, humaDomainError(ctx, err)
	default:
		return &adminHubStatusOutput{Body: st}, nil
	}
}

func (cp *Server) humaAdminHubSettingsGet(ctx context.Context, _ *struct{}) (*adminHubSettingsOutput, error) {
	v, err := cp.GetHubSettings(ctx)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	return &adminHubSettingsOutput{Body: hubSettingsFrom(v)}, nil
}

func (cp *Server) humaAdminHubSettingsSave(ctx context.Context, in *adminHubSettingsSaveInput) (*adminHubSettingsOutput, error) {
	caller := humaCaller(ctx)
	before, err := cp.GetHubSettings(ctx)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	after, err := cp.SaveHubSettings(ctx, caller.UserID, service.SaveHubSettingsInput{
		Repo:            in.Body.Repo,
		Ref:             in.Body.Ref,
		PollIntervalSec: in.Body.PollIntervalSec,
		Token:           in.Body.Token,
		ClearToken:      in.Body.ClearToken,
	})
	if errors.Is(err, service.ErrInvalidHubSettings) {
		return nil, humaHTTPError(ctx, badRequestErr(err.Error()))
	}
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	// 令牌只记"已更换"，不记内容；清除体现在 after.token_configured。
	detail := map[string]any{"before": before, "after": after}
	if strings.TrimSpace(in.Body.Token) != "" {
		detail["token"] = "updated"
	}
	cp.RecordAdminAudit(ctx, caller.UserID, "hub.settings.save", "hub", "settings", detail)
	return &adminHubSettingsOutput{Body: hubSettingsFrom(after)}, nil
}
