package controlhttp

import (
	"context"
	"net/http"
	"strings"

	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
	"github.com/danielgtaylor/huma/v2"
)

// --- Huma Typed Request / Response Contracts for Admin Catalog (Skills, Apps, Market) ---

type SaveCatalogAppInput struct {
	AppID              string                      `json:"app_id,omitempty"`
	Slug               string                      `json:"slug"`
	Title              string                      `json:"title"`
	Icon               string                      `json:"icon,omitempty"`
	Description        string                      `json:"description,omitempty"`
	Kind               string                      `json:"kind" enum:"mcp_http,http_api"`
	AuthType           string                      `json:"auth_type" enum:"token,oauth,none"`
	Scope              string                      `json:"scope,omitempty" enum:"user,platform"`
	EndpointURL        string                      `json:"endpoint_url"`
	ServiceURL         string                      `json:"service_url,omitempty"`
	ProbePath          string                      `json:"probe_path,omitempty"`
	Provides           []string                    `json:"provides,omitempty"`
	AlwaysConfirm      []string                    `json:"always_confirm,omitempty"`
	DeviceFlow         *ecosystem.DeviceFlowConfig `json:"device_flow,omitempty"`
	TokenHeader        string                      `json:"token_header,omitempty"`
	TokenPrefix        *string                     `json:"token_prefix,omitempty"`
	Headers            map[string]string           `json:"headers,omitempty"`
	TokenHint          string                      `json:"token_hint,omitempty"`
	TokenCreateURL     string                      `json:"token_create_url,omitempty"`
	OAuthAuthorizeURL  string                      `json:"oauth_authorize_url,omitempty"`
	OAuthTokenURL      string                      `json:"oauth_token_url,omitempty"`
	OAuthAuthorizePath string                      `json:"oauth_authorize_path,omitempty"`
	OAuthTokenPath     string                      `json:"oauth_token_path,omitempty"`
	OAuthTokenBody     string                      `json:"oauth_token_body,omitempty"`
	OAuthScopes        string                      `json:"oauth_scopes,omitempty"`
	OAuthClientID      string                      `json:"oauth_client_id,omitempty"`
	OAuthClientSecret  *string                     `json:"oauth_client_secret,omitempty"`
	PlatformSecret     *string                     `json:"platform_secret,omitempty"`
	Enabled            *bool                       `json:"enabled,omitempty"`
}

func (in SaveCatalogAppInput) toDomain() ecosystem.SaveCatalogAppInput {
	return ecosystem.SaveCatalogAppInput{
		AppID:              in.AppID,
		Slug:               in.Slug,
		Title:              in.Title,
		Icon:               in.Icon,
		Description:        in.Description,
		Kind:               in.Kind,
		AuthType:           in.AuthType,
		Scope:              in.Scope,
		EndpointURL:        in.EndpointURL,
		ServiceURL:         in.ServiceURL,
		ProbePath:          in.ProbePath,
		Provides:           in.Provides,
		AlwaysConfirm:      in.AlwaysConfirm,
		DeviceFlow:         in.DeviceFlow,
		TokenHeader:        in.TokenHeader,
		TokenPrefix:        in.TokenPrefix,
		Headers:            in.Headers,
		TokenHint:          in.TokenHint,
		TokenCreateURL:     in.TokenCreateURL,
		OAuthAuthorizeURL:  in.OAuthAuthorizeURL,
		OAuthTokenURL:      in.OAuthTokenURL,
		OAuthAuthorizePath: in.OAuthAuthorizePath,
		OAuthTokenPath:     in.OAuthTokenPath,
		OAuthTokenBody:     in.OAuthTokenBody,
		OAuthScopes:        in.OAuthScopes,
		OAuthClientID:      in.OAuthClientID,
		OAuthClientSecret:  in.OAuthClientSecret,
		PlatformSecret:     in.PlatformSecret,
		Enabled:            in.Enabled,
	}
}

type AdminSaveMarketTemplateRequest struct {
	TemplateID string              `json:"template_id,omitempty"`
	Tagline    string              `json:"tagline,omitempty"`
	Enabled    *bool               `json:"enabled,omitempty"`
	RawJSON    string              `json:"raw_json,omitempty"`
	Package    *bot.BotSpecPackage `json:"package,omitempty"`
}

type AdminImportMarketBatchFile struct {
	File       string `json:"file"`
	TemplateID string `json:"template_id,omitempty"`
	RawJSON    string `json:"raw_json"`
}

type AdminImportMarketBatchRequest struct {
	Files []AdminImportMarketBatchFile `json:"files"`
}

type AdminImportMarketBatchItem struct {
	File       string `json:"file"`
	OK         bool   `json:"ok"`
	TemplateID string `json:"template_id,omitempty"`
	Name       string `json:"name,omitempty"`
	Error      string `json:"error,omitempty"`
}

type AdminImportMarketBatchResponse struct {
	Imported int                          `json:"imported"`
	Results  []AdminImportMarketBatchItem `json:"results"`
}

type AdminMarketListBody struct {
	Templates []bot.MarketTemplate `json:"templates"`
}

type adminCatalogIDInput struct {
	ID string `path:"id"`
}

type adminCatalogToggleInput struct {
	ID   string `path:"id"`
	Body *ToggleEnabledRequest
}

type adminMCPCatalogSaveInput struct {
	Body SaveCatalogAppInput
}

type adminMCPCatalogItemOutput struct {
	Body ecosystem.CatalogApp
}

type adminMarketListOutput struct {
	Body AdminMarketListBody
}

type adminMarketSaveInput struct {
	Body AdminSaveMarketTemplateRequest
}

type adminMarketTemplateOutput struct {
	Body bot.MarketTemplate
}

type adminMarketImportBatchInput struct {
	Body AdminImportMarketBatchRequest
}

type adminMarketImportBatchOutput struct {
	Body AdminImportMarketBatchResponse
}

func (cp *Server) registerAdminCatalogHumaRoutes(admin huma.API) {
	// Admin Skills
	huma.Register(admin, huma.Operation{
		OperationID: "listAdminSkills",
		Method:      http.MethodGet,
		Path:        "/skills",
		Summary:     "列出平台全局技能",
		Tags:        []string{"Admin"},
	}, cp.humaAdminSkillsList)

	huma.Register(admin, huma.Operation{
		OperationID: "saveAdminSkill",
		Method:      http.MethodPut,
		Path:        "/skills",
		Summary:     "创建或更新平台全局技能",
		Tags:        []string{"Admin"},
	}, cp.humaAdminSkillsSave)

	huma.Register(admin, huma.Operation{
		OperationID: "toggleAdminSkill",
		Method:      http.MethodPost,
		Path:        "/skills/{id}/toggle",
		Summary:     "启用或停用平台全局技能",
		Tags:        []string{"Admin"},
	}, cp.humaAdminSkillsToggle)

	huma.Register(admin, huma.Operation{
		OperationID: "deleteAdminSkill",
		Method:      http.MethodDelete,
		Path:        "/skills/{id}",
		Summary:     "删除平台全局技能",
		Tags:        []string{"Admin"},
	}, cp.humaAdminSkillsDelete)

	// Admin MCP / App Catalog
	huma.Register(admin, huma.Operation{
		OperationID: "listAdminMCPCatalog",
		Method:      http.MethodGet,
		Path:        "/mcp-catalog",
		Summary:     "列出平台 MCP 应用目录",
		Tags:        []string{"Admin"},
	}, cp.humaAdminMCPCatalogList)

	huma.Register(admin, huma.Operation{
		OperationID: "saveAdminMCPCatalogItem",
		Method:      http.MethodPut,
		Path:        "/mcp-catalog",
		Summary:     "创建或更新平台 MCP 应用目录项",
		Tags:        []string{"Admin"},
	}, cp.humaAdminMCPCatalogSave)

	huma.Register(admin, huma.Operation{
		OperationID: "toggleAdminMCPCatalogItem",
		Method:      http.MethodPost,
		Path:        "/mcp-catalog/{id}/toggle",
		Summary:     "启用或停用平台 MCP 应用目录项",
		Tags:        []string{"Admin"},
	}, cp.humaAdminMCPCatalogToggle)

	huma.Register(admin, huma.Operation{
		OperationID: "deleteAdminMCPCatalogItem",
		Method:      http.MethodDelete,
		Path:        "/mcp-catalog/{id}",
		Summary:     "删除平台 MCP 应用目录项",
		Tags:        []string{"Admin"},
	}, cp.humaAdminMCPCatalogDelete)

	// Admin Market Templates
	huma.Register(admin, huma.Operation{
		OperationID: "listAdminMarketTemplates",
		Method:      http.MethodGet,
		Path:        "/market",
		Summary:     "列出平台集市模板",
		Tags:        []string{"Admin"},
	}, cp.humaAdminMarketList)

	huma.Register(admin, huma.Operation{
		OperationID: "saveAdminMarketTemplate",
		Method:      http.MethodPut,
		Path:        "/market",
		Summary:     "创建或更新平台集市模板",
		Tags:        []string{"Admin"},
	}, cp.humaAdminMarketSave)

	huma.Register(admin, huma.Operation{
		OperationID: "toggleAdminMarketTemplate",
		Method:      http.MethodPost,
		Path:        "/market/{id}/toggle",
		Summary:     "启用或停用平台集市模板",
		Tags:        []string{"Admin"},
	}, cp.humaAdminMarketToggle)

	huma.Register(admin, huma.Operation{
		OperationID: "importAdminMarketBatch",
		Method:      http.MethodPost,
		Path:        "/market/import-batch",
		Summary:     "批量导入平台集市模板",
		Tags:        []string{"Admin"},
	}, cp.humaAdminMarketImportBatch)

	huma.Register(admin, huma.Operation{
		OperationID: "deleteAdminMarketTemplate",
		Method:      http.MethodDelete,
		Path:        "/market/{id}",
		Summary:     "删除平台集市模板",
		Tags:        []string{"Admin"},
	}, cp.humaAdminMarketDelete)
}

func (cp *Server) humaAdminSkillsList(ctx context.Context, _ *struct{}) (*skillListOutput, error) {
	if cp.Bots == nil {
		return &skillListOutput{Body: SkillsListBody{Skills: []bot.Skill{}}}, nil
	}
	list, err := cp.Bots.ListPublicSkillsAdmin(ctx)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	if list == nil {
		list = []bot.Skill{}
	}
	return &skillListOutput{Body: SkillsListBody{Skills: list}}, nil
}

func (cp *Server) humaAdminSkillsSave(ctx context.Context, in *skillSaveInput) (*skillOutput, error) {
	if cp.Bots == nil {
		return nil, humaHTTPError(ctx, internalErr("bot store unavailable"))
	}
	sk, err := cp.Bots.SavePublicSkillAdmin(ctx, in.Body.toDomain())
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	cp.RecordAdminAudit(ctx, humaCaller(ctx).UserID, "skill.save", "skill", sk.SkillID, map[string]any{"name": sk.Name})
	return &skillOutput{Body: sk}, nil
}

func (cp *Server) humaAdminSkillsToggle(ctx context.Context, in *adminCatalogToggleInput) (*skillOutput, error) {
	if cp.Bots == nil {
		return nil, humaHTTPError(ctx, internalErr("bot store unavailable"))
	}
	id := strings.TrimSpace(in.ID)
	if id == "" {
		return nil, humaHTTPError(ctx, badRequestErr("skill_id is required"))
	}
	enabled := in.Body != nil && in.Body.Enabled
	sk, err := cp.Bots.TogglePublicSkillAdmin(ctx, id, enabled)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	cp.RecordAdminAudit(ctx, humaCaller(ctx).UserID, "skill.toggle", "skill", id, map[string]any{"enabled": enabled})
	return &skillOutput{Body: sk}, nil
}

func (cp *Server) humaAdminSkillsDelete(ctx context.Context, in *adminCatalogIDInput) (*deletedOutput, error) {
	if cp.Bots == nil {
		return nil, humaHTTPError(ctx, internalErr("bot store unavailable"))
	}
	id := strings.TrimSpace(in.ID)
	if err := cp.Bots.DeletePublicSkillAdmin(ctx, id); err != nil {
		return nil, humaDomainError(ctx, err)
	}
	cp.RecordAdminAudit(ctx, humaCaller(ctx).UserID, "skill.delete", "skill", id, nil)
	return &deletedOutput{Body: DeletedResponse{Deleted: true}}, nil
}

func (cp *Server) humaAdminMCPCatalogList(ctx context.Context, _ *struct{}) (*appCatalogListOutput, error) {
	if cp.Apps == nil {
		return &appCatalogListOutput{Body: AppsCatalogListBody{Apps: []ecosystem.CatalogApp{}}}, nil
	}
	list, err := cp.Apps.ListCatalog(ctx, true)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	if list == nil {
		list = []ecosystem.CatalogApp{}
	}
	return &appCatalogListOutput{Body: AppsCatalogListBody{Apps: list}}, nil
}

func (cp *Server) humaAdminMCPCatalogSave(ctx context.Context, in *adminMCPCatalogSaveInput) (*adminMCPCatalogItemOutput, error) {
	if cp.Apps == nil {
		return nil, humaHTTPError(ctx, internalErr("ecosystem store unavailable"))
	}
	saved, err := cp.Apps.SaveCatalogAppAdmin(ctx, in.Body.toDomain())
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	cp.RecordAdminAudit(ctx, humaCaller(ctx).UserID, "mcp_catalog.save", "mcp_catalog", saved.AppID, map[string]any{"title": saved.Title})
	return &adminMCPCatalogItemOutput{Body: saved}, nil
}

func (cp *Server) humaAdminMCPCatalogToggle(ctx context.Context, in *adminCatalogToggleInput) (*adminMCPCatalogItemOutput, error) {
	if cp.Apps == nil {
		return nil, humaHTTPError(ctx, internalErr("ecosystem store unavailable"))
	}
	id := strings.TrimSpace(in.ID)
	if id == "" {
		return nil, humaHTTPError(ctx, badRequestErr("app_id is required"))
	}
	enabled := in.Body != nil && in.Body.Enabled
	saved, err := cp.Apps.ToggleCatalogAppAdmin(ctx, id, enabled)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	cp.RecordAdminAudit(ctx, humaCaller(ctx).UserID, "mcp_catalog.toggle", "mcp_catalog", id, map[string]any{"enabled": enabled})
	return &adminMCPCatalogItemOutput{Body: saved}, nil
}

func (cp *Server) humaAdminMCPCatalogDelete(ctx context.Context, in *adminCatalogIDInput) (*deletedOutput, error) {
	if cp.Apps == nil {
		return nil, humaHTTPError(ctx, internalErr("ecosystem store unavailable"))
	}
	id := strings.TrimSpace(in.ID)
	if err := cp.Apps.DeleteCatalogAppAdmin(ctx, id); err != nil {
		return nil, humaDomainError(ctx, err)
	}
	cp.RecordAdminAudit(ctx, humaCaller(ctx).UserID, "mcp_catalog.delete", "mcp_catalog", id, nil)
	return &deletedOutput{Body: DeletedResponse{Deleted: true}}, nil
}

func (cp *Server) humaAdminMarketList(ctx context.Context, _ *struct{}) (*adminMarketListOutput, error) {
	if cp.Bots == nil {
		return &adminMarketListOutput{Body: AdminMarketListBody{Templates: []bot.MarketTemplate{}}}, nil
	}
	list, err := cp.Bots.ListMarketTemplates(ctx, true)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	if list == nil {
		list = []bot.MarketTemplate{}
	}
	return &adminMarketListOutput{Body: AdminMarketListBody{Templates: list}}, nil
}

func (cp *Server) humaAdminMarketSave(ctx context.Context, in *adminMarketSaveInput) (*adminMarketTemplateOutput, error) {
	if cp.Bots == nil {
		return nil, humaHTTPError(ctx, internalErr("bot store unavailable"))
	}
	p := in.Body
	var pkg bot.BotSpecPackage
	var err error
	if p.Package != nil {
		pkg = *p.Package
	} else {
		pkg, err = bot.ParseBotSpecPackage([]byte(p.RawJSON))
		if err != nil {
			return nil, humaDomainError(ctx, err)
		}
	}
	enabled := true
	if p.Enabled != nil {
		enabled = *p.Enabled
	}
	caller := humaCaller(ctx)
	saved, err := cp.Bots.SaveMarketTemplateAdmin(ctx, p.TemplateID, p.Tagline, enabled, caller.UserID, pkg)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	cp.RecordAdminAudit(ctx, caller.UserID, "market.save", "market_template", saved.TemplateID, map[string]any{"name": saved.Name, "enabled": enabled})
	return &adminMarketTemplateOutput{Body: saved}, nil
}

func (cp *Server) humaAdminMarketToggle(ctx context.Context, in *adminCatalogToggleInput) (*adminMarketTemplateOutput, error) {
	if cp.Bots == nil {
		return nil, humaHTTPError(ctx, internalErr("bot store unavailable"))
	}
	id := strings.TrimSpace(in.ID)
	if id == "" {
		return nil, humaHTTPError(ctx, badRequestErr("template_id is required"))
	}
	enabled := in.Body != nil && in.Body.Enabled
	saved, err := cp.Bots.ToggleMarketTemplateAdmin(ctx, id, enabled)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	cp.RecordAdminAudit(ctx, humaCaller(ctx).UserID, "market.toggle", "market_template", id, map[string]any{"enabled": enabled})
	return &adminMarketTemplateOutput{Body: saved}, nil
}

func (cp *Server) humaAdminMarketImportBatch(ctx context.Context, in *adminMarketImportBatchInput) (*adminMarketImportBatchOutput, error) {
	if cp.Bots == nil {
		return nil, humaHTTPError(ctx, internalErr("bot store unavailable"))
	}
	if len(in.Body.Files) == 0 {
		return nil, humaHTTPError(ctx, badRequestErr("files array is required"))
	}
	caller := humaCaller(ctx)
	results := make([]AdminImportMarketBatchItem, 0, len(in.Body.Files))
	imported := 0
	for _, f := range in.Body.Files {
		pkg, perr := bot.ParseBotSpecPackage([]byte(f.RawJSON))
		if perr != nil {
			results = append(results, AdminImportMarketBatchItem{File: f.File, OK: false, Error: perr.Error()})
			continue
		}
		tplID := strings.TrimSpace(f.TemplateID)
		if tplID == "" {
			tplID = templateIDFromFileName(f.File)
		}
		saved, serr := cp.Bots.SaveMarketTemplateAdmin(ctx, tplID, pkg.Description, true, caller.UserID, pkg)
		if serr != nil {
			results = append(results, AdminImportMarketBatchItem{File: f.File, OK: false, Error: serr.Error()})
			continue
		}
		imported++
		results = append(results, AdminImportMarketBatchItem{
			File:       f.File,
			OK:         true,
			TemplateID: saved.TemplateID,
			Name:       saved.Name,
		})
	}
	cp.RecordAdminAudit(ctx, caller.UserID, "market.import_batch", "market_template", "batch", map[string]any{
		"total":    len(in.Body.Files),
		"imported": imported,
	})
	return &adminMarketImportBatchOutput{
		Body: AdminImportMarketBatchResponse{Imported: imported, Results: results},
	}, nil
}

func (cp *Server) humaAdminMarketDelete(ctx context.Context, in *adminCatalogIDInput) (*deletedOutput, error) {
	if cp.Bots == nil {
		return nil, humaHTTPError(ctx, internalErr("bot store unavailable"))
	}
	id := strings.TrimSpace(in.ID)
	if err := cp.Bots.DeleteMarketTemplateAdmin(ctx, id); err != nil {
		return nil, humaDomainError(ctx, err)
	}
	cp.RecordAdminAudit(ctx, humaCaller(ctx).UserID, "market.delete", "market_template", id, nil)
	return &deletedOutput{Body: DeletedResponse{Deleted: true}}, nil
}

func templateIDFromFileName(fileName string) string {
	base := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(fileName)), ".json")
	if idx := strings.LastIndexAny(base, "/\\"); idx >= 0 {
		base = base[idx+1:]
	}
	var slugBuf strings.Builder
	for _, ch := range base {
		if (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') {
			slugBuf.WriteRune(ch)
		} else if slugBuf.Len() > 0 && !strings.HasSuffix(slugBuf.String(), "-") {
			slugBuf.WriteByte('-')
		}
	}
	cleanSlug := strings.Trim(slugBuf.String(), "-")
	if cleanSlug == "" {
		return ""
	}
	return "mkt-" + cleanSlug
}
