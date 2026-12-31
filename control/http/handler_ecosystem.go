package controlhttp

import (
	"context"
	"net/http"
	"strings"

	"github.com/curu-labs/vbot-controld/control/ecosystem"
	"github.com/danielgtaylor/huma/v2"
)

// ToolPermMode restricts per-tool MCP permission overrides to allow | ask | deny.
type ToolPermMode string

func (ToolPermMode) Schema(_ huma.Registry) *huma.Schema {
	return &huma.Schema{
		Type: huma.TypeString,
		Enum: []any{ecosystem.PermModeAllow, ecosystem.PermModeAsk, ecosystem.PermModeDeny},
	}
}

func toToolPermModes(src map[string]string) map[string]ToolPermMode {
	if len(src) == 0 {
		return nil
	}
	out := make(map[string]ToolPermMode, len(src))
	for k, v := range src {
		out[k] = ToolPermMode(v)
	}
	return out
}

func fromToolPermModes(src map[string]ToolPermMode) map[string]string {
	if len(src) == 0 {
		return nil
	}
	out := make(map[string]string, len(src))
	for k, v := range src {
		out[k] = string(v)
	}
	return out
}

type BotGrantView struct {
	Connection ecosystem.AppConnection `json:"connection"`
	Enabled    bool                    `json:"enabled"`
	ToolPerms  map[string]ToolPermMode `json:"tool_perms,omitempty"`
}

// --- Huma Typed Request / Response Contracts for Ecosystem & Grants ---

type SaveConnectionInput struct {
	ConnectionID string            `json:"connection_id,omitempty"`
	Name         string            `json:"name,omitempty"`
	Slug         string            `json:"slug,omitempty"`
	Kind         string            `json:"kind,omitempty" enum:"mcp_http,http_api"`
	EndpointURL  string            `json:"endpoint_url,omitempty"`
	ProbePath    string            `json:"probe_path,omitempty"`
	AuthHeader   string            `json:"auth_header,omitempty"`
	AuthPrefix   *string           `json:"auth_prefix,omitempty"`
	Secret       *string           `json:"secret,omitempty"`
	Headers      map[string]string `json:"headers,omitempty"`
}

func (in SaveConnectionInput) toDomain() ecosystem.SaveConnectionInput {
	return ecosystem.SaveConnectionInput{
		ConnectionID: in.ConnectionID,
		Name:         in.Name,
		Slug:         in.Slug,
		Kind:         in.Kind,
		EndpointURL:  in.EndpointURL,
		ProbePath:    in.ProbePath,
		AuthHeader:   in.AuthHeader,
		AuthPrefix:   in.AuthPrefix,
		Secret:       in.Secret,
		Headers:      in.Headers,
	}
}

type SaveBotGrantInput struct {
	BotID        string                  `json:"bot_id,omitempty"`
	ConnectionID string                  `json:"connection_id"`
	Enabled      bool                    `json:"enabled"`
	ToolPerms    map[string]ToolPermMode `json:"tool_perms,omitempty"`
}

type EcosystemConnectionListBody struct {
	Connections []ecosystem.AppConnection `json:"connections"`
}

type ecoConnectionsListOutput struct {
	Body EcosystemConnectionListBody
}

type ecoSaveConnectionInput struct {
	Body SaveConnectionInput
}

type ecoConnectionOutput struct {
	Body ecosystem.AppConnection
}

type ecoTestConnectionByIDInput struct {
	ID   string `path:"id"`
	Body *SaveConnectionInput
}

type ecoTestConnectionDraftInput struct {
	Body SaveConnectionInput
}

type ecoProbeOutput struct {
	Body ecosystem.ProbeResult
}

type ecoConnIDPathInput struct {
	ID string `path:"id"`
}

type ecoConnToolsInput struct {
	ID      string `path:"id"`
	Refresh bool   `query:"refresh"`
}

type EcosystemConnectionToolsBody struct {
	Tools []ecosystem.RemoteMcpTool `json:"tools"`
}

type ecoConnToolsOutput struct {
	Body EcosystemConnectionToolsBody
}

type ecoBotIDPathInput struct {
	BotID string `path:"botID" doc:"员工 Bot ID"`
}

type BotGrantListBody struct {
	Grants []BotGrantView `json:"grants"`
}

type ecoBotGrantsListOutput struct {
	Body BotGrantListBody
}

type ecoBotGrantsSaveInput struct {
	BotID string `path:"botID" doc:"员工 Bot ID"`
	Body  SaveBotGrantInput
}

func (cp *Server) registerEcosystemHumaRoutes(authed huma.API) {
	huma.Register(authed, huma.Operation{
		OperationID: "listEcosystemConnections",
		Method:      http.MethodGet,
		Path:        "/ecosystem/connections",
		Summary:     "列出已配置的生态连接器",
		Tags:        []string{"Ecosystem"},
	}, cp.humaEcosystemConnectionsList)

	huma.Register(authed, huma.Operation{
		OperationID: "saveEcosystemConnection",
		Method:      http.MethodPut,
		Path:        "/ecosystem/connections",
		Summary:     "创建或更新生态连接器",
		Tags:        []string{"Ecosystem"},
	}, cp.humaEcosystemConnectionsSave)

	huma.Register(authed, huma.Operation{
		OperationID: "testEcosystemConnectionByID",
		Method:      http.MethodPost,
		Path:        "/ecosystem/connections/{id}/test",
		Summary:     "测试已保存连接器的连通性",
		Tags:        []string{"Ecosystem"},
	}, cp.humaEcosystemConnectionsTestByID)

	huma.Register(authed, huma.Operation{
		OperationID: "testEcosystemConnectionDraft",
		Method:      http.MethodPost,
		Path:        "/ecosystem/connections/test",
		Summary:     "测试未保存连接器参数的连通性",
		Tags:        []string{"Ecosystem"},
	}, cp.humaEcosystemConnectionsTestDraft)

	huma.Register(authed, huma.Operation{
		OperationID: "deleteEcosystemConnection",
		Method:      http.MethodDelete,
		Path:        "/ecosystem/connections/{id}",
		Summary:     "删除生态连接器",
		Tags:        []string{"Ecosystem"},
	}, cp.humaEcosystemConnectionsDelete)

	huma.Register(authed, huma.Operation{
		OperationID: "listEcosystemConnectionTools",
		Method:      http.MethodGet,
		Path:        "/ecosystem/connections/{id}/tools",
		Summary:     "列出连接器暴露的工具清单",
		Tags:        []string{"Ecosystem"},
	}, cp.humaEcosystemConnectionsTools)

	huma.Register(authed, huma.Operation{
		OperationID: "listBotGrants",
		Method:      http.MethodGet,
		Path:        "/bots/{botID}/grants",
		Summary:     "查询员工可使用的连接器授权",
		Tags:        []string{"Bots"},
	}, cp.humaBotGrantsList)

	huma.Register(authed, huma.Operation{
		OperationID: "saveBotGrants",
		Method:      http.MethodPut,
		Path:        "/bots/{botID}/grants",
		Summary:     "保存员工连接器授权",
		Tags:        []string{"Bots"},
	}, cp.humaBotGrantsSave)
}

func (cp *Server) humaEcosystemConnectionsList(ctx context.Context, _ *struct{}) (*ecoConnectionsListOutput, error) {
	if cp.Apps == nil {
		return &ecoConnectionsListOutput{Body: EcosystemConnectionListBody{Connections: []ecosystem.AppConnection{}}}, nil
	}
	list, err := cp.Apps.ListConnections(ctx, humaCaller(ctx))
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	if list == nil {
		list = []ecosystem.AppConnection{}
	}
	return &ecoConnectionsListOutput{Body: EcosystemConnectionListBody{Connections: list}}, nil
}

func (cp *Server) humaEcosystemConnectionsSave(ctx context.Context, in *ecoSaveConnectionInput) (*ecoConnectionOutput, error) {
	if cp.Apps == nil {
		return nil, humaHTTPError(ctx, internalErr("ecosystem store unavailable"))
	}
	saved, _, err := cp.Apps.SaveAndVerifyConnection(ctx, humaCaller(ctx), in.Body.toDomain())
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	return &ecoConnectionOutput{Body: saved}, nil
}

func (cp *Server) probeEcosystemConnectionHuma(ctx context.Context, id string, body *SaveConnectionInput) (*ecoProbeOutput, error) {
	if cp.Apps == nil {
		return nil, humaHTTPError(ctx, internalErr("ecosystem store unavailable"))
	}
	var in ecosystem.SaveConnectionInput
	if body != nil {
		in = body.toDomain()
	}
	if id = strings.TrimSpace(id); id != "" {
		in.ConnectionID = id
	}
	caller := humaCaller(ctx)
	var existingSecret string
	if strings.TrimSpace(in.ConnectionID) != "" {
		if cur, plain, derr := cp.Apps.DecryptConnectionSecret(ctx, caller, in.ConnectionID); derr == nil {
			existingSecret = plain
			if strings.TrimSpace(in.Kind) == "" {
				in.Kind = cur.Kind
			}
			if strings.TrimSpace(in.EndpointURL) == "" {
				in.EndpointURL = cur.EndpointURL
			}
			if strings.TrimSpace(in.AuthHeader) == "" {
				in.AuthHeader = cur.AuthHeader
			}
			if in.AuthPrefix == nil {
				p := cur.AuthPrefix
				in.AuthPrefix = &p
			}
			if len(in.Headers) == 0 && len(cur.Headers) > 0 {
				in.Headers = cur.Headers
			}
		}
	}
	res, err := cp.Apps.ProbeConnection(ctx, in, existingSecret)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	return &ecoProbeOutput{Body: res}, nil
}

func (cp *Server) humaEcosystemConnectionsTestByID(ctx context.Context, in *ecoTestConnectionByIDInput) (*ecoProbeOutput, error) {
	return cp.probeEcosystemConnectionHuma(ctx, in.ID, in.Body)
}

func (cp *Server) humaEcosystemConnectionsTestDraft(ctx context.Context, in *ecoTestConnectionDraftInput) (*ecoProbeOutput, error) {
	body := in.Body
	return cp.probeEcosystemConnectionHuma(ctx, "", &body)
}

func (cp *Server) humaEcosystemConnectionsDelete(ctx context.Context, in *ecoConnIDPathInput) (*deletedOutput, error) {
	if cp.Apps == nil {
		return nil, humaHTTPError(ctx, internalErr("ecosystem store unavailable"))
	}
	connID := strings.TrimSpace(in.ID)
	if connID == "" {
		return nil, humaHTTPError(ctx, badRequestErr("missing connection_id"))
	}
	if err := cp.Apps.DeleteConnection(ctx, humaCaller(ctx), connID); err != nil {
		return nil, humaDomainError(ctx, err)
	}
	return &deletedOutput{Body: DeletedResponse{Deleted: true}}, nil
}

func (cp *Server) humaEcosystemConnectionsTools(ctx context.Context, in *ecoConnToolsInput) (*ecoConnToolsOutput, error) {
	if cp.Apps == nil {
		return &ecoConnToolsOutput{Body: EcosystemConnectionToolsBody{Tools: []ecosystem.RemoteMcpTool{}}}, nil
	}
	connID := strings.TrimSpace(in.ID)
	if connID == "" {
		return nil, humaHTTPError(ctx, badRequestErr("missing connection_id"))
	}
	tools, err := cp.Apps.DiscoverTools(ctx, humaCaller(ctx), connID, in.Refresh)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	if tools == nil {
		tools = []ecosystem.RemoteMcpTool{}
	}
	return &ecoConnToolsOutput{Body: EcosystemConnectionToolsBody{Tools: tools}}, nil
}

func (cp *Server) humaBotGrantsList(ctx context.Context, in *ecoBotIDPathInput) (*ecoBotGrantsListOutput, error) {
	if cp.Apps == nil {
		return &ecoBotGrantsListOutput{Body: BotGrantListBody{Grants: []BotGrantView{}}}, nil
	}
	botID := strings.TrimSpace(in.BotID)
	if botID == "" {
		return nil, humaHTTPError(ctx, badRequestErr("missing bot_id"))
	}
	caller := humaCaller(ctx)
	if cp.Bots != nil {
		if _, err := cp.Bots.GetBot(ctx, caller, botID); err != nil {
			return nil, humaDomainError(ctx, err)
		}
	}
	conns, err := cp.Apps.ListConnections(ctx, caller)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	grants, err := cp.Apps.ListBotGrants(ctx, caller, botID)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	byConn := make(map[string]ecosystem.BotConnectionGrant, len(grants))
	for _, g := range grants {
		byConn[g.ConnectionID] = g
	}
	views := make([]BotGrantView, 0, len(conns))
	for _, conn := range conns {
		g := byConn[conn.ConnectionID]
		views = append(views, BotGrantView{
			Connection: conn,
			Enabled:    g.Enabled,
			ToolPerms:  toToolPermModes(g.ToolPerms),
		})
	}
	return &ecoBotGrantsListOutput{Body: BotGrantListBody{Grants: views}}, nil
}

func (cp *Server) humaBotGrantsSave(ctx context.Context, in *ecoBotGrantsSaveInput) (*okOutput, error) {
	if cp.Apps == nil {
		return nil, humaHTTPError(ctx, internalErr("ecosystem store unavailable"))
	}
	grant := ecosystem.BotConnectionGrant{
		BotID:        strings.TrimSpace(in.Body.BotID),
		ConnectionID: strings.TrimSpace(in.Body.ConnectionID),
		Enabled:      in.Body.Enabled,
		ToolPerms:    fromToolPermModes(in.Body.ToolPerms),
	}
	if botID := strings.TrimSpace(in.BotID); botID != "" {
		grant.BotID = botID
	}
	if grant.BotID == "" || grant.ConnectionID == "" {
		return nil, humaHTTPError(ctx, badRequestErr("invalid bot.grants.save"))
	}
	caller := humaCaller(ctx)
	if cp.Bots != nil {
		if _, err := cp.Bots.GetBot(ctx, caller, grant.BotID); err != nil {
			return nil, humaDomainError(ctx, err)
		}
	}
	if err := cp.Apps.SaveBotGrant(ctx, caller, grant); err != nil {
		return nil, humaDomainError(ctx, err)
	}
	if grant.Enabled {
		if conns, cerr := cp.Apps.ListConnections(ctx, caller); cerr == nil {
			for _, conn := range conns {
				if conn.ConnectionID == grant.ConnectionID {
					cp.AutoResolvePendingGrantGate(ctx, caller, grant.BotID, conn)
					break
				}
			}
		}
	}
	return &okOutput{Body: OkResponse{OK: true}}, nil
}
