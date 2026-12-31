package controlhttp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/control/service"
	"github.com/danielgtaylor/huma/v2"
)

// --- Huma Typed Request / Response Contracts for Bots ---

type botRoutePathInput struct {
	BotID string `path:"botID" doc:"员工 ID"`
}

type botResultOutput struct {
	Body bot.Bot
}

type BotTemplateListBody struct {
	Templates []bot.BotTemplate `json:"templates"`
}

type listBotTemplatesOutput struct {
	Body BotTemplateListBody
}

type ImportBotSpecRequest struct {
	RawJSON      string `json:"raw_json"`
	RunnerID     string `json:"runner_id,omitempty"`
	IncludeChats *bool  `json:"include_chats,omitempty"`
}

type importBotSpecInput struct {
	Body ImportBotSpecRequest
}

type listBotsInput struct {
	AutoBootstrap bool `query:"auto_bootstrap"`
}

type BotListBody struct {
	Bots []bot.Bot `json:"bots"`
}

type listBotsOutput struct {
	Body BotListBody
}

// CreateBotInput is the HTTP request body for POST /api/v1/bots.
type CreateBotInput struct {
	TemplateID     string   `json:"template_id,omitempty"`
	Name           string   `json:"name,omitempty"`
	Avatar         string   `json:"avatar,omitempty"`
	Role           string   `json:"role,omitempty"`
	FirstSkill     string   `json:"first_skill,omitempty"`
	Instructions   string   `json:"instructions,omitempty"`
	RunnerID       string   `json:"runner_id,omitempty"`
	ToolsAllowlist []string `json:"tools_allowlist,omitempty"`
	RequireRules   []string `json:"require_rules,omitempty"`
	AllowRules     []string `json:"allow_rules,omitempty"`
	IsPrimary      bool     `json:"is_primary,omitempty"`
	Model          string   `json:"model,omitempty" hidden:"true"`
}

type createBotInput struct {
	Body CreateBotInput
}

// UpdateBotInput is the HTTP request body for PATCH /api/v1/bots/{botID}.
type UpdateBotInput struct {
	Name           *string   `json:"name,omitempty"`
	Avatar         *string   `json:"avatar,omitempty"`
	Instructions   *string   `json:"instructions,omitempty"`
	RunnerID       *string   `json:"runner_id,omitempty"`
	ToolsAllowlist *[]string `json:"tools_allowlist,omitempty"`
	RequireRules   *[]string `json:"require_rules,omitempty"`
	AllowRules     *[]string `json:"allow_rules,omitempty"`
	IsPrimary      *bool     `json:"is_primary,omitempty"`
	Model          string    `json:"model,omitempty" hidden:"true"`
}

type updateBotInput struct {
	BotID string `path:"botID" doc:"员工 ID"`
	Body  UpdateBotInput
}

type deleteBotInput struct {
	BotID string `path:"botID" doc:"员工 ID"`
	Force bool   `query:"force"`
}

type BotDeleteBody struct {
	Deleted   bool   `json:"deleted"`
	SessionID string `json:"session_id"`
}

type deleteBotOutput struct {
	Body BotDeleteBody
}

type StartBotOnboardingRequest struct {
	Skill string `json:"skill,omitempty"`
}

type startBotOnboardingInput struct {
	BotID string `path:"botID" doc:"员工 ID"`
	Body  *StartBotOnboardingRequest
}

type BotOnboardingBody struct {
	Started bool    `json:"started"`
	TurnID  string  `json:"turn_id"`
	Bot     bot.Bot `json:"bot"`
}

type startBotOnboardingOutput struct {
	Body BotOnboardingBody
}

type BotChatListBody struct {
	Sessions []bot.BotSharedChatSession `json:"sessions"`
}

type listBotChatsOutput struct {
	Body BotChatListBody
}

type exportBotSpecInput struct {
	BotID           string `path:"botID" doc:"员工 ID"`
	IncludeMemories bool   `query:"include_memories"`
	IncludeChats    bool   `query:"include_chats"`
	MessageIDs      string `query:"message_ids" doc:"逗号分隔的消息 ID 列表"`
}

type BotSpecExportBody struct {
	Spec    bot.BotSpecPackage `json:"spec"`
	RawJSON string             `json:"raw_json"`
}

type exportBotSpecOutput struct {
	Body BotSpecExportBody
}

func (cp *Server) registerBotHumaRoutes(authed huma.API) {
	huma.Register(authed, huma.Operation{
		OperationID: "listBotTemplates",
		Method:      http.MethodGet,
		Path:        "/bots/templates",
		Summary:     "获取内置员工模板列表",
		Tags:        []string{"Bots"},
	}, cp.humaBotTemplates)

	huma.Register(authed, huma.Operation{
		OperationID: "importBotSpec",
		Method:      http.MethodPost,
		Path:        "/bots/import-spec",
		Summary:     "从规格 JSON 导入创建员工",
		Tags:        []string{"Bots"},
	}, cp.humaBotSpecImport)

	huma.Register(authed, huma.Operation{
		OperationID: "listBots",
		Method:      http.MethodGet,
		Path:        "/bots",
		Summary:     "列出当前用户员工花名册",
		Tags:        []string{"Bots"},
	}, cp.humaBotList)

	huma.Register(authed, huma.Operation{
		OperationID: "createBot",
		Method:      http.MethodPost,
		Path:        "/bots",
		Summary:     "创建员工并自动初始化 1:1 常驻会话",
		Tags:        []string{"Bots"},
	}, cp.humaBotCreate)

	huma.Register(authed, huma.Operation{
		OperationID: "updateBot",
		Method:      http.MethodPatch,
		Path:        "/bots/{botID}",
		Summary:     "更新员工配置",
		Tags:        []string{"Bots"},
	}, cp.humaBotUpdate)

	huma.Register(authed, huma.Operation{
		OperationID: "deleteBot",
		Method:      http.MethodDelete,
		Path:        "/bots/{botID}",
		Summary:     "删除员工并级联清理常驻会话",
		Tags:        []string{"Bots"},
	}, cp.humaBotDelete)

	huma.Register(authed, huma.Operation{
		OperationID: "startBotOnboarding",
		Method:      http.MethodPost,
		Path:        "/bots/{botID}/onboarding",
		Summary:     "触发员工入职引导",
		Tags:        []string{"Bots"},
	}, cp.humaBotOnboardingStart)

	huma.Register(authed, huma.Operation{
		OperationID: "listBotChats",
		Method:      http.MethodGet,
		Path:        "/bots/{botID}/chats",
		Summary:     "列出员工可导出对话消息摘要",
		Tags:        []string{"Bots"},
	}, cp.humaBotChatsList)

	huma.Register(authed, huma.Operation{
		OperationID: "exportBotSpec",
		Method:      http.MethodGet,
		Path:        "/bots/{botID}/spec",
		Summary:     "导出员工规格定义",
		Tags:        []string{"Bots"},
	}, cp.humaBotSpecExport)
}

func (cp *Server) humaBotTemplates(ctx context.Context, _ *struct{}) (*listBotTemplatesOutput, error) {
	st := cp.Bots
	if st == nil {
		return &listBotTemplatesOutput{Body: BotTemplateListBody{Templates: []bot.BotTemplate{}}}, nil
	}
	tpls, err := st.ListOfficialTemplates(ctx)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	if tpls == nil {
		tpls = []bot.BotTemplate{}
	}
	return &listBotTemplatesOutput{Body: BotTemplateListBody{Templates: tpls}}, nil
}

func (cp *Server) humaBotList(ctx context.Context, in *listBotsInput) (*listBotsOutput, error) {
	caller := humaCaller(ctx)
	st := cp.Bots
	if st == nil {
		return &listBotsOutput{Body: BotListBody{Bots: []bot.Bot{}}}, nil
	}
	list, err := st.ListBots(ctx, caller)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	if len(list) == 0 && in.AutoBootstrap {
		bootIn := bot.CreateBotInput{
			TemplateID: "chief-assistant",
			IsPrimary:  true,
		}
		if _, ok := st.ResolveTemplate(ctx, "chief-assistant"); !ok {
			bootIn.TemplateID = ""
			bootIn.Name = "首席助理"
			bootIn.Avatar = "👑"
			bootIn.Role = "chief"
			bootIn.FirstSkill = "assistant-getting-started"
		}
		seeded, serr := cp.CreateBotWithPrimarySession(ctx, caller, bootIn)
		if serr != nil {
			return nil, humaDomainError(ctx, serr)
		}
		_, _, _ = cp.StartBotOnboarding(ctx, caller, &seeded, true, false)
		list = []bot.Bot{seeded}
	}

	sessions := cp.Agent.Store()
	for i := range list {
		sid := list[i].SessionID
		meta, merr := sessions.GetSession(ctx, sid)
		if merr != nil {
			continue
		}
		list[i].TurnStatus = meta.Status
		list[i].ActiveTurnID = meta.ActiveRunID
		if acts, _ := sessions.PendingActions(ctx, sid); len(acts) > 0 {
			list[i].HasPending = true
		}
		if msgs, _ := sessions.ListMessages(ctx, sid, agent.SenderUser, "", 0, 1); len(msgs) > 0 {
			list[i].Preview = protocol.ShortLine(msgs[0].Text, 80)
		}
		list[i].HasUnread = list[i].LastFinishedSeq > 0 && list[i].LastFinishedSeq > list[i].LastQuietSeq
	}
	if list == nil {
		list = []bot.Bot{}
	}
	return &listBotsOutput{Body: BotListBody{Bots: list}}, nil
}

func (cp *Server) humaBotCreate(ctx context.Context, in *createBotInput) (*botResultOutput, error) {
	caller := humaCaller(ctx)
	if err := service.RejectBotModel(in.Body.Model); err != nil {
		return nil, humaHTTPError(ctx, badRequestErr(err.Error()))
	}
	created, err := cp.CreateBotWithPrimarySession(ctx, caller, bot.CreateBotInput{
		TemplateID:     in.Body.TemplateID,
		Name:           in.Body.Name,
		Avatar:         in.Body.Avatar,
		Role:           in.Body.Role,
		FirstSkill:     in.Body.FirstSkill,
		Instructions:   in.Body.Instructions,
		RunnerID:       in.Body.RunnerID,
		ToolsAllowlist: in.Body.ToolsAllowlist,
		RequireRules:   in.Body.RequireRules,
		AllowRules:     in.Body.AllowRules,
		IsPrimary:      in.Body.IsPrimary,
	})
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	_, _, _ = cp.StartBotOnboarding(ctx, caller, &created, true, false)
	return &botResultOutput{Body: created}, nil
}

func (cp *Server) humaBotUpdate(ctx context.Context, in *updateBotInput) (*botResultOutput, error) {
	caller := humaCaller(ctx)
	st := cp.Bots
	if st == nil {
		return nil, humaHTTPError(ctx, internalErr("bot store unavailable"))
	}
	botID := strings.TrimSpace(in.BotID)
	if botID == "" {
		return nil, humaHTTPError(ctx, badRequestErr("invalid bot.update"))
	}
	if err := service.RejectBotModel(in.Body.Model); err != nil {
		return nil, humaHTTPError(ctx, badRequestErr(err.Error()))
	}
	upd := bot.UpdateBotInput{
		BotID:          botID,
		Name:           in.Body.Name,
		Avatar:         in.Body.Avatar,
		Instructions:   in.Body.Instructions,
		RunnerID:       in.Body.RunnerID,
		ToolsAllowlist: in.Body.ToolsAllowlist,
		RequireRules:   in.Body.RequireRules,
		AllowRules:     in.Body.AllowRules,
		IsPrimary:      in.Body.IsPrimary,
	}
	if upd.RunnerID != nil {
		current, err := st.GetBot(ctx, caller, upd.BotID)
		if err != nil {
			return nil, humaDomainError(ctx, err)
		}
		if *upd.RunnerID != current.RunnerID || current.RunnerID == "" {
			return nil, humaDomainError(ctx, fmt.Errorf("%w: 员工主电脑不可切换", auth.ErrForbidden))
		}
		if err := cp.CheckCloudRunner(ctx, caller, current.RunnerID); err != nil {
			return nil, humaDomainError(ctx, err)
		}
		upd.RunnerID = nil
	}
	updated, err := st.UpdateBot(ctx, caller, upd)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	return &botResultOutput{Body: updated}, nil
}

func (cp *Server) humaBotDelete(ctx context.Context, in *deleteBotInput) (*deleteBotOutput, error) {
	caller := humaCaller(ctx)
	st := cp.Bots
	if st == nil {
		return nil, humaHTTPError(ctx, internalErr("bot store unavailable"))
	}
	botID := strings.TrimSpace(in.BotID)
	if botID == "" {
		return nil, humaHTTPError(ctx, badRequestErr("missing bot_id"))
	}
	cur, err := st.GetBot(ctx, caller, botID)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	if meta, merr := cp.AuthorizedSession(ctx, caller, cur.SessionID); merr == nil {
		busy := meta.Status != agent.SessionIdle
		if busy && !in.Force {
			return nil, humaHTTPError(ctx, conflictErr("bot is currently working; confirm force=true to abort and delete"))
		}
		if busy {
			cp.Agent.Cancel(ctx, cur.SessionID)
		}
	}
	sessID, err := st.DeleteBot(ctx, caller, botID)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	_ = cp.Agent.Store().DeleteSession(ctx, sessID)
	return &deleteBotOutput{Body: BotDeleteBody{Deleted: true, SessionID: sessID}}, nil
}

func (cp *Server) humaBotOnboardingStart(ctx context.Context, in *startBotOnboardingInput) (*startBotOnboardingOutput, error) {
	caller := humaCaller(ctx)
	st := cp.Bots
	if st == nil {
		return nil, humaHTTPError(ctx, internalErr("bot store unavailable"))
	}
	botID := strings.TrimSpace(in.BotID)
	if botID == "" {
		return nil, humaHTTPError(ctx, badRequestErr("missing bot_id"))
	}
	target, err := st.GetBot(ctx, caller, botID)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	var candidateSkill string
	if in.Body != nil {
		candidateSkill = strings.TrimSpace(in.Body.Skill)
	}
	if candidateSkill == "" && strings.TrimSpace(target.FirstSkill) == "" {
		candidateSkill = st.LookupGettingStartedByRole(ctx, target.Role)
	}
	if candidateSkill != "" {
		if savedName, _ := st.SetFirstSkill(ctx, caller, target.BotID, candidateSkill); savedName != "" {
			target.FirstSkill = savedName
		}
	}
	started, turnID, err := cp.StartBotOnboarding(ctx, caller, &target, true, true)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	return &startBotOnboardingOutput{
		Body: BotOnboardingBody{
			Started: started,
			TurnID:  turnID,
			Bot:     target,
		},
	}, nil
}

func (cp *Server) humaBotChatsList(ctx context.Context, in *botRoutePathInput) (*listBotChatsOutput, error) {
	caller := humaCaller(ctx)
	botID := strings.TrimSpace(in.BotID)
	if botID == "" {
		return nil, humaHTTPError(ctx, badRequestErr("missing bot_id"))
	}
	sessions, err := cp.collectRedactedBotChats(ctx, caller, botID, nil)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	if sessions == nil {
		sessions = []bot.BotSharedChatSession{}
	}
	return &listBotChatsOutput{Body: BotChatListBody{Sessions: sessions}}, nil
}

func (cp *Server) humaBotSpecExport(ctx context.Context, in *exportBotSpecInput) (*exportBotSpecOutput, error) {
	caller := humaCaller(ctx)
	st := cp.Bots
	if st == nil {
		return nil, humaHTTPError(ctx, internalErr("bot store unavailable"))
	}
	botID := strings.TrimSpace(in.BotID)
	if botID == "" {
		return nil, humaHTTPError(ctx, badRequestErr("missing bot_id"))
	}
	var messageIDs []string
	if rawIDs := strings.TrimSpace(in.MessageIDs); rawIDs != "" {
		messageIDs = strings.Split(rawIDs, ",")
	}
	spec, err := st.ExportBotSpec(ctx, caller, botID, in.IncludeMemories)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	if in.IncludeChats || len(messageIDs) > 0 {
		if chats, cerr := cp.collectRedactedBotChats(ctx, caller, botID, messageIDs); cerr == nil && len(chats) > 0 {
			spec.Chats = bot.CleanSharedChats(chats)
		}
	}
	rawBytes, _ := json.MarshalIndent(spec, "", "  ")
	return &exportBotSpecOutput{Body: BotSpecExportBody{Spec: spec, RawJSON: string(rawBytes)}}, nil
}

func (cp *Server) humaBotSpecImport(ctx context.Context, in *importBotSpecInput) (*botResultOutput, error) {
	caller := humaCaller(ctx)
	if cp.Bots == nil {
		return nil, humaHTTPError(ctx, internalErr("bot store unavailable"))
	}
	if strings.TrimSpace(in.Body.RawJSON) == "" {
		return nil, humaHTTPError(ctx, badRequestErr("raw_json is required"))
	}
	pkg, err := bot.ParseBotSpecPackage([]byte(in.Body.RawJSON))
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	includeChats := in.Body.IncludeChats == nil || *in.Body.IncludeChats
	created, err := cp.ImportBotPackage(ctx, caller, pkg, in.Body.RunnerID, includeChats)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	return &botResultOutput{Body: created}, nil
}
