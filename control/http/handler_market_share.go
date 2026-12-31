package controlhttp

import (
	"context"
	"net/http"
	"strings"

	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/danielgtaylor/huma/v2"
)

// --- Huma Typed Request / Response Contracts for Bot Export, Sharing & Market ---

type botSharePathInput struct {
	BotID string `path:"botID" doc:"员工 ID"`
}

type CreateBotExportDraftRequest struct {
	Memories       []string `json:"memories,omitempty"`
	Skills         []string `json:"skills,omitempty"`
	GettingStarted string   `json:"getting_started,omitempty"`
}

type createBotExportDraftInput struct {
	BotID string `path:"botID" doc:"员工 ID"`
	Body  *CreateBotExportDraftRequest
}

type getBotExportDraftInput struct {
	BotID   string `path:"botID" doc:"员工 ID"`
	DraftID string `query:"draft_id" required:"true"`
}

type exportDraftOutput struct {
	Body bot.ExportDraft
}

type BotShareStatus struct {
	Code         string `json:"code"`
	Published    bool   `json:"published"`
	ChatSessions int    `json:"chat_sessions"`
	ChatMessages int    `json:"chat_messages"`
}

type getBotShareOutput struct {
	Body BotShareStatus
}

type PublishBotShareRequest struct {
	DraftID      string   `json:"draft_id,omitempty"`
	IncludeChats bool     `json:"include_chats,omitempty"`
	MessageIDs   []string `json:"message_ids,omitempty"`
}

type publishBotShareInput struct {
	BotID string `path:"botID" doc:"员工 ID"`
	Body  *PublishBotShareRequest
}

type BotSharePublishResponse struct {
	Code         string             `json:"code"`
	Published    bool               `json:"published"`
	Package      bot.BotSpecPackage `json:"package"`
	ChatSessions int                `json:"chat_sessions"`
	ChatMessages int                `json:"chat_messages"`
}

type publishBotShareOutput struct {
	Body BotSharePublishResponse
}

type BotShareRevokeBody struct {
	Revoked bool `json:"revoked"`
}

type revokeBotShareOutput struct {
	Body BotShareRevokeBody
}

type shareTokenPathInput struct {
	Token string `path:"token"`
}

type BotSharePreviewResponse struct {
	Code         string             `json:"code"`
	Package      bot.BotSpecPackage `json:"package"`
	ChatSessions int                `json:"chat_sessions"`
	ChatMessages int                `json:"chat_messages"`
}

type previewBotShareOutput struct {
	Body BotSharePreviewResponse
}

type ImportBotShareRequest struct {
	RunnerID     string `json:"runner_id,omitempty"`
	IncludeChats *bool  `json:"include_chats,omitempty"`
}

type importBotShareInput struct {
	Token string `path:"token"`
	Body  *ImportBotShareRequest
}

type MarketTemplateListBody struct {
	Templates []bot.MarketTemplate `json:"templates"`
}

type listMarketTemplatesOutput struct {
	Body MarketTemplateListBody
}

type ImportMarketTemplateRequest struct {
	RunnerID string `json:"runner_id,omitempty"`
}

type importMarketTemplateInput struct {
	ID   string `path:"id"`
	Body *ImportMarketTemplateRequest
}

func (cp *Server) registerMarketShareHumaRoutes(authed huma.API) {
	huma.Register(authed, huma.Operation{
		OperationID: "createBotExportDraft",
		Method:      http.MethodPost,
		Path:        "/bots/{botID}/export-draft",
		Summary:     "创建员工导出/分享草稿",
		Tags:        []string{"Bots"},
	}, cp.humaBotExportDraftCreate)

	huma.Register(authed, huma.Operation{
		OperationID: "getBotExportDraft",
		Method:      http.MethodGet,
		Path:        "/bots/{botID}/export-draft",
		Summary:     "查询员工导出草稿",
		Tags:        []string{"Bots"},
	}, cp.humaBotExportDraftGet)

	huma.Register(authed, huma.Operation{
		OperationID: "getBotShare",
		Method:      http.MethodGet,
		Path:        "/bots/{botID}/share",
		Summary:     "查询员工当前分享状态",
		Tags:        []string{"Bots"},
	}, cp.humaBotShareGet)

	huma.Register(authed, huma.Operation{
		OperationID: "publishBotShare",
		Method:      http.MethodPost,
		Path:        "/bots/{botID}/share",
		Summary:     "发布员工分享链接/卡片",
		Tags:        []string{"Bots"},
	}, cp.humaBotSharePublish)

	huma.Register(authed, huma.Operation{
		OperationID: "revokeBotShare",
		Method:      http.MethodDelete,
		Path:        "/bots/{botID}/share",
		Summary:     "撤销员工分享",
		Tags:        []string{"Bots"},
	}, cp.humaBotShareRevoke)

	huma.Register(authed, huma.Operation{
		OperationID: "previewBotShare",
		Method:      http.MethodGet,
		Path:        "/shares/{token}",
		Summary:     "预览员工分享内容",
		Tags:        []string{"Bots"},
	}, cp.humaBotSharePreview)

	huma.Register(authed, huma.Operation{
		OperationID: "importBotShare",
		Method:      http.MethodPost,
		Path:        "/shares/{token}/import",
		Summary:     "从分享码导入创建员工",
		Tags:        []string{"Bots"},
	}, cp.humaBotShareImport)

	huma.Register(authed, huma.Operation{
		OperationID: "listMarketTemplates",
		Method:      http.MethodGet,
		Path:        "/market/templates",
		Summary:     "列出集市员工模板",
		Tags:        []string{"Bots"},
	}, cp.humaMarketTemplatesList)

	huma.Register(authed, huma.Operation{
		OperationID: "importMarketTemplate",
		Method:      http.MethodPost,
		Path:        "/market/templates/{id}/import",
		Summary:     "从集市模板导入创建员工",
		Tags:        []string{"Bots"},
	}, cp.humaMarketTemplatesImport)
}

func (cp *Server) humaBotExportDraftCreate(ctx context.Context, in *createBotExportDraftInput) (*exportDraftOutput, error) {
	caller := humaCaller(ctx)
	bots := cp.Bots
	if bots == nil {
		return nil, humaHTTPError(ctx, internalErr("bot store unavailable"))
	}
	botID := strings.TrimSpace(in.BotID)
	if botID == "" {
		return nil, humaHTTPError(ctx, badRequestErr("missing bot_id"))
	}
	var memories, skills []string
	var gettingStarted string
	if in.Body != nil {
		memories = in.Body.Memories
		skills = in.Body.Skills
		gettingStarted = in.Body.GettingStarted
	}
	draft, err := bots.CreateExportDraft(ctx, caller, botID, memories, skills, gettingStarted)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	return &exportDraftOutput{Body: draft}, nil
}

func (cp *Server) humaBotExportDraftGet(ctx context.Context, in *getBotExportDraftInput) (*exportDraftOutput, error) {
	caller := humaCaller(ctx)
	bots := cp.Bots
	if bots == nil {
		return nil, humaHTTPError(ctx, internalErr("bot store unavailable"))
	}
	draftID := strings.TrimSpace(in.DraftID)
	if draftID == "" {
		return nil, humaHTTPError(ctx, badRequestErr("missing draft_id"))
	}
	draft, err := bots.GetExportDraft(ctx, caller, draftID)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	return &exportDraftOutput{Body: draft}, nil
}

func (cp *Server) humaBotShareGet(ctx context.Context, in *botSharePathInput) (*getBotShareOutput, error) {
	caller := humaCaller(ctx)
	bots := cp.Bots
	if bots == nil {
		return &getBotShareOutput{Body: BotShareStatus{}}, nil
	}
	botID := strings.TrimSpace(in.BotID)
	if botID == "" {
		return nil, humaHTTPError(ctx, badRequestErr("missing bot_id"))
	}
	code, chatSess, chatMsgs, err := bots.GetBotShareStatus(ctx, caller, botID)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	return &getBotShareOutput{
		Body: BotShareStatus{
			Code:         code,
			Published:    code != "",
			ChatSessions: chatSess,
			ChatMessages: chatMsgs,
		},
	}, nil
}

func (cp *Server) humaBotSharePublish(ctx context.Context, in *publishBotShareInput) (*publishBotShareOutput, error) {
	caller := humaCaller(ctx)
	bots := cp.Bots
	if bots == nil {
		return nil, humaHTTPError(ctx, internalErr("bot store unavailable"))
	}
	botID := strings.TrimSpace(in.BotID)
	var draftID string
	var includeChats bool
	var messageIDs []string
	if in.Body != nil {
		draftID = in.Body.DraftID
		includeChats = in.Body.IncludeChats
		messageIDs = in.Body.MessageIDs
	}
	if botID == "" && draftID == "" {
		return nil, humaHTTPError(ctx, badRequestErr("bot_id or draft_id is required"))
	}
	var sharedChats []bot.BotSharedChatSession
	if includeChats || len(messageIDs) > 0 {
		if botID != "" {
			chats, cerr := cp.collectRedactedBotChats(ctx, caller, botID, messageIDs)
			if cerr != nil {
				return nil, humaDomainError(ctx, cerr)
			}
			if len(messageIDs) > 0 && len(chats) == 0 {
				return nil, humaHTTPError(ctx, badRequestErr("勾选的聊天记录已不存在，请重新勾选"))
			}
			sharedChats = chats
		}
	}
	code, pkg, chatSess, chatMsgs, err := bots.PublishBotShareWithChats(ctx, caller, botID, draftID, sharedChats)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	return &publishBotShareOutput{
		Body: BotSharePublishResponse{
			Code:         code,
			Published:    true,
			Package:      pkg,
			ChatSessions: chatSess,
			ChatMessages: chatMsgs,
		},
	}, nil
}

func (cp *Server) humaBotShareRevoke(ctx context.Context, in *botSharePathInput) (*revokeBotShareOutput, error) {
	caller := humaCaller(ctx)
	bots := cp.Bots
	if bots == nil {
		return nil, humaHTTPError(ctx, internalErr("bot store unavailable"))
	}
	botID := strings.TrimSpace(in.BotID)
	if botID == "" {
		return nil, humaHTTPError(ctx, badRequestErr("missing bot_id"))
	}
	if err := bots.RevokeBotShare(ctx, caller, botID); err != nil {
		return nil, humaDomainError(ctx, err)
	}
	return &revokeBotShareOutput{Body: BotShareRevokeBody{Revoked: true}}, nil
}

func (cp *Server) humaBotSharePreview(ctx context.Context, in *shareTokenPathInput) (*previewBotShareOutput, error) {
	bots := cp.Bots
	if bots == nil {
		return nil, humaHTTPError(ctx, internalErr("bot store unavailable"))
	}
	code := strings.TrimSpace(in.Token)
	if code == "" {
		return nil, humaHTTPError(ctx, badRequestErr("code is required"))
	}
	pkg, err := bots.ResolveSharePackage(ctx, code)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	chatMsgs := 0
	for _, cs := range pkg.Chats {
		chatMsgs += len(cs.Messages)
	}
	return &previewBotShareOutput{
		Body: BotSharePreviewResponse{
			Code:         bot.FormatShareCode(code),
			Package:      pkg,
			ChatSessions: len(pkg.Chats),
			ChatMessages: chatMsgs,
		},
	}, nil
}

func (cp *Server) humaBotShareImport(ctx context.Context, in *importBotShareInput) (*botResultOutput, error) {
	caller := humaCaller(ctx)
	bots := cp.Bots
	if bots == nil {
		return nil, humaHTTPError(ctx, internalErr("bot store unavailable"))
	}
	code := strings.TrimSpace(in.Token)
	if code == "" {
		return nil, humaHTTPError(ctx, badRequestErr("code is required"))
	}
	pkg, err := bots.ResolveSharePackage(ctx, code)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	var runnerID string
	includeChats := true
	if in.Body != nil {
		runnerID = in.Body.RunnerID
		if in.Body.IncludeChats != nil {
			includeChats = *in.Body.IncludeChats
		}
	}
	created, err := cp.ImportBotPackage(ctx, caller, pkg, runnerID, includeChats)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	return &botResultOutput{Body: created}, nil
}

func (cp *Server) humaMarketTemplatesList(ctx context.Context, _ *struct{}) (*listMarketTemplatesOutput, error) {
	bots := cp.Bots
	if bots == nil {
		return &listMarketTemplatesOutput{Body: MarketTemplateListBody{Templates: []bot.MarketTemplate{}}}, nil
	}
	list, err := bots.ListMarketTemplates(ctx, false)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	if list == nil {
		list = []bot.MarketTemplate{}
	}
	return &listMarketTemplatesOutput{Body: MarketTemplateListBody{Templates: list}}, nil
}

func (cp *Server) humaMarketTemplatesImport(ctx context.Context, in *importMarketTemplateInput) (*botResultOutput, error) {
	caller := humaCaller(ctx)
	bots := cp.Bots
	if bots == nil {
		return nil, humaHTTPError(ctx, internalErr("bot store unavailable"))
	}
	templateID := strings.TrimSpace(in.ID)
	if templateID == "" {
		return nil, humaHTTPError(ctx, badRequestErr("template_id is required"))
	}
	tpl, err := bots.GetMarketTemplate(ctx, templateID)
	if err != nil || !tpl.Enabled {
		return nil, humaHTTPError(ctx, badRequestErr("market template not found"))
	}
	var runnerID string
	if in.Body != nil {
		runnerID = in.Body.RunnerID
	}
	created, err := cp.ImportBotPackage(ctx, caller, tpl.Package, runnerID, false)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	return &botResultOutput{Body: created}, nil
}
