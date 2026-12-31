package controlhttp

import (
	"context"
	"net/http"
	"strings"

	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/danielgtaylor/huma/v2"
)

// --- Huma Typed Request / Response Contracts for Memory Governance ---

type botMemoryPathInput struct {
	BotID string `path:"botID" doc:"员工 ID"`
}

type listBotMemoriesInput struct {
	BotID           string `path:"botID" doc:"员工 ID"`
	Tier            string `query:"tier" enum:"all,hot,cold"`
	IncludeArchived bool   `query:"include_archived"`
}

type listTeamMemoriesInput struct {
	Tier            string `query:"tier" enum:"all,hot,cold"`
	IncludeArchived bool   `query:"include_archived"`
}

type ScopedMemoryListResponse struct {
	Items         []bot.BotMemory  `json:"items"`
	Memories      []bot.BotMemory  `json:"memories"`
	Hidden        int              `json:"hidden"`
	ArchivedCount int              `json:"archived_count"`
	Quota         bot.MemoryQuota  `json:"quota"`
	Cold          *[]bot.BotMemory `json:"cold,omitempty"`
	Archived      *[]bot.BotMemory `json:"archived,omitempty"`
}

type listScopedMemoriesOutput struct {
	Body ScopedMemoryListResponse
}

type MemoryContentRequest struct {
	Content string `json:"content"`
}

type createBotMemoryInput struct {
	BotID string `path:"botID" doc:"员工 ID"`
	Body  MemoryContentRequest
}

type createTeamMemoryInput struct {
	Body MemoryContentRequest
}

type SaveMemoryResponse struct {
	Memory    bot.BotMemory `json:"memory"`
	MemoryID  string        `json:"memory_id"`
	Content   string        `json:"content"`
	Demoted   int           `json:"demoted"`
	Duplicate bool          `json:"duplicate"`
}

type saveMemoryOutput struct {
	Body SaveMemoryResponse
}

type MemoryJournalListBody struct {
	Journal []bot.MemoryJournal `json:"journal"`
}

type listMemoryJournalOutput struct {
	Body MemoryJournalListBody
}

type MemoryTidyBody struct {
	Applied int `json:"applied"`
}

type tidyBotMemoriesOutput struct {
	Body MemoryTidyBody
}

type replaceBotMemoryInput struct {
	BotID    string `path:"botID" doc:"员工 ID"`
	MemoryID string `path:"memoryID"`
	Body     MemoryContentRequest
}

type replaceTeamMemoryInput struct {
	MemoryID string `path:"memoryID"`
	Body     MemoryContentRequest
}

type ReplaceMemoryResponse struct {
	Memory  bot.BotMemory `json:"memory"`
	Demoted int           `json:"demoted"`
}

type replaceMemoryOutput struct {
	Body ReplaceMemoryResponse
}

type deleteBotMemoryInput struct {
	BotID    string `path:"botID" doc:"员工 ID"`
	MemoryID string `path:"memoryID"`
}

type deleteTeamMemoryInput struct {
	MemoryID string `path:"memoryID"`
}

type undoMemoryJournalInput struct {
	ID string `path:"id"`
}

type MemoryJournalUndoBody struct {
	Status    string            `json:"status" const:"ok"`
	UndoEntry bot.MemoryJournal `json:"undo_entry"`
}

type undoMemoryJournalOutput struct {
	Body MemoryJournalUndoBody
}

func (cp *Server) registerMemoryHumaRoutes(authed huma.API) {
	huma.Register(authed, huma.Operation{
		OperationID: "listBotMemories",
		Method:      http.MethodGet,
		Path:        "/bots/{botID}/memories",
		Summary:     "列出员工个人记忆（支持包含已归档冷记忆）",
		Tags:        []string{"Memory"},
	}, cp.humaListBotMemories)

	huma.Register(authed, huma.Operation{
		OperationID:   "createBotMemory",
		Method:        http.MethodPost,
		Path:          "/bots/{botID}/memories",
		Summary:       "新增员工个人记忆",
		Tags:          []string{"Memory"},
		DefaultStatus: http.StatusCreated,
	}, cp.humaCreateBotMemory)

	huma.Register(authed, huma.Operation{
		OperationID: "listBotMemoryJournal",
		Method:      http.MethodGet,
		Path:        "/bots/{botID}/memories/journal",
		Summary:     "查询员工记忆变更日志",
		Tags:        []string{"Memory"},
	}, cp.humaListBotMemoryJournal)

	huma.Register(authed, huma.Operation{
		OperationID: "tidyBotMemories",
		Method:      http.MethodPost,
		Path:        "/bots/{botID}/memories/tidy",
		Summary:     "手动触发员工记忆整理",
		Tags:        []string{"Memory"},
	}, cp.humaTidyBotMemories)

	huma.Register(authed, huma.Operation{
		OperationID: "replaceBotMemory",
		Method:      http.MethodPatch,
		Path:        "/bots/{botID}/memories/{memoryID}",
		Summary:     "改写员工单条个人记忆",
		Tags:        []string{"Memory"},
	}, cp.humaReplaceBotMemory)

	huma.Register(authed, huma.Operation{
		OperationID: "deleteBotMemory",
		Method:      http.MethodDelete,
		Path:        "/bots/{botID}/memories/{memoryID}",
		Summary:     "删除员工单条个人记忆",
		Tags:        []string{"Memory"},
	}, cp.humaDeleteBotMemory)

	huma.Register(authed, huma.Operation{
		OperationID: "listTeamMemories",
		Method:      http.MethodGet,
		Path:        "/team-memories",
		Summary:     "列出团队共享记忆",
		Tags:        []string{"Memory"},
	}, cp.humaListTeamMemories)

	huma.Register(authed, huma.Operation{
		OperationID:   "createTeamMemory",
		Method:        http.MethodPost,
		Path:          "/team-memories",
		Summary:       "新增团队共享记忆",
		Tags:          []string{"Memory"},
		DefaultStatus: http.StatusCreated,
	}, cp.humaCreateTeamMemory)

	huma.Register(authed, huma.Operation{
		OperationID: "listTeamMemoryJournal",
		Method:      http.MethodGet,
		Path:        "/team-memories/journal",
		Summary:     "查询团队共享记忆变更日志",
		Tags:        []string{"Memory"},
	}, cp.humaListTeamMemoryJournal)

	huma.Register(authed, huma.Operation{
		OperationID: "replaceTeamMemory",
		Method:      http.MethodPatch,
		Path:        "/team-memories/{memoryID}",
		Summary:     "改写单条团队共享记忆",
		Tags:        []string{"Memory"},
	}, cp.humaReplaceTeamMemory)

	huma.Register(authed, huma.Operation{
		OperationID: "deleteTeamMemory",
		Method:      http.MethodDelete,
		Path:        "/team-memories/{memoryID}",
		Summary:     "删除单条团队共享记忆",
		Tags:        []string{"Memory"},
	}, cp.humaDeleteTeamMemory)

	huma.Register(authed, huma.Operation{
		OperationID: "undoMemoryJournal",
		Method:      http.MethodPost,
		Path:        "/memory-journal/{id}/undo",
		Summary:     "撤销单条记忆变更日志记录",
		Tags:        []string{"Memory"},
	}, cp.humaUndoMemoryJournal)
}

func (cp *Server) humaListScopedMemories(ctx context.Context, scope, botID, tier string, includeArchived bool) (*listScopedMemoriesOutput, error) {
	caller := humaCaller(ctx)
	st := cp.Bots
	if st == nil {
		return nil, humaHTTPError(ctx, internalErr("bot store unavailable"))
	}
	hot, archivedCount, err := st.InjectedScopedMemories(ctx, caller, scope, botID, "")
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	if hot == nil {
		hot = []bot.BotMemory{}
	}
	body := ScopedMemoryListResponse{
		Items:         hot,
		Memories:      hot,
		Hidden:        archivedCount,
		ArchivedCount: archivedCount,
		Quota:         st.QuotaForScope(scope),
	}
	if tier == "all" || includeArchived {
		cold, cerr := st.ListScopedMemories(ctx, caller, scope, botID, "", bot.MemoryTierCold, 0)
		if cerr != nil {
			return nil, humaDomainError(ctx, cerr)
		}
		if cold == nil {
			cold = []bot.BotMemory{}
		}
		body.Cold = &cold
		body.Archived = &cold
	}
	return &listScopedMemoriesOutput{Body: body}, nil
}

func (cp *Server) humaSaveScopedMemory(ctx context.Context, scope, botID, content string) (*saveMemoryOutput, error) {
	caller := humaCaller(ctx)
	st := cp.Bots
	if st == nil {
		return nil, humaHTTPError(ctx, internalErr("bot store unavailable"))
	}
	if strings.TrimSpace(content) == "" {
		return nil, humaHTTPError(ctx, badRequestErr("记忆内容不能为空"))
	}
	saved, demoted, dup, err := st.SaveScopedMemory(ctx, caller, bot.SaveScopedMemoryInput{
		Scope:   scope,
		BotID:   botID,
		Content: content,
		Actor:   "user",
	})
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	return &saveMemoryOutput{
		Body: SaveMemoryResponse{
			Memory:    saved,
			MemoryID:  saved.MemoryID,
			Content:   saved.Content,
			Demoted:   demoted,
			Duplicate: dup,
		},
	}, nil
}

func (cp *Server) humaListScopedMemoryJournal(ctx context.Context, scope, botID string) (*listMemoryJournalOutput, error) {
	caller := humaCaller(ctx)
	st := cp.Bots
	if st == nil {
		return nil, humaHTTPError(ctx, internalErr("bot store unavailable"))
	}
	list, err := st.ListMemoryJournal(ctx, caller, scope, botID, "", 40)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	if list == nil {
		list = []bot.MemoryJournal{}
	}
	return &listMemoryJournalOutput{Body: MemoryJournalListBody{Journal: list}}, nil
}

func (cp *Server) humaReplaceScopedMemory(ctx context.Context, scope, botID, rawMemID, content string) (*replaceMemoryOutput, error) {
	caller := humaCaller(ctx)
	st := cp.Bots
	if st == nil {
		return nil, humaHTTPError(ctx, internalErr("bot store unavailable"))
	}
	memoryID := strings.TrimSpace(rawMemID)
	if memoryID == "" {
		return nil, humaHTTPError(ctx, notFoundErr("invalid memory id"))
	}
	if strings.TrimSpace(content) == "" {
		return nil, humaHTTPError(ctx, badRequestErr("记忆内容不能为空"))
	}
	updated, demoted, err := st.ReplaceScopedMemory(ctx, caller, bot.ReplaceScopedMemoryInput{
		MemoryID: memoryID,
		Scope:    scope,
		BotID:    botID,
		Content:  content,
		Actor:    "user",
	})
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	return &replaceMemoryOutput{Body: ReplaceMemoryResponse{Memory: updated, Demoted: demoted}}, nil
}

func (cp *Server) humaDeleteScopedMemory(ctx context.Context, scope, botID, rawMemID string) (*statusOkOutput, error) {
	caller := humaCaller(ctx)
	st := cp.Bots
	if st == nil {
		return nil, humaHTTPError(ctx, internalErr("bot store unavailable"))
	}
	memoryID := strings.TrimSpace(rawMemID)
	if memoryID == "" {
		return nil, humaHTTPError(ctx, notFoundErr("invalid memory id"))
	}
	if err := st.RemoveScopedMemory(ctx, caller, scope, botID, "", memoryID, "user"); err != nil {
		return nil, humaDomainError(ctx, err)
	}
	return &statusOkOutput{Body: StatusOkResponse{Status: "ok"}}, nil
}

func (cp *Server) humaListBotMemories(ctx context.Context, in *listBotMemoriesInput) (*listScopedMemoriesOutput, error) {
	botID := strings.TrimSpace(in.BotID)
	if botID == "" {
		return nil, humaHTTPError(ctx, notFoundErr("invalid bot memories path"))
	}
	return cp.humaListScopedMemories(ctx, bot.MemoryScopeBot, botID, in.Tier, in.IncludeArchived)
}

func (cp *Server) humaCreateBotMemory(ctx context.Context, in *createBotMemoryInput) (*saveMemoryOutput, error) {
	botID := strings.TrimSpace(in.BotID)
	if botID == "" {
		return nil, humaHTTPError(ctx, notFoundErr("invalid bot memories path"))
	}
	return cp.humaSaveScopedMemory(ctx, bot.MemoryScopeBot, botID, in.Body.Content)
}

func (cp *Server) humaListBotMemoryJournal(ctx context.Context, in *botMemoryPathInput) (*listMemoryJournalOutput, error) {
	botID := strings.TrimSpace(in.BotID)
	if botID == "" {
		return nil, humaHTTPError(ctx, notFoundErr("invalid bot memories path"))
	}
	return cp.humaListScopedMemoryJournal(ctx, bot.MemoryScopeBot, botID)
}

func (cp *Server) humaTidyBotMemories(ctx context.Context, in *botMemoryPathInput) (*tidyBotMemoriesOutput, error) {
	caller := humaCaller(ctx)
	botID := strings.TrimSpace(in.BotID)
	if botID == "" {
		return nil, humaHTTPError(ctx, notFoundErr("invalid bot memories path"))
	}
	st := cp.Bots
	if st == nil {
		return nil, humaHTTPError(ctx, internalErr("bot store unavailable"))
	}
	b, err := st.GetBot(ctx, caller, botID)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	applied, err := cp.TidySessionMemories(ctx, b.SessionID)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	return &tidyBotMemoriesOutput{Body: MemoryTidyBody{Applied: applied}}, nil
}

func (cp *Server) humaReplaceBotMemory(ctx context.Context, in *replaceBotMemoryInput) (*replaceMemoryOutput, error) {
	botID := strings.TrimSpace(in.BotID)
	if botID == "" {
		return nil, humaHTTPError(ctx, notFoundErr("invalid bot memories path"))
	}
	return cp.humaReplaceScopedMemory(ctx, bot.MemoryScopeBot, botID, in.MemoryID, in.Body.Content)
}

func (cp *Server) humaDeleteBotMemory(ctx context.Context, in *deleteBotMemoryInput) (*statusOkOutput, error) {
	botID := strings.TrimSpace(in.BotID)
	if botID == "" {
		return nil, humaHTTPError(ctx, notFoundErr("invalid bot memories path"))
	}
	return cp.humaDeleteScopedMemory(ctx, bot.MemoryScopeBot, botID, in.MemoryID)
}

func (cp *Server) humaListTeamMemories(ctx context.Context, in *listTeamMemoriesInput) (*listScopedMemoriesOutput, error) {
	return cp.humaListScopedMemories(ctx, bot.MemoryScopeTeam, "", in.Tier, in.IncludeArchived)
}

func (cp *Server) humaCreateTeamMemory(ctx context.Context, in *createTeamMemoryInput) (*saveMemoryOutput, error) {
	return cp.humaSaveScopedMemory(ctx, bot.MemoryScopeTeam, "", in.Body.Content)
}

func (cp *Server) humaListTeamMemoryJournal(ctx context.Context, _ *struct{}) (*listMemoryJournalOutput, error) {
	return cp.humaListScopedMemoryJournal(ctx, bot.MemoryScopeTeam, "")
}

func (cp *Server) humaReplaceTeamMemory(ctx context.Context, in *replaceTeamMemoryInput) (*replaceMemoryOutput, error) {
	return cp.humaReplaceScopedMemory(ctx, bot.MemoryScopeTeam, "", in.MemoryID, in.Body.Content)
}

func (cp *Server) humaDeleteTeamMemory(ctx context.Context, in *deleteTeamMemoryInput) (*statusOkOutput, error) {
	return cp.humaDeleteScopedMemory(ctx, bot.MemoryScopeTeam, "", in.MemoryID)
}

func (cp *Server) humaUndoMemoryJournal(ctx context.Context, in *undoMemoryJournalInput) (*undoMemoryJournalOutput, error) {
	caller := humaCaller(ctx)
	st := cp.Bots
	if st == nil {
		return nil, humaHTTPError(ctx, internalErr("bot store unavailable"))
	}
	jid := strings.TrimSpace(in.ID)
	if jid == "" {
		return nil, humaHTTPError(ctx, badRequestErr("missing journal id"))
	}
	undoRec, err := st.UndoMemoryJournal(ctx, caller, jid, "user")
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	return &undoMemoryJournalOutput{
		Body: MemoryJournalUndoBody{
			Status:    "ok",
			UndoEntry: undoRec,
		},
	}, nil
}
