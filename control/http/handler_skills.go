package controlhttp

import (
	"context"
	"net/http"
	"strings"

	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/danielgtaylor/huma/v2"
)

// --- Huma Typed Request / Response Contracts for Skills ---

type SaveSkillInput struct {
	SkillID     string `json:"skill_id,omitempty"`
	Name        string `json:"name,omitempty"`
	Description string `json:"description,omitempty"`
	Body        string `json:"body,omitempty"`
	Text        string `json:"text,omitempty"`
	Enabled     *bool  `json:"enabled,omitempty"`
	Source      string `json:"source,omitempty"`
}

func (in SaveSkillInput) toDomain() bot.SaveSkillInput {
	return bot.SaveSkillInput{
		SkillID:     in.SkillID,
		Name:        in.Name,
		Description: in.Description,
		Body:        in.Body,
		Text:        in.Text,
		Enabled:     in.Enabled,
		Source:      in.Source,
	}
}

type SkillsListBody struct {
	Skills []bot.Skill `json:"skills"`
}

type skillListInput struct {
	BotID       string `query:"bot_id"`
	IncludeBody bool   `query:"include_body"`
}

type skillListOutput struct {
	Body SkillsListBody
}

type skillIDPathInput struct {
	ID string `path:"id"`
}

type skillNamePathInput struct {
	Name string `path:"name"`
}

type skillOutput struct {
	Body bot.Skill
}

type skillSaveInput struct {
	Body SaveSkillInput
}

type UndoSkillRequest struct {
	SkillID      string `json:"skill_id,omitempty"`
	ExpectSHA256 string `json:"expect_sha256,omitempty"`
}

type skillUndoInput struct {
	ID   string `path:"id"`
	Body *UndoSkillRequest
}

func (cp *Server) registerSkillsHumaRoutes(authed huma.API) {
	huma.Register(authed, huma.Operation{
		OperationID: "listSkills",
		Method:      http.MethodGet,
		Path:        "/skills",
		Summary:     "列出技能清单",
		Tags:        []string{"Ecosystem"},
	}, cp.humaSkillsList)

	huma.Register(authed, huma.Operation{
		OperationID: "getSkillByName",
		Method:      http.MethodGet,
		Path:        "/skills/by-name/{name}",
		Summary:     "按名称获取技能详情",
		Tags:        []string{"Ecosystem"},
	}, cp.humaSkillsGetByName)

	huma.Register(authed, huma.Operation{
		OperationID: "getSkill",
		Method:      http.MethodGet,
		Path:        "/skills/{id}",
		Summary:     "按 ID 获取技能详情",
		Tags:        []string{"Ecosystem"},
	}, cp.humaSkillsGetByID)

	huma.Register(authed, huma.Operation{
		OperationID: "saveSkill",
		Method:      http.MethodPut,
		Path:        "/skills",
		Summary:     "创建或更新技能",
		Tags:        []string{"Ecosystem"},
	}, cp.humaSkillsSave)

	huma.Register(authed, huma.Operation{
		OperationID: "undoSkill",
		Method:      http.MethodPost,
		Path:        "/skills/{id}/undo",
		Summary:     "回滚技能至上一版本",
		Tags:        []string{"Ecosystem"},
	}, cp.humaSkillsUndo)

	huma.Register(authed, huma.Operation{
		OperationID: "deleteSkill",
		Method:      http.MethodDelete,
		Path:        "/skills/{id}",
		Summary:     "删除技能",
		Tags:        []string{"Ecosystem"},
	}, cp.humaSkillsDelete)
}

func (cp *Server) humaSkillsList(ctx context.Context, in *skillListInput) (*skillListOutput, error) {
	if cp.Bots == nil {
		return &skillListOutput{Body: SkillsListBody{Skills: []bot.Skill{}}}, nil
	}
	list, err := cp.Bots.ListVisibleSkills(ctx, humaCaller(ctx), strings.TrimSpace(in.BotID), in.IncludeBody)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	if list == nil {
		list = []bot.Skill{}
	}
	return &skillListOutput{Body: SkillsListBody{Skills: list}}, nil
}

func (cp *Server) humaSkillsGetByID(ctx context.Context, in *skillIDPathInput) (*skillOutput, error) {
	if cp.Bots == nil {
		return nil, humaHTTPError(ctx, internalErr("bot store unavailable"))
	}
	sk, err := cp.Bots.GetSkillByID(ctx, humaCaller(ctx), strings.TrimSpace(in.ID), false)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	return &skillOutput{Body: sk}, nil
}

func (cp *Server) humaSkillsGetByName(ctx context.Context, in *skillNamePathInput) (*skillOutput, error) {
	if cp.Bots == nil {
		return nil, humaHTTPError(ctx, internalErr("bot store unavailable"))
	}
	sk, err := cp.Bots.GetVisibleSkillByName(ctx, humaCaller(ctx), strings.TrimSpace(in.Name))
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	return &skillOutput{Body: sk}, nil
}

func (cp *Server) humaSkillsSave(ctx context.Context, in *skillSaveInput) (*skillOutput, error) {
	if cp.Bots == nil {
		return nil, humaHTTPError(ctx, internalErr("bot store unavailable"))
	}
	sk, err := cp.Bots.SaveUserSkill(ctx, humaCaller(ctx), in.Body.toDomain())
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	return &skillOutput{Body: sk}, nil
}

func (cp *Server) humaSkillsUndo(ctx context.Context, in *skillUndoInput) (*skillOutput, error) {
	if cp.Bots == nil {
		return nil, humaHTTPError(ctx, internalErr("bot store unavailable"))
	}
	var skillID, expectSHA string
	if in.Body != nil {
		skillID = strings.TrimSpace(in.Body.SkillID)
		expectSHA = in.Body.ExpectSHA256
	}
	if id := strings.TrimSpace(in.ID); id != "" {
		skillID = id
	}
	if skillID == "" {
		return nil, humaHTTPError(ctx, badRequestErr("missing skill_id"))
	}
	sk, err := cp.Bots.UndoUserSkill(ctx, humaCaller(ctx), skillID, expectSHA)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	return &skillOutput{Body: sk}, nil
}

func (cp *Server) humaSkillsDelete(ctx context.Context, in *skillIDPathInput) (*deletedOutput, error) {
	if cp.Bots == nil {
		return nil, humaHTTPError(ctx, internalErr("bot store unavailable"))
	}
	skillID := strings.TrimSpace(in.ID)
	if skillID == "" {
		return nil, humaHTTPError(ctx, badRequestErr("missing skill_id"))
	}
	if err := cp.Bots.DeleteUserSkill(ctx, humaCaller(ctx), skillID); err != nil {
		return nil, humaDomainError(ctx, err)
	}
	return &deletedOutput{Body: DeletedResponse{Deleted: true}}, nil
}
