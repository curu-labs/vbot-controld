package transport

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/tenant"
)

const DefaultPlatformModel = "claude-haiku-5.5"

// DefaultPlatformModels returns VBot's baseline platform model catalogue when
// VBOT_MODELS_JSON is not supplied by the deployment environment.
func DefaultPlatformModels() []llm.Model {
	return []llm.Model{
		{
			ID:              "claude-haiku-5.5",
			Name:            "Claude Haiku 5.5",
			Tier:            "light",
			ContextWindow:   936_000,
			MaxOutputTokens: 32_768,
		},
		{
			ID:              "claude-sonnet-5.5",
			Name:            "Claude Sonnet 5.5",
			Tier:            "standard",
			ContextWindow:   328_000,
			MaxOutputTokens: 131_072,
		},
		{
			ID:              "claude-opus-5.5",
			Name:            "Claude Opus 5.5",
			Tier:            "heavy",
			ContextWindow:   328_000,
			MaxOutputTokens: 65_536,
		},
	}
}

// LoadPlatformCatalogFromEnv constructs a *llm.ModelCatalog and default model ID
// from VBOT_MODELS_JSON / VBOT_DEFAULT_MODEL, falling back to DefaultPlatformModels.
func LoadPlatformCatalogFromEnv(getenv func(string) string) (*llm.ModelCatalog, string) {
	if getenv == nil {
		getenv = os.Getenv
	}
	models := DefaultPlatformModels()
	if raw := strings.TrimSpace(getenv("VBOT_MODELS_JSON")); raw != "" {
		var parsed []llm.Model
		if err := json.Unmarshal([]byte(raw), &parsed); err == nil && len(parsed) > 0 {
			models = parsed
		}
	}
	cat := llm.NewModelCatalog(models...)
	defModel := strings.TrimSpace(getenv("VBOT_DEFAULT_MODEL"))
	if defModel == "" {
		if len(models) > 0 {
			defModel = models[0].ID
		} else {
			defModel = DefaultPlatformModel
		}
	} else if m, ok := cat.Lookup(defModel); ok {
		defModel = m.ID
	}
	return cat, defModel
}

// CatalogModel is one model the platform gateway serves, as clients list it.
type CatalogModel struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	Tier            string `json:"tier"`
	ContextWindow   int    `json:"context_window"`
	MaxOutputTokens int    `json:"max_output_tokens"`
}

// ModelCatalogResult answers `llm.models`.
type ModelCatalogResult struct {
	DefaultModel string         `json:"default_model"`
	Models       []CatalogModel `json:"models"`
}

func (cp *ControlPlane) effectiveCatalog() (*llm.ModelCatalog, string) {
	if cp != nil && cp.Catalog != nil {
		def := strings.TrimSpace(cp.DefaultModel)
		if def == "" {
			if ms := cp.Catalog.Models(); len(ms) > 0 {
				def = ms[0].ID
			} else {
				def = DefaultPlatformModel
			}
		}
		return cp.Catalog, def
	}
	return LoadPlatformCatalogFromEnv(os.Getenv)
}

func (cp *ControlPlane) modelCatalog() ModelCatalogResult {
	cat, def := cp.effectiveCatalog()
	out := ModelCatalogResult{DefaultModel: def}
	for _, m := range cat.Models() {
		out.Models = append(out.Models, CatalogModel{
			ID:              m.ID,
			Name:            m.Name,
			Tier:            m.Tier,
			ContextWindow:   m.ContextWindow,
			MaxOutputTokens: m.MaxOutputTokens,
		})
	}
	return out
}

func (cp *ControlPlane) usesOwnGateway(ctx context.Context, caller tenant.Principal) bool {
	apps := cp.ensureAppStore()
	if apps == nil {
		return false
	}
	_, _, ok, err := apps.ResolveUserLLMSecret(ctx, caller)
	return err == nil && ok
}

func rejectBotModel(params json.RawMessage) *protocol.RpcError {
	var p struct {
		Model string `json:"model"`
	}
	if json.Unmarshal(params, &p) != nil || strings.TrimSpace(p.Model) != "" {
		return invalidParams("模型由控制面按用途选择。个人网关请使用 user.llm.save。")
	}
	return nil
}

func (cp *ControlPlane) catalogModel(model string) (string, *protocol.RpcError) {
	model = strings.TrimSpace(model)
	if model == "" {
		return "", nil
	}
	cat, _ := cp.effectiveCatalog()
	if m, ok := cat.Lookup(model); ok {
		return m.ID, nil
	}
	all := cat.Models()
	ids := make([]string, 0, len(all))
	for _, m := range all {
		ids = append(ids, m.ID)
	}
	return "", &protocol.RpcError{
		Code:    protocol.CodeInvalidParams,
		Message: fmt.Sprintf("model %q is not served by the platform gateway; choose one of %s", model, strings.Join(ids, ", ")),
	}
}
