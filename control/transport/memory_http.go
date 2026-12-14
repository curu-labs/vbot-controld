package transport

import (
	"encoding/json"
	"errors"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/tenant"
	"net/http"
	"strings"
)

// --- HTTP REST Endpoints (`/api/bots/{id}/memories*`, `/api/team-memories*`, `/api/memory-journal/{id}/undo`) ---

func writeMemoryHTTPErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, bot.ErrBotNotFound), errors.Is(err, bot.ErrMemoryNotFound):
		writeHTTPErrorJSON(w, http.StatusNotFound, err.Error())
	case errors.Is(err, bot.ErrMemoryAlreadyUndone), errors.Is(err, bot.ErrMemoryUndoNotUndoable):
		writeHTTPErrorJSON(w, http.StatusConflict, err.Error())
	case errors.Is(err, bot.ErrMemorySecretBlocked),
		errors.Is(err, bot.ErrTeamMemoryForbidden),
		errors.Is(err, bot.ErrGroupMemoryUnavailable),
		errors.Is(err, bot.ErrMemoryTooLong):
		writeHTTPErrorJSON(w, http.StatusBadRequest, err.Error())
	default:
		writeHTTPErrorJSON(w, http.StatusInternalServerError, err.Error())
	}
}

func (cp *ControlPlane) serveScopedMemoriesHTTP(w http.ResponseWriter, r *http.Request, caller tenant.Principal, scope, botID, subPath string) {
	st := cp.ensureBotStore()
	if st == nil {
		writeHTTPErrorJSON(w, http.StatusInternalServerError, "bot store unavailable")
		return
	}
	sub := strings.Trim(subPath, "/")
	switch {
	case sub == "" && r.Method == http.MethodGet:
		hot, archivedCount, err := st.InjectedScopedMemories(r.Context(), caller, scope, botID, "")
		if err != nil {
			writeMemoryHTTPErr(w, err)
			return
		}
		resp := map[string]any{
			"items":          hot,
			"memories":       hot,
			"hidden":         archivedCount,
			"archived_count": archivedCount,
			"quota":          st.QuotaForScope(scope),
		}
		if r.URL.Query().Get("tier") == "all" {
			cold, cerr := st.ListScopedMemories(r.Context(), caller, scope, botID, "", bot.MemoryTierCold, 0)
			if cerr != nil {
				writeMemoryHTTPErr(w, cerr)
				return
			}
			resp["cold"] = cold
			resp["archived"] = cold
		}
		writeJSON(w, resp)

	case sub == "" && r.Method == http.MethodPost:
		var body struct {
			Content string `json:"content"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || strings.TrimSpace(body.Content) == "" {
			writeHTTPErrorJSON(w, http.StatusBadRequest, "记忆内容不能为空")
			return
		}
		saved, demoted, dup, err := st.SaveScopedMemory(r.Context(), caller, bot.SaveScopedMemoryInput{
			Scope:   scope,
			BotID:   botID,
			Content: body.Content,
			Actor:   "user",
		})
		if err != nil {
			writeMemoryHTTPErr(w, err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"memory":    saved,
			"memory_id": saved.MemoryID,
			"content":   saved.Content,
			"demoted":   demoted,
			"duplicate": dup,
		})

	case sub == "journal" && r.Method == http.MethodGet:
		list, err := st.ListMemoryJournal(r.Context(), caller, scope, botID, "", 40)
		if err != nil {
			writeMemoryHTTPErr(w, err)
			return
		}
		writeJSON(w, list)

	case sub == "tidy" && r.Method == http.MethodPost && scope == bot.MemoryScopeBot:
		b, err := st.GetBot(r.Context(), caller, botID)
		if err != nil {
			writeMemoryHTTPErr(w, err)
			return
		}
		applied, err := cp.TidySessionMemories(r.Context(), b.SessionID)
		if err != nil {
			writeMemoryHTTPErr(w, err)
			return
		}
		writeJSON(w, map[string]any{"applied": applied})

	case sub != "" && !strings.Contains(sub, "/") && r.Method == http.MethodPatch:
		var body struct {
			Content string `json:"content"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || strings.TrimSpace(body.Content) == "" {
			writeHTTPErrorJSON(w, http.StatusBadRequest, "记忆内容不能为空")
			return
		}
		updated, demoted, err := st.ReplaceScopedMemory(r.Context(), caller, bot.ReplaceScopedMemoryInput{
			MemoryID: sub,
			Scope:    scope,
			BotID:    botID,
			Content:  body.Content,
			Actor:    "user",
		})
		if err != nil {
			writeMemoryHTTPErr(w, err)
			return
		}
		writeJSON(w, map[string]any{"memory": updated, "demoted": demoted})

	case sub != "" && !strings.Contains(sub, "/") && r.Method == http.MethodDelete:
		if err := st.RemoveScopedMemory(r.Context(), caller, scope, botID, "", sub, "user"); err != nil {
			writeMemoryHTTPErr(w, err)
			return
		}
		writeJSON(w, map[string]string{"status": "ok"})

	default:
		writeHTTPErrorJSON(w, http.StatusMethodNotAllowed, "unsupported memory endpoint")
	}
}

func (cp *ControlPlane) serveBotMemoriesHTTP(w http.ResponseWriter, r *http.Request, caller tenant.Principal) {
	botID := strings.TrimSpace(r.PathValue("botID"))
	if botID == "" {
		writeHTTPErrorJSON(w, http.StatusNotFound, "invalid bot memories path")
		return
	}
	cp.serveScopedMemoriesHTTP(w, r, caller, bot.MemoryScopeBot, botID, r.PathValue("rest"))
}

func (cp *ControlPlane) serveTeamMemoriesHTTP(w http.ResponseWriter, r *http.Request, caller tenant.Principal) {
	cp.serveScopedMemoriesHTTP(w, r, caller, bot.MemoryScopeTeam, "", r.PathValue("rest"))
}

func (cp *ControlPlane) serveMemoryJournalHTTP(w http.ResponseWriter, r *http.Request, caller tenant.Principal) {
	st := cp.ensureBotStore()
	if st == nil {
		writeHTTPErrorJSON(w, http.StatusInternalServerError, "bot store unavailable")
		return
	}
	jid := strings.TrimSpace(r.PathValue("id"))
	if jid == "" {
		writeHTTPErrorJSON(w, http.StatusBadRequest, "missing journal id")
		return
	}
	undoRec, err := st.UndoMemoryJournal(r.Context(), caller, jid, "user")
	if err != nil {
		writeMemoryHTTPErr(w, err)
		return
	}
	writeJSON(w, map[string]any{"status": "ok", "undo_entry": undoRec})
}
