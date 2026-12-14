package transport

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/tenant"
)

// serveUserUsageHTTP serves `GET /api/usage?range=24h|7d|30d|custom&from=YYYY-MM-DD&to=YYYY-MM-DD&tz=480` (`bot-lite` `myUsage` parity, VBOT-7).
func (cp *ControlPlane) serveUserUsageHTTP(w http.ResponseWriter, r *http.Request, caller tenant.Principal) {
	bots := cp.ensureBotStore()
	if bots == nil {
		http.Error(w, "bot store unavailable", http.StatusServiceUnavailable)
		return
	}
	q := r.URL.Query()
	tzMin := 0
	if rawTZ := q.Get("tz"); rawTZ != "" {
		if parsed, terr := strconv.Atoi(rawTZ); terr == nil {
			tzMin = parsed
		}
	}
	rep, err := bots.QueryUserUsage(r.Context(), caller, q.Get("range"), q.Get("from"), q.Get("to"), tzMin, time.Now())
	if err != nil {
		if errors.Is(err, bot.ErrInvalidUsageRange) {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, rep)
}

func (cp *ControlPlane) handleUserUsageRPC(ctx context.Context, caller tenant.Principal, method string, params json.RawMessage) (any, *protocol.RpcError, bool) {
	if method != "user.usage.summary" {
		return nil, nil, false
	}
	bots := cp.ensureBotStore()
	if bots == nil {
		return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "bot store unavailable"}, true
	}
	var p struct {
		Range string `json:"range"`
		From  string `json:"from"`
		To    string `json:"to"`
		TZ    int    `json:"tz"`
	}
	if len(params) > 0 {
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: err.Error()}, true
		}
	}
	rep, err := bots.QueryUserUsage(ctx, caller, p.Range, p.From, p.To, p.TZ, time.Now())
	if err != nil {
		if errors.Is(err, bot.ErrInvalidUsageRange) {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: err.Error()}, true
		}
		return nil, mapDomainError(err), true
	}
	return rep, nil, true
}
