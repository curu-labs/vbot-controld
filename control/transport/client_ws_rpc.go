package transport

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/devices"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
	localauth "github.com/curu-labs/vbot-controld/control/identity/local"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/control/transport/response"
	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
)

// WebSocket subprotocols of the client API (C2 §1.1): a browser announces
// "vbot.v2" and passes its JWT as "vbot.jwt.<jwt>", since it cannot set headers.
const (
	clientSubprotocol    = "vbot.v2"
	jwtSubprotocolPrefix = "vbot.jwt."
)

// wsToken finds the client's credentials on a WebSocket upgrade: the JWT
// subprotocol, else the Authorization header (non-browser clients).
func wsToken(r *http.Request) string {
	for _, p := range websocket.Subprotocols(r) {
		if strings.HasPrefix(p, jwtSubprotocolPrefix) {
			return strings.TrimPrefix(p, jwtSubprotocolPrefix)
		}
	}
	return r.Header.Get("Authorization")
}

func (cp *ControlPlane) serveClientWS(c *gin.Context) {
	r := c.Request
	if origin := r.Header.Get("Origin"); !cp.originAllowed(r, origin) {
		response.AbortPlainError(c, http.StatusForbidden, "origin not allowed")
		return
	}
	offered := websocket.Subprotocols(r)
	if len(offered) > 0 && !slices.Contains(offered, clientSubprotocol) {
		response.AbortPlainError(c, http.StatusBadRequest, "unsupported client protocol; this server speaks "+clientSubprotocol)
		return
	}
	caller, err := cp.authenticateToken(r.Context(), wsToken(r))
	if err != nil {
		response.AbortPlainError(c, http.StatusUnauthorized, err.Error())
		return
	}
	if local := cp.LocalAuth; local != nil && local.IsUserDisabled(r.Context(), caller) {
		response.AbortPlainError(c, http.StatusForbidden, localauth.ErrUserDisabled.Error())
		return
	}

	conn, err := cp.upgrader.Upgrade(c.Writer, r, nil)
	if err != nil {
		return
	}

	reqCtx := tenant.WithPrincipal(r.Context(), caller)
	var peer *protocol.Peer
	activeSubs := make(map[string]func())
	var subsMu sync.Mutex
	subscriptionsClosed := false

	peer = protocol.NewPeer(conn, func(ctx context.Context, method string, params json.RawMessage) (any, *protocol.RpcError) {
		ctx = tenant.WithPrincipal(ctx, caller)
		if method == "session.subscribe" {
			var p protocol.SessionSubscribeParams
			if err := json.Unmarshal(params, &p); err != nil || p.SessionID == "" {
				return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "invalid session.subscribe"}
			}
			if _, err := cp.authorizedSession(ctx, caller, p.SessionID); err != nil {
				return nil, mapDomainError(err)
			}
			events := cp.Agent.Store()

			// JS callers use MAX_SAFE_INTEGER to request live-only mode. Capture
			// a real stream cursor before subscribing, then replay the gap below.
			afterSeq := p.AfterSeq
			if afterSeq == 9007199254740991 {
				tail, tailErr := events.LatestEventSeq(ctx, p.SessionID)
				if tailErr != nil {
					return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: tailErr.Error()}
				}
				afterSeq = tail
			}
			liveCh, unsub := events.SubscribeEvents(p.SessionID)
			forwardCtx, cancelForward := context.WithCancel(context.Background())
			stopSub := func() {
				cancelForward()
				unsub()
			}
			subsMu.Lock()
			if subscriptionsClosed {
				subsMu.Unlock()
				stopSub()
				return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "connection closed"}
			}
			prevStop := activeSubs[p.SessionID]
			activeSubs[p.SessionID] = stopSub
			subsMu.Unlock()
			if prevStop != nil {
				prevStop()
			}

			history, err := events.ListEventsSince(ctx, p.SessionID, afterSeq)
			if err != nil {
				subsMu.Lock()
				delete(activeSubs, p.SessionID)
				subsMu.Unlock()
				stopSub()
				return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: err.Error()}
			}
			lastReplaySeq := afterSeq
			for _, evt := range history {
				if evt.Seq > lastReplaySeq {
					lastReplaySeq = evt.Seq
				}
				_ = peer.Notify("session.event", evt)
			}

			go func(minSeq uint64) {
				for {
					select {
					case <-peer.Done():
						return
					case <-forwardCtx.Done():
						return
					case evt, ok := <-liveCh:
						if !ok {
							return
						}
						if evt.Seq > minSeq {
							minSeq = evt.Seq
							_ = peer.Notify("session.event", evt)
						}
					}
				}
			}(lastReplaySeq)

			return map[string]any{"replayed": len(history), "last_seq": lastReplaySeq}, nil
		}
		return cp.dispatchClientMethod(ctx, caller, method, params)
	}, nil)

	_ = peer.Serve(reqCtx)
	subsMu.Lock()
	subscriptionsClosed = true
	for _, fn := range activeSubs {
		fn()
	}
	subsMu.Unlock()
}

func (cp *ControlPlane) serveHTTPRPC(c *gin.Context) {
	r := c.Request
	caller, err := cp.authenticateRequest(r)
	if err != nil {
		c.JSON(http.StatusOK, protocol.RawFrame{
			JSONRPC: protocol.JSONRPCVersion,
			ID:      json.RawMessage(`"unauth"`),
			Error:   &protocol.RpcError{Code: CodeUnauthorized, Message: err.Error()},
		})
		return
	}

	var req protocol.RawFrame
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		c.JSON(http.StatusOK, protocol.RawFrame{
			JSONRPC: protocol.JSONRPCVersion,
			ID:      json.RawMessage(`"invalid"`),
			Error:   &protocol.RpcError{Code: protocol.CodeParseError, Message: err.Error()},
		})
		return
	}
	ctx := tenant.WithPrincipal(r.Context(), caller)
	res, rpcErr := cp.dispatchClientMethod(ctx, caller, req.Method, req.Params)
	if rpcErr != nil {
		c.JSON(http.StatusOK, protocol.RawFrame{
			JSONRPC: protocol.JSONRPCVersion,
			ID:      req.ID,
			Error:   rpcErr,
		})
		return
	}
	rawRes, _ := json.Marshal(res)
	c.JSON(http.StatusOK, protocol.RawFrame{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      req.ID,
		Result:  rawRes,
	})
}

func (cp *ControlPlane) dispatchClientMethod(ctx context.Context, caller tenant.Principal, method string, params json.RawMessage) (any, *protocol.RpcError) {
	cp.bindSandboxStore()
	cp.ensureHubSyncedOnce(ctx)
	if local := cp.LocalAuth; local != nil && method != "auth.whoami" && local.IsUserDisabled(ctx, caller) {
		return nil, &protocol.RpcError{Code: CodeForbidden, Message: "账号已被管理员禁用"}
	}
	h, ok := cp.rpcRegistry().lookup(method)
	if !ok {
		return nil, &protocol.RpcError{Code: protocol.CodeMethodNotFound, Message: method}
	}
	return h(ctx, caller, params)
}

func mapDomainError(err error) *protocol.RpcError {
	switch {
	case errors.Is(err, tenant.ErrUnauthorized):
		return &protocol.RpcError{Code: CodeUnauthorized, Message: err.Error()}
	case errors.Is(err, tenant.ErrForbidden):
		return &protocol.RpcError{Code: CodeForbidden, Message: err.Error()}
	case errors.Is(err, tenant.ErrQuotaExceeded), errors.Is(err, bot.ErrBotDailyBudgetExceeded):
		return &protocol.RpcError{Code: CodeQuotaExceeded, Message: err.Error()}
	case errors.Is(err, agent.ErrSessionNotFound), errors.Is(err, agent.ErrActionNotFound), errors.Is(err, agent.ErrTaskNotFound):
		return &protocol.RpcError{Code: CodeNotFound, Message: err.Error()}
	case errors.Is(err, agent.ErrActionDecided), errors.Is(err, devices.ErrChanged):
		return &protocol.RpcError{Code: CodeConflict, Message: err.Error()}
	case ecosystem.IsValidationError(err), localauth.IsValidationError(err):
		return &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: err.Error()}
	default:
		return &protocol.RpcError{Code: protocol.CodeInternalError, Message: err.Error()}
	}
}
