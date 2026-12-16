package transport

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/control/transport/response"
	"github.com/curu-labs/vbot-controld/tenant"
)

// dispatchClientMethod is a test-only helper that routes legacy in-process RPC
// test calls through the real Gin `/api/v1/...` HTTP handler.
func (cp *ControlPlane) dispatchClientMethod(_ context.Context, caller tenant.Principal, method string, rawParams json.RawMessage) (any, *protocol.RpcError) {
	var params any
	if len(bytes.TrimSpace(rawParams)) > 0 {
		_ = json.Unmarshal(rawParams, &params)
	}
	prevVerify := cp.verifyBearer
	cp.verifyBearer = func(token string) (tenant.Principal, error) {
		if token == "Bearer __test_dispatch__" {
			return caller, nil
		}
		if prevVerify != nil {
			return prevVerify(token)
		}
		if cp.Authn != nil {
			return cp.Authn.VerifyBearer(token)
		}
		return tenant.Principal{}, tenant.ErrUnauthorized
	}
	defer func() { cp.verifyBearer = prevVerify }()

	frame := callRPCWithHandler(cp.Handler(), "__test_dispatch__", method, params)
	if frame.Error != nil {
		return nil, frame.Error
	}
	var out any
	if len(frame.Result) > 0 {
		_ = json.Unmarshal(frame.Result, &out)
	}
	return out, nil
}

// callRPC is a test adapter that translates legacy C2 RPC method names into their
// C2 v3 `/api/v1/...` HTTP REST requests and maps HTTP responses back to RawFrame
// so existing domain tests exercise the real Gin REST routes end-to-end.
func callRPC(t *testing.T, h http.Handler, token, method string, params any) protocol.RawFrame {
	t.Helper()
	return callRPCWithHandler(h, token, method, params)
}

func callRPCWithHandler(h http.Handler, token, method string, params any) protocol.RawFrame {
	var m map[string]any
	if params != nil {
		raw, _ := json.Marshal(params)
		_ = json.Unmarshal(raw, &m)
	}
	if m == nil {
		m = map[string]any{}
	}
	str := func(k string) string {
		if v, ok := m[k]; ok && v != nil {
			return fmt.Sprint(v)
		}
		return ""
	}
	esc := func(k string) string { return url.PathEscape(str(k)) }

	httpMethod, path, sendBody := resolveV1Route(method, m, str, esc)
	var bodyReader *bytes.Reader
	if sendBody && params != nil {
		raw, _ := json.Marshal(params)
		bodyReader = bytes.NewReader(raw)
	} else {
		bodyReader = bytes.NewReader(nil)
	}

	req := httptest.NewRequest(httpMethod, path, bodyReader)
	if sendBody && params != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code >= 200 && rec.Code < 300 {
		return protocol.RawFrame{
			JSONRPC: "2.0",
			ID:      json.RawMessage(`"req_1"`),
			Result:  json.RawMessage(bytes.TrimSpace(rec.Body.Bytes())),
		}
	}
	var errBody response.ErrorBody
	_ = json.Unmarshal(rec.Body.Bytes(), &errBody)
	msg := errBody.Message
	if msg == "" {
		msg = strings.TrimSpace(rec.Body.String())
	}
	return protocol.RawFrame{
		JSONRPC: "2.0",
		ID:      json.RawMessage(`"req_1"`),
		Error: &protocol.RpcError{
			Code:    rpcCodeFromHTTP(rec.Code, errBody.Code),
			Message: msg,
		},
	}
}

func rpcCodeFromHTTP(status int, errCode string) int {
	switch status {
	case http.StatusBadRequest:
		return protocol.CodeInvalidParams
	case http.StatusUnauthorized:
		return CodeUnauthorized
	case http.StatusForbidden:
		return CodeForbidden
	case http.StatusNotFound, http.StatusMethodNotAllowed:
		return CodeNotFound
	case http.StatusConflict:
		return CodeConflict
	case http.StatusTooManyRequests:
		return CodeQuotaExceeded
	default:
		if errCode == response.CodeInvalidArgument {
			return protocol.CodeInvalidParams
		}
		return protocol.CodeInternalError
	}
}

func resolveV1Route(method string, m map[string]any, str, esc func(string) string) (string, string, bool) {
	q := url.Values{}
	addQ := func(key, val string) {
		if val != "" {
			q.Set(key, val)
		}
	}
	withQ := func(base string) string {
		if len(q) == 0 {
			return base
		}
		return base + "?" + q.Encode()
	}

	switch method {
	// 3.1 Auth, user profile, usage, LLM
	case "auth.whoami":
		return http.MethodGet, "/api/v1/auth/me", false
	case "auth.password.change":
		return http.MethodPost, "/api/v1/auth/password", true
	case "user.facts.list":
		return http.MethodGet, "/api/v1/user/facts", false
	case "user.facts.set":
		return http.MethodPut, "/api/v1/user/facts", true
	case "user.usage.summary":
		addQ("range", str("range"))
		addQ("from", str("from"))
		addQ("to", str("to"))
		addQ("tz", str("tz"))
		return http.MethodGet, withQ("/api/v1/user/usage"), false
	case "user.llm.get":
		return http.MethodGet, "/api/v1/user/llm", false
	case "user.llm.save":
		return http.MethodPut, "/api/v1/user/llm", true
	case "user.llm.probe_models":
		return http.MethodPost, "/api/v1/user/llm/probe", true
	case "llm.models":
		return http.MethodGet, "/api/v1/llm/models", false
	case "pending.list":
		return http.MethodGet, "/api/v1/pending", false

	// 3.2 Sessions, turns, queue, tasks, gates
	case "session.list":
		addQ("limit", str("limit"))
		return http.MethodGet, withQ("/api/v1/sessions"), false
	case "session.get":
		return http.MethodGet, "/api/v1/sessions/" + esc("session_id"), false
	case "session.history":
		return http.MethodGet, "/api/v1/sessions/" + esc("session_id") + "/history", false
	case "session.notes":
		return http.MethodGet, "/api/v1/sessions/" + esc("session_id") + "/notes", false
	case "session.stream":
		addQ("before_seq", str("before_seq"))
		addQ("run_id", str("run_id"))
		addQ("limit", str("limit"))
		return http.MethodGet, withQ("/api/v1/sessions/" + esc("session_id") + "/stream"), false
	case "session.export_markdown":
		return http.MethodGet, "/api/v1/sessions/" + esc("session_id") + "/export?format=json", false
	case "turn.submit":
		return http.MethodPost, "/api/v1/sessions/" + esc("session_id") + "/turns", true
	case "turn.cancel":
		return http.MethodPost, "/api/v1/sessions/" + esc("session_id") + "/turns/cancel", false
	case "queue.update":
		return http.MethodPatch, "/api/v1/sessions/" + esc("session_id") + "/queue/" + esc("inbox_id"), true
	case "queue.remove":
		return http.MethodDelete, "/api/v1/sessions/" + esc("session_id") + "/queue/" + esc("inbox_id"), false
	case "queue.clear":
		return http.MethodDelete, "/api/v1/sessions/" + esc("session_id") + "/queue", false
	case "tasks.list":
		return http.MethodGet, "/api/v1/sessions/" + esc("session_id") + "/tasks", false
	case "tasks.cancel":
		return http.MethodPost, "/api/v1/sessions/" + esc("session_id") + "/tasks/" + esc("handle") + "/cancel", false
	case "approval.respond":
		return http.MethodPost, "/api/v1/actions/" + esc("action_id") + "/approve", true
	case "question.respond":
		return http.MethodPost, "/api/v1/actions/" + esc("action_id") + "/answer", true

	// 3.3 Bots, schedules, deliverables, authorizations, grants, sharing, market
	case "bot.templates":
		return http.MethodGet, "/api/v1/bots/templates", false
	case "bot.list":
		if str("auto_bootstrap") == "true" {
			addQ("auto_bootstrap", "true")
		}
		return http.MethodGet, withQ("/api/v1/bots"), false
	case "bot.create":
		return http.MethodPost, "/api/v1/bots", true
	case "bot.update":
		return http.MethodPatch, "/api/v1/bots/" + esc("bot_id"), true
	case "bot.delete":
		if str("force") == "true" {
			addQ("force", "true")
		}
		return http.MethodDelete, withQ("/api/v1/bots/" + esc("bot_id")), false
	case "bot.onboarding.start":
		return http.MethodPost, "/api/v1/bots/" + esc("bot_id") + "/onboarding", true
	case "bot.chats.list":
		return http.MethodGet, "/api/v1/bots/" + esc("bot_id") + "/chats", false
	case "bot.spec.export":
		if str("include_memories") == "true" {
			addQ("include_memories", "true")
		}
		if str("include_chats") == "true" {
			addQ("include_chats", "true")
		}
		if rawIDs, ok := m["message_ids"].([]any); ok && len(rawIDs) > 0 {
			ids := make([]string, 0, len(rawIDs))
			for _, id := range rawIDs {
				ids = append(ids, fmt.Sprint(id))
			}
			addQ("message_ids", strings.Join(ids, ","))
		}
		return http.MethodGet, withQ("/api/v1/bots/" + esc("bot_id") + "/spec"), false
	case "bot.spec.import":
		return http.MethodPost, "/api/v1/bots/import-spec", true
	case "bot.authorizations.list":
		return http.MethodGet, "/api/v1/bots/" + esc("bot_id") + "/authorizations", false
	case "bot.authorizations.save":
		return http.MethodPut, "/api/v1/bots/" + esc("bot_id") + "/authorizations", true
	case "bot.grants.list":
		return http.MethodGet, "/api/v1/bots/" + esc("bot_id") + "/grants", false
	case "bot.grants.save":
		return http.MethodPut, "/api/v1/bots/" + esc("bot_id") + "/grants", true
	case "bot.usage.get":
		return http.MethodGet, "/api/v1/bots/" + esc("bot_id") + "/usage", false
	case "bot.usage.set_limit":
		return http.MethodPut, "/api/v1/bots/" + esc("bot_id") + "/usage/limit", true
	case "bot.schedules.list":
		return http.MethodGet, "/api/v1/bots/" + esc("bot_id") + "/schedules", false
	case "bot.schedules.save":
		return http.MethodPut, "/api/v1/bots/" + esc("bot_id") + "/schedules", true
	case "bot.schedules.delete":
		return http.MethodDelete, "/api/v1/bots/" + esc("bot_id") + "/schedules/" + esc("schedule_id"), false
	case "bot.schedules.run_now":
		return http.MethodPost, "/api/v1/bots/" + esc("bot_id") + "/schedules/" + esc("schedule_id") + "/run", false
	case "bot.deliverables.list":
		return http.MethodGet, "/api/v1/bots/" + esc("bot_id") + "/deliverables", false
	case "bot.deliverables.content":
		addQ("format", "json")
		if str("download") == "true" {
			addQ("download", "1")
		}
		return http.MethodGet, withQ("/api/v1/deliverables/" + esc("deliverable_id") + "/content"), false
	case "bot.deliverables.delete":
		return http.MethodDelete, "/api/v1/bots/" + esc("bot_id") + "/deliverables/" + esc("deliverable_id"), false
	case "bot.export_draft":
		return http.MethodPost, "/api/v1/bots/" + esc("bot_id") + "/export-draft", true
	case "bot.export_draft.get":
		addQ("draft_id", str("draft_id"))
		bid := esc("bot_id")
		if bid == "" {
			bid = "_"
		}
		return http.MethodGet, withQ("/api/v1/bots/" + bid + "/export-draft"), false
	case "bot.share.get":
		return http.MethodGet, "/api/v1/bots/" + esc("bot_id") + "/share", false
	case "bot.share.publish":
		bid := esc("bot_id")
		if bid == "" {
			bid = "_"
		}
		return http.MethodPost, "/api/v1/bots/" + bid + "/share", true
	case "bot.share.revoke":
		return http.MethodDelete, "/api/v1/bots/" + esc("bot_id") + "/share", false
	case "bot.share.preview":
		return http.MethodGet, "/api/v1/shares/" + esc("code"), false
	case "bot.share.import":
		return http.MethodPost, "/api/v1/shares/" + esc("code") + "/import", true
	case "market.templates.list":
		return http.MethodGet, "/api/v1/market/templates", false
	case "market.templates.import":
		return http.MethodPost, "/api/v1/market/templates/" + esc("template_id") + "/import", true

	// 3.4 Memories
	case "bot.memories.list":
		addQ("tier", str("tier"))
		if str("include_archived") == "true" {
			addQ("include_archived", "true")
		}
		if str("scope") == "team" {
			return http.MethodGet, withQ("/api/v1/team-memories"), false
		}
		return http.MethodGet, withQ("/api/v1/bots/" + esc("bot_id") + "/memories"), false
	case "bot.memories.save":
		if str("scope") == "team" {
			return http.MethodPost, "/api/v1/team-memories", true
		}
		return http.MethodPost, "/api/v1/bots/" + esc("bot_id") + "/memories", true
	case "bot.memories.replace":
		if str("scope") == "team" {
			return http.MethodPatch, "/api/v1/team-memories/" + esc("memory_id"), true
		}
		return http.MethodPatch, "/api/v1/bots/" + esc("bot_id") + "/memories/" + esc("memory_id"), true
	case "bot.memories.delete":
		if str("scope") == "team" {
			return http.MethodDelete, "/api/v1/team-memories/" + esc("memory_id"), false
		}
		return http.MethodDelete, "/api/v1/bots/" + esc("bot_id") + "/memories/" + esc("memory_id"), false
	case "bot.memories.journal":
		if str("scope") == "team" {
			return http.MethodGet, "/api/v1/team-memories/journal", false
		}
		return http.MethodGet, "/api/v1/bots/" + esc("bot_id") + "/memories/journal", false
	case "bot.memories.undo":
		return http.MethodPost, "/api/v1/memory-journal/" + esc("journal_id") + "/undo", false
	case "bot.memories.tidy":
		return http.MethodPost, "/api/v1/bots/" + esc("bot_id") + "/memories/tidy", true

	// 3.5 Machine, sandboxes, runners, workspaces, takeover, devices
	case "machine.status":
		return http.MethodGet, "/api/v1/machine", false
	case "machine.wake":
		return http.MethodPost, "/api/v1/machine/wake", false
	case "sandbox.provision":
		return http.MethodPost, "/api/v1/sandboxes", true
	case "sandbox.list":
		return http.MethodGet, "/api/v1/sandboxes", false
	case "sandbox.release":
		return http.MethodDelete, "/api/v1/sandboxes/" + esc("sandbox_id"), false
	case "runner.list":
		return http.MethodGet, "/api/v1/runners", false
	case "workspace.files":
		addQ("runner_id", str("runner_id"))
		addQ("max_files", str("max_files"))
		return http.MethodGet, withQ("/api/v1/workspaces/files"), false
	case "workspace.read_file":
		addQ("runner_id", str("runner_id"))
		addQ("path", str("path"))
		return http.MethodGet, withQ("/api/v1/workspaces/file"), false
	case "workspace.upload_file":
		return http.MethodPost, "/api/v1/bots/" + esc("bot_id") + "/upload", true
	case "takeover.status":
		return http.MethodGet, "/api/v1/bots/" + esc("bot_id") + "/takeover", false
	case "takeover.acquire":
		return http.MethodPost, "/api/v1/bots/" + esc("bot_id") + "/takeover/acquire", true
	case "takeover.touch":
		return http.MethodPost, "/api/v1/bots/" + esc("bot_id") + "/takeover/touch", true
	case "takeover.release":
		return http.MethodPost, "/api/v1/bots/" + esc("bot_id") + "/takeover/release", true
	case "device.list":
		return http.MethodGet, "/api/v1/devices", false
	case "device.set_grant":
		return http.MethodPut, "/api/v1/devices/" + esc("runner_id") + "/grant", true
	case "device.delete":
		return http.MethodDelete, "/api/v1/devices/" + esc("runner_id"), false
	case "device.rules.delete":
		addQ("rule", str("rule"))
		return http.MethodDelete, withQ("/api/v1/devices/" + esc("runner_id") + "/rules"), false

	// 3.6 Ecosystem, apps, skills, Feishu, Cursor/Grok, VCoder/Coder
	case "ecosystem.connections.list":
		return http.MethodGet, "/api/v1/ecosystem/connections", false
	case "ecosystem.connections.save":
		return http.MethodPut, "/api/v1/ecosystem/connections", true
	case "ecosystem.connections.test":
		if cid := esc("connection_id"); cid != "" {
			return http.MethodPost, "/api/v1/ecosystem/connections/" + cid + "/test", true
		}
		return http.MethodPost, "/api/v1/ecosystem/connections/test", true
	case "ecosystem.connections.delete":
		return http.MethodDelete, "/api/v1/ecosystem/connections/" + esc("connection_id"), false
	case "ecosystem.connections.tools":
		if str("refresh") == "true" {
			addQ("refresh", "true")
		}
		return http.MethodGet, withQ("/api/v1/ecosystem/connections/" + esc("connection_id") + "/tools"), false
	case "apps.catalog.list":
		return http.MethodGet, "/api/v1/apps/catalog", false
	case "apps.catalog.connect":
		slug := esc("slug")
		if slug == "" {
			slug = "_"
		}
		return http.MethodPost, "/api/v1/apps/catalog/" + slug + "/connect", true
	case "apps.oauth.start":
		return http.MethodPost, "/api/v1/apps/oauth/start", true
	case "apps.device.start":
		return http.MethodPost, "/api/v1/apps/device/start", true
	case "apps.device.status":
		slug := esc("slug")
		if slug == "" {
			slug = "github"
		}
		return http.MethodGet, "/api/v1/apps/device/" + slug, false
	case "apps.device.cancel":
		slug := esc("slug")
		if slug == "" {
			slug = "github"
		}
		return http.MethodPost, "/api/v1/apps/device/" + slug + "/cancel", false
	case "skills.list":
		addQ("bot_id", str("bot_id"))
		if str("include_body") == "true" {
			addQ("include_body", "true")
		}
		return http.MethodGet, withQ("/api/v1/skills"), false
	case "skills.get":
		if id := esc("skill_id"); id != "" {
			return http.MethodGet, "/api/v1/skills/" + id, false
		}
		return http.MethodGet, "/api/v1/skills/by-name/" + esc("name"), false
	case "skills.save":
		return http.MethodPut, "/api/v1/skills", true
	case "skills.undo":
		return http.MethodPost, "/api/v1/skills/" + esc("skill_id") + "/undo", true
	case "skills.delete":
		return http.MethodDelete, "/api/v1/skills/" + esc("skill_id"), false
	case "channel.feishu.status":
		return http.MethodGet, "/api/v1/channels/feishu", false
	case "channel.feishu.configure":
		return http.MethodPut, "/api/v1/channels/feishu", true
	case "channel.feishu.bind_code":
		return http.MethodPost, "/api/v1/channels/feishu/bind-code", false
	case "channel.feishu.set_away":
		return http.MethodPut, "/api/v1/channels/feishu/away", true
	case "channel.feishu.push_policy":
		return http.MethodPut, "/api/v1/channels/feishu/push-policy", true
	case "channel.feishu.scan.start":
		return http.MethodPost, "/api/v1/channels/feishu/scan", false
	case "channel.feishu.scan.status":
		return http.MethodGet, "/api/v1/channels/feishu/scan/current", false
	case "cursor.status":
		return http.MethodGet, "/api/v1/integrations/cursor", false
	case "cursor.signin":
		return http.MethodPost, "/api/v1/integrations/cursor/signin", false
	case "cursor.signout":
		return http.MethodPost, "/api/v1/integrations/cursor/signout", false
	case "grok.preview":
		return http.MethodPost, "/api/v1/imports/grok/preview", true
	case "grok.import":
		return http.MethodPost, "/api/v1/imports/grok/import", true
	case "coder.workspaces.list":
		addQ("bot_id", str("bot_id"))
		return http.MethodGet, withQ("/api/v1/coder/workspaces"), false
	case "coder.workspaces.wake":
		return http.MethodPost, "/api/v1/coder/workspaces/" + esc("workspace_name") + "/wake", true
	case "vcoder.tasks.list":
		return http.MethodGet, "/api/v1/vcoder/tasks", false
	case "vcoder.tasks.get":
		return http.MethodGet, "/api/v1/vcoder/tasks/" + esc("task_id"), false
	case "vcoder.tasks.dispatch":
		return http.MethodPost, "/api/v1/vcoder/tasks", true
	case "vcoder.tasks.steer":
		return http.MethodPost, "/api/v1/vcoder/tasks/" + esc("task_id") + "/steer", true
	case "vcoder.tasks.approve":
		return http.MethodPost, "/api/v1/vcoder/tasks/" + esc("task_id") + "/approve", true
	case "vcoder.tasks.cancel":
		return http.MethodPost, "/api/v1/vcoder/tasks/" + esc("task_id") + "/cancel", false

	// 3.7 Platform Admin
	case "admin.overview":
		return http.MethodGet, "/api/v1/admin/overview", false
	case "admin.hub.status":
		return http.MethodGet, "/api/v1/admin/hub", false
	case "admin.hub.sync":
		return http.MethodPost, "/api/v1/admin/hub/sync", false
	case "admin.users.create":
		return http.MethodPost, "/api/v1/admin/users", true
	case "admin.users.update":
		return http.MethodPatch, "/api/v1/admin/users/" + esc("user_id"), true
	case "admin.users.delete":
		return http.MethodDelete, "/api/v1/admin/users/" + esc("user_id"), false
	case "admin.users.revoke_sessions":
		return http.MethodPost, "/api/v1/admin/users/" + esc("user_id") + "/revoke-sessions", false
	case "admin.machines.control":
		mid := esc("machine_id")
		if mid == "" {
			mid = "_"
		}
		return http.MethodPost, "/api/v1/admin/machines/" + mid + "/control", true
	case "admin.skills.list":
		return http.MethodGet, "/api/v1/admin/skills", false
	case "admin.skills.save":
		return http.MethodPut, "/api/v1/admin/skills", true
	case "admin.skills.toggle":
		return http.MethodPost, "/api/v1/admin/skills/" + esc("skill_id") + "/toggle", true
	case "admin.skills.delete":
		return http.MethodDelete, "/api/v1/admin/skills/" + esc("skill_id"), false
	case "admin.mcp.catalog.list":
		return http.MethodGet, "/api/v1/admin/mcp-catalog", false
	case "admin.mcp.catalog.save":
		return http.MethodPut, "/api/v1/admin/mcp-catalog", true
	case "admin.mcp.catalog.toggle":
		return http.MethodPost, "/api/v1/admin/mcp-catalog/" + esc("app_id") + "/toggle", true
	case "admin.mcp.catalog.delete":
		return http.MethodDelete, "/api/v1/admin/mcp-catalog/" + esc("app_id"), false
	case "admin.market.list":
		return http.MethodGet, "/api/v1/admin/market", false
	case "admin.market.save":
		return http.MethodPut, "/api/v1/admin/market", true
	case "admin.market.toggle":
		return http.MethodPost, "/api/v1/admin/market/" + esc("template_id") + "/toggle", true
	case "admin.market.import_batch":
		return http.MethodPost, "/api/v1/admin/market/import-batch", true
	case "admin.market.delete":
		return http.MethodDelete, "/api/v1/admin/market/" + esc("template_id"), false

	default:
		return http.MethodPost, "/api/v1/__unknown__/" + url.PathEscape(method), true
	}
}
