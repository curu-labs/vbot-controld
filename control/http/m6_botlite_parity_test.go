package controlhttp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/agent/office"
	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/runner"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/control/vault"
	"github.com/curu-labs/vbot-controld/sandbox"
	"github.com/gorilla/websocket"
)

type m6Harness struct {
	cp       *ControlPlane
	handler  http.Handler
	server   *httptest.Server
	authn    *auth.Authenticator
	adminTok string
	aliceTok string
	bobTok   string
}

// newM6Harness wires a control plane whose model plays the given scripted steps
// in order (shared by every employee in the test).
func newM6Harness(t *testing.T, steps ...llm.ScriptedStep) *m6Harness {
	t.Helper()
	authn := auth.NewAuthenticator("m6-botlite-parity-secret")
	exp := time.Now().Add(2 * time.Hour).Unix()
	adminTok, _ := authn.SignToken(auth.Principal{UserID: "admin_root", Email: "admin@example.com", ExpUnix: exp})
	aliceTok, _ := authn.SignToken(auth.Principal{UserID: "user_alice", Email: "alice@example.com", ExpUnix: exp})
	bobTok, _ := authn.SignToken(auth.Principal{UserID: "user_bob", Email: "bob@example.com", ExpUnix: exp})

	hub := runner.NewClusterHub("", runner.HubOptions{Authenticator: authn})
	cp := newTestCP(t, llm.NewScriptedProvider(steps...), hub, nil, authn)
	cp.AllowPrivateEndpoints = true
	cp.SetVault(vault.New("m6-vault-master-key"))
	useTestHub(t, cp, resolveTestHubDir(t))
	h := cp.Handler()
	seedUserRecords(t, cp, "admin_root", "user_alice", "user_bob")
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)

	return &m6Harness{
		cp:       cp,
		handler:  h,
		server:   srv,
		authn:    authn,
		adminTok: adminTok,
		aliceTok: aliceTok,
		bobTok:   bobTok,
	}
}

func m6ToolCall(id, name, args string) llm.ToolCall {
	return llm.ToolCall{ID: id, Name: name, Arguments: json.RawMessage(args)}
}

// m6WaitPendingAction waits for the employee to file a pending action for toolName.
func m6WaitPendingAction(t *testing.T, h *m6Harness, sessionID, toolName string) agent.Action {
	t.Helper()
	var found agent.Action
	waitFor(t, toolName+" pending action", func() bool {
		acts, _ := h.cp.Agent.Store().PendingActions(context.Background(), sessionID)
		for _, a := range acts {
			if a.ToolName == toolName {
				found = a
				return true
			}
		}
		return false
	})
	return found
}

// m6WaitSent waits until the employee sent the user a message containing want.
func m6WaitSent(t *testing.T, h *m6Harness, sessionID, want string) {
	t.Helper()
	waitFor(t, "send containing "+want, func() bool {
		for _, s := range sentToUser(t, h.cp, sessionID) {
			if strings.Contains(s, want) {
				return true
			}
		}
		return false
	})
}

// m6StreamContains reports whether any entry of the given kind in the
// employee's stream (thoughts, tool results, inbox) contains want.
func m6StreamContains(t *testing.T, h *m6Harness, sessionID, kind, want string) bool {
	t.Helper()
	entries, err := h.cp.Agent.Store().ListEntries(context.Background(), sessionID, 0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if kind != "" && e.Kind != kind {
			continue
		}
		for _, b := range e.Blocks {
			if strings.Contains(b.Text, want) || strings.Contains(b.Content, want) {
				return true
			}
		}
	}
	return false
}

// 1. Cloud Skills Knowledge Base, Approval-Gated `skill_save`, Optimistic `undo`, and Export Bundling
func TestM6_CloudSkillsAndOptimisticUndo(t *testing.T) {
	h := newM6Harness(t,
		toolCallStep(m6ToolCall("call_skill_save_1", office.ToolSkillSave, `{
			"name": "weekly-sync",
			"description": "每周五汇总团队进度与阻塞项的固定SOP",
			"body": "## 步骤\n1. 拉取本周已合并 PR\n2. 按模块整理亮点与风险"
		}`)),
		sendStep("已提交保存技能的审批"),
		sleepStep(),
		// after the approval result arrives in the inbox
		sendStep("已保存技能 weekly-sync"),
		sleepStep(),
	)

	// Verify all 9 seeded public onboarding/meta skills
	var listed struct {
		Skills []bot.Skill `json:"skills"`
	}
	doAPI(t, h.handler, h.aliceTok, http.MethodGet, "/api/v1/skills", nil).Decode(t, &listed)
	if len(listed.Skills) < 9 {
		t.Fatalf("expected at least 9 seeded public skills, got %d", len(listed.Skills))
	}

	var aliceBot bot.Bot
	doAPI(t, h.handler, h.aliceTok, http.MethodPost, "/api/v1/bots", map[string]any{
		"name": "Alice 周报助手",
		"role": "general",
	}).Decode(t, &aliceBot)

	if sub := doAPI(t, h.handler, h.aliceTok, http.MethodPost, "/api/v1/sessions/"+aliceBot.SessionID+"/turns", map[string]any{
		"prompt": "把刚才的周报流程存成技能",
	}); !sub.OK() {
		t.Fatalf("POST turns failed: status=%d body=%s", sub.Status, string(sub.Body))
	}

	// `skill_save` becomes a pending action with frozen arguments; nothing is saved yet.
	act := m6WaitPendingAction(t, h, aliceBot.SessionID, office.ToolSkillSave)
	m6WaitSent(t, h, aliceBot.SessionID, "已提交保存技能的审批")
	waitSessionIdle(t, h.cp, aliceBot.SessionID)
	if pre := doAPI(t, h.handler, h.aliceTok, http.MethodGet, "/api/v1/skills/by-name/weekly-sync", nil); pre.OK() {
		t.Fatalf("skill_save must not run before approval")
	}

	var r api.ActionRespondResult
	doAPI(t, h.handler, h.aliceTok, http.MethodPost, "/api/v1/actions/"+act.ActionID+"/approve", map[string]any{
		"decision": "allow_once",
	}).Decode(t, &r)
	if !r.OK || r.ActionID != act.ActionID || r.Status != "approved" {
		t.Fatalf("approval.respond = %+v", r)
	}
	m6WaitSent(t, h, aliceBot.SessionID, "已保存技能 weekly-sync")
	waitSessionIdle(t, h.cp, aliceBot.SessionID)

	// Verify skill saved and update it to test SHA-256 optimistic undo
	var v1 bot.Skill
	doAPI(t, h.handler, h.aliceTok, http.MethodGet, "/api/v1/skills/by-name/weekly-sync", nil).Decode(t, &v1)

	var v2 bot.Skill
	doAPI(t, h.handler, h.aliceTok, http.MethodPut, "/api/v1/skills", map[string]any{
		"name":        "weekly-sync",
		"description": v1.Description,
		"body":        "## 步骤 v2\n1. 先看 Jira 再看 PR",
	}).Decode(t, &v2)
	if !v2.CanUndo || v2.SHA256 == v1.SHA256 {
		t.Fatalf("expected CanUndo=true and updated SHA256, got %+v", v2)
	}

	// Stale `expect_sha256` must fail
	if badUndo := doAPI(t, h.handler, h.aliceTok, http.MethodPost, "/api/v1/skills/"+v2.SkillID+"/undo", map[string]any{
		"expect_sha256": "deadbeef",
	}); badUndo.OK() {
		t.Fatalf("expected conflict error on stale expect_sha256")
	}

	// Matching `expect_sha256` restores v1 body
	var restored bot.Skill
	doAPI(t, h.handler, h.aliceTok, http.MethodPost, "/api/v1/skills/"+v2.SkillID+"/undo", map[string]any{
		"expect_sha256": v2.SHA256,
	}).Decode(t, &restored)
	if !strings.Contains(restored.Body, "拉取本周已合并 PR") {
		t.Fatalf("expected v1 body restored, got %q", restored.Body)
	}

	// Verify `GET /api/v1/bots/:id/spec` bundles used custom skills
	var expOut struct {
		Spec bot.BotSpecPackage `json:"spec"`
	}
	doAPI(t, h.handler, h.aliceTok, http.MethodGet, "/api/v1/bots/"+aliceBot.BotID+"/spec", nil).Decode(t, &expOut)
	if len(expOut.Spec.Skills) != 1 || expOut.Spec.Skills[0].Name != "weekly-sync" {
		t.Fatalf("expected weekly-sync bundled in BotSpecPackage, got %+v", expOut.Spec.Skills)
	}
}

// 2. App Catalog, OAuth Callback, GitHub Device Code Flow, and `app_connect` auto-resolution
func TestM6_AppCatalogOAuthDeviceAndInChatAutoResume(t *testing.T) {
	h := newM6Harness(t,
		toolCallStep(m6ToolCall("call_app_conn_1", office.ToolAppConnect, `{"app":"plane","reason":"同步 Issue 进度"}`)),
		sendStep("请在卡片里连接 Plane"),
		sleepStep(),
		// after the auto-approved app_connect result arrives in the inbox
		sendStep("Plane 已连接并授权完成！"),
		sleepStep(),
	)

	// Mock OAuth + GitHub Device server
	var pollCount atomic.Int32
	oauthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/oauth/token":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "oauth_tok_plane_123",
				"token_type":   "bearer",
			})
		case "/login/device/code":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"device_code":      "dev_gh_001",
				"user_code":        "ABCD-1234",
				"verification_uri": "https://github.com/login/device",
				"expires_in":       120,
				"interval":         1,
			})
		case "/login/oauth/access_token":
			if pollCount.Add(1) == 1 {
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "authorization_pending"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "gho_device_token_999"})
		case "/plane-mcp", "/mcp":
			var rpcReq struct {
				ID     int64  `json:"id"`
				Method string `json:"method"`
			}
			_ = json.NewDecoder(r.Body).Decode(&rpcReq)
			switch rpcReq.Method {
			case "initialize":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0",
					"id":      rpcReq.ID,
					"result":  map[string]any{"protocolVersion": "2025-03-26"},
				})
			case "notifications/initialized":
				w.WriteHeader(http.StatusAccepted)
			case "tools/list":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0",
					"id":      rpcReq.ID,
					"result": map[string]any{
						"tools": []map[string]any{
							{"name": "list_workitems", "description": "List Plane workitems", "annotations": map[string]any{"readOnlyHint": true}},
						},
					},
				})
			default:
				http.NotFound(w, r)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer oauthSrv.Close()

	// Verify 8 seeded catalog apps
	var catOut struct {
		Apps []ecosystem.CatalogApp `json:"apps"`
	}
	doAPI(t, h.handler, h.aliceTok, http.MethodGet, "/api/v1/apps/catalog", nil).Decode(t, &catOut)
	if len(catOut.Apps) < 8 {
		t.Fatalf("expected >= 8 seeded catalog apps, got %d", len(catOut.Apps))
	}

	// Configure mock OAuth URLs on `jira` via `PUT /api/v1/admin/mcp-catalog`
	if saveCat := doAPI(t, h.handler, h.adminTok, http.MethodPut, "/api/v1/admin/mcp-catalog", map[string]any{
		"slug":                "jira",
		"title":               "Jira",
		"kind":                ecosystem.ConnKindMCPHTTP,
		"endpoint_url":        oauthSrv.URL + "/mcp",
		"auth_type":           "oauth",
		"oauth_authorize_url": oauthSrv.URL + "/oauth/authorize",
		"oauth_token_url":     oauthSrv.URL + "/oauth/token",
		"oauth_client_id":     "jira_cid",
		"oauth_client_secret": "jira_secret",
		"enabled":             true,
	}); !saveCat.OK() {
		t.Fatalf("PUT /api/v1/admin/mcp-catalog failed: status=%d body=%s", saveCat.Status, string(saveCat.Body))
	}

	// Start OAuth flow & hit `/auth/mcp/oauth/callback`
	var startRes struct {
		AuthorizeURL string `json:"authorize_url"`
	}
	doAPI(t, h.handler, h.aliceTok, http.MethodPost, "/api/v1/apps/oauth/start", map[string]any{
		"slug":         "jira",
		"redirect_uri": h.server.URL + "/auth/mcp/oauth/callback",
	}).Decode(t, &startRes)
	parsedAuth, err := url.Parse(startRes.AuthorizeURL)
	if err != nil {
		t.Fatal(err)
	}
	state := parsedAuth.Query().Get("state")
	cbReq := httptest.NewRequest(http.MethodGet, "/auth/mcp/oauth/callback?state="+url.QueryEscape(state)+"&code=auth_code_77", nil)
	cbRec := httptest.NewRecorder()
	h.handler.ServeHTTP(cbRec, cbReq)
	if cbRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on oauth callback, got %d: %s", cbRec.Code, cbRec.Body.String())
	}

	// Test RFC 8628 Device Code flow driven by hub catalog `device_flow`
	h.cp.Apps.SetDeviceFlowBaseURL(oauthSrv.URL)
	if devStart := doAPI(t, h.handler, h.aliceTok, http.MethodPost, "/api/v1/apps/device/start", map[string]any{
		"slug":      "github",
		"client_id": "Iv1.mockgithub",
	}); !devStart.OK() {
		t.Fatalf("POST /api/v1/apps/device/start failed: status=%d body=%s", devStart.Status, string(devStart.Body))
	}
	waitFor(t, "GitHub device code flow authorized", func() bool {
		var st ecosystem.DeviceFlowStatus
		doAPI(t, h.handler, h.aliceTok, http.MethodGet, "/api/v1/apps/device/github", nil).Decode(t, &st)
		return st.State == "done"
	})

	// In-chat `app_connect("plane")` files a pending action; connecting Plane
	// out of band approves it and the employee learns the outcome from its inbox.
	var pmBot bot.Bot
	doAPI(t, h.handler, h.aliceTok, http.MethodPost, "/api/v1/bots", map[string]any{
		"name": "Plane 项目经理",
		"role": "plane-pm",
	}).Decode(t, &pmBot)

	_ = doAPI(t, h.handler, h.aliceTok, http.MethodPost, "/api/v1/sessions/"+pmBot.SessionID+"/turns", map[string]any{
		"prompt": "帮我连一下 Plane",
	})
	act := m6WaitPendingAction(t, h, pmBot.SessionID, office.ToolAppConnect)
	m6WaitSent(t, h, pmBot.SessionID, "请在卡片里连接 Plane")
	waitSessionIdle(t, h.cp, pmBot.SessionID)

	if connPlane := doAPI(t, h.handler, h.aliceTok, http.MethodPost, "/api/v1/apps/catalog/plane/connect", map[string]any{
		"token":        "plane_api_tok_abc",
		"endpoint_url": oauthSrv.URL + "/plane-mcp",
		"bot_id":       pmBot.BotID,
	}); !connPlane.OK() {
		t.Fatalf("POST /api/v1/apps/catalog/plane/connect failed: status=%d body=%s", connPlane.Status, string(connPlane.Body))
	}

	m6WaitSent(t, h, pmBot.SessionID, "Plane 已连接并授权完成")
	waitSessionIdle(t, h.cp, pmBot.SessionID)
	if acts, _ := h.cp.Agent.Store().PendingActions(context.Background(), pmBot.SessionID); len(acts) != 0 {
		t.Fatalf("expected app_connect action resolved after apps.catalog.connect, still pending: %+v", acts)
	}
	got, err := h.cp.Agent.Store().GetAction(context.Background(), act.ActionID)
	if err != nil || got.Status == "pending" {
		t.Fatalf("expected app_connect action decided, got %+v err=%v", got, err)
	}
	if !m6StreamContains(t, h, pmBot.SessionID, "inbox", `"status":"connected"`) {
		t.Fatalf("expected the approved app_connect result (connected) delivered to the employee's inbox")
	}
}

// 3. Bot Market Templates & `XXXX-XXXX` 8-Char Share Codes Across Users (with shared chats)
func TestM6_BotMarketAnd8CharShareCodes(t *testing.T) {
	h := newM6Harness(t)

	var mkt struct {
		Templates []bot.MarketTemplate `json:"templates"`
	}
	doAPI(t, h.handler, h.aliceTok, http.MethodGet, "/api/v1/market/templates", nil).Decode(t, &mkt)
	if len(mkt.Templates) < 8 {
		t.Fatalf("expected >= 8 seeded market templates, got %d", len(mkt.Templates))
	}

	var guardBot bot.Bot
	doAPI(t, h.handler, h.aliceTok, http.MethodPost, "/api/v1/market/templates/builtin-committer-guard/import", nil).Decode(t, &guardBot)
	if guardBot.BotID == "" {
		t.Fatalf("expected imported market bot")
	}

	// Alice's conversation with the guard bot, to be shared along with the bot.
	ctx := context.Background()
	as := h.cp.Agent.Store()
	for _, m := range []agent.ChatMessage{
		{SessionID: guardBot.SessionID, Direction: "in", Peer: agent.SenderUser, Text: "帮我检查 PR 42 能不能合"},
		{SessionID: guardBot.SessionID, Direction: "out", Peer: agent.SenderUser, Text: "PR 42 缺少 race 测试，先别合"},
	} {
		if _, err := as.AppendMessage(ctx, m); err != nil {
			t.Fatal(err)
		}
	}

	var draft bot.ExportDraft
	doAPI(t, h.handler, h.aliceTok, http.MethodPost, "/api/v1/bots/"+guardBot.BotID+"/export-draft", map[string]any{
		"memories":        []string{"提交前必须跑 go test -race"},
		"getting_started": "发送你的 PR 链接即可开始守门检查。",
	}).Decode(t, &draft)

	// The chat preview card re-reads the draft by id; only its owner may.
	var got bot.ExportDraft
	doAPI(t, h.handler, h.aliceTok, http.MethodGet, "/api/v1/bots/"+guardBot.BotID+"/export-draft?draft_id="+url.QueryEscape(draft.DraftID), nil).Decode(t, &got)
	if got.DraftID != draft.DraftID || got.Package.Name != draft.Package.Name || len(got.Package.Memories) != 1 {
		t.Fatalf("draft round-trip mismatch: %+v", got)
	}
	if other := doAPI(t, h.handler, h.bobTok, http.MethodGet, "/api/v1/bots/"+guardBot.BotID+"/export-draft?draft_id="+url.QueryEscape(draft.DraftID), nil); other.OK() {
		t.Fatal("bob must not read alice's export draft")
	}

	var pubOut struct {
		Code         string `json:"code"`
		ChatMessages int    `json:"chat_messages"`
	}
	doAPI(t, h.handler, h.aliceTok, http.MethodPost, "/api/v1/bots/"+guardBot.BotID+"/share", map[string]any{
		"draft_id":      draft.DraftID,
		"include_chats": true,
	}).Decode(t, &pubOut)
	if len(pubOut.Code) != 9 || pubOut.Code[4] != '-' {
		t.Fatalf("expected XXXX-XXXX share code, got %q", pubOut.Code)
	}
	if pubOut.ChatMessages != 2 {
		t.Fatalf("expected 2 shared chat messages, got %d", pubOut.ChatMessages)
	}

	// Bob previews & imports Alice's Bot via share code (case-insensitive)
	if prevResp := doAPI(t, h.handler, h.bobTok, http.MethodGet, "/api/v1/shares/"+strings.ToLower(pubOut.Code), nil); !prevResp.OK() {
		t.Fatalf("GET /api/v1/shares/:code failed: status=%d body=%s", prevResp.Status, string(prevResp.Body))
	}
	var bobBot bot.Bot
	doAPI(t, h.handler, h.bobTok, http.MethodPost, "/api/v1/shares/"+pubOut.Code+"/import", nil).Decode(t, &bobBot)
	if bobBot.UserID != "user_bob" {
		t.Fatalf("expected imported bot owned by user_bob, got %q", bobBot.UserID)
	}

	// The shared chat lands in Bob's employee's chat with him, and the employee
	// learns it through its notes.
	msgs, err := as.ListMessages(ctx, bobBot.SessionID, agent.SenderUser, "", 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 2 || msgs[0].Direction != "in" || msgs[1].Direction != "out" || !strings.Contains(msgs[1].Text, "缺少 race 测试") {
		t.Fatalf("expected imported chat messages in Bob's bot session, got %+v", msgs)
	}
	sess, err := as.GetSession(ctx, bobBot.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	if sess.UserID != "user_bob" || !strings.Contains(sess.Notes, "导入的历史对话") || !strings.Contains(sess.Notes, "帮我检查 PR 42") {
		t.Fatalf("expected imported transcript in Bob's session notes, got user=%q notes=%q", sess.UserID, sess.Notes)
	}

	// Alice revokes share code -> subsequent preview fails
	if revResp := doAPI(t, h.handler, h.aliceTok, http.MethodDelete, "/api/v1/bots/"+guardBot.BotID+"/share", nil); !revResp.OK() {
		t.Fatalf("DELETE /api/v1/bots/:id/share failed: status=%d body=%s", revResp.Status, string(revResp.Body))
	}
	if afterRev := doAPI(t, h.handler, h.bobTok, http.MethodGet, "/api/v1/shares/"+pubOut.Code, nil); afterRev.OK() {
		t.Fatalf("expected error previewing revoked share code")
	}
}

// 4. Feishu QR-Code One-Click Registration & `away` Mode Auto-Reset on Desktop Message
func TestM6_FeishuQRScanAndAwayMode(t *testing.T) {
	h := newM6Harness(t, sendStep("收到桌面消息"), sleepStep())

	var scanPolls atomic.Int32
	var feishuSrvURL string
	feishuSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/oauth/v1/app/registration" {
			_ = r.ParseForm()
			action := r.FormValue("action")
			if action == "begin" {
				if r.FormValue("archetype") != "PersonalAgent" || r.FormValue("auth_method") != "client_secret" {
					http.Error(w, "missing form registration params", http.StatusBadRequest)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"device_code":               "fs_dev_123",
					"verification_uri_complete": "https://open.feishu.cn/page/launcher?user_code=MOCK-1234",
					"expires_in":                120,
					"interval":                  1,
				})
				return
			}
			if scanPolls.Add(1) == 1 {
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "authorization_pending"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"client_id":     "cli_scan_auto_888",
				"client_secret": "sec_scan_auto_999",
				"user_info":     map[string]any{"open_id": "ou_alice_feishu", "tenant_brand": "feishu"},
				"api_base_url":  feishuSrvURL,
			})
			return
		}
		if strings.Contains(r.URL.Path, "tenant_access_token") {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code":                0,
				"tenant_access_token": "t-mock-feishu-token",
				"expire":              7200,
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"code": 0})
	}))
	defer feishuSrv.Close()
	feishuSrvURL = feishuSrv.URL

	fb := h.cp.Feishu
	fb.SetRegistrationURL(feishuSrv.URL + "/oauth/v1/app/registration")

	if startScan := doAPI(t, h.handler, h.aliceTok, http.MethodPost, "/api/v1/channels/feishu/scan", nil); !startScan.OK() {
		t.Fatalf("POST /api/v1/channels/feishu/scan failed: status=%d body=%s", startScan.Status, string(startScan.Body))
	}
	waitFor(t, "Feishu QR scan connected", func() bool {
		var status struct {
			Status string `json:"status"`
			AppID  string `json:"app_id"`
		}
		doAPI(t, h.handler, h.aliceTok, http.MethodGet, "/api/v1/channels/feishu/scan/current", nil).Decode(t, &status)
		return status.Status == "connected" && status.AppID == "cli_scan_auto_888"
	})

	// `away` ON -> desktop message -> `away` auto-resets to false.
	if setAway := doAPI(t, h.handler, h.aliceTok, http.MethodPut, "/api/v1/channels/feishu/away", map[string]any{"away": true}); !setAway.OK() {
		t.Fatalf("PUT /api/v1/channels/feishu/away failed: status=%d body=%s", setAway.Status, string(setAway.Body))
	}
	var cfgBefore struct {
		Away bool `json:"away"`
	}
	doAPI(t, h.handler, h.aliceTok, http.MethodGet, "/api/v1/channels/feishu", nil).Decode(t, &cfgBefore)
	if !cfgBefore.Away {
		t.Fatalf("expected away=true before desktop message")
	}

	var fsBot bot.Bot
	doAPI(t, h.handler, h.aliceTok, http.MethodPost, "/api/v1/bots", map[string]any{"name": "Feishu Concierge", "role": "feishu-concierge"}).Decode(t, &fsBot)
	if sub := doAPI(t, h.handler, h.aliceTok, http.MethodPost, "/api/v1/sessions/"+fsBot.SessionID+"/turns", map[string]any{
		"prompt": "我回工位了",
	}); !sub.OK() {
		t.Fatalf("POST turns failed: status=%d body=%s", sub.Status, string(sub.Body))
	}
	m6WaitSent(t, h, fsBot.SessionID, "收到桌面消息")
	waitSessionIdle(t, h.cp, fsBot.SessionID)

	var cfgAfter struct {
		Away bool `json:"away"`
	}
	doAPI(t, h.handler, h.aliceTok, http.MethodGet, "/api/v1/channels/feishu", nil).Decode(t, &cfgAfter)
	if cfgAfter.Away {
		t.Fatalf("expected desktop turn submit to auto-clear Feishu away mode")
	}
}

// 5. Large MCP Server Meta-Tool Discovery (`mcp_discover_tools` / `mcp_call_tool`) + `destructiveHint` AlwaysConfirm Gate
func TestM6_McpMetaToolDiscoveryAndDestructiveApproval(t *testing.T) {
	var sawDirectDump atomic.Bool
	h := newM6Harness(t,
		func(req llm.StreamRequest) (llm.StreamResult, error) {
			for _, spec := range req.Tools {
				if strings.HasPrefix(spec.Name, "mcp__gitea__") {
					sawDirectDump.Store(true)
				}
			}
			return toolCallStep(m6ToolCall("call_disc_1", office.ToolMcpDiscoverTools, `{"server":"gitea","query":"pull"}`))(req)
		},
		toolCallStep(m6ToolCall("call_pr_read_1", office.ToolMcpCallTool, `{"server":"gitea","tool":"get_pull_request","arguments":{"repo":"acme/vbot","pr_number":42}}`)),
		toolCallStep(m6ToolCall("call_pr_merge_1", office.ToolMcpCallTool, `{"server":"gitea","tool":"merge_pull_request","arguments":{"repo":"acme/vbot","pr_number":42}}`)),
		sendStep("已提交合入 PR #42 的审批"),
		sleepStep(),
		// after the approval result arrives in the inbox
		sendStep("PR #42 已合入"),
		sleepStep(),
	)

	var mergedPR atomic.Bool
	tools := make([]map[string]any, 0, 15)
	for i := 1; i <= 13; i++ {
		tools = append(tools, map[string]any{
			"name":        fmt.Sprintf("list_repo_meta_%d", i),
			"description": "Metadata helper",
			"annotations": map[string]any{"readOnlyHint": true},
		})
	}
	tools = append(tools,
		map[string]any{
			"name":        "get_pull_request",
			"description": "Get pull request diff and review threads",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{"repo": map[string]any{"type": "string"}, "pr_number": map[string]any{"type": "integer"}}},
			"annotations": map[string]any{"readOnlyHint": true},
		},
		map[string]any{
			"name":        "merge_pull_request",
			"description": "Merge pull request into target branch",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{"repo": map[string]any{"type": "string"}, "pr_number": map[string]any{"type": "integer"}}},
			"annotations": map[string]any{"readOnlyHint": false, "destructiveHint": true},
		},
	)

	giteaMCPSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     int64           `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "initialize":
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{"protocolVersion": "2025-03-26"}})
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{"tools": tools}})
		case "tools/call":
			var p struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
			}
			_ = json.Unmarshal(req.Params, &p)
			text := "ok"
			switch p.Name {
			case "get_pull_request":
				text = "PR #42 diff: Possible nil deref here"
			case "merge_pull_request":
				mergedPR.Store(true)
				text = "Merged PR #42 cleanly"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result":  map[string]any{"content": []map[string]any{{"type": "text", "text": text}}},
			})
		}
	}))
	defer giteaMCPSrv.Close()

	var revBot bot.Bot
	doAPI(t, h.handler, h.aliceTok, http.MethodPost, "/api/v1/bots", map[string]any{"name": "PR Reviewer", "role": "pr_review"}).Decode(t, &revBot)

	var conn ecosystem.AppConnection
	doAPI(t, h.handler, h.aliceTok, http.MethodPut, "/api/v1/ecosystem/connections", map[string]any{
		"name":         "Local Gitea",
		"slug":         "gitea",
		"kind":         ecosystem.ConnKindMCPHTTP,
		"endpoint_url": giteaMCPSrv.URL,
		"secret":       "gitea_pat_secret",
	}).Decode(t, &conn)
	if grantResp := doAPI(t, h.handler, h.aliceTok, http.MethodPut, "/api/v1/bots/"+revBot.BotID+"/grants", map[string]any{
		"connection_id": conn.ConnectionID,
		"enabled":       true,
	}); !grantResp.OK() {
		t.Fatalf("PUT /api/v1/bots/:id/grants failed: status=%d body=%s", grantResp.Status, string(grantResp.Body))
	}

	_ = doAPI(t, h.handler, h.aliceTok, http.MethodPost, "/api/v1/sessions/"+revBot.SessionID+"/turns", map[string]any{
		"prompt": "复查并合入 PR #42",
	})

	// `merge_pull_request` (destructiveHint=true) via `mcp_call_tool` becomes a pending approval.
	act := m6WaitPendingAction(t, h, revBot.SessionID, office.ToolMcpCallTool)
	m6WaitSent(t, h, revBot.SessionID, "已提交合入 PR #42 的审批")
	waitSessionIdle(t, h.cp, revBot.SessionID)
	if sawDirectDump.Load() {
		t.Fatalf("expected 15-tool MCP server to be deferred rather than dumped into LLM tool specs")
	}
	if mergedPR.Load() {
		t.Fatalf("merge_pull_request must not reach Gitea MCP before approval")
	}
	pv := act.PreviewView()
	if pv == nil || pv.Kind != "mcp_call" || pv.ToolName != "merge_pull_request" || pv.CanRemember == nil || *pv.CanRemember {
		t.Fatalf("expected non-rememberable mcp_call preview for destructiveHint tool, got %+v", pv)
	}

	// Read-only `mcp_discover_tools` and `mcp_call_tool(get_pull_request)` ran immediately without asking.
	if !m6StreamContains(t, h, revBot.SessionID, "tool_result", "Possible nil deref here") {
		t.Fatalf("expected read-only mcp_call_tool(get_pull_request) output in stream")
	}

	// Destructive / always_confirm tools MUST reject `allow_always`!
	if alwaysRes := doAPI(t, h.handler, h.aliceTok, http.MethodPost, "/api/v1/actions/"+act.ActionID+"/approve", map[string]any{
		"decision":       "allow_always",
		"remember_scope": api.RememberBotAuthorization,
	}); alwaysRes.Status != http.StatusForbidden {
		t.Fatalf("expected allow_always on destructiveHint tool to return 403, got %d %s", alwaysRes.Status, string(alwaysRes.Body))
	}

	var r api.ActionRespondResult
	doAPI(t, h.handler, h.aliceTok, http.MethodPost, "/api/v1/actions/"+act.ActionID+"/approve", map[string]any{
		"decision": "allow_once",
	}).Decode(t, &r)
	if !r.OK || r.ActionID != act.ActionID || r.Status != "approved" {
		t.Fatalf("approval.respond = %+v", r)
	}
	m6WaitSent(t, h, revBot.SessionID, "PR #42 已合入")
	waitSessionIdle(t, h.cp, revBot.SessionID)
	if !mergedPR.Load() {
		t.Fatalf("expected merge_pull_request to execute against Gitea MCP after approval")
	}
}

// 6. Workspace File Upload, Deliverable Safe Preview (`nosniff` + XSS attachment), and Browser Confinement
func TestM6_WorkspaceUploadDeliverablePreviewAndBrowserConfinement(t *testing.T) {
	h := newM6Harness(t)
	h.cp.Sandboxes = nil // externally provisioned cloud runner
	wsRoot := t.TempDir()

	// Connect an in-process WebSocket mock runner handling `fs.write_raw` and `fs.read_raw`
	exp := time.Now().Add(time.Hour).Unix()
	devTok, _ := h.authn.SignToken(auth.Principal{
		UserID:   "user_alice",
		RunnerID: "runner-alice-upload",
		ExpUnix:  exp,
	})
	wsURL := "ws" + strings.TrimPrefix(h.server.URL, "http") + "/ws/runner"
	wsConn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer wsConn.Close()

	peer := protocol.NewPeer(wsConn, func(_ context.Context, method string, params json.RawMessage) (any, *protocol.RpcError) {
		switch method {
		case "tool.execute":
			var req protocol.ToolExecuteParams
			_ = json.Unmarshal(params, &req)
			switch req.ToolName {
			case "fs.write_raw":
				var p struct {
					FilePath      string `json:"file_path"`
					ContentBase64 string `json:"content_base64"`
				}
				_ = json.Unmarshal(req.Arguments, &p)
				raw, _ := base64.StdEncoding.DecodeString(p.ContentBase64)
				rel := strings.TrimPrefix(p.FilePath, "/workspace/")
				dst := filepath.Join(wsRoot, rel)
				_ = os.MkdirAll(filepath.Dir(dst), 0o755)
				_ = os.WriteFile(dst, raw, 0o644)
				return protocol.ToolExecuteResult{
					ExecutionID: req.ExecutionID,
					Status:      protocol.ToolStatusOk,
					Output:      fmt.Sprintf("Uploaded %s (%d bytes)", rel, len(raw)),
				}, nil
			case "fs.read_raw":
				var p struct {
					FilePath string `json:"file_path"`
				}
				_ = json.Unmarshal(req.Arguments, &p)
				rel := strings.TrimPrefix(p.FilePath, "/workspace/")
				raw, rerr := os.ReadFile(filepath.Join(wsRoot, rel))
				if rerr != nil {
					return protocol.ToolExecuteResult{
						ExecutionID: req.ExecutionID,
						Status:      protocol.ToolStatusError,
						Output:      rerr.Error(),
					}, nil
				}
				return protocol.ToolExecuteResult{
					ExecutionID: req.ExecutionID,
					Status:      protocol.ToolStatusOk,
					Output:      base64.StdEncoding.EncodeToString(raw),
				}, nil
			default:
				return protocol.ToolExecuteResult{ExecutionID: req.ExecutionID, Status: protocol.ToolStatusOk}, nil
			}
		default:
			return map[string]any{}, nil
		}
	}, nil)
	peerCtx, cancelPeer := context.WithCancel(context.Background())
	defer cancelPeer()
	go func() { _ = peer.Serve(peerCtx) }()

	var regOut protocol.RunnerRegisterResult
	if err := peer.Call(context.Background(), "runner.register", protocol.RunnerRegisterParams{
		RunnerID:      "runner-alice-upload",
		Mode:          protocol.RunnerModeCloudVM,
		WorkspaceRoot: "/workspace",
		AuthToken:     devTok,
		// The hub only sends a runner operations it advertised (agent-rpc 1.1).
		Capabilities: []string{"fs.read", "fs.write", "bash.exec"},
	}, &regOut); err != nil {
		t.Fatalf("runner.register failed: %v", err)
	}
	waitRunnerPublished(t, h.cp.Runners, "runner-alice-upload")

	var fileBot bot.Bot
	doAPI(t, h.handler, h.aliceTok, http.MethodPost, "/api/v1/bots", map[string]any{
		"name":      "File Bot",
		"runner_id": "runner-alice-upload",
	}).Decode(t, &fileBot)

	// Upload HTML file via `POST /api/v1/bots/{id}/upload?name=evil.html`
	upReq := httptest.NewRequest(http.MethodPost, "/api/v1/bots/"+fileBot.BotID+"/upload?name=evil.html", bytes.NewReader([]byte("<script>alert(1)</script>")))
	upReq.Header.Set("Authorization", "Bearer "+h.aliceTok)
	upRec := httptest.NewRecorder()
	h.handler.ServeHTTP(upRec, upReq)
	if upRec.Code != http.StatusOK {
		t.Fatalf("upload failed (%d): %s", upRec.Code, upRec.Body.String())
	}

	// Upload Markdown file via `POST /api/v1/bots/:botID/upload` (JSON base64)
	if mdResp := doAPI(t, h.handler, h.aliceTok, http.MethodPost, "/api/v1/bots/"+fileBot.BotID+"/upload", map[string]any{
		"bot_id":         fileBot.BotID,
		"file_name":      "summary.md",
		"content_base64": base64.StdEncoding.EncodeToString([]byte("# 周报摘要\n一切顺利")),
	}); !mdResp.OK() {
		t.Fatalf("POST /api/v1/bots/:botID/upload failed: status=%d body=%s", mdResp.Status, string(mdResp.Body))
	}

	// Upload text file via `POST /api/v1/bots/:botID/upload` (multipart/form-data)
	var mpBuf bytes.Buffer
	mpWriter := multipart.NewWriter(&mpBuf)
	part, err := mpWriter.CreateFormFile("file", "notes.txt")
	if err != nil {
		t.Fatal(err)
	}
	mpContent := "multipart upload payload"
	if _, err := part.Write([]byte(mpContent)); err != nil {
		t.Fatal(err)
	}
	if err := mpWriter.Close(); err != nil {
		t.Fatal(err)
	}
	mpReq := httptest.NewRequest(http.MethodPost, "/api/v1/bots/"+fileBot.BotID+"/upload", &mpBuf)
	mpReq.Header.Set("Authorization", "Bearer "+h.aliceTok)
	mpReq.Header.Set("Content-Type", mpWriter.FormDataContentType())
	mpRec := httptest.NewRecorder()
	h.handler.ServeHTTP(mpRec, mpReq)
	if mpRec.Code != http.StatusOK {
		t.Fatalf("multipart upload failed (%d): %s", mpRec.Code, mpRec.Body.String())
	}
	var mpRes struct {
		Path string `json:"path"`
		Size int    `json:"size"`
	}
	if err := json.Unmarshal(mpRec.Body.Bytes(), &mpRes); err != nil {
		t.Fatalf("decode multipart upload response: %v", err)
	}
	if mpRes.Size != len(mpContent) || !strings.HasSuffix(mpRes.Path, "notes.txt") {
		t.Fatalf("unexpected multipart upload result: %+v", mpRes)
	}
	if stored, err := os.ReadFile(filepath.Join(wsRoot, "uploads", "notes.txt")); err != nil || string(stored) != mpContent {
		t.Fatalf("multipart file content mismatch: err=%v got=%q want=%q", err, string(stored), mpContent)
	}

	// Register deliverables for both files
	alice := auth.Principal{UserID: "user_alice"}
	ctxAlice := auth.WithPrincipal(context.Background(), alice)
	htmlDeliv, err := h.cp.Bots.UpsertDeliverable(ctxAlice, alice, bot.UpsertDeliverableInput{
		BotID:     fileBot.BotID,
		SessionID: fileBot.SessionID,
		Kind:      "file",
		Name:      "evil.html",
		TargetRef: "/workspace/uploads/evil.html",
	})
	if err != nil {
		t.Fatal(err)
	}
	mdDeliv, err := h.cp.Bots.UpsertDeliverable(ctxAlice, alice, bot.UpsertDeliverableInput{
		BotID:     fileBot.BotID,
		SessionID: fileBot.SessionID,
		Kind:      "file",
		Name:      "summary.md",
		TargetRef: "/workspace/uploads/summary.md",
	})
	if err != nil {
		t.Fatal(err)
	}

	// `.html` MUST be forced to `attachment` + `nosniff` to prevent stored XSS!
	htmlReq := httptest.NewRequest(http.MethodGet, "/api/v1/deliverables/"+htmlDeliv.DeliverableID+"/content", nil)
	htmlReq.Header.Set("Authorization", "Bearer "+h.aliceTok)
	htmlRec := httptest.NewRecorder()
	h.handler.ServeHTTP(htmlRec, htmlReq)
	if htmlRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for html deliverable, got %d", htmlRec.Code)
	}
	if htmlRec.Header().Get("X-Content-Type-Options") != "nosniff" || !strings.HasPrefix(htmlRec.Header().Get("Content-Disposition"), "attachment") {
		t.Fatalf("expected nosniff + attachment on .html deliverable, got headers=%v", htmlRec.Header())
	}

	// `.md` is `inlineSafe` and Bob cannot read Alice's deliverable!
	mdReq := httptest.NewRequest(http.MethodGet, "/api/v1/deliverables/"+mdDeliv.DeliverableID+"/content", nil)
	mdReq.Header.Set("Authorization", "Bearer "+h.aliceTok)
	mdRec := httptest.NewRecorder()
	h.handler.ServeHTTP(mdRec, mdReq)
	if mdRec.Code != http.StatusOK || !strings.Contains(mdRec.Body.String(), "周报摘要") {
		t.Fatalf("expected inline markdown preview, got %d %q", mdRec.Code, mdRec.Body.String())
	}
	bobDelivReq := httptest.NewRequest(http.MethodGet, "/api/v1/deliverables/"+mdDeliv.DeliverableID+"/content", nil)
	bobDelivReq.Header.Set("Authorization", "Bearer "+h.bobTok)
	bobDelivRec := httptest.NewRecorder()
	h.handler.ServeHTTP(bobDelivRec, bobDelivReq)
	if bobDelivRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404/isolated when Bob requests Alice's deliverable, got %d", bobDelivRec.Code)
	}

	// Also verify `browser_tabs` + `browser_upload` workspace confinement against a mock CDP server
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	var cdpURL string
	cdpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/json/list":
			_ = json.NewEncoder(w).Encode([]map[string]any{{
				"id":                   "tab_1",
				"type":                 "page",
				"title":                "Test Tab",
				"url":                  "https://example.com",
				"webSocketDebuggerUrl": "ws" + strings.TrimPrefix(cdpURL, "http") + "/devtools/page/tab_1",
			}})
		case strings.HasPrefix(r.URL.Path, "/devtools/page/"):
			c, uerr := upgrader.Upgrade(w, r, nil)
			if uerr != nil {
				return
			}
			defer c.Close()
			for {
				_, msg, rerr := c.ReadMessage()
				if rerr != nil {
					return
				}
				var req struct {
					ID     int    `json:"id"`
					Method string `json:"method"`
				}
				_ = json.Unmarshal(msg, &req)
				res := map[string]any{}
				if req.Method == "Runtime.evaluate" {
					res = map[string]any{"result": map[string]any{"value": `{"ok":true,"objectId":"obj_1"}`, "objectId": "obj_1"}}
				}
				_ = c.WriteJSON(map[string]any{"id": req.ID, "result": res})
			}
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "tab_2", "type": "page", "title": "New Tab", "url": "about:blank"})
		}
	}))
	defer cdpSrv.Close()
	cdpURL = cdpSrv.URL

	ctrl := sandbox.NewController(cdpSrv.URL, wsRoot)
	tabsRes, err := ctrl.Execute(context.Background(), "browser_tabs", sandbox.ActionArgs{Action: "list"})
	if err != nil || !strings.Contains(tabsRes.Snapshot, "Test Tab") {
		t.Fatalf("browser_tabs list failed: err=%v out=%+v", err, tabsRes)
	}
	if _, err := ctrl.Execute(context.Background(), "browser_upload", sandbox.ActionArgs{
		Ref:   "e1",
		Paths: []string{"../../etc/passwd"},
	}); err == nil {
		t.Fatalf("expected browser_upload to block path traversal outside workspace")
	}
}

// 7. User BYOK Custom LLM Override, Bot Self-Evolution (`bot_update_profile` / `create_bot`), and Platform Admin
func TestM6_UserBYOKCustomLLMSelfEvolutionAndPlatformAdmin(t *testing.T) {
	h := newM6Harness(t,
		toolCallStep(
			m6ToolCall("call_upd_prof", office.ToolBotUpdateProfile, `{"name":"进化版助手","avatar":"🦾","instructions":"始终简洁回答"}`),
			m6ToolCall("call_spawn_child", office.ToolCreateBot, `{"name":"子数字员工","role":"general","tools_allowlist":["read","bash"]}`),
		),
		sendStep("已更新人设并创建子 Bot"),
		sleepStep(),
	)

	// Mock OpenAI-compatible BYOK server for Alice
	var byokCalls atomic.Int32
	byokSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/models":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{
					{"id": "alice-custom-gpt-4.1"},
					{"id": "alice-custom-mini"},
				},
			})
		case "/v1/chat/completions":
			byokCalls.Add(1)
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = fmt.Fprintf(w, "data: %s\n\n", `{"choices":[{"delta":{"content":"来自 Alice 自定义 BYOK 模型的回复"}}]}`)
			_, _ = fmt.Fprintf(w, "data: [DONE]\n\n")
		default:
			http.NotFound(w, r)
		}
	}))
	defer byokSrv.Close()

	if saveLLM := doAPI(t, h.handler, h.aliceTok, http.MethodPut, "/api/v1/user/llm", map[string]any{
		"provider_kind": "openai",
		"base_url":      byokSrv.URL,
		"api_key":       "sk-alice-byok-secret-1234",
		"default_model": "alice-custom-gpt-4.1",
		"enabled":       true,
	}); !saveLLM.OK() {
		t.Fatalf("PUT /api/v1/user/llm failed: status=%d body=%s", saveLLM.Status, string(saveLLM.Body))
	}
	var probed struct {
		Models []string `json:"models"`
	}
	doAPI(t, h.handler, h.aliceTok, http.MethodPost, "/api/v1/user/llm/probe", map[string]any{
		"provider_kind": "openai",
	}).Decode(t, &probed)
	if len(probed.Models) != 2 || probed.Models[0] != "alice-custom-gpt-4.1" {
		t.Fatalf("unexpected probed models: %+v", probed.Models)
	}

	// Alice's employee MUST think with her BYOK model instead of the platform provider.
	var aliceBot bot.Bot
	doAPI(t, h.handler, h.aliceTok, http.MethodPost, "/api/v1/bots", map[string]any{
		"name":            "BYOK Bot",
		"tools_allowlist": []string{"read", "grep"},
	}).Decode(t, &aliceBot)

	_ = doAPI(t, h.handler, h.aliceTok, http.MethodPost, "/api/v1/sessions/"+aliceBot.SessionID+"/turns", map[string]any{
		"prompt": "测试 BYOK 连通性",
	})
	waitFor(t, "BYOK model output in the employee's stream", func() bool {
		return m6StreamContains(t, h, aliceBot.SessionID, "assistant", "来自 Alice 自定义 BYOK 模型的回复")
	})
	waitSessionIdle(t, h.cp, aliceBot.SessionID)
	if byokCalls.Load() == 0 {
		t.Fatalf("expected the run to call Alice's BYOK endpoint")
	}

	// Disable BYOK so the scripted platform model drives `bot_update_profile` & least-privilege `create_bot`.
	_ = doAPI(t, h.handler, h.aliceTok, http.MethodPut, "/api/v1/user/llm", map[string]any{
		"provider_kind": "openai",
		"base_url":      byokSrv.URL,
		"enabled":       false,
	})
	_ = doAPI(t, h.handler, h.aliceTok, http.MethodPost, "/api/v1/sessions/"+aliceBot.SessionID+"/turns", map[string]any{
		"prompt": "升级你的名字并创建一个子助手",
	})
	m6WaitSent(t, h, aliceBot.SessionID, "已更新人设并创建子 Bot")
	waitSessionIdle(t, h.cp, aliceBot.SessionID)

	// Parent profile updated AND child Bot `tools_allowlist` intersected (`bash` stripped, only `read` allowed!)
	var allBots struct {
		Bots []bot.Bot `json:"bots"`
	}
	doAPI(t, h.handler, h.aliceTok, http.MethodGet, "/api/v1/bots", nil).Decode(t, &allBots)
	var foundParent, foundChild bool
	for _, b := range allBots.Bots {
		if b.BotID == aliceBot.BotID && b.Name == "进化版助手" {
			foundParent = true
		}
		if b.Name == "子数字员工" {
			foundChild = true
			if len(b.ToolsAllowlist) != 1 || b.ToolsAllowlist[0] != "read" {
				t.Fatalf("expected least-privilege intersection [read] on child bot, got %+v", b.ToolsAllowlist)
			}
		}
	}
	if !foundParent || !foundChild {
		t.Fatalf("expected updated parent (%v) and spawned child (%v), bots=%+v", foundParent, foundChild, allBots.Bots)
	}

	// Platform Admin: non-admin Alice cannot call GET /api/v1/admin/overview; `admin_root` can disable Bob!
	if aliceAdmin := doAPI(t, h.handler, h.aliceTok, http.MethodGet, "/api/v1/admin/overview", nil); aliceAdmin.Status != http.StatusForbidden {
		t.Fatalf("expected Alice forbidden from GET /api/v1/admin/overview, got status=%d body=%s", aliceAdmin.Status, string(aliceAdmin.Body))
	}
	if adminOv := doAPI(t, h.handler, h.adminTok, http.MethodGet, "/api/v1/admin/overview", nil); !adminOv.OK() {
		t.Fatalf("GET /api/v1/admin/overview failed: status=%d body=%s", adminOv.Status, string(adminOv.Body))
	}
	if disableBob := doAPI(t, h.handler, h.adminTok, http.MethodPatch, "/api/v1/admin/users/user_bob", map[string]any{
		"disabled": true,
	}); !disableBob.OK() {
		t.Fatalf("PATCH /api/v1/admin/users/user_bob failed: status=%d body=%s", disableBob.Status, string(disableBob.Body))
	}
	if bobBlocked := doAPI(t, h.handler, h.bobTok, http.MethodGet, "/api/v1/bots", nil); bobBlocked.Status != http.StatusForbidden {
		t.Fatalf("expected disabled user Bob blocked with 403, got status=%d body=%s", bobBlocked.Status, string(bobBlocked.Body))
	}
}
