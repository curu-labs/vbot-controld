package transport

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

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
	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/gorilla/websocket"
)

type m6Harness struct {
	cp       *ControlPlane
	handler  http.Handler
	server   *httptest.Server
	authn    *tenant.Authenticator
	adminTok string
	aliceTok string
	bobTok   string
}

// newM6Harness wires a control plane whose model plays the given scripted steps
// in order (shared by every employee in the test).
func newM6Harness(t *testing.T, steps ...llm.ScriptedStep) *m6Harness {
	t.Helper()
	authn := tenant.NewAuthenticator("m6-botlite-parity-secret")
	exp := time.Now().Add(2 * time.Hour).Unix()
	adminTok, _ := authn.SignToken(tenant.Principal{OrgID: "org_acme", UserID: "admin_root", Email: "admin@example.com", ExpUnix: exp})
	aliceTok, _ := authn.SignToken(tenant.Principal{OrgID: "org_acme", UserID: "user_alice", Email: "alice@example.com", ExpUnix: exp})
	bobTok, _ := authn.SignToken(tenant.Principal{OrgID: "org_acme", UserID: "user_bob", Email: "bob@example.com", ExpUnix: exp})

	hub := runner.NewClusterHub("", runner.HubOptions{Authenticator: authn})
	cp := newTestCP(t, llm.NewScriptedProvider(steps...), hub, nil, authn)
	cp.AllowPrivateEndpoints = true
	cp.SetVault(vault.New("m6-vault-master-key"))
	cp.HubDir = resolveTestHubDir(t)
	h := cp.Handler()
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
	listResp := callRPC(t, h.handler, h.aliceTok, "skills.list", map[string]any{})
	if listResp.Error != nil {
		t.Fatalf("skills.list failed: %+v", listResp.Error)
	}
	var listed struct {
		Skills []bot.Skill `json:"skills"`
	}
	_ = json.Unmarshal(listResp.Result, &listed)
	if len(listed.Skills) < 9 {
		t.Fatalf("expected at least 9 seeded public skills, got %d", len(listed.Skills))
	}

	createResp := callRPC(t, h.handler, h.aliceTok, "bot.create", map[string]any{
		"name": "Alice 周报助手",
		"role": "general",
	})
	if createResp.Error != nil {
		t.Fatalf("bot.create failed: %+v", createResp.Error)
	}
	var aliceBot bot.Bot
	_ = json.Unmarshal(createResp.Result, &aliceBot)

	sub := callRPC(t, h.handler, h.aliceTok, "turn.submit", map[string]any{
		"session_id": aliceBot.SessionID,
		"prompt":     "把刚才的周报流程存成技能",
	})
	if sub.Error != nil {
		t.Fatalf("turn.submit failed: %+v", sub.Error)
	}

	// `skill_save` becomes a pending action with frozen arguments; nothing is saved yet.
	act := m6WaitPendingAction(t, h, aliceBot.SessionID, office.ToolSkillSave)
	m6WaitSent(t, h, aliceBot.SessionID, "已提交保存技能的审批")
	waitSessionIdle(t, h.cp, aliceBot.SessionID)
	if pre := callRPC(t, h.handler, h.aliceTok, "skills.get", map[string]any{"name": "weekly-sync"}); pre.Error == nil {
		t.Fatalf("skill_save must not run before approval")
	}

	appResp := callRPC(t, h.handler, h.aliceTok, "approval.respond", map[string]any{
		"action_id": act.ActionID,
		"decision":  "allow_once",
	})
	if appResp.Error != nil {
		t.Fatalf("approval.respond failed: %+v", appResp.Error)
	}
	if r := m6Respond(t, appResp); !r.OK || r.ActionID != act.ActionID || r.Status != "approved" {
		t.Fatalf("approval.respond = %+v", r)
	}
	m6WaitSent(t, h, aliceBot.SessionID, "已保存技能 weekly-sync")
	waitSessionIdle(t, h.cp, aliceBot.SessionID)

	// Verify skill saved and update it to test SHA-256 optimistic undo
	getSk := callRPC(t, h.handler, h.aliceTok, "skills.get", map[string]any{"name": "weekly-sync"})
	if getSk.Error != nil {
		t.Fatalf("skills.get weekly-sync failed: %+v", getSk.Error)
	}
	var v1 bot.Skill
	_ = json.Unmarshal(getSk.Result, &v1)

	updSk := callRPC(t, h.handler, h.aliceTok, "skills.save", map[string]any{
		"name":        "weekly-sync",
		"description": v1.Description,
		"body":        "## 步骤 v2\n1. 先看 Jira 再看 PR",
	})
	if updSk.Error != nil {
		t.Fatalf("skills.save v2 failed: %+v", updSk.Error)
	}
	var v2 bot.Skill
	_ = json.Unmarshal(updSk.Result, &v2)
	if !v2.CanUndo || v2.SHA256 == v1.SHA256 {
		t.Fatalf("expected CanUndo=true and updated SHA256, got %+v", v2)
	}

	// Stale `expect_sha256` must fail
	badUndo := callRPC(t, h.handler, h.aliceTok, "skills.undo", map[string]any{
		"skill_id":      v2.SkillID,
		"expect_sha256": "deadbeef",
	})
	if badUndo.Error == nil {
		t.Fatalf("expected conflict error on stale expect_sha256")
	}

	// Matching `expect_sha256` restores v1 body
	goodUndo := callRPC(t, h.handler, h.aliceTok, "skills.undo", map[string]any{
		"skill_id":      v2.SkillID,
		"expect_sha256": v2.SHA256,
	})
	if goodUndo.Error != nil {
		t.Fatalf("skills.undo failed: %+v", goodUndo.Error)
	}
	var restored bot.Skill
	_ = json.Unmarshal(goodUndo.Result, &restored)
	if !strings.Contains(restored.Body, "拉取本周已合并 PR") {
		t.Fatalf("expected v1 body restored, got %q", restored.Body)
	}

	// Verify `bot.spec.export` bundles used custom skills
	expResp := callRPC(t, h.handler, h.aliceTok, "bot.spec.export", map[string]any{"bot_id": aliceBot.BotID})
	if expResp.Error != nil {
		t.Fatalf("bot.spec.export failed: %+v", expResp.Error)
	}
	var expOut struct {
		Spec bot.BotSpecPackage `json:"spec"`
	}
	_ = json.Unmarshal(expResp.Result, &expOut)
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
	catResp := callRPC(t, h.handler, h.aliceTok, "apps.catalog.list", map[string]any{})
	if catResp.Error != nil {
		t.Fatalf("apps.catalog.list failed: %+v", catResp.Error)
	}
	var catOut struct {
		Apps []ecosystem.CatalogApp `json:"apps"`
	}
	_ = json.Unmarshal(catResp.Result, &catOut)
	if len(catOut.Apps) < 8 {
		t.Fatalf("expected >= 8 seeded catalog apps, got %d", len(catOut.Apps))
	}

	// Configure mock OAuth URLs on `jira` via `admin.mcp.catalog.save`
	saveCat := callRPC(t, h.handler, h.adminTok, "admin.mcp.catalog.save", map[string]any{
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
	})
	if saveCat.Error != nil {
		t.Fatalf("admin.mcp.catalog.save failed: %+v", saveCat.Error)
	}

	// Start OAuth flow & hit `/auth/mcp/oauth/callback`
	startOAuth := callRPC(t, h.handler, h.aliceTok, "apps.oauth.start", map[string]any{
		"slug":         "jira",
		"redirect_uri": h.server.URL + "/auth/mcp/oauth/callback",
	})
	if startOAuth.Error != nil {
		t.Fatalf("apps.oauth.start failed: %+v", startOAuth.Error)
	}
	var startRes struct {
		AuthorizeURL string `json:"authorize_url"`
	}
	_ = json.Unmarshal(startOAuth.Result, &startRes)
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

	// Test GitHub Device Code flow
	h.cp.ensureAppStore().SetGitHubOAuthBaseURL(oauthSrv.URL)
	devStart := callRPC(t, h.handler, h.aliceTok, "apps.device.start", map[string]any{
		"client_id": "Iv1.mockgithub",
	})
	if devStart.Error != nil {
		t.Fatalf("apps.device.start failed: %+v", devStart.Error)
	}
	waitFor(t, "GitHub device code flow authorized", func() bool {
		stResp := callRPC(t, h.handler, h.aliceTok, "apps.device.status", map[string]any{"slug": "github"})
		var st ecosystem.DeviceFlowStatus
		_ = json.Unmarshal(stResp.Result, &st)
		return st.State == "done"
	})

	// In-chat `app_connect("plane")` files a pending action; connecting Plane
	// out of band approves it and the employee learns the outcome from its inbox.
	botResp := callRPC(t, h.handler, h.aliceTok, "bot.create", map[string]any{
		"name": "Plane 项目经理",
		"role": "plane-pm",
	})
	var pmBot bot.Bot
	_ = json.Unmarshal(botResp.Result, &pmBot)

	_ = callRPC(t, h.handler, h.aliceTok, "turn.submit", map[string]any{
		"session_id": pmBot.SessionID,
		"prompt":     "帮我连一下 Plane",
	})
	act := m6WaitPendingAction(t, h, pmBot.SessionID, office.ToolAppConnect)
	m6WaitSent(t, h, pmBot.SessionID, "请在卡片里连接 Plane")
	waitSessionIdle(t, h.cp, pmBot.SessionID)

	connPlane := callRPC(t, h.handler, h.aliceTok, "apps.catalog.connect", map[string]any{
		"slug":         "plane",
		"token":        "plane_api_tok_abc",
		"endpoint_url": oauthSrv.URL + "/plane-mcp",
		"bot_id":       pmBot.BotID,
	})
	if connPlane.Error != nil {
		t.Fatalf("apps.catalog.connect failed: %+v", connPlane.Error)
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

	mktList := callRPC(t, h.handler, h.aliceTok, "market.templates.list", map[string]any{})
	if mktList.Error != nil {
		t.Fatalf("market.templates.list failed: %+v", mktList.Error)
	}
	var mkt struct {
		Templates []bot.MarketTemplate `json:"templates"`
	}
	_ = json.Unmarshal(mktList.Result, &mkt)
	if len(mkt.Templates) < 8 {
		t.Fatalf("expected >= 8 seeded market templates, got %d", len(mkt.Templates))
	}

	impMkt := callRPC(t, h.handler, h.aliceTok, "market.templates.import", map[string]any{
		"template_id": "builtin-committer-guard",
	})
	if impMkt.Error != nil {
		t.Fatalf("market.templates.import failed: %+v", impMkt.Error)
	}
	var guardBot bot.Bot
	_ = json.Unmarshal(impMkt.Result, &guardBot)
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

	draftResp := callRPC(t, h.handler, h.aliceTok, "bot.export_draft", map[string]any{
		"bot_id":          guardBot.BotID,
		"memories":        []string{"提交前必须跑 go test -race"},
		"getting_started": "发送你的 PR 链接即可开始守门检查。",
	})
	if draftResp.Error != nil {
		t.Fatalf("bot.export_draft failed: %+v", draftResp.Error)
	}
	var draft bot.ExportDraft
	_ = json.Unmarshal(draftResp.Result, &draft)

	// The chat preview card re-reads the draft by id; only its owner may.
	getResp := callRPC(t, h.handler, h.aliceTok, "bot.export_draft.get", map[string]any{"draft_id": draft.DraftID})
	if getResp.Error != nil {
		t.Fatalf("bot.export_draft.get failed: %+v", getResp.Error)
	}
	var got bot.ExportDraft
	_ = json.Unmarshal(getResp.Result, &got)
	if got.DraftID != draft.DraftID || got.Package.Name != draft.Package.Name || len(got.Package.Memories) != 1 {
		t.Fatalf("draft round-trip mismatch: %+v", got)
	}
	if other := callRPC(t, h.handler, h.bobTok, "bot.export_draft.get", map[string]any{"draft_id": draft.DraftID}); other.Error == nil {
		t.Fatal("bob must not read alice's export draft")
	}

	pubResp := callRPC(t, h.handler, h.aliceTok, "bot.share.publish", map[string]any{
		"bot_id":        guardBot.BotID,
		"draft_id":      draft.DraftID,
		"include_chats": true,
	})
	if pubResp.Error != nil {
		t.Fatalf("bot.share.publish failed: %+v", pubResp.Error)
	}
	var pubOut struct {
		Code         string `json:"code"`
		ChatMessages int    `json:"chat_messages"`
	}
	_ = json.Unmarshal(pubResp.Result, &pubOut)
	if len(pubOut.Code) != 9 || pubOut.Code[4] != '-' {
		t.Fatalf("expected XXXX-XXXX share code, got %q", pubOut.Code)
	}
	if pubOut.ChatMessages != 2 {
		t.Fatalf("expected 2 shared chat messages, got %d", pubOut.ChatMessages)
	}

	// Bob previews & imports Alice's Bot via share code (case-insensitive)
	prevResp := callRPC(t, h.handler, h.bobTok, "bot.share.preview", map[string]any{"code": strings.ToLower(pubOut.Code)})
	if prevResp.Error != nil {
		t.Fatalf("bot.share.preview failed: %+v", prevResp.Error)
	}
	impShare := callRPC(t, h.handler, h.bobTok, "bot.share.import", map[string]any{"code": pubOut.Code})
	if impShare.Error != nil {
		t.Fatalf("bot.share.import failed: %+v", impShare.Error)
	}
	var bobBot bot.Bot
	_ = json.Unmarshal(impShare.Result, &bobBot)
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
	revResp := callRPC(t, h.handler, h.aliceTok, "bot.share.revoke", map[string]any{"bot_id": guardBot.BotID})
	if revResp.Error != nil {
		t.Fatalf("bot.share.revoke failed: %+v", revResp.Error)
	}
	afterRev := callRPC(t, h.handler, h.bobTok, "bot.share.preview", map[string]any{"code": pubOut.Code})
	if afterRev.Error == nil {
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

	fb := h.cp.ensureFeishuBridge()
	fb.SetRegistrationURL(feishuSrv.URL + "/oauth/v1/app/registration")

	startScan := callRPC(t, h.handler, h.aliceTok, "channel.feishu.scan.start", map[string]any{})
	if startScan.Error != nil {
		t.Fatalf("channel.feishu.scan.start failed: %+v", startScan.Error)
	}
	waitFor(t, "Feishu QR scan connected", func() bool {
		st := callRPC(t, h.handler, h.aliceTok, "channel.feishu.scan.status", map[string]any{})
		var status struct {
			Status string `json:"status"`
			AppID  string `json:"app_id"`
		}
		_ = json.Unmarshal(st.Result, &status)
		return status.Status == "connected" && status.AppID == "cli_scan_auto_888"
	})

	// `away` ON -> desktop message -> `away` auto-resets to false.
	setAway := callRPC(t, h.handler, h.aliceTok, "channel.feishu.set_away", map[string]any{"away": true})
	if setAway.Error != nil {
		t.Fatalf("channel.feishu.set_away failed: %+v", setAway.Error)
	}
	stBefore := callRPC(t, h.handler, h.aliceTok, "channel.feishu.status", map[string]any{})
	var cfgBefore struct {
		Away bool `json:"away"`
	}
	_ = json.Unmarshal(stBefore.Result, &cfgBefore)
	if !cfgBefore.Away {
		t.Fatalf("expected away=true before desktop message")
	}

	bResp := callRPC(t, h.handler, h.aliceTok, "bot.create", map[string]any{"name": "Feishu Concierge", "role": "feishu-concierge"})
	var fsBot bot.Bot
	_ = json.Unmarshal(bResp.Result, &fsBot)
	sub := callRPC(t, h.handler, h.aliceTok, "turn.submit", map[string]any{
		"session_id": fsBot.SessionID,
		"prompt":     "我回工位了",
	})
	if sub.Error != nil {
		t.Fatalf("turn.submit failed: %+v", sub.Error)
	}
	m6WaitSent(t, h, fsBot.SessionID, "收到桌面消息")
	waitSessionIdle(t, h.cp, fsBot.SessionID)

	stAfter := callRPC(t, h.handler, h.aliceTok, "channel.feishu.status", map[string]any{})
	var cfgAfter struct {
		Away bool `json:"away"`
	}
	_ = json.Unmarshal(stAfter.Result, &cfgAfter)
	if cfgAfter.Away {
		t.Fatalf("expected desktop turn.submit to auto-clear Feishu away mode")
	}
}

// 5. PR Review Follow-Up: `pr_fetch` Prior Unresolved Threads + approval-gated `pr_resolve_thread`
func TestM6_PRReviewFollowUpThreads(t *testing.T) {
	h := newM6Harness(t,
		toolCallStep(m6ToolCall("call_pr_fetch_1", office.ToolPRFetch, `{"repo":"acme/vbot","pr_number":42}`)),
		toolCallStep(m6ToolCall("call_pr_resolve_1", office.ToolPRResolveThread, `{"repo":"acme/vbot","pr_number":42,"thread_id":"9001","note":"Fixed in abc1234"}`)),
		sendStep("已提交标记线程 9001 的审批"),
		sleepStep(),
		// after the approval result arrives in the inbox
		sendStep("已复查并标记线程 9001 已解决"),
		sleepStep(),
	)

	var resolvedComment atomic.Bool
	giteaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/repos/acme/vbot/pulls/42":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number":   42,
				"title":    "feat: integrate skills",
				"body":     "Adds skill engine",
				"state":    "open",
				"html_url": "https://gitea.local/acme/vbot/pulls/42",
				"head":     map[string]any{"ref": "feat/skills", "sha": "abc1234"},
				"base":     map[string]any{"ref": "main"},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/repos/acme/vbot/pulls/42.diff":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("diff --git a/main.go b/main.go\n+func ok() {}\n"))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/repos/acme/vbot/pulls/42/reviews":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"id": 701, "state": "REQUEST_CHANGES", "body": "Please fix nil check"},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/repos/acme/vbot/pulls/42/reviews/701/comments":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{
					"id":       9001,
					"path":     "main.go",
					"position": 12,
					"body":     "Possible nil deref here",
					"resolver": nil,
					"user":     map[string]any{"login": "reviewer_bot"},
				},
			})
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/v1/repos/acme/vbot/issues/comments"):
			resolvedComment.Store(true)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 9999})
		default:
			w.Header().Set("Content-Type", "application/json")
			if r.Method == http.MethodPost || r.Method == http.MethodPatch {
				resolvedComment.Store(true)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		}
	}))
	defer giteaSrv.Close()

	bResp := callRPC(t, h.handler, h.aliceTok, "bot.create", map[string]any{"name": "PR Reviewer", "role": "code-reviewer"})
	var revBot bot.Bot
	_ = json.Unmarshal(bResp.Result, &revBot)

	connResp := callRPC(t, h.handler, h.aliceTok, "ecosystem.connections.save", map[string]any{
		"name":         "Local Gitea",
		"slug":         "gitea",
		"kind":         ecosystem.ConnKindGitea,
		"endpoint_url": giteaSrv.URL,
		"secret":       "gitea_pat_secret",
	})
	if connResp.Error != nil {
		t.Fatalf("ecosystem.connections.save failed: %+v", connResp.Error)
	}
	var conn ecosystem.AppConnection
	_ = json.Unmarshal(connResp.Result, &conn)
	grantResp := callRPC(t, h.handler, h.aliceTok, "bot.grants.save", map[string]any{
		"bot_id":        revBot.BotID,
		"connection_id": conn.ConnectionID,
		"enabled":       true,
	})
	if grantResp.Error != nil {
		t.Fatalf("bot.grants.save failed: %+v", grantResp.Error)
	}

	_ = callRPC(t, h.handler, h.aliceTok, "turn.submit", map[string]any{
		"session_id": revBot.SessionID,
		"prompt":     "复查 PR #42",
	})

	// `pr_resolve_thread` is an outbound write: it becomes a pending action.
	act := m6WaitPendingAction(t, h, revBot.SessionID, office.ToolPRResolveThread)
	m6WaitSent(t, h, revBot.SessionID, "已提交标记线程 9001 的审批")
	waitSessionIdle(t, h.cp, revBot.SessionID)
	if resolvedComment.Load() {
		t.Fatalf("pr_resolve_thread must not reach Gitea before approval")
	}

	// `pr_fetch` output included the unresolved prior thread 9001.
	if !m6StreamContains(t, h, revBot.SessionID, "tool_result", "Possible nil deref here") {
		t.Fatalf("expected pr_fetch tool_result to contain unresolved prior_threads comment")
	}

	appResp := callRPC(t, h.handler, h.aliceTok, "approval.respond", map[string]any{
		"action_id": act.ActionID,
		"decision":  "allow_once",
	})
	if appResp.Error != nil {
		t.Fatalf("approval.respond failed: %+v", appResp.Error)
	}
	if r := m6Respond(t, appResp); !r.OK || r.ActionID != act.ActionID || r.Status != "approved" {
		t.Fatalf("approval.respond = %+v", r)
	}
	m6WaitSent(t, h, revBot.SessionID, "已复查并标记线程 9001 已解决")
	waitSessionIdle(t, h.cp, revBot.SessionID)
	if !resolvedComment.Load() {
		t.Fatalf("expected pr_resolve_thread to invoke Gitea resolution endpoint")
	}
}

// 6. Workspace File Upload, Deliverable Safe Preview (`nosniff` + XSS attachment), and Browser Confinement
func TestM6_WorkspaceUploadDeliverablePreviewAndBrowserConfinement(t *testing.T) {
	h := newM6Harness(t)
	h.cp.Sandboxes = nil // externally provisioned cloud runner
	wsRoot := t.TempDir()

	// Connect an in-process WebSocket mock runner handling `fs.write_raw` and `fs.read_raw`
	exp := time.Now().Add(time.Hour).Unix()
	devTok, _ := h.authn.SignToken(tenant.Principal{
		OrgID:    "org_acme",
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

	bResp := callRPC(t, h.handler, h.aliceTok, "bot.create", map[string]any{
		"name":      "File Bot",
		"runner_id": "runner-alice-upload",
	})
	var fileBot bot.Bot
	_ = json.Unmarshal(bResp.Result, &fileBot)

	// Upload HTML file via `PUT /api/bots/{id}/upload?name=evil.html`
	upReq := httptest.NewRequest(http.MethodPut, "/api/bots/"+fileBot.BotID+"/upload?name=evil.html", bytes.NewReader([]byte("<script>alert(1)</script>")))
	upReq.Header.Set("Authorization", "Bearer "+h.aliceTok)
	upRec := httptest.NewRecorder()
	h.handler.ServeHTTP(upRec, upReq)
	if upRec.Code != http.StatusOK {
		t.Fatalf("upload failed (%d): %s", upRec.Code, upRec.Body.String())
	}

	// Upload Markdown file via JSON-RPC `workspace.upload_file`
	mdResp := callRPC(t, h.handler, h.aliceTok, "workspace.upload_file", map[string]any{
		"bot_id":         fileBot.BotID,
		"file_name":      "summary.md",
		"content_base64": base64.StdEncoding.EncodeToString([]byte("# 周报摘要\n一切顺利")),
	})
	if mdResp.Error != nil {
		t.Fatalf("workspace.upload_file failed: %+v", mdResp.Error)
	}

	// Register deliverables for both files
	alice := tenant.Principal{OrgID: "org_acme", UserID: "user_alice"}
	ctxAlice := tenant.WithPrincipal(context.Background(), alice)
	htmlDeliv, err := h.cp.ensureBotStore().UpsertDeliverable(ctxAlice, alice, bot.UpsertDeliverableInput{
		BotID:     fileBot.BotID,
		SessionID: fileBot.SessionID,
		Kind:      "file",
		Name:      "evil.html",
		TargetRef: "/workspace/uploads/evil.html",
	})
	if err != nil {
		t.Fatal(err)
	}
	mdDeliv, err := h.cp.ensureBotStore().UpsertDeliverable(ctxAlice, alice, bot.UpsertDeliverableInput{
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
	htmlReq := httptest.NewRequest(http.MethodGet, "/api/deliverables/"+htmlDeliv.DeliverableID+"/content", nil)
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
	mdReq := httptest.NewRequest(http.MethodGet, "/api/deliverables/"+mdDeliv.DeliverableID+"/content", nil)
	mdReq.Header.Set("Authorization", "Bearer "+h.aliceTok)
	mdRec := httptest.NewRecorder()
	h.handler.ServeHTTP(mdRec, mdReq)
	if mdRec.Code != http.StatusOK || !strings.Contains(mdRec.Body.String(), "周报摘要") {
		t.Fatalf("expected inline markdown preview, got %d %q", mdRec.Code, mdRec.Body.String())
	}
	bobDelivReq := httptest.NewRequest(http.MethodGet, "/api/deliverables/"+mdDeliv.DeliverableID+"/content", nil)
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

	saveLLM := callRPC(t, h.handler, h.aliceTok, "user.llm.save", map[string]any{
		"provider_kind": "openai",
		"base_url":      byokSrv.URL,
		"api_key":       "sk-alice-byok-secret-1234",
		"default_model": "alice-custom-gpt-4.1",
		"enabled":       true,
	})
	if saveLLM.Error != nil {
		t.Fatalf("user.llm.save failed: %+v", saveLLM.Error)
	}
	probeResp := callRPC(t, h.handler, h.aliceTok, "user.llm.probe_models", map[string]any{
		"provider_kind": "openai",
	})
	if probeResp.Error != nil {
		t.Fatalf("user.llm.probe_models failed: %+v", probeResp.Error)
	}
	var probed struct {
		Models []string `json:"models"`
	}
	_ = json.Unmarshal(probeResp.Result, &probed)
	if len(probed.Models) != 2 || probed.Models[0] != "alice-custom-gpt-4.1" {
		t.Fatalf("unexpected probed models: %+v", probed.Models)
	}

	// Alice's employee MUST think with her BYOK model instead of the platform provider.
	bResp := callRPC(t, h.handler, h.aliceTok, "bot.create", map[string]any{
		"name":            "BYOK Bot",
		"tools_allowlist": []string{"read", "grep"},
	})
	var aliceBot bot.Bot
	_ = json.Unmarshal(bResp.Result, &aliceBot)

	_ = callRPC(t, h.handler, h.aliceTok, "turn.submit", map[string]any{
		"session_id": aliceBot.SessionID,
		"prompt":     "测试 BYOK 连通性",
	})
	waitFor(t, "BYOK model output in the employee's stream", func() bool {
		return m6StreamContains(t, h, aliceBot.SessionID, "assistant", "来自 Alice 自定义 BYOK 模型的回复")
	})
	waitSessionIdle(t, h.cp, aliceBot.SessionID)
	if byokCalls.Load() == 0 {
		t.Fatalf("expected the run to call Alice's BYOK endpoint")
	}

	// Disable BYOK so the scripted platform model drives `bot_update_profile` & least-privilege `create_bot`.
	_ = callRPC(t, h.handler, h.aliceTok, "user.llm.save", map[string]any{
		"provider_kind": "openai",
		"base_url":      byokSrv.URL,
		"enabled":       false,
	})
	_ = callRPC(t, h.handler, h.aliceTok, "turn.submit", map[string]any{
		"session_id": aliceBot.SessionID,
		"prompt":     "升级你的名字并创建一个子助手",
	})
	m6WaitSent(t, h, aliceBot.SessionID, "已更新人设并创建子 Bot")
	waitSessionIdle(t, h.cp, aliceBot.SessionID)

	// Parent profile updated AND child Bot `tools_allowlist` intersected (`bash` stripped, only `read` allowed!)
	botsList := callRPC(t, h.handler, h.aliceTok, "bot.list", map[string]any{})
	var allBots struct {
		Bots []bot.Bot `json:"bots"`
	}
	_ = json.Unmarshal(botsList.Result, &allBots)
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

	// Platform Admin: non-admin Alice cannot call `admin.overview`; `admin_root` can disable Bob!
	aliceAdmin := callRPC(t, h.handler, h.aliceTok, "admin.overview", map[string]any{})
	if aliceAdmin.Error == nil || aliceAdmin.Error.Code != CodeForbidden {
		t.Fatalf("expected Alice forbidden from admin.overview, got %+v", aliceAdmin.Error)
	}
	adminOv := callRPC(t, h.handler, h.adminTok, "admin.overview", map[string]any{})
	if adminOv.Error != nil {
		t.Fatalf("admin.overview failed: %+v", adminOv.Error)
	}
	disableBob := callRPC(t, h.handler, h.adminTok, "admin.users.update", map[string]any{
		"org_id":   "org_acme",
		"user_id":  "user_bob",
		"disabled": true,
	})
	if disableBob.Error != nil {
		t.Fatalf("admin.users.update failed: %+v", disableBob.Error)
	}
	bobBlocked := callRPC(t, h.handler, h.bobTok, "bot.list", map[string]any{})
	if bobBlocked.Error == nil || bobBlocked.Error.Code != CodeForbidden {
		t.Fatalf("expected disabled user Bob blocked with CodeForbidden, got %+v", bobBlocked.Error)
	}
}

// m6Respond decodes an approval.respond / question.respond result.
func m6Respond(t *testing.T, f protocol.RawFrame) api.ActionRespondResult {
	t.Helper()
	var r api.ActionRespondResult
	if err := json.Unmarshal(f.Result, &r); err != nil {
		t.Fatalf("decode respond result %s: %v", f.Result, err)
	}
	return r
}
