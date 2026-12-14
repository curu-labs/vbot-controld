package transport

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/models"
	"github.com/curu-labs/vbot-controld/control/vault"
	"github.com/curu-labs/vbot-controld/tenant"
)

func TestSessionExportMarkdown_AndBotShareWithChatTranscripts(t *testing.T) {
	authn := tenant.NewAuthenticator("vbot6-vbot24-secret")
	exp := time.Now().Add(time.Hour).Unix()
	alicePrin := tenant.Principal{OrgID: "org_acme", UserID: "user_alice", ExpUnix: exp}
	bobPrin := tenant.Principal{OrgID: "org_acme", UserID: "user_bob", ExpUnix: exp}
	aliceTok, _ := authn.SignToken(alicePrin)
	bobTok, _ := authn.SignToken(bobPrin)

	cp := newTestCP(t, nil, nil, nil, authn)
	st := cp.Agent.Store()
	cp.AllowPrivateEndpoints = true
	cp.SetVault(vault.New("vbot6-vault-key"))
	handler := cp.Handler()

	// Create Alice's Bot
	createResp := callRPC(t, handler, aliceTok, "bot.create", map[string]any{
		"name":         "架构顾问",
		"avatar":       "🧭",
		"instructions": "负责系统架构评审与文档输出。",
	})
	if createResp.Error != nil {
		t.Fatalf("bot.create failed: %+v", createResp.Error)
	}
	var aliceBot bot.Bot
	_ = json.Unmarshal(createResp.Result, &aliceBot)

	// Configure Alice's BYOK key so we can verify chat share redacts it
	const aliceBYOK = "my-custom-byok-secret-token-xyz987"
	_, _ = cp.ensureModelStore().SaveUserLLMConfig(context.Background(), alicePrin, models.SaveUserLLMInput{
		ProviderKind: "openai_compatible",
		BaseURL:      "https://llm.internal/v1",
		APIKey:       func() *string { s := aliceBYOK; return &s }(),
		DefaultModel: "gpt-5",
	})

	// The chat with the user: a message in, two sends out. Thoughts and tool
	// calls stay in the stream and are not part of the chat transcript.
	ctx := context.Background()
	base := time.Now().Add(-time.Minute).UnixMilli()
	appendMsg := func(dir, text string, at int64) agent.ChatMessage {
		t.Helper()
		m, err := st.AppendMessage(ctx, agent.ChatMessage{SessionID: aliceBot.SessionID, Direction: dir, Peer: agent.SenderUser, Text: text, CreatedAtMs: at})
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	u1 := appendMsg("in", "请分析模块依赖，注意不要泄露密钥 "+aliceBYOK, base)
	appendMsg("out", "收到，我先扫描一下仓库依赖结构。", base+1000)
	if _, err := st.AppendEntry(ctx, agent.Entry{
		SessionID: aliceBot.SessionID, Role: llm.RoleAssistant, Kind: "assistant",
		Blocks: []llm.ContentBlock{
			{Type: "text", Text: "PRIVATE_THOUGHT 先跑 go list"},
			{Type: "tool_use", ToolCallID: "call_dep_1", ToolName: "Bash", Input: json.RawMessage(`{"command":"go list ./..."}`)},
		},
	}); err != nil {
		t.Fatal(err)
	}
	a2 := appendMsg("out", "核心依赖无环，建议将 hub 与 controld 保持解耦。", base+2000)

	// --- VBOT-6: HTTP GET /api/sessions/{id}/export.md ---
	req := httptest.NewRequest(http.MethodGet, "/api/sessions/"+aliceBot.SessionID+"/export.md", nil)
	req.Header.Set("Authorization", "Bearer "+aliceTok)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on own session export, got %d: %s", rec.Code, rec.Body.String())
	}
	disp := rec.Header().Get("Content-Disposition")
	if !strings.Contains(disp, ".md") {
		t.Fatalf("expected .md filename in Content-Disposition, got %q", disp)
	}
	md := rec.Body.String()
	for _, want := range []string{
		"# 与 架构顾问 的聊天记录",
		"- 会话 ID：`" + aliceBot.SessionID + "`",
		"- 导出时间：",
		"## 用户 · ",
		"请分析模块依赖",
		"## 架构顾问 · ",
		"收到，我先扫描一下仓库依赖结构。",
		"核心依赖无环，建议将 hub 与 controld 保持解耦。",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("exported markdown missing %q:\n%s", want, md)
		}
	}
	if strings.Contains(md, "PRIVATE_THOUGHT") || strings.Contains(md, "go list") {
		t.Fatalf("exported markdown leaked the stream (thoughts/tool calls):\n%s", md)
	}
	if strings.Index(md, "请分析模块依赖") > strings.Index(md, "收到，我先扫描") || strings.Index(md, "收到，我先扫描") > strings.Index(md, "核心依赖无环") {
		t.Fatalf("exported markdown out of order:\n%s", md)
	}

	// Verify RPC `session.export_markdown` returns `<Bot 名>-<time>.md` filename
	rpcExp := callRPC(t, handler, aliceTok, "session.export_markdown", map[string]any{
		"session_id": aliceBot.SessionID,
	})
	if rpcExp.Error != nil {
		t.Fatalf("session.export_markdown failed: %+v", rpcExp.Error)
	}
	var rpcExpOut struct {
		Filename string `json:"filename"`
		Markdown string `json:"markdown"`
	}
	_ = json.Unmarshal(rpcExp.Result, &rpcExpOut)
	if !strings.HasPrefix(rpcExpOut.Filename, "架构顾问-") || !strings.HasSuffix(rpcExpOut.Filename, ".md") {
		t.Fatalf("expected filename '<Bot 名>-<time>.md', got %q", rpcExpOut.Filename)
	}

	// Exporting another user's session MUST return HTTP 404!
	bobReq := httptest.NewRequest(http.MethodGet, "/api/sessions/"+aliceBot.SessionID+"/export.md", nil)
	bobReq.Header.Set("Authorization", "Bearer "+bobTok)
	bobRec := httptest.NewRecorder()
	handler.ServeHTTP(bobRec, bobReq)
	if bobRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 when Bob exports Alice's session, got %d", bobRec.Code)
	}

	// --- VBOT-24: Selectable Redacted Chat Transcript Sharing & Bot Import/Export ---
	chatsListResp := callRPC(t, handler, aliceTok, "bot.chats.list", map[string]any{
		"bot_id": aliceBot.BotID,
	})
	if chatsListResp.Error != nil {
		t.Fatalf("bot.chats.list failed: %+v", chatsListResp.Error)
	}
	var chatsListOut struct {
		Sessions []bot.BotSharedChatSession `json:"sessions"`
	}
	_ = json.Unmarshal(chatsListResp.Result, &chatsListOut)
	if len(chatsListOut.Sessions) != 1 || len(chatsListOut.Sessions[0].Messages) != 3 {
		t.Fatalf("expected 1 session with 3 text messages, got %+v", chatsListOut.Sessions)
	}
	if strings.Contains(chatsListOut.Sessions[0].Messages[0].Content, aliceBYOK) {
		t.Fatalf("expected user BYOK key to be redacted from shared chats, got %q", chatsListOut.Sessions[0].Messages[0].Content)
	}

	// Publish share code with selected message IDs (`u1` and `a2`)
	pubResp := callRPC(t, handler, aliceTok, "bot.share.publish", map[string]any{
		"bot_id":      aliceBot.BotID,
		"message_ids": []string{u1.ID, a2.ID},
	})
	if pubResp.Error != nil {
		t.Fatalf("bot.share.publish with chats failed: %+v", pubResp.Error)
	}
	var pubOut struct {
		Code         string `json:"code"`
		ChatMessages int    `json:"chat_messages"`
	}
	_ = json.Unmarshal(pubResp.Result, &pubOut)
	if pubOut.Code == "" || pubOut.ChatMessages != 2 {
		t.Fatalf("expected share code with 2 chat messages, got %+v", pubOut)
	}

	// Bob previews & imports Alice's shared Bot WITH chat transcript
	prevResp := callRPC(t, handler, bobTok, "bot.share.preview", map[string]any{"code": pubOut.Code})
	if prevResp.Error != nil {
		t.Fatalf("bot.share.preview failed: %+v", prevResp.Error)
	}
	var prevOut struct {
		ChatMessages int                `json:"chat_messages"`
		Package      bot.BotSpecPackage `json:"package"`
	}
	_ = json.Unmarshal(prevResp.Result, &prevOut)
	if prevOut.ChatMessages != 2 || len(prevOut.Package.Chats) != 1 {
		t.Fatalf("expected 2 chat messages in share preview, got %+v", prevOut)
	}

	impResp := callRPC(t, handler, bobTok, "bot.share.import", map[string]any{
		"code":          pubOut.Code,
		"include_chats": true,
	})
	if impResp.Error != nil {
		t.Fatalf("bot.share.import failed: %+v", impResp.Error)
	}
	var bobBot bot.Bot
	_ = json.Unmarshal(impResp.Result, &bobBot)

	bobMsgs, err := st.ListMessages(ctx, bobBot.SessionID, agent.SenderUser, "", 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(bobMsgs) != 2 {
		t.Fatalf("expected 2 shared chat messages imported into Bob's Bot session, got %+v", bobMsgs)
	}
	var in, out []string
	for _, m := range bobMsgs {
		if m.Direction == "in" {
			in = append(in, m.Text)
		} else {
			out = append(out, m.Text)
		}
	}
	if len(in) != 1 || len(out) != 1 || strings.Contains(in[0], aliceBYOK) || !strings.Contains(in[0], "请分析模块依赖") || !strings.Contains(out[0], "核心依赖无环") {
		t.Fatalf("unexpected imported chat messages: %+v", bobMsgs)
	}
	if bobSess, _ := st.GetSession(ctx, bobBot.SessionID); !strings.Contains(bobSess.Notes, "核心依赖无环") || strings.Contains(bobSess.Notes, aliceBYOK) {
		t.Fatalf("expected the imported conversation in the employee's notes, got %q", bobSess.Notes)
	}
}
