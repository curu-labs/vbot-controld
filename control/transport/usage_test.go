package transport

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/vault"
	"github.com/curu-labs/vbot-controld/tenant"
)

func TestUserUsageSummary_CrossBotParityTimezoneAndValidation(t *testing.T) {
	authn := tenant.NewAuthenticator("vbot7-test-secret")
	exp := time.Now().Add(time.Hour).Unix()
	alicePrin := tenant.Principal{OrgID: "org_acme", UserID: "user_alice", ExpUnix: exp}
	aliceTok, _ := authn.SignToken(alicePrin)

	cp := newTestCP(t, nil, nil, nil, authn)
	cp.SetVault(vault.New("vbot7-vault"))
	handler := cp.Handler()

	// Create 3 Bots (and later delete Bot C to test `_deleted` aggregation too!)
	createBot := func(name string) bot.Bot {
		resp := callRPC(t, handler, aliceTok, "bot.create", map[string]any{"name": name})
		if resp.Error != nil {
			t.Fatalf("bot.create %s: %+v", name, resp.Error)
		}
		var b bot.Bot
		_ = json.Unmarshal(resp.Result, &b)
		return b
	}
	botA := createBot("总助A")
	botB := createBot("工程师B")
	botC := createBot("临时助手C")

	botsStore := cp.Bots
	now := time.Now().UTC().Truncate(time.Hour)
	// Choose a timestamp that falls on 2026-12-07 18:30 UTC == 2026-12-08 02:30 UTC+8!
	// This directly tests timezone offset bucketing across calendar days!
	crossMidnightUTC := time.Date(2026, 12, 7, 18, 30, 0, 0, time.UTC)
	sameDayUTC := time.Date(2026, 12, 8, 9, 15, 0, 0, time.UTC)

	botsStore.RecordSessionCallUsage(context.Background(), bot.RecordUsageCallInput{
		SessionID:       botA.SessionID,
		Model:           "claude-sonnet-4-5",
		InputTokens:     1200,
		CacheReadTokens: 400,
		OutputTokens:    300,
		Now:             crossMidnightUTC,
	})
	botsStore.RecordSessionCallUsage(context.Background(), bot.RecordUsageCallInput{
		SessionID: botB.SessionID,
		Model:     "gpt-5",
		Purpose:   "memory", InputTokens: 800,
		CacheReadTokens: 200,
		OutputTokens:    250,
		Now:             sameDayUTC,
	})
	botsStore.RecordSessionCallUsage(context.Background(), bot.RecordUsageCallInput{
		SessionID: botB.SessionID,
		Model:     "claude-sonnet-4-5",
		Purpose:   "compact", InputTokens: 500,
		CacheReadTokens: 100,
		OutputTokens:    150,
		Now:             sameDayUTC,
	})
	botsStore.RecordSessionCallUsage(context.Background(), bot.RecordUsageCallInput{
		SessionID:       botC.SessionID,
		Model:           "gpt-5",
		InputTokens:     300,
		CacheReadTokens: 0,
		OutputTokens:    100,
		Now:             now.Add(-2 * time.Hour),
	})

	// Delete Bot C to verify deleted-Bot merging doesn't drop usage
	delResp := callRPC(t, handler, aliceTok, "bot.delete", map[string]any{"bot_id": botC.BotID, "force": true})
	if delResp.Error != nil {
		t.Fatalf("bot.delete C: %+v", delResp.Error)
	}

	// 1. Criterion 1 & 2: Sum of `by_time`, `by_model`, `by_bot`, and `cells` MUST match,
	// AND per-Bot totals in `by_bot` MUST match each Bot's individual usage sum!
	rep30, err := botsStore.QueryUserUsage(context.Background(), alicePrin, "custom", "2026-12-01", "2026-12-31", 480, sameDayUTC)
	if err != nil {
		t.Fatalf("QueryUserUsage custom: %v", err)
	}
	sumRows := func(rows []bot.UsageRow) (in, cache, out, calls int64) {
		for _, r := range rows {
			in += r.Input
			cache += r.CacheRead
			out += r.Output
			calls += r.Calls
		}
		return
	}
	tIn, tCache, tOut, tCalls := sumRows(rep30.ByTime)
	pIn, pCache, pOut, pCalls := sumRows(rep30.ByPurpose)
	if len(rep30.ByPurpose) != 3 || pIn != tIn || pCache != tCache || pOut != tOut || pCalls != tCalls {
		t.Fatalf("usage by purpose: %+v", rep30.ByPurpose)
	}
	mIn, mCache, mOut, mCalls := sumRows(rep30.ByModel)
	bIn, bCache, bOut, bCalls := sumRows(rep30.ByBot)
	var cIn, cCache, cOut, cCalls int64
	for _, c := range rep30.Cells {
		cIn += c.Input
		cCache += c.CacheRead
		cOut += c.Output
		cCalls += c.Calls
	}
	if tIn != mIn || tIn != bIn || tIn != cIn || tOut != mOut || tOut != bOut || tOut != cOut || tCalls != mCalls || tCalls != bCalls || tCalls != cCalls || tCache != mCache || tCache != bCache || tCache != cCache {
		t.Fatalf("mismatch across summaries: time=(%d,%d,%d) model=(%d,%d,%d) bot=(%d,%d,%d) cells=(%d,%d,%d)",
			tIn, tOut, tCalls, mIn, mOut, mCalls, bIn, bOut, bCalls, cIn, cOut, cCalls)
	}

	// Verify per-Bot totals in `by_bot` equal each live Bot's individual `GetBotUsageSummary` total!
	indA, _ := botsStore.GetBotUsageSummary(context.Background(), alicePrin, botA.BotID, sameDayUTC)
	indB, _ := botsStore.GetBotUsageSummary(context.Background(), alicePrin, botB.BotID, sameDayUTC)
	byBotTotals := map[string]int64{}
	for _, r := range rep30.ByBot {
		byBotTotals[r.Key] = r.Total
	}
	if byBotTotals[botA.BotID] != indA.TotalTokens7d || byBotTotals[botB.BotID] != indB.TotalTokens7d {
		t.Fatalf("by_bot mismatch vs individual Bot usage: A=(%d vs %d), B=(%d vs %d)",
			byBotTotals[botA.BotID], indA.TotalTokens7d, byBotTotals[botB.BotID], indB.TotalTokens7d)
	}

	// 2. Criterion 3: Timezone offset MUST take effect!
	// `crossMidnightUTC` is 2026-12-07 18:30 UTC == 2026-12-08 02:30 UTC+8 (tz=480):
	// Querying custom date 2026-12-08..2026-12-08 with tz=0 excludes it; with tz=480 includes it!
	repUTC, err := botsStore.QueryUserUsage(context.Background(), alicePrin, "custom", "2026-12-08", "2026-12-08", 0, sameDayUTC)
	if err != nil {
		t.Fatal(err)
	}
	repCST, err := botsStore.QueryUserUsage(context.Background(), alicePrin, "custom", "2026-12-08", "2026-12-08", 480, sameDayUTC)
	if err != nil {
		t.Fatal(err)
	}
	if repUTC.Totals.Calls != 2 || repCST.Totals.Calls != 3 {
		t.Fatalf("expected tz=0 to find 2 calls on 2026-12-08 and tz=480 to find 3 calls, got UTC=%d CST=%d",
			repUTC.Totals.Calls, repCST.Totals.Calls)
	}

	// 3. Criterion 4: Invalid dates or ranges MUST return HTTP 400 on GET /api/v1/user/usage!
	for _, badQuery := range []string{
		"/api/v1/user/usage?range=custom&from=2026-02-30&to=2026-03-01",
		"/api/v1/user/usage?range=custom&from=2026-12-10&to=2026-12-08",
		"/api/v1/user/usage?range=custom&from=2024-01-01&to=2026-12-08",
		"/api/v1/user/usage?range=invalid_range",
		"/api/v1/user/usage?range=custom&from=not-a-date&to=2026-12-08",
	} {
		req := httptest.NewRequest(http.MethodGet, badQuery, nil)
		req.Header.Set("Authorization", "Bearer "+aliceTok)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected HTTP 400 for %q, got %d: %s", badQuery, rec.Code, rec.Body.String())
		}
	}

	// Valid HTTP GET /api/v1/user/usage?range=7d&tz=480 returns 200
	okReq := httptest.NewRequest(http.MethodGet, "/api/v1/user/usage?range=7d&tz=480", nil)
	okReq.Header.Set("Authorization", "Bearer "+aliceTok)
	okRec := httptest.NewRecorder()
	handler.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK {
		t.Fatalf("expected HTTP 200 for /api/usage?range=7d&tz=480, got %d: %s", okRec.Code, okRec.Body.String())
	}
}
