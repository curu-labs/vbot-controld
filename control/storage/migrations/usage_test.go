package migrations_test

import (
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/tenant"
)

func TestUsageLedgerRollback(t *testing.T) {
	for name, pg := range map[string]bool{"SQLite": false, "PostgreSQL": true} {
		t.Run(name, func(t *testing.T) {
			db := database(t, pg)
			st, err := bot.NewSQLStore(db, pg)
			if err != nil {
				t.Fatal(err)
			}
			ctx := t.Context()
			caller := tenant.Principal{OrgID: "test", UserID: "alice"}
			employee, err := st.CreateBot(ctx, caller, "s", bot.CreateBotInput{Name: "账单测试"})
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			in := bot.RecordUsageCallInput{SessionID: "s", Model: "one", InputTokens: 100, CacheReadTokens: 20, OutputTokens: 12, Now: now}
			for _, p := range []llm.Purpose{llm.PurposeMain, llm.PurposeCompact, llm.PurposeMemory} {
				in.Purpose = p
				if err = st.RecordSessionCallUsage(ctx, in); err != nil {
					t.Fatal(err)
				}
			}
			if _, err = db.Exec("ALTER TABLE bot_usage_daily RENAME TO missing_daily"); err != nil {
				t.Fatal(err)
			}
			if err = st.RecordSessionCallUsage(ctx, in); err == nil {
				t.Fatal("expected daily write failure")
			}
			if _, err = db.Exec("ALTER TABLE missing_daily RENAME TO bot_usage_daily"); err != nil {
				t.Fatal(err)
			}
			daily, err := st.GetBotUsageSummary(ctx, caller, employee.BotID, now)
			if err != nil {
				t.Fatal(err)
			}
			report, err := st.QueryUserUsage(ctx, caller, "24h", "", "", 480, now)
			if err != nil || report.Totals.Total != 336 || report.Totals.CacheRead != 60 || report.Totals.Total != daily.TodayTotalTokens || daily.TodayTurns != 3 || len(report.ByPurpose) != 3 || len(report.Cells) != 3 {
				t.Fatalf("daily=%+v report=%+v error=%v", daily, report, err)
			}
		})
	}
}
