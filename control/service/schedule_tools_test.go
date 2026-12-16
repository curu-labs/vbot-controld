package service

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestParseScheduleCreateArgsModes(t *testing.T) {
	loc := time.FixedZone("CST", 8*3600)
	now := time.Date(2026, 12, 14, 16, 38, 0, 0, loc)

	t.Run("after_minutes one-time", func(t *testing.T) {
		raw := json.RawMessage(`{"name":"打招呼","after_minutes":5,"prompt":"对用户说你好"}`)
		parsed, err := parseScheduleCreateArgs("bot_1", raw, now)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		wantMs := now.Add(5 * time.Minute).UnixMilli()
		if parsed.input.OnceAtMs != wantMs {
			t.Fatalf("OnceAtMs = %d, want %d", parsed.input.OnceAtMs, wantMs)
		}
		if parsed.input.CronExpr != "" || parsed.input.IntervalMinutes != 0 {
			t.Fatalf("unexpected cron/interval fields: %+v", parsed.input)
		}
		if !strings.Contains(parsed.reason, "5 分钟后") {
			t.Fatalf("expected human reason, got %q", parsed.reason)
		}
	})

	t.Run("once_at local datetime", func(t *testing.T) {
		raw := json.RawMessage(`{"name":"会议提醒","once_at":"2026-12-14 17:00","prompt":"提醒开会"}`)
		parsed, err := parseScheduleCreateArgs("bot_1", raw, now)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		wantMs := time.Date(2026, 12, 14, 17, 0, 0, 0, loc).UnixMilli()
		if parsed.input.OnceAtMs != wantMs {
			t.Fatalf("OnceAtMs = %d, want %d", parsed.input.OnceAtMs, wantMs)
		}
	})

	t.Run("interval_minutes", func(t *testing.T) {
		raw := json.RawMessage(`{"name":"巡检","interval_minutes":10,"prompt":"检查服务状态"}`)
		parsed, err := parseScheduleCreateArgs("bot_1", raw, now)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if parsed.input.IntervalMinutes != 10 {
			t.Fatalf("IntervalMinutes = %d, want 10", parsed.input.IntervalMinutes)
		}
	})

	t.Run("cron_expr", func(t *testing.T) {
		raw := json.RawMessage(`{"name":"早报","cron_expr":"0 9 * * 1-5","prompt":"整理早报"}`)
		parsed, err := parseScheduleCreateArgs("bot_1", raw, now)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if parsed.input.CronExpr != "0 9 * * 1-5" {
			t.Fatalf("CronExpr = %q", parsed.input.CronExpr)
		}
	})

	t.Run("validation errors", func(t *testing.T) {
		cases := []string{
			`{"name":"x","prompt":"hi"}`,
			`{"name":"x","interval_minutes":2,"prompt":"hi"}`,
			`{"name":"x","once_at":"2026-12-14 16:30","prompt":"hi"}`,
			`{"name":"x","cron_expr":"0 9 * * *","interval_minutes":10,"prompt":"hi"}`,
			`{"name":"x","after_minutes":0,"prompt":"hi"}`,
		}
		for _, raw := range cases {
			if _, err := parseScheduleCreateArgs("bot_1", json.RawMessage(raw), now); err == nil {
				t.Fatalf("expected error for %s", raw)
			}
		}
	})
}
