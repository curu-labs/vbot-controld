package devices

import (
	"context"
	"testing"
	"time"

	controldb "github.com/curu-labs/vbot-controld/control/db"
)

func TestTakeoverLeaseLifecycle(t *testing.T) {
	ctx := context.Background()
	gdb, rawDB, _, err := controldb.Open(ctx, controldb.Config{
		DSN: "file:" + t.Name() + "?mode=memory&cache=shared",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rawDB.Close()
	c, err := NewCoordinator(gdb, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	if _, err := c.Acquire(ctx, "b1", "s1", "win_a", "https://sso", t0); err != nil {
		t.Fatal(err)
	}
	if !c.IsTakenOver(ctx, "b1", t0) || c.IsTakenOver(ctx, "b2", t0) {
		t.Fatal("taken-over state")
	}
	if _, ok, _ := c.Touch(ctx, "b1", "win_b", t0); ok {
		t.Fatal("another window touched the lease")
	}
	if ok, _ := c.Release(ctx, "b1", "win_b"); ok {
		t.Fatal("another window released the lease")
	}
	l, ok, _ := c.Touch(ctx, "b1", "win_a", t0.Add(30*time.Second))
	if !ok || l.LeaseUntilMs != t0.Add(90*time.Second).UnixMilli() || l.TargetURL != "https://sso" {
		t.Fatalf("touch %+v %v", l, ok)
	}

	// Idle past the timeout: the lease lapses once, the row stays.
	late := t0.Add(2 * time.Minute)
	idle, err := c.ReapIdle(ctx, late)
	if err != nil || len(idle) != 1 || idle[0].BotID != "b1" || idle[0].SessionID != "s1" {
		t.Fatalf("reap %+v %v", idle, err)
	}
	if again, _ := c.ReapIdle(ctx, late); len(again) != 0 {
		t.Fatalf("reaped twice: %+v", again)
	}
	if c.IsTakenOver(ctx, "b1", late) {
		t.Fatal("an idle lease still blocks the employee")
	}
	if _, ok, _ := c.Touch(ctx, "b1", "win_a", late); ok {
		t.Fatal("touched a lapsed lease")
	}
	// The user can still hand it back from the same window.
	if ok, _ := c.Release(ctx, "b1", "win_a"); !ok {
		t.Fatal("late release refused")
	}
	if ok, _ := c.Release(ctx, "b1", "win_a"); ok {
		t.Fatal("released twice")
	}
}
