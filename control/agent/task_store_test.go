package agent

import (
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/control/api"
)

func TestTaskLeaseExpiryAndAtomicNotification(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := t.Context()
	s := h.rt.Store()
	job, err := s.CreateTask(ctx, Task{SessionID: h.sess.SessionID, Kind: api.TaskRunnerTool, runnerID: "vm", runnerLease: "a", foreground: true, pollUntil: 1000})
	if err != nil {
		t.Fatal(err)
	}
	if jobs, _ := s.ListTasks(ctx, h.sess.SessionID, 10); len(jobs) != 0 {
		t.Fatal("foreground task exposed")
	}
	if _, ok := s.claimTask(ctx, job, 999); ok {
		t.Fatal("premature claim")
	}
	old, ok := s.claimTask(ctx, job, 1000)
	if !ok || old.foreground {
		t.Fatal("did not take over")
	}
	if _, ok := s.claimTask(ctx, job, 1001); ok {
		t.Fatal("overlapping leases")
	}
	if !s.requestStop(ctx, old) {
		t.Fatal("stop was lost")
	}
	fresh, ok := s.claimTask(ctx, old, old.pollUntil+1)
	if !ok || !fresh.CancelRequested {
		t.Fatal("cancel not durable")
	}
	if err := s.saveProgress(ctx, old, 0); err == nil {
		t.Fatal("expired owner updated progress")
	}
	if won, err := s.finishAndNotify(ctx, old, taskFailed, "late", false); err != nil || won {
		t.Fatal("stale finalizer", err)
	}
	if _, err = s.db.Exec("CREATE TRIGGER broken_notification BEFORE INSERT ON agent_inbox BEGIN SELECT RAISE(ABORT,'full'); END"); err != nil {
		t.Fatal(err)
	}
	if won, err := s.finishAndNotify(ctx, fresh, taskCancelled, "done", true); err == nil || won {
		t.Fatal("expected inbox failure")
	}
	current, err := s.GetTask(ctx, job.Handle)
	if err != nil || current.Status != taskRunning {
		t.Fatalf("terminal state leaked after rollback: %+v %v", current, err)
	}
	if _, err = s.db.Exec("DROP TRIGGER broken_notification"); err != nil {
		t.Fatal(err)
	}
	var group sync.WaitGroup
	winners := make(chan bool, 12)
	for range 12 {
		group.Go(func() {
			won, err := s.finishAndNotify(ctx, fresh, taskCancelled, "done", true)
			if err != nil {
				t.Error(err)
			}
			if won {
				winners <- true
			}
		})
	}
	group.Wait()
	if len(winners) != 1 {
		t.Fatalf("winners %d", len(winners))
	}
	items, err := s.PendingInbox(ctx, job.SessionID)
	if err != nil || len(items) != 1 || !items[0].Taint || !strings.Contains(items[0].Text, "已取消") {
		t.Fatalf("notification %+v %v", items, err)
	}
	if s.workspaceBusy(ctx, job.SessionID, "vm") {
		t.Fatal("workspace not released")
	}
}

func TestTaskQueueDoesNotStarve(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := t.Context()
	s := h.rt.Store()
	for range 201 {
		if _, err := s.CreateTask(ctx, Task{Kind: api.TaskRunnerTool, SessionID: h.sess.SessionID}); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	h.rt.pollTasks(ctx, now)
	due, err := s.dueTasks(ctx, now.UnixMilli())
	if err != nil || len(due) != 1 {
		t.Fatalf("due=%d err=%v", len(due), err)
	}
}
