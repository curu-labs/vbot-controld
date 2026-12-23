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
	if _, ok := s.claimTask(ctx, job, 999, scheduledPoll); ok {
		t.Fatal("premature claim")
	}
	old, ok := s.claimTask(ctx, job, 1000, scheduledPoll)
	if !ok || old.foreground {
		t.Fatal("did not take over")
	}
	if _, ok := s.claimTask(ctx, job, 1001, scheduledPoll); ok {
		t.Fatal("overlapping leases")
	}
	if !s.requestStop(ctx, old) {
		t.Fatal("stop was lost")
	}
	fresh, ok := s.claimTask(ctx, old, old.pollUntil+1, scheduledPoll)
	if !ok || !fresh.CancelRequested {
		t.Fatal("cancel not durable")
	}
	if err := s.saveProgress(ctx, old, 0); err == nil {
		t.Fatal("expired owner updated progress")
	}
	if won, err := s.finishAndNotify(ctx, old, taskFailed, "late", false); err != nil || won {
		t.Fatal("stale finalizer", err)
	}
	if err = s.gdb.Exec("CREATE TRIGGER broken_notification BEFORE INSERT ON agent_inbox BEGIN SELECT RAISE(ABORT,'full'); END").Error; err != nil {
		t.Fatal(err)
	}
	if won, err := s.finishAndNotify(ctx, fresh, taskCancelled, "done", true); err == nil || won {
		t.Fatal("expected inbox failure")
	}
	current, err := s.GetTask(ctx, job.Handle)
	if err != nil || current.Status != taskRunning {
		t.Fatalf("terminal state leaked after rollback: %+v %v", current, err)
	}
	if err = s.gdb.Exec("DROP TRIGGER broken_notification").Error; err != nil {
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

func TestRemotePollIntervalSurvivesLeaseRelease(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := t.Context()
	s := h.rt.Store()
	job, err := s.CreateTask(ctx, Task{SessionID: h.sess.SessionID, Kind: api.TaskVCoder, RemoteID: "remote"})
	if err != nil {
		t.Fatal(err)
	}
	first, ok := s.claimTask(ctx, job, 1000, scheduledPoll)
	if !ok {
		t.Fatal("first poll failed")
	}
	if _, ok := s.claimTask(ctx, first, 1050, immediatePoll); ok {
		t.Fatal("callback bypassed an active lease")
	}
	if err := s.saveProgress(ctx, first, 1100); err != nil {
		t.Fatal(err)
	}
	if due, err := s.dueTasks(ctx, 15999); err != nil || len(due) != 0 {
		t.Fatalf("early poll after lease release: %+v %v", due, err)
	}
	current, err := s.GetTask(ctx, job.Handle)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s.claimTask(ctx, current, 15999, scheduledPoll); ok {
		t.Fatal("scheduled claim bypassed the interval")
	}
	if _, ok := s.claimTask(ctx, current, 16000, scheduledPoll); !ok {
		t.Fatal("task did not become due")
	}
}

func TestHasRunningTaskOnRunner_CoversForegroundSessionLease(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := t.Context()
	s := h.rt.Store()
	runnerID := h.sess.RunnerID

	if s.HasRunningTaskOnRunner(ctx, runnerID) {
		t.Fatal("idle session without tasks should not be reported busy")
	}

	ok, err := s.TryAcquire(ctx, h.sess.SessionID, "pod-a", 60_000)
	if err != nil || !ok {
		t.Fatalf("TryAcquire: ok=%v err=%v", ok, err)
	}
	if !s.HasRunningTaskOnRunner(ctx, runnerID) {
		t.Fatal("foreground session with live lease must be reported busy")
	}

	if err := s.Release(ctx, h.sess.SessionID, "pod-a"); err != nil {
		t.Fatalf("Release: %v", err)
	}
	if s.HasRunningTaskOnRunner(ctx, runnerID) {
		t.Fatal("released session should no longer be reported busy")
	}

	// Expired zombie lease from a crashed pod must not block hibernation indefinitely.
	if err := s.gdb.WithContext(ctx).
		Table("agent_sessions").
		Where("session_id = ?", h.sess.SessionID).
		Updates(map[string]any{"loop_owner": "crashed-pod", "lease_until_ms": nowMs() - 1000}).Error; err != nil {
		t.Fatalf("seed expired lease: %v", err)
	}
	if s.HasRunningTaskOnRunner(ctx, runnerID) {
		t.Fatal("expired zombie session lease must not be reported busy")
	}
}
