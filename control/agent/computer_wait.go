package agent

import (
	"context"
	"encoding/json"
	"log"
)

const (
	waitingCloud = "waiting_cloud"
	cloudSender  = "system:cloud"
	cloudNotice  = "云电脑已重新连接。核对原委托和最新消息，仅继续仍然需要且此前未执行的部分。已取消或已完成的工作不再执行。重新检查权限、文件状态和审批，不复用旧审批。"
)

// Park a single system notification, never a command or a prior approval.
// The ordinary inbox and scheduler ignore it until this cloud runner connects.
// The partial answer and other calls in this run can proceed immediately.
func (r *Runtime) awaitComputer(ctx context.Context, st *runState) bool {
	s := st.sess
	if s.RunnerID == "" || (!st.owed && !st.spoke) || ctx.Err() != nil {
		return false
	}
	runner, _ := json.Marshal(s.RunnerID)
	now := nowMs()
	_, err := r.store.exec(ctx, `INSERT INTO agent_inbox
		(id, session_id, kind, sender, text, data_json, taint, deliver_at_ms, dedupe_key, status, created_at_ms)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (dedupe_key) WHERE dedupe_key <> '' DO NOTHING`,
		newID("in_"), s.SessionID, KindSystem, cloudSender, cloudNotice, string(runner), boolInt(st.tainted),
		now, "cloud-wait:"+s.SessionID, waitingCloud, now)
	if err != nil {
		log.Printf("agent: store cloud wait for %s: %v", s.SessionID, err)
		return false
	}
	// Close the gap between the failed preflight and registering the wait.
	if r.host.PrepareComputer(ctx, s, st.runID, false) == nil {
		r.resumeComputer(ctx, s.OrgID, s.UserID, s.RunnerID)
	}
	return true
}

func (r *Runtime) resumeComputer(ctx context.Context, orgID, userID, runnerID string) {
	ids, err := r.store.releaseComputerWait(ctx, orgID, userID, runnerID)
	if err != nil {
		log.Printf("agent: release cloud wait: %v", err)
		return
	}
	for _, id := range ids {
		r.Wake(id)
	}
}

func (s *Store) releaseComputerWait(ctx context.Context, orgID, userID, runnerID string) ([]string, error) {
	runner, _ := json.Marshal(runnerID)
	rows, err := s.db.QueryContext(ctx, s.rebind(`UPDATE agent_inbox SET status=?, deliver_at_ms=?, dedupe_key=''
		WHERE status=? AND sender=? AND data_json=? AND session_id IN (
			SELECT session_id FROM agent_sessions WHERE org_id=? AND user_id=? AND runner_id=? AND cancel_requested=0)
		RETURNING session_id`), statusPending, nowMs(), waitingCloud, cloudSender, string(runner), orgID, userID, runnerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// A new user message or cancellation supersedes any older recovery notice,
// including one just released on another pod.
func (s *Store) clearComputerWait(ctx context.Context, sessionID string) error {
	_, err := s.exec(ctx, `UPDATE agent_inbox SET status=?, dedupe_key='' WHERE session_id=? AND sender=? AND status IN (?, ?)`,
		statusCancelled, sessionID, cloudSender, waitingCloud, statusPending)
	return err
}
