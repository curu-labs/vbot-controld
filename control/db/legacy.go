package db

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"gorm.io/gorm"
)

// importLegacy projects pre-`agent_sessions` legacy tables (`sessions`, `entries`,
// `pending_messages`, `turn_checkpoints`, `session_waits`) into the digital-employee
// runtime tables inside the active migration transaction. Original legacy tables are
// left untouched; any cross-tenant inconsistency or malformed JSON fails closed and
// rolls back the entire migration transaction.
func importLegacy(tx *gorm.DB, isPostgres bool) error {
	query := `SELECT name FROM sqlite_master WHERE type='table'`
	if isPostgres {
		query = `SELECT table_name FROM information_schema.tables WHERE table_schema=current_schema()`
	}
	var tableNames []string
	if err := tx.Raw(query).Scan(&tableNames).Error; err != nil {
		return err
	}
	exists := make(map[string]bool, len(tableNames))
	for _, n := range tableNames {
		exists[n] = true
	}
	if !exists["sessions"] {
		return nil
	}

	var bad int64
	if err := tx.Raw(`SELECT COUNT(*) FROM bots b JOIN sessions s ON b.session_id=s.session_id
        LEFT JOIN agent_sessions a ON a.session_id=b.session_id
        WHERE s.org_id<>b.org_id OR s.user_id<>b.user_id OR s.is_sidechain<>0
        OR a.org_id<>b.org_id OR a.user_id<>b.user_id OR (a.bot_id<>'' AND a.bot_id<>b.bot_id)`).Scan(&bad).Error; err != nil {
		return err
	}
	if bad != 0 {
		return fmt.Errorf("%d inconsistent bot/session owners or sidechains, reconcile before migration", bad)
	}

	if err := tx.Exec(`INSERT INTO agent_sessions(session_id,org_id,user_id,bot_id,runner_id,model,created_at_ms,updated_at_ms)
        SELECT s.session_id,s.org_id,s.user_id,b.bot_id,COALESCE(NULLIF(b.runner_id,''),s.runner_id),
        COALESCE(NULLIF(b.model,''),s.model),s.created_at_ms,b.updated_at_ms
        FROM sessions s JOIN bots b ON b.session_id=s.session_id
        WHERE s.is_sidechain=0 ON CONFLICT(session_id) DO NOTHING`).Error; err != nil {
		return err
	}
	if err := tx.Exec(`UPDATE agent_sessions SET bot_id=(SELECT b.bot_id FROM bots b WHERE b.session_id=agent_sessions.session_id)
        WHERE bot_id='' AND session_id IN (SELECT b.session_id FROM bots b JOIN sessions s ON b.session_id=s.session_id)`).Error; err != nil {
		return err
	}

	if exists["entries"] {
		if err := importLegacyTranscript(tx); err != nil {
			return err
		}
	}

	now := time.Now().UnixMilli()
	if exists["pending_messages"] {
		if err := tx.Exec(`INSERT INTO agent_inbox(id,session_id,kind,sender,text,taint,deliver_at_ms,dedupe_key,status,created_at_ms)
            SELECT 'legacy_'||p.message_id,p.session_id,'message','user',p.prompt,1,?,'legacy:'||p.message_id,'pending',?
            FROM pending_messages p JOIN bots b ON b.session_id=p.session_id JOIN sessions s ON s.session_id=b.session_id
            ORDER BY CASE priority WHEN 'now' THEN 0 WHEN 'later' THEN 2 ELSE 1 END,seq_order`, now, now).Error; err != nil {
			return err
		}
		if err := tx.Exec(`INSERT INTO agent_messages(id,session_id,direction,peer,text,created_at_ms)
            SELECT 'm_legacy_'||p.message_id,p.session_id,'in','user',p.prompt,?
            FROM pending_messages p JOIN bots b ON b.session_id=p.session_id JOIN sessions s ON s.session_id=b.session_id`, now).Error; err != nil {
			return err
		}
	}

	for _, source := range []struct{ table, id, kind string }{
		{"turn_checkpoints", "gate_id", "gate_kind"},
		{"session_waits", "wait_id", "event_kind"},
	} {
		if !exists[source.table] {
			continue
		}
		type gate struct {
			Session string `gorm:"column:session_id"`
			ID      string `gorm:"column:gate_ref"`
			Kind    string `gorm:"column:kind_ref"`
		}
		var gates []gate
		q := `SELECT p.session_id AS session_id, p.` + source.id + ` AS gate_ref, p.` + source.kind + ` AS kind_ref
              FROM ` + source.table + ` p
              JOIN bots b ON b.session_id=p.session_id AND b.org_id=p.org_id AND b.user_id=p.user_id
              JOIN sessions s ON s.session_id=b.session_id`
		if err := tx.Raw(q).Scan(&gates).Error; err != nil {
			return err
		}
		for _, g := range gates {
			id := "legacy_" + source.table + "_" + g.ID
			question := "升级前的待办（" + g.Kind + "，编号 " + g.ID + "）已暂停。请核对执行结果。如需继续，请重新描述任务。"
			preview, err := json.Marshal(map[string]any{"kind": "questions", "questions": []map[string]any{
				{"id": "next", "input_type": "text", "question": question},
			}})
			if err != nil {
				return err
			}
			if err := tx.Exec(`INSERT INTO agent_actions(id,session_id,kind,tool_call_id,tool_name,args_json,reason,preview_json,tainted,status,created_at_ms)
                VALUES (?,?,'question',?,'AskUserQuestion','{}',?,?,1,'pending',?)`,
				id, g.Session, id, question, string(preview), now).Error; err != nil {
				return err
			}
		}
	}
	return nil
}

func importLegacyTranscript(tx *gorm.DB) error {
	if err := tx.Exec(`INSERT INTO agent_entries(session_id,seq,run_id,role,kind,blocks_json,created_at_ms)
        SELECT e.session_id,ROW_NUMBER() OVER(PARTITION BY e.session_id ORDER BY e.seq_order),e.turn_id,e.role,'legacy',e.blocks_json,e.created_at_ms
        FROM entries e JOIN bots b ON b.session_id=e.session_id JOIN sessions s ON s.session_id=b.session_id
        WHERE NOT EXISTS(SELECT 1 FROM agent_entries a WHERE a.session_id=e.session_id)`).Error; err != nil {
		return err
	}
	if err := tx.Exec(`UPDATE agent_sessions SET window_start_seq=(SELECT MAX(seq)+1 FROM agent_entries e WHERE e.session_id=agent_sessions.session_id)
        WHERE session_id IN (SELECT session_id FROM agent_entries WHERE kind='legacy')`).Error; err != nil {
		return err
	}

	var after int64
	for {
		type entryRow struct {
			SeqOrder int64  `gorm:"column:seq_order"`
			ID       string `gorm:"column:id"`
			Session  string `gorm:"column:session_id"`
			Role     string `gorm:"column:role"`
			Blocks   string `gorm:"column:blocks_json"`
			Created  int64  `gorm:"column:created_at_ms"`
		}
		var batch []entryRow
		if err := tx.Raw(`SELECT e.seq_order,e.id,e.session_id,e.role,e.blocks_json,e.created_at_ms
            FROM entries e JOIN bots b ON b.session_id=e.session_id JOIN sessions s ON s.session_id=b.session_id
            WHERE e.seq_order > ? AND e.role IN ('user','assistant') ORDER BY e.seq_order LIMIT 256`, after).Scan(&batch).Error; err != nil {
			return err
		}
		if len(batch) == 0 {
			return nil
		}
		after = batch[len(batch)-1].SeqOrder
		for _, e := range batch {
			var blocks []struct{ Type, Text string }
			if err := json.Unmarshal([]byte(e.Blocks), &blocks); err != nil {
				return fmt.Errorf("legacy entry %s: %w", e.ID, err)
			}
			var parts []string
			for _, b := range blocks {
				if b.Type == "text" && b.Text != "" {
					parts = append(parts, b.Text)
				}
			}
			if len(parts) == 0 {
				continue
			}
			direction := "in"
			if e.Role == "assistant" {
				direction = "out"
			}
			if err := tx.Exec(`INSERT INTO agent_messages(id,session_id,direction,peer,text,created_at_ms)
                VALUES (?,?,?,'user',?,?)`, "legacy_"+e.ID, e.Session, direction, strings.Join(parts, "\n"), e.Created).Error; err != nil {
				return err
			}
		}
	}
}
