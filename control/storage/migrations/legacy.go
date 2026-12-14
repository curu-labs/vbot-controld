package migrations

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// importLegacy is a one-way projection. Keep the original tables intact:
// old tool calls, gates, leases and grants are never executable in the new
// runtime. Only a live bot with the same session and owner may see history.
func (m migration) importLegacy() error {
	query := `SELECT name FROM sqlite_master WHERE type='table'`
	if m.postgres {
		query = `SELECT table_name FROM information_schema.tables WHERE table_schema=current_schema()`
	}
	names, err := m.Query(query)
	if err != nil {
		return err
	}
	defer names.Close()
	exists := map[string]bool{}
	for names.Next() {
		var name string
		if err := names.Scan(&name); err != nil {
			return err
		}
		exists[name] = true
	}
	if err := names.Err(); err != nil {
		return err
	}
	if !exists["sessions"] {
		return nil
	}

	var bad int
	err = m.QueryRow(`SELECT COUNT(*) FROM bots b JOIN sessions s ON b.session_id=s.session_id
        LEFT JOIN agent_sessions a ON a.session_id=b.session_id
        WHERE s.org_id<>b.org_id OR s.user_id<>b.user_id OR s.is_sidechain<>0
        OR a.org_id<>b.org_id OR a.user_id<>b.user_id OR (a.bot_id<>'' AND a.bot_id<>b.bot_id)`).Scan(&bad)
	if err != nil {
		return err
	}
	if bad != 0 {
		return fmt.Errorf("%d inconsistent bot/session owners or sidechains, reconcile before migration", bad)
	}
	if _, err = m.Exec(`INSERT INTO agent_sessions(session_id,org_id,user_id,bot_id,runner_id,model,created_at_ms,updated_at_ms)
        SELECT s.session_id,s.org_id,s.user_id,b.bot_id,COALESCE(NULLIF(b.runner_id,''),s.runner_id),
        COALESCE(NULLIF(b.model,''),s.model),s.created_at_ms,b.updated_at_ms
        FROM sessions s JOIN bots b ON b.session_id=s.session_id
        WHERE s.is_sidechain=0 ON CONFLICT(session_id) DO NOTHING`); err != nil {
		return err
	}
	if _, err = m.Exec(`UPDATE agent_sessions SET bot_id=(SELECT b.bot_id FROM bots b WHERE b.session_id=agent_sessions.session_id)
        WHERE bot_id='' AND session_id IN (SELECT b.session_id FROM bots b JOIN sessions s ON b.session_id=s.session_id)`); err != nil {
		return err
	}

	// Project the complete display transcript, including earlier compacted
	// segments. Never feed an unpaired legacy tool call back to the model.
	if exists["entries"] {
		if err := m.transcript(); err != nil {
			return err
		}
	}
	now := time.Now().UnixMilli()
	if exists["pending_messages"] {
		// Inputs not yet claimed are distinct from checkpoints of started
		// operations. Mark them untrusted, with no inherited permissions.
		if _, err = m.Exec(`INSERT INTO agent_inbox(id,session_id,kind,sender,text,taint,deliver_at_ms,dedupe_key,status,created_at_ms)
            SELECT 'legacy_'||p.message_id,p.session_id,'message','user',p.prompt,1,$1,'legacy:'||p.message_id,'pending',$1
            FROM pending_messages p JOIN bots b ON b.session_id=p.session_id JOIN sessions s ON s.session_id=b.session_id
            ORDER BY CASE priority WHEN 'now' THEN 0 WHEN 'later' THEN 2 ELSE 1 END,seq_order`, now); err != nil {
			return err
		}
		if _, err = m.Exec(`INSERT INTO agent_messages(id,session_id,direction,peer,text,created_at_ms)
            SELECT 'm_legacy_'||p.message_id,p.session_id,'in','user',p.prompt,$1
            FROM pending_messages p JOIN bots b ON b.session_id=p.session_id JOIN sessions s ON s.session_id=b.session_id`, now); err != nil {
			return err
		}
	}
	for _, source := range []struct{ table, id, kind string }{
		{"turn_checkpoints", "gate_id", "gate_kind"}, {"session_waits", "wait_id", "event_kind"},
	} {
		if !exists[source.table] {
			continue
		}
		// Never import checkpoint payloads as executable arguments or copy
		// private credentials into user-visible previews.
		rows, err := m.Query(`SELECT p.session_id,p.` + source.id + `,p.` + source.kind + ` FROM ` + source.table + ` p
            JOIN bots b ON b.session_id=p.session_id AND b.org_id=p.org_id AND b.user_id=p.user_id
            JOIN sessions s ON s.session_id=b.session_id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		type gate struct{ session, id, kind string }
		var gates []gate
		for rows.Next() {
			var g gate
			if err := rows.Scan(&g.session, &g.id, &g.kind); err != nil {
				return err
			}
			gates = append(gates, g)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		for _, g := range gates {
			id := "legacy_" + source.table + "_" + g.id
			question := "升级前的待办（" + g.kind + "，编号 " + g.id + "）已暂停。请核对执行结果。如需继续，请重新描述任务。"
			preview, err := json.Marshal(map[string]any{"kind": "questions", "questions": []map[string]any{
				{"id": "next", "input_type": "text", "question": question},
			}})
			if err != nil {
				return err
			}
			if _, err = m.Exec(`INSERT INTO agent_actions(id,session_id,kind,tool_call_id,tool_name,args_json,reason,preview_json,tainted,status,created_at_ms)
                VALUES ($1,$2,'question',$1,'AskUserQuestion','{}',$3,$4,1,'pending',$5)`, id, g.session, question, string(preview), now); err != nil {
				return err
			}
		}
	}
	return nil
}

func (m migration) transcript() error {
	// Keep a live runtime's existing sequence numbers and context untouched.
	if _, err := m.Exec(`INSERT INTO agent_entries(session_id,seq,run_id,role,kind,blocks_json,created_at_ms)
        SELECT e.session_id,ROW_NUMBER() OVER(PARTITION BY e.session_id ORDER BY e.seq_order),e.turn_id,e.role,'legacy',e.blocks_json,e.created_at_ms
        FROM entries e JOIN bots b ON b.session_id=e.session_id JOIN sessions s ON s.session_id=b.session_id
        WHERE NOT EXISTS(SELECT 1 FROM agent_entries a WHERE a.session_id=e.session_id)`); err != nil {
		return err
	}
	if _, err := m.Exec(`UPDATE agent_sessions SET window_start_seq=(SELECT MAX(seq)+1 FROM agent_entries e WHERE e.session_id=agent_sessions.session_id)
        WHERE session_id IN (SELECT session_id FROM agent_entries WHERE kind='legacy')`); err != nil {
		return err
	}

	// Batch by the original global sequence. pgx cannot issue writes while
	// a query is reading rows on the same transaction.
	var after int64
	for {
		rows, err := m.Query(`SELECT e.seq_order,e.id,e.session_id,e.role,e.blocks_json,e.created_at_ms
            FROM entries e JOIN bots b ON b.session_id=e.session_id JOIN sessions s ON s.session_id=b.session_id
            WHERE e.seq_order>$1 AND e.role IN ('user','assistant') ORDER BY e.seq_order LIMIT 256`, after)
		if err != nil {
			return err
		}
		type entry struct {
			id, session, role, blocks string
			created                   int64
		}
		var batch []entry
		for rows.Next() {
			var e entry
			if err := rows.Scan(&after, &e.id, &e.session, &e.role, &e.blocks, &e.created); err != nil {
				rows.Close()
				return err
			}
			batch = append(batch, e)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if len(batch) == 0 {
			return nil
		}
		for _, e := range batch {
			var blocks []struct{ Type, Text string }
			if err := json.Unmarshal([]byte(e.blocks), &blocks); err != nil {
				return fmt.Errorf("legacy entry %s: %w", e.id, err)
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
			if e.role == "assistant" {
				direction = "out"
			}
			if _, err = m.Exec(`INSERT INTO agent_messages(id,session_id,direction,peer,text,created_at_ms)
                VALUES ($1,$2,$3,'user',$4,$5)`, "legacy_"+e.id, e.session, direction, strings.Join(parts, "\n"), e.created); err != nil {
				return err
			}
		}
	}
}
