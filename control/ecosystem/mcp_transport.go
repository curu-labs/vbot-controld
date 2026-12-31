package ecosystem

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	controldb "github.com/curu-labs/vbot-controld/control/db"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

func (s *AppStore) getOrCreateSession(conn AppConnection) *streamableMcpSession {
	return &streamableMcpSession{
		connectionID: conn.ConnectionID,
		url:          conn.EndpointURL,
	}
}

func (sess *streamableMcpSession) currentSessionID() string {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	return sess.sessionID
}

func (s *AppStore) loadMcpSession(ctx context.Context, connID, endpointURL string) (sessionID string, ready bool, tools []RemoteMcpTool, cachedAtMs int64, ok bool) {
	if strings.TrimSpace(connID) == "" {
		return "", false, nil, 0, false
	}
	var rec controldb.MCPSessionRecord
	err := s.gdb.WithContext(ctx).
		Where("connection_id = ?", connID).
		First(&rec).Error
	if err != nil || rec.EndpointURL != endpointURL {
		return "", false, nil, 0, false
	}
	cachedAtMs = rec.CachedAtMs
	if rec.ToolsJSON != "" {
		var parsed []RemoteMcpTool
		if json.Unmarshal([]byte(rec.ToolsJSON), &parsed) == nil {
			tools = parsed
		} else {
			cachedAtMs = 0
		}
	}
	return rec.SessionID, true, tools, cachedAtMs, true
}

func (s *AppStore) saveMcpSession(ctx context.Context, connID, endpointURL, sessionID string) {
	if strings.TrimSpace(connID) == "" {
		return
	}
	nowMs := time.Now().UnixMilli()
	rec := controldb.MCPSessionRecord{
		ConnectionID: connID,
		EndpointURL:  endpointURL,
		SessionID:    sessionID,
		ToolsJSON:    "",
		CachedAtMs:   0,
		UpdatedAtMs:  nowMs,
	}
	_ = s.gdb.WithContext(ctx).
		Clauses(clause.OnConflict{
			Columns: []clause.Column{{Name: "connection_id"}},
			DoUpdates: clause.Assignments(map[string]any{
				"endpoint_url":  gorm.Expr("excluded.endpoint_url"),
				"session_id":    gorm.Expr("excluded.session_id"),
				"tools_json":    gorm.Expr("CASE WHEN mcp_sessions.endpoint_url = excluded.endpoint_url THEN mcp_sessions.tools_json ELSE '' END"),
				"cached_at_ms":  gorm.Expr("CASE WHEN mcp_sessions.endpoint_url = excluded.endpoint_url THEN mcp_sessions.cached_at_ms ELSE 0 END"),
				"updated_at_ms": gorm.Expr("excluded.updated_at_ms"),
			}),
		}).
		Create(&rec).Error
}

func (s *AppStore) saveMcpToolsCache(ctx context.Context, connID, endpointURL, sessionID string, tools []RemoteMcpTool) {
	if strings.TrimSpace(connID) == "" {
		return
	}
	if tools == nil {
		tools = []RemoteMcpTool{}
	}
	raw, err := json.Marshal(tools)
	if err != nil {
		return
	}
	nowMs := time.Now().UnixMilli()
	rec := controldb.MCPSessionRecord{
		ConnectionID: connID,
		EndpointURL:  endpointURL,
		SessionID:    sessionID,
		ToolsJSON:    string(raw),
		CachedAtMs:   nowMs,
		UpdatedAtMs:  nowMs,
	}
	_ = s.gdb.WithContext(ctx).
		Clauses(clause.OnConflict{
			Columns: []clause.Column{{Name: "connection_id"}},
			DoUpdates: clause.Assignments(map[string]any{
				"endpoint_url":  gorm.Expr("excluded.endpoint_url"),
				"session_id":    gorm.Expr("CASE WHEN excluded.session_id <> '' THEN excluded.session_id ELSE mcp_sessions.session_id END"),
				"tools_json":    gorm.Expr("excluded.tools_json"),
				"cached_at_ms":  gorm.Expr("excluded.cached_at_ms"),
				"updated_at_ms": gorm.Expr("excluded.updated_at_ms"),
			}),
		}).
		Create(&rec).Error
}

func (s *AppStore) invalidateSession(connID string) {
	if strings.TrimSpace(connID) == "" {
		return
	}
	_ = s.gdb.WithContext(context.Background()).
		Where("connection_id = ?", connID).
		Delete(&controldb.MCPSessionRecord{}).Error
}

func buildConnectionHeaders(conn AppConnection, secret string) map[string]string {
	out := make(map[string]string, len(conn.Headers)+1)
	for k, v := range conn.Headers {
		if !IsReservedHeader(k) {
			out[k] = v
		}
	}
	if secret != "" && conn.AuthHeader != "" && !IsReservedHeader(conn.AuthHeader) {
		out[conn.AuthHeader] = conn.AuthPrefix + secret
	}
	return out
}

func (s *AppStore) ensureInitialized(ctx context.Context, sess *streamableMcpSession, headers map[string]string) error {
	if sess.connectionID != "" {
		if sid, ready, _, _, ok := s.loadMcpSession(ctx, sess.connectionID, sess.url); ok && ready {
			sess.mu.Lock()
			sess.sessionID = sid
			sess.ready = true
			sess.mu.Unlock()
			return nil
		}
	} else {
		sess.mu.Lock()
		ready := sess.ready
		sess.mu.Unlock()
		if ready {
			return nil
		}
	}
	_, err := s.postStreamableRPC(ctx, sess, headers, "initialize", map[string]any{
		"protocolVersion": mcpProtocolVersion,
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "vbot-controld", "version": "0.4.0"},
	}, false)
	if err != nil {
		return err
	}
	if _, err := s.postStreamableRPC(ctx, sess, headers, "notifications/initialized", nil, true); err != nil {
		return err
	}
	sess.mu.Lock()
	sess.ready = true
	sid := sess.sessionID
	sess.mu.Unlock()
	if sess.connectionID != "" {
		s.saveMcpSession(ctx, sess.connectionID, sess.url, sid)
	}
	return nil
}

func (s *AppStore) callSessionRPC(ctx context.Context, sess *streamableMcpSession, headers map[string]string, method string, params any) (json.RawMessage, error) {
	if err := s.ensureInitialized(ctx, sess, headers); err != nil {
		return nil, err
	}
	res, err := s.postStreamableRPC(ctx, sess, headers, method, params, false)
	if errors.Is(err, errMcpSessionExpired) {
		if err := s.ensureInitialized(ctx, sess, headers); err != nil {
			return nil, err
		}
		res, err = s.postStreamableRPC(ctx, sess, headers, method, params, false)
	}
	return res, err
}

func (s *AppStore) postStreamableRPC(ctx context.Context, sess *streamableMcpSession, headers map[string]string, method string, params any, notify bool) (json.RawMessage, error) {
	payload := map[string]any{
		"jsonrpc": "2.0",
		"method":  method,
	}
	var reqID int64
	if !notify {
		reqID = s.nextMcpReqID.Add(1)
		payload["id"] = reqID
	}
	if params != nil {
		payload["params"] = params
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, sess.url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	for k, v := range headers {
		if !IsReservedHeader(k) {
			req.Header.Set(k, v)
		}
	}

	sess.mu.Lock()
	activeSid := sess.sessionID
	sess.mu.Unlock()
	if activeSid != "" {
		req.Header.Set("Mcp-Session-Id", activeSid)
	}

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if newSid := strings.TrimSpace(resp.Header.Get("Mcp-Session-Id")); newSid != "" {
		sess.mu.Lock()
		changed := sess.sessionID != newSid
		sess.sessionID = newSid
		ready := sess.ready
		sess.mu.Unlock()
		if sess.connectionID != "" && ready && changed {
			s.saveMcpSession(ctx, sess.connectionID, sess.url, newSid)
		}
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return nil, errMcpUnauthorized
	}
	if resp.StatusCode == http.StatusNotFound && activeSid != "" {
		sess.mu.Lock()
		sess.sessionID = ""
		sess.ready = false
		sess.mu.Unlock()
		if sess.connectionID != "" {
			s.invalidateSession(sess.connectionID)
		}
		return nil, errMcpSessionExpired
	}
	if resp.StatusCode >= 300 {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return nil, fmt.Errorf("mcp HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(snippet)))
	}
	if notify {
		return nil, nil
	}

	limited := io.LimitReader(resp.Body, maxMcpBodyBytes)
	var envelope struct {
		ID     *int64          `json:"id"`
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if strings.HasPrefix(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream") {
		rawLine, sseErr := extractSSEResponse(limited, reqID)
		if sseErr != nil {
			return nil, sseErr
		}
		if err := json.Unmarshal(rawLine, &envelope); err != nil {
			return nil, err
		}
	} else {
		if err := json.NewDecoder(limited).Decode(&envelope); err != nil {
			return nil, err
		}
	}
	if envelope.Error != nil {
		return nil, fmt.Errorf("mcp error (%d): %s", envelope.Error.Code, envelope.Error.Message)
	}
	return envelope.Result, nil
}

func extractSSEResponse(r io.Reader, targetID int64) ([]byte, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	var buf strings.Builder
	checkEvent := func() ([]byte, bool) {
		defer buf.Reset()
		if buf.Len() == 0 {
			return nil, false
		}
		raw := []byte(buf.String())
		var probe struct {
			ID *int64 `json:"id"`
		}
		if json.Unmarshal(raw, &probe) == nil && probe.ID != nil && *probe.ID == targetID {
			return raw, true
		}
		return nil, false
	}
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			if matched, ok := checkEvent(); ok {
				return matched, nil
			}
			continue
		}
		if after, ok := strings.CutPrefix(line, "data:"); ok {
			if buf.Len() > 0 {
				buf.WriteByte('\n')
			}
			buf.WriteString(strings.TrimPrefix(after, " "))
		}
	}
	if matched, ok := checkEvent(); ok {
		return matched, nil
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return nil, errors.New("matching JSON-RPC response not found in MCP SSE stream")
}

func (s *AppStore) fetchAllTools(ctx context.Context, sess *streamableMcpSession, headers map[string]string, slug string) ([]RemoteMcpTool, error) {
	var all []RemoteMcpTool
	cursor := ""
	for pageIdx := 0; pageIdx < 15; pageIdx++ {
		var params any
		if cursor != "" {
			params = map[string]any{"cursor": cursor}
		}
		resRaw, err := s.callSessionRPC(ctx, sess, headers, "tools/list", params)
		if err != nil {
			return nil, err
		}
		var page struct {
			NextCursor string `json:"nextCursor"`
			Tools      []struct {
				Name        string          `json:"name"`
				Description string          `json:"description"`
				InputSchema json.RawMessage `json:"inputSchema"`
				Annotations struct {
					ReadOnlyHint    bool  `json:"readOnlyHint"`
					DestructiveHint *bool `json:"destructiveHint,omitempty"`
				} `json:"annotations"`
			} `json:"tools"`
		}
		if err := json.Unmarshal(resRaw, &page); err != nil {
			return nil, err
		}
		for _, t := range page.Tools {
			destructive := !t.Annotations.ReadOnlyHint && t.Annotations.DestructiveHint != nil && *t.Annotations.DestructiveHint
			all = append(all, RemoteMcpTool{
				Name:            t.Name,
				ExposedName:     ExposedMcpToolName(slug, t.Name),
				Description:     t.Description,
				InputSchema:     t.InputSchema,
				ReadOnlyHint:    t.Annotations.ReadOnlyHint,
				DestructiveHint: destructive,
				Effective:       EffectiveMcpToolMode("", t.Annotations.ReadOnlyHint),
			})
		}
		if page.NextCursor == "" {
			break
		}
		cursor = page.NextCursor
	}
	return all, nil
}
