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

	"github.com/curu-labs/vbot-controld/tenant"
)

func EffectiveMcpToolMode(explicit string, _ bool) string {
	switch explicit {
	case PermModeAllow, PermModeAsk, PermModeDeny:
		return explicit
	}
	return PermModeAsk
}

// CallGrantedMcpTool invokes a remote Streamable HTTP MCP tool using the user's encrypted credential
// strictly from the Control Plane, re-verifying grant status at execution time.
func (s *AppStore) CallGrantedMcpTool(ctx context.Context, caller tenant.Principal, botID string, route ResolvedMcpRoute, rawArgs json.RawMessage) (string, bool, error) {
	if route.ExposedName == "" || route.Revision == "" {
		return "", true, ErrMCPChanged
	}
	rt, err := s.ResolveBotMcpTool(ctx, caller, botID, route.ExposedName)
	if err != nil {
		return "", true, err
	}
	if rt.ConnectionID != route.ConnectionID || rt.RemoteTool != route.RemoteTool || rt.Revision != route.Revision || rt.Mode != route.Mode {
		return "", true, ErrMCPChanged
	}
	conn, err := s.GetConnection(ctx, caller, route.ConnectionID)
	if err != nil {
		return "", true, err
	}
	if conn.UpdatedAtMs != rt.ConnectionRevision {
		return "", true, ErrMCPChanged
	}

	argsPayload := json.RawMessage(`{}`)
	if len(bytes.TrimSpace(rawArgs)) > 0 {
		if !json.Valid(rawArgs) {
			return "", true, errors.New("invalid MCP tool JSON arguments")
		}
		argsPayload = rawArgs
	}

	sess, headers, err := s.mcpSession(ctx, conn, botID, rt.GrantRevision)
	if err != nil {
		return "", true, err
	}
	originalSID := sess.sessionID
	resRaw, err := s.callSessionRPC(ctx, sess, headers, "tools/call", map[string]any{
		"name":      route.RemoteTool,
		"arguments": argsPayload,
	})
	if err != nil {
		return "", true, s.mcpFailure(ctx, conn, err)
	}
	if sid := sess.sessionID; sid != originalSID {
		_, _ = s.db.ExecContext(ctx, s.rebind(`UPDATE mcp_sessions SET session_id=? WHERE connection_id=? AND session_id=? AND EXISTS(SELECT 1 FROM app_connections WHERE connection_id=? AND updated_at_ms=?)`), sid, conn.ConnectionID, originalSID, conn.ConnectionID, conn.UpdatedAtMs)
	}

	var parsed struct {
		IsError           bool            `json:"isError"`
		StructuredContent json.RawMessage `json:"structuredContent"`
		Content           []struct {
			Type     string          `json:"type"`
			Text     string          `json:"text"`
			Resource json.RawMessage `json:"resource"`
		} `json:"content"`
	}
	if err := json.Unmarshal(resRaw, &parsed); err != nil {
		return "", true, s.mcpFailure(ctx, conn, err)
	}
	var out []string
	for _, c := range parsed.Content {
		switch {
		case c.Text != "":
			out = append(out, c.Text)
		case len(c.Resource) > 0:
			out = append(out, string(c.Resource))
		}
	}
	if len(out) == 0 && len(parsed.StructuredContent) > 0 {
		out = append(out, string(parsed.StructuredContent))
	}
	return strings.Join(out, "\n"), parsed.IsError, nil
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
	if sess.ready {
		return nil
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
	sess.ready = true
	return nil
}

func (s *AppStore) callSessionRPC(ctx context.Context, sess *streamableMcpSession, headers map[string]string, method string, params any) (json.RawMessage, error) {
	if err := s.ensureInitialized(ctx, sess, headers); err != nil {
		return nil, err
	}
	res, err := s.postStreamableRPC(ctx, sess, headers, method, params, false)
	// Reinitialize only for discovery. A lost session must never replay tools/call.
	if method == "tools/list" && errors.Is(err, errMcpSessionExpired) {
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

	activeSid := sess.sessionID
	if activeSid != "" {
		req.Header.Set("Mcp-Session-Id", activeSid)
	}

	resp, err := s.doBoundRequest(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if newSid := strings.TrimSpace(resp.Header.Get("Mcp-Session-Id")); newSid != "" {
		sess.sessionID = newSid
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return nil, ErrMCPCredentials
	}
	if resp.StatusCode == http.StatusNotFound && activeSid != "" {
		sess.sessionID = ""
		sess.ready = false
		return nil, errMcpSessionExpired
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("mcp HTTP %d", resp.StatusCode)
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
	if envelope.ID == nil || *envelope.ID != reqID {
		return nil, errors.New("unexpected MCP response id")
	}
	if envelope.Error != nil {
		return nil, fmt.Errorf("mcp error (%d)", envelope.Error.Code)
	}
	if len(envelope.Result) == 0 || string(envelope.Result) == "null" {
		return nil, errors.New("missing MCP result")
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
	all := []RemoteMcpTool{}
	// A catalog entry can select individual tools. Apply that restriction
	// locally as well, even if the server ignores the selection header.
	selected := make(map[string]bool)
	for k, value := range headers {
		if !strings.EqualFold(k, "X-MCP-Tools") {
			continue
		}
		if len(selected) > 0 {
			return nil, errors.New("ambiguous MCP tool selection")
		}
		for _, name := range strings.Split(value, ",") {
			name = strings.TrimSpace(name)
			if name == "" {
				return nil, errors.New("empty MCP tool selection")
			}
			selected[name] = false
		}
	}
	seen := map[string]bool{}
	totalBytes := 0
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
		totalBytes += len(resRaw)
		if totalBytes > maxMcpBodyBytes {
			return nil, errors.New("MCP tool listing is too large")
		}
		var page struct {
			NextCursor string `json:"nextCursor"`
			Tools      []struct {
				Name        string          `json:"name"`
				Description string          `json:"description"`
				InputSchema json.RawMessage `json:"inputSchema"`
				Annotations struct {
					ReadOnlyHint bool `json:"readOnlyHint"`
				} `json:"annotations"`
			} `json:"tools"`
		}
		if err := json.Unmarshal(resRaw, &page); err != nil {
			return nil, err
		}
		if page.Tools == nil {
			return nil, errors.New("MCP tools/list response missing tools")
		}
		for _, t := range page.Tools {
			if len(selected) > 0 {
				if _, ok := selected[t.Name]; !ok {
					continue
				}
				selected[t.Name] = true
			}
			exposed := ExposedMcpToolName(slug, t.Name)
			if strings.TrimSpace(t.Name) == "" || seen[exposed] {
				return nil, errors.New("invalid or ambiguous MCP tool name")
			}
			seen[exposed] = true
			all = append(all, RemoteMcpTool{
				Name:         t.Name,
				ExposedName:  exposed,
				Description:  t.Description,
				InputSchema:  t.InputSchema,
				ReadOnlyHint: t.Annotations.ReadOnlyHint,
				Effective:    EffectiveMcpToolMode("", t.Annotations.ReadOnlyHint),
			})
		}
		if page.NextCursor == "" {
			for _, found := range selected {
				if !found {
					return nil, errors.New("selected operation unavailable on this MCP server")
				}
			}
			return all, nil
		}
		cursor = page.NextCursor
	}
	return nil, errors.New("MCP tool discovery exceeded page limit")
}
