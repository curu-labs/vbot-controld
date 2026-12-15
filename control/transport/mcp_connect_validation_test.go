package transport

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/control/ecosystem"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/control/vault"
	"github.com/curu-labs/vbot-controld/tenant"
)

func TestMCPConnectValidation_RejectsBlankAndInvalidHandshake(t *testing.T) {
	authn := tenant.NewAuthenticator("vbot32-test-secret")
	aliceTok, _ := authn.SignToken(tenant.Principal{
		OrgID:   "org_acme",
		UserID:  "user_alice",
		ExpUnix: time.Now().Add(time.Hour).Unix(),
	})

	cp := newTestCP(t, nil, nil, nil, authn)
	cp.AllowPrivateEndpoints = true
	cp.SetVault(vault.New("vbot32-vault-key"))
	cp.HubDir = resolveTestHubDir(t)
	if _, err := cp.SyncHub(context.Background(), true); err != nil {
		t.Fatalf("SyncHub: %v", err)
	}
	handler := cp.Handler()

	// 1. Blank `apps.catalog.connect` (nothing filled in) MUST fail with CodeInvalidParams and NOT create a connection!
	blankCat := callRPC(t, handler, aliceTok, "apps.catalog.connect", map[string]any{
		"slug":         "plane",
		"token":        "",
		"endpoint_url": "",
	})
	if blankCat.Error == nil || blankCat.Error.Code != protocol.CodeInvalidParams {
		t.Fatalf("expected CodeInvalidParams on blank apps.catalog.connect, got %+v", blankCat.Error)
	}

	// 2. Valid URL but blank token on token-auth catalog app MUST fail!
	noTokCat := callRPC(t, handler, aliceTok, "apps.catalog.connect", map[string]any{
		"slug":         "plane",
		"token":        "   ",
		"endpoint_url": "https://mcp.plane.so/http/mcp",
	})
	if noTokCat.Error == nil || !strings.Contains(noTokCat.Error.Message, "令牌") {
		t.Fatalf("expected missing token message on token-auth catalog app, got %+v", noTokCat.Error)
	}

	// 3. Blank token on OAuth-auth catalog app (e.g. Feishu Docs) MUST fail!
	oauthBlank := callRPC(t, handler, aliceTok, "apps.catalog.connect", map[string]any{
		"slug":  "feishu",
		"token": "",
	})
	if oauthBlank.Error == nil || !strings.Contains(oauthBlank.Error.Message, "OAuth") {
		t.Fatalf("expected OAuth guidance error on feishu blank connect, got %+v", oauthBlank.Error)
	}

	// 4. Blank `ecosystem.connections.save` (empty name / empty URL / placeholder example.com URL) MUST fail!
	emptyCustom := callRPC(t, handler, aliceTok, "ecosystem.connections.save", map[string]any{
		"name":         "",
		"kind":         "mcp_http",
		"endpoint_url": "",
	})
	if emptyCustom.Error == nil || emptyCustom.Error.Code != protocol.CodeInvalidParams {
		t.Fatalf("expected CodeInvalidParams on empty ecosystem.connections.save, got %+v", emptyCustom.Error)
	}

	placeholderCustom := callRPC(t, handler, aliceTok, "ecosystem.connections.save", map[string]any{
		"name":         "Custom MCP",
		"kind":         "mcp_http",
		"endpoint_url": "https://mcp.example.com/mcp",
	})
	if placeholderCustom.Error == nil || !strings.Contains(placeholderCustom.Error.Message, "示例") {
		t.Fatalf("expected placeholder endpoint rejection, got %+v", placeholderCustom.Error)
	}

	// Verify zero connections were persisted after all invalid attempts
	listBefore := callRPC(t, handler, aliceTok, "ecosystem.connections.list", map[string]any{})
	var connsBefore struct {
		Connections []ecosystem.AppConnection `json:"connections"`
	}
	_ = json.Unmarshal(listBefore.Result, &connsBefore)
	if len(connsBefore.Connections) != 0 {
		t.Fatalf("expected 0 connections persisted after invalid attempts, got %d", len(connsBefore.Connections))
	}

	// 5. Live MCP handshake: reject invalid token (401) and non-MCP 404 endpoint; accept valid token + valid MCP server!
	mcpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/mcp" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer valid_plane_tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var req struct {
			ID     int64  `json:"id"`
			Method string `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "initialize":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result":  map[string]any{"protocolVersion": "2025-03-26"},
			})
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": map[string]any{
					"tools": []map[string]any{
						{"name": "list_issues", "description": "List issues", "annotations": map[string]any{"readOnlyHint": true}},
						{"name": "create_issue", "description": "Create issue", "annotations": map[string]any{"readOnlyHint": false}},
					},
				},
			})
		}
	}))
	defer mcpSrv.Close()

	badTokResp := callRPC(t, handler, aliceTok, "apps.catalog.connect", map[string]any{
		"slug":         "plane",
		"token":        "wrong_token",
		"endpoint_url": mcpSrv.URL + "/mcp",
	})
	if badTokResp.Error == nil || !strings.Contains(badTokResp.Error.Message, "401") {
		t.Fatalf("expected 401 unauthorized error on wrong token, got %+v", badTokResp.Error)
	}

	notMcpResp := callRPC(t, handler, aliceTok, "apps.catalog.connect", map[string]any{
		"slug":         "plane",
		"token":        "valid_plane_tok",
		"endpoint_url": mcpSrv.URL + "/wrong-path",
	})
	if notMcpResp.Error == nil {
		t.Fatalf("expected error on non-MCP 404 path, got success")
	}

	// Test `ecosystem.connections.test` probe RPC
	goodTok := "valid_plane_tok"
	probeResp := callRPC(t, handler, aliceTok, "ecosystem.connections.test", ecosystem.SaveConnectionInput{
		Name:        "Plane Test",
		Kind:        ecosystem.ConnKindMCPHTTP,
		EndpointURL: mcpSrv.URL + "/mcp",
		Secret:      &goodTok,
	})
	if probeResp.Error != nil {
		t.Fatalf("ecosystem.connections.test failed: %+v", probeResp.Error)
	}
	var probeOut ecosystem.ProbeResult
	_ = json.Unmarshal(probeResp.Result, &probeOut)
	if !probeOut.OK || probeOut.Tools != 2 || probeOut.Writes != 1 {
		t.Fatalf("unexpected probe result: %+v", probeOut)
	}

	// Valid `apps.catalog.connect` succeeds and persists connection
	okResp := callRPC(t, handler, aliceTok, "apps.catalog.connect", map[string]any{
		"slug":         "plane",
		"token":        "valid_plane_tok",
		"endpoint_url": mcpSrv.URL + "/mcp",
	})
	if okResp.Error != nil {
		t.Fatalf("expected valid apps.catalog.connect to succeed, got %+v", okResp.Error)
	}
	// Editing or testing a stored connection must reject a new target
	// before it can receive the previously encrypted credential.
	var conn ecosystem.AppConnection
	if err := json.Unmarshal(okResp.Result, &conn); err != nil || conn.ConnectionID == "" {
		t.Fatalf("missing saved connection: %s", okResp.Result)
	}
	for _, method := range []string{"ecosystem.connections.test", "ecosystem.connections.save"} {
		resp := callRPC(t, handler, aliceTok, method, ecosystem.SaveConnectionInput{ConnectionID: conn.ConnectionID, Name: conn.Name, Kind: conn.Kind, EndpointURL: mcpSrv.URL + "/different"})
		if resp.Error == nil || resp.Error.Code != protocol.CodeInvalidParams || !strings.Contains(resp.Error.Message, "新建连接") {
			t.Fatalf("%s endpoint change: %+v", method, resp.Error)
		}
	}
	if resp := callRPC(t, handler, aliceTok, "ecosystem.connections.test", map[string]any{"connection_id": conn.ConnectionID}); resp.Error != nil {
		t.Fatalf("same-target probe: %+v", resp.Error)
	}

}
