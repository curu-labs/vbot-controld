package controlhttp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/control/ecosystem"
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

	// 1. Blank catalog connect (nothing filled in) MUST fail with 400 and NOT create a connection!
	blankCat := doAPI(t, handler, aliceTok, http.MethodPost, "/api/v1/apps/catalog/plane/connect", map[string]any{
		"token":        "",
		"endpoint_url": "",
	})
	if blankCat.Status != http.StatusBadRequest {
		t.Fatalf("expected 400 on blank catalog connect, got status=%d body=%s", blankCat.Status, string(blankCat.Body))
	}

	// 2. Valid URL but blank token on token-auth catalog app MUST fail!
	noTokCat := doAPI(t, handler, aliceTok, http.MethodPost, "/api/v1/apps/catalog/plane/connect", map[string]any{
		"token":        "   ",
		"endpoint_url": "https://mcp.plane.so/http/mcp",
	})
	if noTokCat.OK() || !strings.Contains(noTokCat.ErrMsg(), "令牌") {
		t.Fatalf("expected missing token message on token-auth catalog app, got status=%d body=%s", noTokCat.Status, string(noTokCat.Body))
	}

	// 3. Blank token on OAuth-auth catalog app (e.g. Feishu Docs) MUST fail!
	oauthBlank := doAPI(t, handler, aliceTok, http.MethodPost, "/api/v1/apps/catalog/feishu/connect", map[string]any{
		"token": "",
	})
	if oauthBlank.OK() || !strings.Contains(oauthBlank.ErrMsg(), "OAuth") {
		t.Fatalf("expected OAuth guidance error on feishu blank connect, got status=%d body=%s", oauthBlank.Status, string(oauthBlank.Body))
	}

	// 4. Blank ecosystem connection save (empty name / empty URL / placeholder example.com URL) MUST fail!
	emptyCustom := doAPI(t, handler, aliceTok, http.MethodPut, "/api/v1/ecosystem/connections", map[string]any{
		"name":         "",
		"kind":         "mcp_http",
		"endpoint_url": "",
	})
	if emptyCustom.Status != http.StatusBadRequest {
		t.Fatalf("expected 400 on empty ecosystem connection save, got status=%d body=%s", emptyCustom.Status, string(emptyCustom.Body))
	}

	placeholderCustom := doAPI(t, handler, aliceTok, http.MethodPut, "/api/v1/ecosystem/connections", map[string]any{
		"name":         "Custom MCP",
		"kind":         "mcp_http",
		"endpoint_url": "https://mcp.example.com/mcp",
	})
	if placeholderCustom.OK() || !strings.Contains(placeholderCustom.ErrMsg(), "示例") {
		t.Fatalf("expected placeholder endpoint rejection, got status=%d body=%s", placeholderCustom.Status, string(placeholderCustom.Body))
	}

	// Verify zero connections were persisted after all invalid attempts
	var connsBefore struct {
		Connections []ecosystem.AppConnection `json:"connections"`
	}
	doAPI(t, handler, aliceTok, http.MethodGet, "/api/v1/ecosystem/connections", nil).Decode(t, &connsBefore)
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

	badTokResp := doAPI(t, handler, aliceTok, http.MethodPost, "/api/v1/apps/catalog/plane/connect", map[string]any{
		"token":        "wrong_token",
		"endpoint_url": mcpSrv.URL + "/mcp",
	})
	if badTokResp.OK() || !strings.Contains(badTokResp.ErrMsg(), "401") {
		t.Fatalf("expected 401 unauthorized error on wrong token, got status=%d body=%s", badTokResp.Status, string(badTokResp.Body))
	}

	notMcpResp := doAPI(t, handler, aliceTok, http.MethodPost, "/api/v1/apps/catalog/plane/connect", map[string]any{
		"token":        "valid_plane_tok",
		"endpoint_url": mcpSrv.URL + "/wrong-path",
	})
	if notMcpResp.OK() {
		t.Fatalf("expected error on non-MCP 404 path, got success")
	}

	// Test POST /api/v1/ecosystem/connections/test probe
	goodTok := "valid_plane_tok"
	probeResp := doAPI(t, handler, aliceTok, http.MethodPost, "/api/v1/ecosystem/connections/test", ecosystem.SaveConnectionInput{
		Name:        "Plane Test",
		Kind:        ecosystem.ConnKindMCPHTTP,
		EndpointURL: mcpSrv.URL + "/mcp",
		Secret:      &goodTok,
	})
	var probeOut ecosystem.ProbeResult
	probeResp.Decode(t, &probeOut)
	if !probeOut.OK || probeOut.Tools != 2 || probeOut.Writes != 1 {
		t.Fatalf("unexpected probe result: %+v", probeOut)
	}

	// Valid catalog connect succeeds and persists connection
	if okResp := doAPI(t, handler, aliceTok, http.MethodPost, "/api/v1/apps/catalog/plane/connect", map[string]any{
		"token":        "valid_plane_tok",
		"endpoint_url": mcpSrv.URL + "/mcp",
	}); !okResp.OK() {
		t.Fatalf("expected valid catalog connect to succeed, got status=%d body=%s", okResp.Status, string(okResp.Body))
	}
}
