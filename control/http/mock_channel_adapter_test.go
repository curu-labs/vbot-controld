package controlhttp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/control/channel"
)

const testChannelAdapterSecret = "test-channel-hmac-secret-0123456789abcdef"

type memHandlerTripper struct {
	h http.Handler
}

func (m memHandlerTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	m.h.ServeHTTP(rec, r)
	return rec.Result(), nil
}

type mockChannelUserState struct {
	AppID      string
	HasSecret  bool
	SecretMask string
	APIBaseURL string
	OpenID     string
}

type mockProxiedWebhook struct {
	Method string
	Path   string
	Body   []byte
	Header http.Header
}

// mockChannelAdapter is an in-process HTTP Channel Adapter implementing the full
// VBot Channel Gateway HMAC-SHA256 protocol (/v1/outbound/*, /v1/users/*, /webhooks/*
// <-> /internal/channel-gateway/:channel/inbound/*).
type mockChannelAdapter struct {
	channelID string
	title     string
	secret    string
	endpoint  string

	mu              sync.Mutex
	controldHandler http.Handler
	users           map[string]*mockChannelUserState
	onboardingPolls map[string]int
	sentTexts       []channel.OutboundSendTextRequest
	pushedApprovals []channel.OutboundPushApprovalRequest
	pushedQuestions []channel.OutboundPushQuestionRequest
	resolvedCards   []channel.OutboundResolveCardRequest
	proxiedWebhooks []mockProxiedWebhook
	msgSeq          int
}

func newMockChannelAdapter(channelID, title string) *mockChannelAdapter {
	if channelID == "" {
		channelID = "feishu"
	}
	if title == "" {
		title = "飞书"
	}
	return &mockChannelAdapter{
		channelID:       channelID,
		title:           title,
		secret:          testChannelAdapterSecret,
		endpoint:        "http://mock-channel-" + channelID + ".internal:8796",
		users:           make(map[string]*mockChannelUserState),
		onboardingPolls: make(map[string]int),
	}
}

func (m *mockChannelAdapter) attach(t *testing.T, cp *ControlPlane) {
	t.Helper()
	sec := m.secret
	en := true
	if _, err := cp.Channels.SaveAdapterAdmin(context.Background(), channel.SaveAdapterInput{
		ChannelID:    m.channelID,
		Title:        m.title,
		Description:  "In-process mock channel adapter",
		EndpointURL:  m.endpoint,
		AuthSecret:   &sec,
		Capabilities: []string{"text", "approval_card", "question_card", "onboarding_qr"},
		Enabled:      &en,
	}); err != nil {
		t.Fatalf("SaveAdapterAdmin(%s): %v", m.channelID, err)
	}
	cp.Channels.SetHTTPClient(&http.Client{Transport: memHandlerTripper{h: m}})
}

func (m *mockChannelAdapter) setControldHandler(h http.Handler) {
	m.mu.Lock()
	m.controldHandler = h
	m.mu.Unlock()
}

func (m *mockChannelAdapter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "read error", http.StatusBadRequest)
		return
	}
	// Direct vendor webhook ingress (adapter receives webhooks directly and calls controld /internal/channel-gateway/*).
	if strings.HasPrefix(r.URL.Path, "/webhooks/") {
		m.mu.Lock()
		m.proxiedWebhooks = append(m.proxiedWebhooks, mockProxiedWebhook{
			Method: r.Method,
			Path:   r.URL.Path,
			Body:   append([]byte(nil), body...),
			Header: r.Header.Clone(),
		})
		h := m.controldHandler
		m.mu.Unlock()
		var ev channel.InboundMessageRequest
		if h != nil && json.Unmarshal(body, &ev) == nil && ev.ExternalEventID != "" && ev.ExternalUserID != "" && ev.Text != "" {
			rec := m.postInbound(h, "message", ev)
			w.WriteHeader(rec.Code)
			_, _ = w.Write(rec.Body.Bytes())
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"received": true, "path": r.URL.Path})
		return
	}

	// Verify every controld -> adapter request with HMAC-SHA256 (fail closed).
	if err := channel.VerifySignature(
		m.secret,
		r.Header.Get(channel.HeaderTimestamp),
		r.Header.Get(channel.HeaderSignature),
		r.Method,
		r.URL.Path,
		body,
		time.Now(),
	); err != nil {
		http.Error(w, "invalid signature", http.StatusUnauthorized)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/v1/users/") && strings.HasSuffix(r.URL.Path, "/config"):
		userID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/users/"), "/config")
		var payload map[string]any
		if err := json.Unmarshal(body, &payload); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		m.mu.Lock()
		st := m.users[userID]
		if st == nil {
			st = &mockChannelUserState{}
			m.users[userID] = st
		}
		if v, ok := payload["app_id"].(string); ok && strings.TrimSpace(v) != "" {
			st.AppID = strings.TrimSpace(v)
		}
		if v, ok := payload["app_secret"].(string); ok && strings.TrimSpace(v) != "" {
			st.HasSecret = true
			st.SecretMask = "****"
		}
		if v, ok := payload["api_base_url"].(string); ok && strings.TrimSpace(v) != "" {
			st.APIBaseURL = strings.TrimSpace(v)
		}
		configured := st.AppID != "" && st.HasSecret
		resp := channel.AdapterUserConfigResponse{
			Configured:     configured,
			InstallID:      st.AppID,
			ExternalUserID: st.OpenID,
			Meta: map[string]any{
				"app_id":       st.AppID,
				"has_secret":   st.HasSecret,
				"secret_mask":  st.SecretMask,
				"api_base_url": st.APIBaseURL,
			},
		}
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(resp)

	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/v1/users/") && strings.HasSuffix(r.URL.Path, "/onboarding/start"):
		userID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/users/"), "/onboarding/start")
		m.mu.Lock()
		m.onboardingPolls[userID] = 0
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(channel.AdapterOnboardingResponse{
			FlowID:      "flow_" + userID,
			Status:      "pending",
			QRURL:       "https://mock-channel.internal/qr/flow_" + userID,
			ExpiresAtMs: time.Now().Add(2 * time.Minute).UnixMilli(),
		})

	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/users/") && strings.Contains(r.URL.Path, "/onboarding/"):
		rest := strings.TrimPrefix(r.URL.Path, "/v1/users/")
		userID, _, _ := strings.Cut(rest, "/onboarding/")
		m.mu.Lock()
		m.onboardingPolls[userID]++
		polls := m.onboardingPolls[userID]
		if polls == 1 {
			m.mu.Unlock()
			_ = json.NewEncoder(w).Encode(channel.AdapterOnboardingResponse{
				FlowID: "flow_" + userID,
				Status: "pending",
				QRURL:  "https://mock-channel.internal/qr/flow_" + userID,
			})
			return
		}
		st := m.users[userID]
		if st == nil {
			st = &mockChannelUserState{}
			m.users[userID] = st
		}
		st.AppID = "cli_scan_auto_888"
		st.HasSecret = true
		st.SecretMask = "****"
		st.OpenID = "ou_alice_feishu"
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(channel.AdapterOnboardingResponse{
			FlowID:         "flow_" + userID,
			Status:         "connected",
			InstallID:      "cli_scan_auto_888",
			ExternalUserID: "ou_alice_feishu",
			Meta: map[string]any{
				"app_id":        "cli_scan_auto_888",
				"has_secret":    true,
				"bound_open_id": "ou_alice_feishu",
			},
		})

	case r.Method == http.MethodPost && r.URL.Path == "/v1/outbound/send_text":
		var req channel.OutboundSendTextRequest
		_ = json.Unmarshal(body, &req)
		m.mu.Lock()
		m.sentTexts = append(m.sentTexts, req)
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})

	case r.Method == http.MethodPost && r.URL.Path == "/v1/outbound/push_approval":
		var req channel.OutboundPushApprovalRequest
		_ = json.Unmarshal(body, &req)
		m.mu.Lock()
		m.msgSeq++
		msgID := fmt.Sprintf("ext_approval_%d", m.msgSeq)
		m.pushedApprovals = append(m.pushedApprovals, req)
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(channel.OutboundPushResponse{ExternalMessageID: msgID})

	case r.Method == http.MethodPost && r.URL.Path == "/v1/outbound/push_question":
		var req channel.OutboundPushQuestionRequest
		_ = json.Unmarshal(body, &req)
		m.mu.Lock()
		m.msgSeq++
		msgID := fmt.Sprintf("ext_question_%d", m.msgSeq)
		m.pushedQuestions = append(m.pushedQuestions, req)
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(channel.OutboundPushResponse{ExternalMessageID: msgID})

	case r.Method == http.MethodPost && r.URL.Path == "/v1/outbound/resolve_card":
		var req channel.OutboundResolveCardRequest
		_ = json.Unmarshal(body, &req)
		m.mu.Lock()
		m.resolvedCards = append(m.resolvedCards, req)
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})

	default:
		http.NotFound(w, r)
	}
}

func (m *mockChannelAdapter) postInbound(h http.Handler, endpoint string, payload any) *httptest.ResponseRecorder {
	return m.postInboundSigned(h, endpoint, payload, m.channelID, m.secret, time.Now())
}

func (m *mockChannelAdapter) postInboundSigned(h http.Handler, endpoint string, payload any, hdrChannelID, secret string, ts time.Time) *httptest.ResponseRecorder {
	if h == nil {
		m.mu.Lock()
		h = m.controldHandler
		m.mu.Unlock()
	}
	raw, _ := json.Marshal(payload)
	path := "/internal/channel-gateway/" + m.channelID + "/inbound/" + strings.TrimPrefix(endpoint, "/")
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	if secret != "" {
		channel.SignRequest(req, hdrChannelID, secret, raw, ts)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func (m *mockChannelAdapter) approvalCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.pushedApprovals)
}

func (m *mockChannelAdapter) questionCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.pushedQuestions)
}

func (m *mockChannelAdapter) snapshotQuestions() []channel.OutboundPushQuestionRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]channel.OutboundPushQuestionRequest, len(m.pushedQuestions))
	copy(out, m.pushedQuestions)
	return out
}

func (m *mockChannelAdapter) snapshotTexts() []channel.OutboundSendTextRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]channel.OutboundSendTextRequest, len(m.sentTexts))
	copy(out, m.sentTexts)
	return out
}

func (m *mockChannelAdapter) snapshotResolved() []channel.OutboundResolveCardRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]channel.OutboundResolveCardRequest, len(m.resolvedCards))
	copy(out, m.resolvedCards)
	return out
}

func (m *mockChannelAdapter) snapshotWebhooks() []mockProxiedWebhook {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]mockProxiedWebhook, len(m.proxiedWebhooks))
	copy(out, m.proxiedWebhooks)
	return out
}
