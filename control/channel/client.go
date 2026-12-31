package channel

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/api"
)

func (g *Gateway) doAdapterJSON(ctx context.Context, channelID, method, path string, reqBody, dst any) (Adapter, error) {
	a, secret, err := g.AdapterSecret(ctx, channelID)
	if err != nil {
		return Adapter{}, err
	}
	var rawBody []byte
	switch v := reqBody.(type) {
	case nil:
	case []byte:
		rawBody = v
	case json.RawMessage:
		rawBody = v
	default:
		if rawBody, err = json.Marshal(reqBody); err != nil {
			return a, err
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(a.EndpointURL, "/")+path, bytes.NewReader(rawBody))
	if err != nil {
		return a, err
	}
	if len(rawBody) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	SignRequest(req, a.ChannelID, secret, rawBody, time.Now())

	resp, err := g.client().Do(req)
	if err != nil {
		return a, fmt.Errorf("channel adapter %q unreachable: %w", a.ChannelID, err)
	}
	defer resp.Body.Close()
	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var env struct {
			Error   string `json:"error"`
			Message string `json:"message"`
		}
		_ = json.Unmarshal(respBytes, &env)
		msg := strings.TrimSpace(env.Message)
		if msg == "" {
			msg = strings.TrimSpace(env.Error)
		}
		if msg == "" {
			msg = strings.TrimSpace(string(respBytes))
		}
		if msg == "" {
			msg = resp.Status
		}
		return a, fmt.Errorf("channel adapter %q returned HTTP %d: %s", a.ChannelID, resp.StatusCode, msg)
	}
	if dst != nil && len(bytes.TrimSpace(respBytes)) > 0 {
		if err := json.Unmarshal(respBytes, dst); err != nil {
			return a, fmt.Errorf("decode channel adapter %q response: %w", a.ChannelID, err)
		}
	}
	return a, nil
}

func (g *Gateway) ConfigureUser(ctx context.Context, caller auth.Principal, channelID string, rawPayload json.RawMessage) (UserBinding, error) {
	var resp AdapterUserConfigResponse
	if _, err := g.doAdapterJSON(ctx, channelID, http.MethodPut, "/v1/users/"+url.PathEscape(caller.UserID)+"/config", rawPayload, &resp); err != nil {
		return UserBinding{}, err
	}
	return g.SaveBindingFromAdapter(ctx, caller, channelID, resp.Configured, resp.InstallID, resp.ExternalUserID, resp.Meta)
}

func (g *Gateway) StartOnboarding(ctx context.Context, caller auth.Principal, channelID string) (AdapterOnboardingResponse, error) {
	var resp AdapterOnboardingResponse
	if _, err := g.doAdapterJSON(ctx, channelID, http.MethodPost, "/v1/users/"+url.PathEscape(caller.UserID)+"/onboarding/start", []byte(`{}`), &resp); err != nil {
		return AdapterOnboardingResponse{}, err
	}
	if resp.Status == "connected" {
		_, _ = g.SaveBindingFromAdapter(ctx, caller, channelID, true, resp.InstallID, resp.ExternalUserID, resp.Meta)
	}
	return resp, nil
}

func (g *Gateway) GetOnboardingStatus(ctx context.Context, caller auth.Principal, channelID, flowID string) (AdapterOnboardingResponse, error) {
	if strings.TrimSpace(flowID) == "" {
		flowID = "current"
	}
	var resp AdapterOnboardingResponse
	if _, err := g.doAdapterJSON(ctx, channelID, http.MethodGet, "/v1/users/"+url.PathEscape(caller.UserID)+"/onboarding/"+url.PathEscape(flowID), nil, &resp); err != nil {
		return AdapterOnboardingResponse{}, err
	}
	if resp.Status == "connected" {
		_, _ = g.SaveBindingFromAdapter(ctx, caller, channelID, true, resp.InstallID, resp.ExternalUserID, resp.Meta)
	}
	return resp, nil
}

func (g *Gateway) SendText(ctx context.Context, caller auth.Principal, channelID, text string) error {
	b, err := g.GetBinding(ctx, caller, channelID)
	if err != nil {
		return err
	}
	if !b.Configured || strings.TrimSpace(b.ExternalUserID) == "" {
		return fmt.Errorf("通道 %q 尚未配置或未绑定账号", b.ChannelID)
	}
	_, err = g.doAdapterJSON(ctx, b.ChannelID, http.MethodPost, "/v1/outbound/send_text", OutboundSendTextRequest{
		UserID: caller.UserID, InstallID: b.InstallID, ExternalUserID: b.ExternalUserID, Text: text,
	}, nil)
	return err
}

func (g *Gateway) PushApproval(ctx context.Context, b UserBinding, req OutboundPushApprovalRequest) (string, error) {
	req.UserID, req.InstallID, req.ExternalUserID = b.UserID, b.InstallID, b.ExternalUserID
	var resp OutboundPushResponse
	_, err := g.doAdapterJSON(ctx, b.ChannelID, http.MethodPost, "/v1/outbound/push_approval", req, &resp)
	return resp.ExternalMessageID, err
}

func (g *Gateway) PushQuestion(ctx context.Context, b UserBinding, req OutboundPushQuestionRequest) (string, error) {
	req.UserID, req.InstallID, req.ExternalUserID = b.UserID, b.InstallID, b.ExternalUserID
	var resp OutboundPushResponse
	_, err := g.doAdapterJSON(ctx, b.ChannelID, http.MethodPost, "/v1/outbound/push_question", req, &resp)
	return resp.ExternalMessageID, err
}

func (g *Gateway) ResolveActionCards(ctx context.Context, actionID, via, decision string) {
	for _, d := range g.ListPendingActionDeliveries(ctx, actionID) {
		g.MarkActionDeliveryResolved(ctx, d.ActionID, d.ChannelID, decision)
		if strings.TrimSpace(d.ExternalMessageID) == "" {
			continue
		}
		ad, err := g.GetAdapter(ctx, d.ChannelID)
		if err != nil || !ad.Enabled {
			continue
		}
		b, err := g.GetBinding(ctx, auth.Principal{UserID: d.UserID}, d.ChannelID)
		if err != nil || !b.Configured || b.ExternalUserID == "" {
			continue
		}
		_, _ = g.doAdapterJSON(ctx, d.ChannelID, http.MethodPost, "/v1/outbound/resolve_card", OutboundResolveCardRequest{
			UserID: d.UserID, InstallID: b.InstallID, ExternalUserID: b.ExternalUserID,
			ActionID: d.ActionID, ExternalMessageID: d.ExternalMessageID,
			Via: via, Decision: decision, Note: FormatResolvedNote(ad.Title, via, decision),
		}, nil)
	}
}

func BuildOutboundQuestion(b UserBinding, sessionID, actionID, botName string, qs []api.QuestionSpec) OutboundPushQuestionRequest {
	return OutboundPushQuestionRequest{
		UserID: b.UserID, InstallID: b.InstallID, ExternalUserID: b.ExternalUserID,
		SessionID: sessionID, ActionID: actionID, BotName: botName, Questions: qs,
	}
}
