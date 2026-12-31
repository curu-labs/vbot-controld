// Package channel implements the vendor-agnostic VBot Channel Gateway protocol.
// External messaging channel services (IM apps, mobile companions, etc.) run out-of-process
// and exchange HMAC-SHA256 authenticated HTTP payloads with controld.
package channel

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/control/api"
)

const (
	HeaderChannelID = "X-VBot-Channel-Id"
	HeaderTimestamp = "X-VBot-Timestamp"
	HeaderSignature = "X-VBot-Signature"

	MaxSignatureSkew = 5 * time.Minute

	DefaultPushDelaySec = 180
	MinPushDelaySec     = 0
	MaxPushDelaySec     = 3600

	InboundEventStatusReceived  = "received"
	InboundEventStatusDelivered = "delivered"

	DeliveryStatusClaiming = "claiming"
	DeliveryStatusPending  = "pending"
)

var (
	ErrAdapterNotFound  = errors.New("channel adapter not found")
	ErrAdapterDisabled  = errors.New("channel adapter is disabled")
	ErrInvalidSignature = errors.New("invalid channel gateway signature")
	ErrMissingEventID   = errors.New("external_event_id is required")
	ErrInvalidDecision  = errors.New("invalid approval decision")
)

// ComputeSignature signs an HTTP request using HMAC-SHA256 over canonical fields:
//
//	<unix_timestamp>\n<METHOD>\n<path>\n<sha256_hex(body)>
func ComputeSignature(secret, timestamp, method, reqPath string, body []byte) string {
	bodyHash := sha256.Sum256(body)
	canonical := timestamp + "\n" + strings.ToUpper(strings.TrimSpace(method)) + "\n" + reqPath + "\n" + hex.EncodeToString(bodyHash[:])
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(canonical))
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// SignRequest attaches X-VBot-Channel-Id, X-VBot-Timestamp, and X-VBot-Signature to an outbound request.
func SignRequest(req *http.Request, channelID, secret string, body []byte, now time.Time) {
	ts := strconv.FormatInt(now.Unix(), 10)
	sig := ComputeSignature(secret, ts, req.Method, req.URL.Path, body)
	req.Header.Set(HeaderChannelID, channelID)
	req.Header.Set(HeaderTimestamp, ts)
	req.Header.Set(HeaderSignature, sig)
}

// VerifySignature validates an inbound Channel Gateway request against the adapter's shared secret.
// Always fails closed when secret, timestamp, or signature is missing or stale.
func VerifySignature(secret, timestamp, signature, method, reqPath string, body []byte, now time.Time) error {
	if strings.TrimSpace(secret) == "" {
		return ErrInvalidSignature
	}
	tsStr := strings.TrimSpace(timestamp)
	sig := strings.TrimSpace(signature)
	if tsStr == "" || sig == "" {
		return ErrInvalidSignature
	}
	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return ErrInvalidSignature
	}
	skew := now.Sub(time.Unix(ts, 0))
	if skew < 0 {
		skew = -skew
	}
	if skew > MaxSignatureSkew {
		return ErrInvalidSignature
	}
	expected := ComputeSignature(secret, tsStr, method, reqPath, body)
	if !hmac.Equal([]byte(expected), []byte(sig)) {
		return ErrInvalidSignature
	}
	return nil
}

// ParseApprovalDecision strictly validates an inbound channel approval decision.
// Only explicit allow_once / allow / deny values are accepted; unknown or empty values fail closed.
func ParseApprovalDecision(raw string) (decision string, allow bool, ok bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case api.DecisionAllowOnce, "allow":
		return api.DecisionAllowOnce, true, true
	case api.DecisionDeny:
		return api.DecisionDeny, false, true
	default:
		return "", false, false
	}
}

// FormatResolvedNote formats a channel-neutral status summary shown on closed interactive cards.
func FormatResolvedNote(channelTitle, via, decision string) string {
	if decision == "expired" {
		return "已过期，未处理"
	}
	where := "桌面端"
	switch strings.TrimSpace(via) {
	case "", api.ViaDesktop:
		where = "桌面端"
	case api.ViaSystem:
		where = "系统"
	default:
		if strings.TrimSpace(channelTitle) != "" {
			where = channelTitle + "端"
		} else {
			where = via + "端"
		}
	}
	what := map[string]string{
		api.DecisionAllowOnce:      "已批准",
		api.DecisionAllowAlways:    "已永久批准",
		api.DecisionAllowWithPatch: "已修改并批准",
		api.DecisionDeny:           "已拒绝",
		"answered":                 "已回答",
		"released":                 "已完成接管",
	}[decision]
	if what == "" {
		what = decision
	}
	return fmt.Sprintf("✓ 已在%s处理（%s）", where, what)
}

// --- Outbound protocol (controld -> adapter) ---

type OutboundSendTextRequest struct {
	UserID         string `json:"user_id"`
	InstallID      string `json:"install_id,omitempty"`
	ExternalUserID string `json:"external_user_id"`
	Text           string `json:"text"`
}

type OutboundPushApprovalRequest struct {
	UserID         string          `json:"user_id"`
	InstallID      string          `json:"install_id,omitempty"`
	ExternalUserID string          `json:"external_user_id"`
	SessionID      string          `json:"session_id"`
	ActionID       string          `json:"action_id"`
	BotName        string          `json:"bot_name"`
	ToolName       string          `json:"tool_name"`
	Reason         string          `json:"reason,omitempty"`
	Arguments      json.RawMessage `json:"arguments,omitempty"`
	Tainted        bool            `json:"tainted,omitempty"`
	Preview        json.RawMessage `json:"preview,omitempty"`
}

type OutboundPushQuestionRequest struct {
	UserID         string             `json:"user_id"`
	InstallID      string             `json:"install_id,omitempty"`
	ExternalUserID string             `json:"external_user_id"`
	SessionID      string             `json:"session_id"`
	ActionID       string             `json:"action_id"`
	BotName        string             `json:"bot_name"`
	Questions      []api.QuestionSpec `json:"questions"`
}

type OutboundPushResponse struct {
	ExternalMessageID string `json:"external_message_id,omitempty"`
}

type OutboundResolveCardRequest struct {
	UserID            string `json:"user_id"`
	InstallID         string `json:"install_id,omitempty"`
	ExternalUserID    string `json:"external_user_id"`
	ActionID          string `json:"action_id"`
	ExternalMessageID string `json:"external_message_id"`
	Via               string `json:"via"`
	Decision          string `json:"decision"`
	Note              string `json:"note"`
}

type AdapterUserConfigResponse struct {
	Configured     bool           `json:"configured"`
	InstallID      string         `json:"install_id,omitempty"`
	ExternalUserID string         `json:"external_user_id,omitempty"`
	Meta           map[string]any `json:"meta,omitempty"`
}

type AdapterOnboardingResponse struct {
	FlowID         string         `json:"flow_id,omitempty"`
	Status         string         `json:"status"` // idle | pending | connected | error | expired
	QRURL          string         `json:"qr_url,omitempty"`
	InstallID      string         `json:"install_id,omitempty"`
	ExternalUserID string         `json:"external_user_id,omitempty"`
	Error          string         `json:"error,omitempty"`
	ExpiresAtMs    int64          `json:"expires_at_ms,omitempty"`
	Meta           map[string]any `json:"meta,omitempty"`
}

// --- Inbound protocol (adapter -> controld) ---

type InboundMessageRequest struct {
	InstallID       string         `json:"install_id"`
	ExternalEventID string         `json:"external_event_id"`
	ExternalUserID  string         `json:"external_user_id"`
	Text            string         `json:"text"`
	Metadata        map[string]any `json:"metadata,omitempty"`
}

type InboundApprovalRequest struct {
	InstallID       string `json:"install_id"`
	ExternalEventID string `json:"external_event_id,omitempty"`
	ExternalUserID  string `json:"external_user_id"`
	ActionID        string `json:"action_id"`
	SessionID       string `json:"session_id,omitempty"`
	Decision        string `json:"decision"`
	Feedback        string `json:"feedback,omitempty"`
}

type InboundQuestionRequest struct {
	InstallID       string            `json:"install_id"`
	ExternalEventID string            `json:"external_event_id,omitempty"`
	ExternalUserID  string            `json:"external_user_id"`
	ActionID        string            `json:"action_id"`
	SessionID       string            `json:"session_id,omitempty"`
	Answers         map[string]string `json:"answers"`
	Feedback        string            `json:"feedback,omitempty"`
}

type InboundRedeemBindCodeRequest struct {
	InstallID      string `json:"install_id"`
	ExternalUserID string `json:"external_user_id"`
	Code           string `json:"code"`
}

type InboundOnboardingConnectedRequest struct {
	UserID         string         `json:"user_id"`
	InstallID      string         `json:"install_id,omitempty"`
	ExternalUserID string         `json:"external_user_id,omitempty"`
	Configured     bool           `json:"configured"`
	Meta           map[string]any `json:"meta,omitempty"`
}
