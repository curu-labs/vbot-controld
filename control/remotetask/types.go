// Package remotetask implements the vendor-agnostic VBot Remote Task Engine SPI
// (asynchronous remote workspace listing/waking, isolated task dispatch, steering,
// gate approval, cancellation, and signed webhook verification).
//
// Engines are registered live in the database via /admin without restarting controld.
package remotetask

import (
	"encoding/json"
	"errors"
	"strings"
)

const (
	DefaultServiceTokenHeader  = "X-Service-Token"
	DefaultWorkspacesPath      = "/v1/workspaces"
	DefaultWebhookSigHeader    = "X-VBot-Signature"
	DefaultWorkspaceCapability = "workspace_host"
	DefaultCodeHostCapability  = "code_host"
)

var (
	ErrNotConfigured     = errors.New("remote task engine is not configured")
	ErrAuthNotConfigured = errors.New("remote task engine client authentication is not configured")
	ErrEngineNotFound    = errors.New("remote task engine not found")
	ErrEngineDisabled    = errors.New("remote task engine is disabled")
)

// Engine represents an administrator-registered remote task execution engine.
type Engine struct {
	EngineID            string `json:"engine_id"`
	Slug                string `json:"slug"`
	Title               string `json:"title"`
	BaseURL             string `json:"base_url"`
	ServiceTokenHeader  string `json:"service_token_header"`
	HasServiceToken     bool   `json:"has_service_token"`
	ServiceTokenMask    string `json:"service_token_mask,omitempty"`
	WorkspacesPath      string `json:"workspaces_path"`
	WebhookURL          string `json:"webhook_url,omitempty"`
	HasWebhookSecret    bool   `json:"has_webhook_secret"`
	WebhookSecretMask   string `json:"webhook_secret_mask,omitempty"`
	WebhookSigHeader    string `json:"webhook_sig_header"`
	WorkspaceCapability string `json:"workspace_capability"`
	CodeHostCapability  string `json:"code_host_capability"`
	Enabled             bool   `json:"enabled"`
	IsDefault           bool   `json:"is_default"`
	UpdatedAtMs         int64  `json:"updated_at_ms"`

	serviceTokenCipher  string
	webhookSecretCipher string
}

// SaveEngineInput is the admin payload for creating or updating a remote task engine.
type SaveEngineInput struct {
	EngineID            string  `json:"engine_id,omitempty"`
	Slug                string  `json:"slug"`
	Title               string  `json:"title"`
	BaseURL             string  `json:"base_url"`
	ServiceTokenHeader  string  `json:"service_token_header,omitempty"`
	ServiceToken        *string `json:"service_token,omitempty"` // nil = preserve existing
	WorkspacesPath      string  `json:"workspaces_path,omitempty"`
	WebhookURL          string  `json:"webhook_url,omitempty"`
	WebhookSecret       *string `json:"webhook_secret,omitempty"` // nil = preserve existing
	WebhookSigHeader    string  `json:"webhook_sig_header,omitempty"`
	WorkspaceCapability string  `json:"workspace_capability,omitempty"`
	CodeHostCapability  string  `json:"code_host_capability,omitempty"`
	Enabled             *bool   `json:"enabled,omitempty"`
	IsDefault           *bool   `json:"is_default,omitempty"`
}

// Workspace represents a remote development workspace exposed by a remote task engine.
type Workspace struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	OwnerName       string `json:"owner_name"`
	TemplateName    string `json:"template_name,omitempty"`
	TemplateDisplay string `json:"template_display_name,omitempty"`
	Status          string `json:"status"`
	AgentStatus     string `json:"agent_status,omitempty"`
	RunnerID        string `json:"runner_id,omitempty"`
	RunnerOnline    bool   `json:"runner_online"`
	WebIDEURL       string `json:"web_ide_url,omitempty"`
	LegacyIDEURL    string `json:"coder_web_ide_url,omitempty"`
	VSCodeRemoteURI string `json:"vscode_remote_uri,omitempty"`
	LastUsedAt      string `json:"last_used_at,omitempty"`
}

// EffectiveWebIDEURL returns the primary browser IDE deep link for this workspace.
func (w Workspace) EffectiveWebIDEURL() string {
	if strings.TrimSpace(w.WebIDEURL) != "" {
		return strings.TrimSpace(w.WebIDEURL)
	}
	return strings.TrimSpace(w.LegacyIDEURL)
}

type WakeWorkspaceResponse struct {
	Workspace      Workspace `json:"workspace"`
	WokeFromSleep  bool      `json:"woke_from_sleep"`
	PairingCommand string    `json:"pairing_command,omitempty"`
}

type ListWorkspacesResponse struct {
	Workspaces []Workspace `json:"workspaces"`
}

type Task struct {
	TaskID          string `json:"task_id"`
	UserID          string `json:"user_id"`
	SessionID       string `json:"session_id,omitempty"`
	WorkspaceID     string `json:"workspace_id,omitempty"`
	WorkspaceOwner  string `json:"workspace_owner,omitempty"`
	WorkspaceName   string `json:"workspace_name,omitempty"`
	RunnerID        string `json:"runner_id,omitempty"`
	RepoPath        string `json:"repo_path,omitempty"`
	BaseBranch      string `json:"base_branch,omitempty"`
	WorktreeSlug    string `json:"worktree_slug,omitempty"`
	WorktreePath    string `json:"worktree_path,omitempty"`
	BranchName      string `json:"branch_name,omitempty"`
	Title           string `json:"title,omitempty"`
	Prompt          string `json:"prompt,omitempty"`
	Status          string `json:"status"`
	WebIDEURL       string `json:"web_ide_url,omitempty"`
	LegacyIDEURL    string `json:"coder_web_ide_url,omitempty"`
	VSCodeRemoteURI string `json:"vscode_remote_uri,omitempty"`
	PRURL           string `json:"pr_url,omitempty"`
	Summary         string `json:"summary,omitempty"`
	LastError       string `json:"last_error,omitempty"`
	ErrorText       string `json:"error_text,omitempty"`
	CreatedAtMs     int64  `json:"created_at_ms,omitempty"`
	UpdatedAtMs     int64  `json:"updated_at_ms,omitempty"`
	CompletedAtMs   int64  `json:"completed_at_ms,omitempty"`
}

// EffectiveWebIDEURL returns the browser IDE deep link for this task.
func (t Task) EffectiveWebIDEURL() string {
	if strings.TrimSpace(t.WebIDEURL) != "" {
		return strings.TrimSpace(t.WebIDEURL)
	}
	return strings.TrimSpace(t.LegacyIDEURL)
}

// EffectiveError returns the failure description from either error field.
func (t Task) EffectiveError() string {
	if strings.TrimSpace(t.LastError) != "" {
		return strings.TrimSpace(t.LastError)
	}
	return strings.TrimSpace(t.ErrorText)
}

type PendingGate struct {
	GateID          string          `json:"gate_id"`
	TaskID          string          `json:"task_id,omitempty"`
	GateKind        string          `json:"gate_kind"`
	ToolName        string          `json:"tool_name,omitempty"`
	Reason          string          `json:"reason,omitempty"`
	Tainted         bool            `json:"tainted,omitempty"`
	Arguments       json.RawMessage `json:"arguments,omitempty"`
	OutboundPreview json.RawMessage `json:"outbound_preview,omitempty"`
	Status          string          `json:"status,omitempty"`
	CreatedAtMs     int64           `json:"created_at_ms,omitempty"`
}

type TaskDetail struct {
	Task        Task         `json:"task"`
	PendingGate *PendingGate `json:"pending_gate,omitempty"`
}

// DispatchTaskRequest carries task inputs and per-request ephemeral credentials
// decrypted inside controld strictly for the outbound engine call.
type DispatchTaskRequest struct {
	EngineSlug     string `json:"engine,omitempty"`
	WorkspaceID    string `json:"workspace_id,omitempty"`
	WorkspaceOwner string `json:"workspace_owner,omitempty"`
	WorkspaceName  string `json:"workspace_name"`
	RepoPath       string `json:"repo_path"`
	BaseBranch     string `json:"base_branch,omitempty"`
	Title          string `json:"title,omitempty"`
	Prompt         string `json:"prompt"`
	Model          string `json:"model,omitempty"`

	WorkspaceHostURL   string `json:"workspace_host_url,omitempty"`
	WorkspaceHostToken string `json:"workspace_host_token,omitempty"`
	// Wire-compatible v1 fields (injected only from Vault by controld, never from LLM arguments).
	LegacyWorkspaceURL   string `json:"coder_url,omitempty"`
	LegacyWorkspaceToken string `json:"coder_token,omitempty"`

	CodeHostKind  string `json:"forge_kind,omitempty"`
	CodeHostURL   string `json:"forge_url,omitempty"`
	CodeHostToken string `json:"forge_token,omitempty"`
	CodeHostRepo  string `json:"forge_repo,omitempty"`

	LLMProvider   string `json:"llm_provider,omitempty"`
	LLMBaseURL    string `json:"llm_base_url,omitempty"`
	LLMAPIKey     string `json:"llm_api_key,omitempty"`
	LLMUseBearer  bool   `json:"llm_use_bearer,omitempty"`
	WebhookURL    string `json:"webhook_url,omitempty"`
	WebhookSecret string `json:"webhook_secret,omitempty"`
}

type SteerTaskRequest struct {
	Prompt   string `json:"prompt"`
	Priority string `json:"priority,omitempty"`
}

type WebhookPayload struct {
	Event       string `json:"event"`
	TimestampMs int64  `json:"timestamp_ms"`
	Task        Task   `json:"task"`
}
