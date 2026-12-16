package protocol

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
)

// ── JSON-RPC 2.0 ────────────────────────────────────────────────────────────

const JSONRPCVersion = "2.0"

const (
	CodeParseError     = -32700
	CodeInvalidRequest = -32600
	CodeMethodNotFound = -32601
	CodeInvalidParams  = -32602
	CodeInternalError  = -32603
)

type RpcError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

func (e *RpcError) Error() string { return fmt.Sprintf("rpc error (%d): %s", e.Code, e.Message) }

// RawFrame is a request, notification or response.
type RawFrame struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *RpcError       `json:"error,omitempty"`
}

func (f *RawFrame) hasID() bool          { return len(f.ID) > 0 && string(f.ID) != "null" }
func (f *RawFrame) IsRequest() bool      { return f.Method != "" && f.hasID() }
func (f *RawFrame) IsNotification() bool { return f.Method != "" && !f.hasID() }
func (f *RawFrame) IsResponse() bool     { return f.Method == "" && f.hasID() }

// idKey keeps "1" and 1 apart as keys of pending calls.
func idKey(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return "s:" + s
	}
	return "r:" + string(raw)
}

// ── Runner ↔ controld (agent-rpc) ───────────────────────────────────────────

type RunnerMode string

const (
	RunnerModeDesktopLocal RunnerMode = "desktop_local"
	RunnerModeCloudVM      RunnerMode = "cloud_vm"
)

type RunnerRegisterParams struct {
	RunnerID      string     `json:"runner_id"`
	OrgID         string     `json:"org_id,omitempty"`
	OwnerUserID   string     `json:"owner_user_id,omitempty"`
	Mode          RunnerMode `json:"mode"`
	Hostname      string     `json:"hostname"`
	OS            string     `json:"os"`
	Arch          string     `json:"arch"`
	WorkspaceRoot string     `json:"workspace_root"`
	Capabilities  []string   `json:"capabilities"`
	AuthToken     string     `json:"auth_token,omitempty"`
	// ProtocolVersion is empty for runners that predate negotiation (1.0).
	ProtocolVersion string `json:"protocol_version,omitempty"`
	RunnerVersion   string `json:"runner_version,omitempty"`
	// Sandboxed: the workspace is an isolated sandbox rather than the user's
	// own machine. Nil means unreported.
	Sandboxed *bool `json:"sandboxed,omitempty"`
}

// WorkspaceKey binds desktop grants to one root without storing its path.
func (p RunnerRegisterParams) WorkspaceKey() string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(p.WorkspaceRoot)))
}

// IsSandboxed defaults an unreported flag by mode: cloud VMs are sandboxes.
func (p RunnerRegisterParams) IsSandboxed() bool {
	if p.Sandboxed != nil {
		return *p.Sandboxed
	}
	return p.Mode == RunnerModeCloudVM
}

type RunnerRegisterResult struct {
	LeaseID             string `json:"lease_id"`
	HeartbeatIntervalMs uint64 `json:"heartbeat_interval_ms"`
	ServerVersion       string `json:"server_version"`
	// ProtocolVersion is sent only to runners that negotiate (1.1+).
	ProtocolVersion string `json:"protocol_version,omitempty"`
}

type RunnerHeartbeatParams struct {
	RunnerID         string `json:"runner_id"`
	LeaseID          string `json:"lease_id"`
	ActiveExecutions int    `json:"active_executions"`
	TimestampMs      uint64 `json:"timestamp_ms"`
}

type SandboxPolicy struct {
	EnforceOSSandbox bool     `json:"enforce_os_sandbox"`
	AllowNetwork     bool     `json:"allow_network"`
	WritableRoots    []string `json:"writable_roots,omitempty"`
}

type ToolExecuteParams struct {
	ExecutionID    string          `json:"execution_id"`
	IdempotencyKey string          `json:"idempotency_key"`
	SessionID      string          `json:"session_id"`
	TurnID         string          `json:"turn_id"`
	ToolName       string          `json:"tool_name"`
	Arguments      json.RawMessage `json:"arguments"`
	TimeoutMs      uint64          `json:"timeout_ms"`
	SandboxPolicy  SandboxPolicy   `json:"sandbox_policy"`
	Traceparent    string          `json:"traceparent,omitempty"`
}

type ToolStatus string

const (
	ToolStatusOk        ToolStatus = "ok"
	ToolStatusError     ToolStatus = "error"
	ToolStatusDenied    ToolStatus = "denied"
	ToolStatusCancelled ToolStatus = "cancelled"
)

type ToolExecuteResult struct {
	ExecutionID string     `json:"execution_id"`
	Status      ToolStatus `json:"status"`
	Output      string     `json:"output"`
	UnifiedDiff string     `json:"unified_diff,omitempty"`
	ExitCode    *int       `json:"exit_code,omitempty"`
	Cached      bool       `json:"cached"`
}

type ToolCancelParams struct {
	ExecutionID string `json:"execution_id"`
	Reason      string `json:"reason,omitempty"`
}

type ToolCancelResult struct {
	Cancelled bool `json:"cancelled"`
}

// ToolStreamParams is a chunk of a running call's output; Stream is stdout,
// stderr or pty.
type ToolStreamParams struct {
	ExecutionID    string `json:"execution_id"`
	IdempotencyKey string `json:"idempotency_key"`
	Stream         string `json:"stream"`
	Seq            uint64 `json:"seq"`
	Chunk          string `json:"chunk"`
	EOF            bool   `json:"eof"`
}

type WorkspaceSnapshotParams struct {
	MaxFiles        int    `json:"max_files"`
	IncludeGit      bool   `json:"include_git"`
	IncludeSkills   bool   `json:"include_skills"`
	IncludeVcoderMd bool   `json:"include_vcoder_md"`
	Traceparent     string `json:"traceparent,omitempty"`
}

type WorkspaceSnapshotResult struct {
	WorkspaceRoot  string `json:"workspace_root"`
	VcoderMd       string `json:"vcoder_md,omitempty"`
	GitBranch      string `json:"git_branch,omitempty"`
	GitStatusShort string `json:"git_status_short,omitempty"`
	Skills         []struct {
		Name         string `json:"name"`
		Description  string `json:"description"`
		RelativePath string `json:"relative_path"`
	} `json:"skills"`
	TopFiles []string `json:"top_files"`
}

// ── Clients ↔ controld ──────────────────────────────────────────────────────

// Approval decisions sent by clients in approval.respond.
const (
	ApprovalAllowOnce = "allow_once"
	ApprovalDeny      = "deny"
)

type SessionSubscribeParams struct {
	SessionID string `json:"session_id"`
	AfterSeq  uint64 `json:"after_seq"`
}

// SessionEventParams is a session.event notification.
type SessionEventParams struct {
	SessionID   string          `json:"session_id"`
	TurnID      string          `json:"turn_id"`
	Seq         uint64          `json:"seq"`
	TimestampMs uint64          `json:"timestamp_ms"`
	Kind        string          `json:"kind"`
	Payload     json.RawMessage `json:"payload"`
}

// EventActivity is the session event saying what the employee is doing now.
const EventActivity = "activity"

type ActivityPhase string

const (
	ActivityWorking         ActivityPhase = "working"
	ActivityWaitingApproval ActivityPhase = "waiting_approval"
	ActivityIdle            ActivityPhase = "idle"
)

// ActivityPayload is the payload of an activity event; Step is the current
// tool call in one line.
type ActivityPayload struct {
	TurnID string        `json:"turn_id"`
	Step   string        `json:"step,omitempty"`
	Phase  ActivityPhase `json:"phase"`
}
