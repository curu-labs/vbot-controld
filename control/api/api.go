// Package api holds the wire shapes of the VBot client API, contract C2
// (api/README.md). It is the Go side of that contract: every REST request/response
// and SSE session.event payload the server exchanges with clients is one of these
// types, and golden_test.go checks them against api/golden_vectors.json.
package api

import "encoding/json"

// Version of the C2 contract implemented by this server.
const Version = "3.5.0"

// ── Session events (C2 §4) ──────────────────────────────────────────────────

// Event kinds pushed as session.event.
const (
	EventMessageDelta      = "message_delta"
	EventMessage           = "message"
	EventActivity          = "activity"
	EventTurnStarted       = "turn_started"
	EventTurnCompleted     = "turn_completed"
	EventTurnCancelled     = "turn_cancelled"
	EventTurnFailed        = "turn_failed"
	EventApprovalRequested = "approval_requested"
	EventApprovalResolved  = "approval_resolved"
	EventQuestionRequested = "question_requested"
	EventQuestionAnswered  = "question_answered"
	EventTakeoverRequested = "takeover_requested"
	EventTakeoverResolved  = "takeover_resolved"
	EventDesktopTaken      = "desktop_taken"
	EventDesktopReleased   = "desktop_released"
	EventInboxUpdated      = "inbox_updated"
	EventMessagesCancelled = "messages_cancelled"
	EventReminderSet       = "reminder_set"
	EventNotesUpdated      = "notes_updated"
	EventTaskStarted       = "task_started"
	EventTaskFinished      = "task_finished"
	EventDeliverableAdded  = "deliverable_added"
	EventMachineWoken      = "machine_woken"
	EventMemoryChanged     = "memory_changed"

	// Stream detail: the chat view ignores these; the expanded stream view shows them.
	EventThinkingDelta = "thinking_delta"
	EventThought       = "thought"
	EventToolStarted   = "tool_started"
	EventToolStream    = "tool_stream"
	EventToolFinished  = "tool_finished"
	EventModelRetry    = "model_retry"
)

// Transient reports whether an event kind only goes over the bus and is never
// persisted or replayed.
func Transient(kind string) bool {
	switch kind {
	case EventMessageDelta, EventActivity, EventThinkingDelta, EventToolStream:
		return true
	}
	return false
}

type ActivityPhase string

const (
	PhaseWorking         ActivityPhase = "working"
	PhaseWaitingApproval ActivityPhase = "waiting_approval"
	PhaseWaitingQuestion ActivityPhase = "waiting_question"
	PhaseWaitingTakeover ActivityPhase = "waiting_takeover"
	PhaseIdle            ActivityPhase = "idle"
)

type MessageDelta struct {
	MessageID string `json:"message_id"`
	Delta     string `json:"delta"`
}

// Message is the payload of a message event. For direction "out" to the user,
// ID equals the message_id of the preceding message_delta events.
type Message struct {
	ID          string           `json:"id"`
	InboxID     string           `json:"inbox_id,omitempty"`
	Direction   string           `json:"direction"`
	Peer        string           `json:"peer"`
	PeerName    string           `json:"peer_name,omitempty"`
	Text        string           `json:"text"`
	Attachments []AttachmentView `json:"attachments,omitempty"`
	CreatedAtMs int64            `json:"created_at_ms"`
}

type Activity struct {
	TurnID string        `json:"turn_id"`
	Step   string        `json:"step,omitempty"`
	Phase  ActivityPhase `json:"phase"`
}

type TurnStarted struct {
	TurnID string `json:"turn_id"`
}

type Usage struct {
	InputTokens     int `json:"input_tokens"`
	OutputTokens    int `json:"output_tokens"`
	CacheReadTokens int `json:"cache_read_tokens,omitempty"`
}

type TurnCompleted struct {
	TurnID string `json:"turn_id"`
	Spoke  bool   `json:"spoke"`
	Usage  *Usage `json:"usage,omitempty"`
}

type TurnCancelled struct {
	TurnID string `json:"turn_id"`
	Reason string `json:"reason"`
}

type TurnFailed struct {
	TurnID       string `json:"turn_id"`
	Code         string `json:"code,omitempty"`
	Error        string `json:"error"`
	RetryAfterMs int64  `json:"retry_after_ms,omitempty"`
}

// Resolution channels reported in *_resolved / *_answered events (or a registered channel_id).
const (
	ViaDesktop = "desktop"
	ViaSystem  = "system"
)

type ApprovalResolved struct {
	ActionID   string `json:"action_id"`
	ToolCallID string `json:"tool_call_id"`
	Decision   string `json:"decision"`
	Via        string `json:"via"`
}

type QuestionRequested struct {
	ActionID    string         `json:"action_id"`
	Kind        string         `json:"kind"`
	ToolCallID  string         `json:"tool_call_id"`
	Questions   []QuestionSpec `json:"questions"`
	CreatedAtMs int64          `json:"created_at_ms"`
}

type QuestionAnswered struct {
	ActionID   string            `json:"action_id"`
	ToolCallID string            `json:"tool_call_id"`
	Answers    map[string]string `json:"answers,omitempty"`
	Decision   string            `json:"decision,omitempty"` // answered | expired
	Via        string            `json:"via"`
}

type TakeoverRequested struct {
	ActionID    string `json:"action_id"`
	Kind        string `json:"kind"`
	ToolCallID  string `json:"tool_call_id"`
	BotID       string `json:"bot_id"`
	Reason      string `json:"reason"`
	URL         string `json:"url,omitempty"`
	CreatedAtMs int64  `json:"created_at_ms"`
}

type TakeoverResolved struct {
	ActionID   string `json:"action_id"`
	ToolCallID string `json:"tool_call_id"`
	BotID      string `json:"bot_id"`
	Decision   string `json:"decision"` // released | expired
	Via        string `json:"via"`
}

type DesktopTakeover struct {
	BotID  string `json:"bot_id"`
	ConnID string `json:"conn_id,omitempty"`
	Reason string `json:"reason,omitempty"`
}

type InboxUpdated struct {
	InboxID string `json:"inbox_id"`
	Prompt  string `json:"prompt"`
}

type MessagesCancelled struct {
	InboxIDs []string `json:"inbox_ids"`
}

type NotesUpdated struct {
	NotesVersion int64  `json:"notes_version"`
	Reason       string `json:"reason"` // tool | window
}

// Background task kinds.
const (
	TaskRunnerTool = "runner_tool"
	TaskRemote     = "remote_task"
)

type TaskStarted struct {
	Handle     string `json:"handle"`
	Kind       string `json:"kind"`
	Title      string `json:"title"`
	ToolCallID string `json:"tool_call_id,omitempty"`
	RemoteID   string `json:"remote_id,omitempty"`
}

type TaskFinished struct {
	Handle string `json:"handle"`
	Kind   string `json:"kind"`
	Title  string `json:"title"`
	Status string `json:"status"`
}

type DeliverableAdded struct {
	DeliverableID string `json:"deliverable_id"`
	Kind          string `json:"kind"` // file | link | pr
	Name          string `json:"name"`
	TargetRef     string `json:"target_ref"`
	Note          string `json:"note,omitempty"`
}

type MachineWoken struct {
	RunnerID string `json:"runner_id"`
}

type MemoryChanged struct {
	BotID string `json:"bot_id,omitempty"`
	Scope string `json:"scope,omitempty"`
}

// Stream detail payloads (expanded view only).

type ThinkingDelta struct {
	Delta string `json:"delta"`
}

type Thought struct {
	Text string `json:"text"`
}

type ToolStarted struct {
	ExecutionID string          `json:"execution_id"`
	ToolCallID  string          `json:"tool_call_id"`
	ToolName    string          `json:"tool_name"`
	Arguments   json.RawMessage `json:"arguments,omitempty"`
}

type ToolStream struct {
	ExecutionID string `json:"execution_id"`
	ToolCallID  string `json:"tool_call_id"`
	Stream      string `json:"stream"`
	Seq         uint64 `json:"seq"`
	Chunk       string `json:"chunk"`
}

type ToolFinished struct {
	ExecutionID string `json:"execution_id"`
	ToolCallID  string `json:"tool_call_id"`
	ToolName    string `json:"tool_name"`
	Status      string `json:"status"`
	Output      string `json:"output"`
	FilePath    string `json:"file_path,omitempty"`
}

type ModelRetry struct {
	Attempt int    `json:"attempt"`
	Error   string `json:"error"`
}

// ── REST payload shapes (C2 §2, §3) ─────────────────────────────────────────

// Session turn statuses.
const (
	TurnIdle           = "idle"
	TurnRunning        = "running"
	TurnAwaitingAction = "awaiting_action"
)

type SessionView struct {
	SessionID    string `json:"session_id"`
	BotID        string `json:"bot_id"`
	RunnerID     string `json:"runner_id"`
	TurnStatus   string `json:"turn_status"`
	ActiveTurnID string `json:"active_turn_id,omitempty"`
	NotesVersion int64  `json:"notes_version"`
	CreatedAtMs  int64  `json:"created_at_ms"`
	UpdatedAtMs  int64  `json:"updated_at_ms"`
}

type AttachmentView struct {
	Kind          string `json:"kind" enum:"file,deliverable,link"` // file | deliverable | link
	Name          string `json:"name"`
	Path          string `json:"path,omitempty"`
	DeliverableID string `json:"deliverable_id,omitempty"`
	URL           string `json:"url,omitempty"`
	MimeType      string `json:"mime_type,omitempty"`
	SizeBytes     int64  `json:"size_bytes,omitempty"`
}

type ChatMessageView struct {
	ID          string           `json:"id"`
	SessionID   string           `json:"session_id"`
	Direction   string           `json:"direction" enum:"in,out"`
	Peer        string           `json:"peer"`
	PeerName    string           `json:"peer_name,omitempty"`
	Text        string           `json:"text"`
	Attachments []AttachmentView `json:"attachments,omitempty"`
	CreatedAtMs int64            `json:"created_at_ms"`
}

// Pending action kinds.
const (
	ActionApproval = "approval"
	ActionQuestion = "question"
	ActionTakeover = "takeover"
)

type PendingActionView struct {
	ActionID    string          `json:"action_id"`
	Kind        string          `json:"kind" enum:"approval,question,takeover"`
	SessionID   string          `json:"session_id"`
	TurnID      string          `json:"turn_id,omitempty"`
	ToolCallID  string          `json:"tool_call_id"`
	ToolName    string          `json:"tool_name"`
	Arguments   json.RawMessage `json:"arguments,omitempty"`
	Reason      string          `json:"reason,omitempty"`
	Tainted     bool            `json:"tainted,omitempty"`
	Preview     *ActionPreview  `json:"preview,omitempty"`
	CreatedAtMs int64           `json:"created_at_ms"`
}

type PendingActionItem struct {
	PendingActionView
	BotID     string `json:"bot_id"`
	BotName   string `json:"bot_name"`
	BotAvatar string `json:"bot_avatar,omitempty"`
}

type QuestionOptionSpec struct {
	Label       string `json:"label"`
	Value       string `json:"value,omitempty"`
	Description string `json:"description,omitempty"`
	Recommended bool   `json:"recommended,omitempty"`
}

// Question input types.
const (
	InputSingleSelect = "single_select"
	InputMultiSelect  = "multi_select"
	InputText         = "text"
	InputDate         = "date"
	InputDatetime     = "datetime"
)

type QuestionSpec struct {
	ID          string               `json:"id"`
	Question    string               `json:"question"`
	InputType   string               `json:"input_type,omitempty" enum:"single_select,multi_select,text,date,datetime"`
	Options     []QuestionOptionSpec `json:"options,omitempty"`
	Placeholder string               `json:"placeholder,omitempty"`
	Required    bool                 `json:"required,omitempty"`
}

type ActionPreview struct {
	Kind               string         `json:"kind,omitempty" enum:"mcp_call,app_connect,app_grant,channel_connect,channel_pair,schedule_create,schedule_update,schedule_delete,skill_save,skill_delete,web_search,device_call,questions,takeover"` // mcp_call | app_connect | app_grant | channel_connect | channel_pair | schedule_create | schedule_update | schedule_delete | skill_save | skill_delete | web_search | device_call | questions | takeover
	ChannelID          string         `json:"channel_id,omitempty"`
	ServerName         string         `json:"server_name,omitempty"`
	ToolName           string         `json:"tool_name,omitempty"`
	Description        string         `json:"description,omitempty"`
	AppID              string         `json:"app_id,omitempty"`
	Slug               string         `json:"slug,omitempty"`
	Title              string         `json:"title,omitempty"`
	AuthType           string         `json:"auth_type,omitempty"`
	EndpointURL        string         `json:"endpoint_url,omitempty"`
	TokenHint          string         `json:"token_hint,omitempty"`
	TokenCreateURL     string         `json:"token_create_url,omitempty"`
	EndpointReady      bool           `json:"endpoint_ready,omitempty"`
	AuthReady          bool           `json:"auth_ready,omitempty"`
	SupportsDeviceFlow bool           `json:"supports_device_flow,omitempty"`
	NeedsUserClient    bool           `json:"needs_user_client,omitempty"`
	BotID              string         `json:"bot_id,omitempty"`
	Code               string         `json:"code,omitempty"`
	Instruction        string         `json:"instruction,omitempty"`
	ExpiresInMin       int            `json:"expires_in_min,omitempty"`
	DeviceRunnerID     string         `json:"device_runner_id,omitempty"`
	CanRemember        *bool          `json:"can_remember,omitempty"`
	DeviceRevision     string         `json:"device_revision,omitempty"`
	DeviceName         string         `json:"device_name,omitempty"`
	Questions          []QuestionSpec `json:"questions,omitempty"`
	TargetURL          string         `json:"target_url,omitempty"`
}

type QueuedInboxView struct {
	InboxID     string `json:"inbox_id"`
	Prompt      string `json:"prompt"`
	CreatedAtMs int64  `json:"created_at_ms"`
}

type ReminderView struct {
	InboxID     string `json:"inbox_id"`
	Note        string `json:"note"`
	DeliverAtMs int64  `json:"deliver_at_ms"`
	PromiseTo   string `json:"promise_to,omitempty"`
	CreatedAtMs int64  `json:"created_at_ms"`
}

type BackgroundTaskView struct {
	CancelRequested bool   `json:"cancel_requested,omitempty"`
	Handle          string `json:"handle"`
	SessionID       string `json:"session_id"`
	Kind            string `json:"kind" enum:"runner_tool,remote_task"`
	Title           string `json:"title"`
	RemoteID        string `json:"remote_id,omitempty"`
	Status          string `json:"status" enum:"running,done,failed,unknown,cancelled"`
	Result          string `json:"result,omitempty"`
	StartedAtMs     int64  `json:"started_at_ms"`
	EndedAtMs       int64  `json:"ended_at_ms,omitempty"`
}

type InflightActivity struct {
	TurnID string        `json:"turn_id"`
	Step   string        `json:"step,omitempty"`
	Phase  ActivityPhase `json:"phase"`
}

type StreamingMessage struct {
	MessageID string `json:"message_id"`
	Text      string `json:"text"`
}

type Inflight struct {
	TurnID           string            `json:"turn_id"`
	Activity         *InflightActivity `json:"activity,omitempty"`
	StreamingMessage *StreamingMessage `json:"streaming_message,omitempty"`
}

type SessionHistoryResult struct {
	Session        SessionView          `json:"session"`
	Messages       []ChatMessageView    `json:"messages"`
	LastSeq        uint64               `json:"last_seq"`
	PendingActions []PendingActionView  `json:"pending_actions"`
	Queue          []QueuedInboxView    `json:"queue"`
	Reminders      []ReminderView       `json:"reminders"`
	Notes          string               `json:"notes"`
	NotesVersion   int64                `json:"notes_version"`
	Tasks          []BackgroundTaskView `json:"tasks"`
	Inflight       *Inflight            `json:"inflight,omitempty"`
}

// ContentBlockView is one content block of a stream entry: text, a tool_use
// (tool_call_id, tool_name, input) or a tool_result (tool_call_id, content,
// is_error).
type ContentBlockView struct {
	Type       string          `json:"type" enum:"text,tool_use,tool_result"` // text | tool_use | tool_result
	Text       string          `json:"text,omitempty"`
	ToolCallID string          `json:"tool_call_id,omitempty"`
	ToolName   string          `json:"tool_name,omitempty"`
	Input      json.RawMessage `json:"input,omitempty"`
	Content    string          `json:"content,omitempty"`
	IsError    bool            `json:"is_error,omitempty"`
}

// StreamEntryView is one model-visible entry of the full stream, returned by
// session.stream for the expanded view.
type StreamEntryView struct {
	Seq         int64              `json:"seq"`
	TurnID      string             `json:"turn_id,omitempty"`
	Role        string             `json:"role" enum:"user,assistant,system"`              // user | assistant | system
	Kind        string             `json:"kind" enum:"inbox,assistant,tool_result,system"` // inbox | assistant | tool_result | system
	Blocks      []ContentBlockView `json:"blocks"`
	Thinking    string             `json:"thinking,omitempty"`
	CreatedAtMs int64              `json:"created_at_ms"`
}

type SessionStreamResult struct {
	Entries        []StreamEntryView    `json:"entries"`
	Tasks          []BackgroundTaskView `json:"tasks"`
	WindowStartSeq int64                `json:"window_start_seq"`
}

type TurnSubmitResult struct {
	InboxID   string `json:"inbox_id"`
	MessageID string `json:"message_id"`
	Queued    bool   `json:"queued"`
}

// Approval decisions.
const (
	DecisionAllowOnce      = "allow_once"
	DecisionAllowWithPatch = "allow_with_patch"
	DecisionAllowAlways    = "allow_always"
	DecisionDeny           = "deny"
)

// remember_scope values of approval.respond.
const (
	RememberBotAuthorization = "bot_authorization"
	RememberDeviceRule       = "device_rule"
)

type ActionRespondResult struct {
	OK       bool   `json:"ok"`
	ActionID string `json:"action_id"`
	Status   string `json:"status" enum:"approved,denied,answered"` // approved | denied | answered
}

type DeviceGrant string

const (
	GrantNever DeviceGrant = "never"
	GrantAsk   DeviceGrant = "ask"
	GrantEdit  DeviceGrant = "edit"
	GrantAll   DeviceGrant = "all"
)

type DeviceView struct {
	RunnerID   string      `json:"runner_id"`
	Name       string      `json:"name"`
	Hostname   string      `json:"hostname"`
	OS         string      `json:"os"`
	Arch       string      `json:"arch"`
	Online     bool        `json:"online"`
	Grant      DeviceGrant `json:"grant"`
	AllowRules []string    `json:"allow_rules"`
	LastSeenMs int64       `json:"last_seen_ms"`
}

// ── REST request bodies ─────────────────────────────────────────────────────

type TurnSubmitParams struct {
	SessionID       string            `json:"session_id,omitempty"`
	Prompt          string            `json:"prompt"`
	Attachments     []AttachmentInput `json:"attachments,omitempty"`
	ClientMessageID string            `json:"client_message_id,omitempty"`
}

// AttachmentInput is a file the user already uploaded to the employee's workspace.
type AttachmentInput struct {
	Kind          string `json:"kind,omitempty"`
	Name          string `json:"name,omitempty"`
	Path          string `json:"path,omitempty"`
	DeliverableID string `json:"deliverable_id,omitempty"`
	URL           string `json:"url,omitempty"`
	MimeType      string `json:"mime_type,omitempty"`
	SizeBytes     int64  `json:"size_bytes,omitempty"`
}

type ApprovalRespondParams struct {
	ActionID          string          `json:"action_id,omitempty"`
	Decision          string          `json:"decision"`
	ModifiedArguments json.RawMessage `json:"modified_arguments,omitempty"`
	Feedback          string          `json:"feedback,omitempty"`
	RememberScope     string          `json:"remember_scope,omitempty"`
}

type QuestionRespondParams struct {
	ActionID string            `json:"action_id,omitempty"`
	Answers  map[string]string `json:"answers"`
	Feedback string            `json:"feedback,omitempty"`
}

// TakeoverLeaseView is a desktop takeover lease (devices.Lease encodes it).
type TakeoverLeaseView struct {
	BotID        string `json:"bot_id"`
	ConnID       string `json:"conn_id"`
	TargetURL    string `json:"target_url,omitempty"`
	Active       bool   `json:"active"`
	TakenAtMs    int64  `json:"taken_at_ms"`
	LastTouchMs  int64  `json:"last_touch_ms"`
	LeaseUntilMs int64  `json:"lease_until_ms"`
}

type TakeoverReleaseParams struct {
	BotID  string `json:"bot_id,omitempty"`
	ConnID string `json:"conn_id"`
	Note   string `json:"note,omitempty"`
}

type DeviceSetGrantParams struct {
	RunnerID string      `json:"runner_id,omitempty"`
	Grant    DeviceGrant `json:"grant"`
	Name     string      `json:"name,omitempty"`
}

type DeviceSetGrantResult struct {
	Device DeviceView `json:"device"`
}
