// Package agent is the digital-employee runtime (docs/design/digital-employee.md):
// one single-threaded loop per employee, one inbox, one page of notes, and the
// employee's computer. Speaking is the send tool; model text is private thought.
package agent

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/policy"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/tenant"
)

var (
	ErrSessionNotFound = errors.New("session not found")
	ErrActionNotFound  = errors.New("pending action not found")
	ErrActionDecided   = errors.New("pending action already decided")
	ErrTaskNotFound    = errors.New("background task not found")
)

// Inbox item kinds.
const (
	KindMessage        = "message"              // from the user, a colleague bot or a channel
	KindTaskDone       = "task_done"            // a background task finished
	KindActionResult   = "action_result"        // an approval, question or takeover was resolved
	KindReminder       = "reminder"             // remind_me or a routine
	KindSystem         = "system"               // onboarding and other system notes
	SenderUser         = "user"                 // the employee's owner
	senderSystem       = "system"               //
	senderBotPrefix    = "bot:"                 // bot:<bot_id>
	recipientUser      = "user"                 //
	ActionApproval     = api.ActionApproval     // pending action kinds
	ActionQuestion     = api.ActionQuestion     //
	ActionTakeover     = api.ActionTakeover     //
	statusPending      = "pending"              // inbox / action statuses
	statusProcessing   = "processing"           // claimed by a run, not yet in the stream
	statusConsumed     = "consumed"             //
	statusCancelled    = "cancelled"            //
	statusApproved     = "approved"             // waiting for the loop to run it
	statusExecuting    = "executing"            // the loop is running it
	statusExecuted     = "executed"             // ran (or was refused); the result is in the inbox
	statusDenied       = "denied"               //
	statusAnswered     = "answered"             //
	statusExpired      = "expired"              //
	taskRunning        = "running"              // background task statuses
	taskDone           = "done"                 //
	taskFailed         = "failed"               //
	taskUnknown        = "unknown"              //
	taskCancelled      = "cancelled"            //
	SessionIdle        = api.TurnIdle           // session loop statuses shown to clients
	SessionRunning     = api.TurnRunning        //
	SessionWaiting     = api.TurnAwaitingAction // idle but with a pending action
	defaultUserDisplay = "用户"                   //
)

// BotRef returns the sender/recipient reference of a bot.
func BotRef(botID string) string { return senderBotPrefix + botID }

// InboxItem is one message waiting for the employee.
type InboxItem struct {
	ID          string          `json:"id"`
	SessionID   string          `json:"session_id"`
	Kind        string          `json:"kind"`
	Sender      string          `json:"sender"`
	SenderName  string          `json:"sender_name,omitempty"`
	Text        string          `json:"text"`
	Data        json.RawMessage `json:"data,omitempty"`
	DeliverAtMs int64           `json:"deliver_at_ms"`
	DedupeKey   string          `json:"dedupe_key,omitempty"`
	Status      string          `json:"status"`
	CreatedAtMs int64           `json:"created_at_ms"`
	// Depth counts consecutive bot-to-bot hops without a human (guard rails).
	Depth int `json:"depth,omitempty"`
	// Taint marks content from untrusted sources (approved tool output, web pages).
	Taint bool `json:"taint,omitempty"`
}

// Session is an employee's resident stream.
type Session struct {
	SessionID      string `json:"session_id"`
	OrgID          string `json:"org_id"`
	UserID         string `json:"user_id"`
	BotID          string `json:"bot_id"`
	RunnerID       string `json:"runner_id"`
	Status         string `json:"turn_status"`
	ActiveRunID    string `json:"active_turn_id,omitempty"`
	Notes          string `json:"notes"`
	NotesVersion   int64  `json:"notes_version"`
	WindowStartSeq int64  `json:"window_start_seq"`
	CreatedAtMs    int64  `json:"created_at_ms"`
	UpdatedAtMs    int64  `json:"updated_at_ms"`
}

func (s Session) Principal() tenant.Principal {
	return tenant.Principal{OrgID: s.OrgID, UserID: s.UserID}
}

// Entry is one model-visible message of the stream.
type Entry struct {
	SessionID   string             `json:"session_id"`
	Seq         int64              `json:"seq"`
	RunID       string             `json:"turn_id,omitempty"`
	Role        llm.Role           `json:"role"`
	Kind        string             `json:"kind"` // inbox | assistant | tool_result | system
	Blocks      []llm.ContentBlock `json:"blocks"`
	Thinking    string             `json:"thinking,omitempty"`
	CreatedAtMs int64              `json:"created_at_ms"`
}

// ChatMessage is one message the employee received or sent: the chat view and
// history(with=…) read these.
type ChatMessage struct {
	ID          string          `json:"id"`
	SessionID   string          `json:"session_id"`
	Direction   string          `json:"direction"` // in | out
	Peer        string          `json:"peer"`      // user | bot:<id> | channel ref
	PeerName    string          `json:"peer_name,omitempty"`
	Text        string          `json:"text"`
	Attachments json.RawMessage `json:"attachments,omitempty"`
	CreatedAtMs int64           `json:"created_at_ms"`
}

// Action is a call waiting for the user: an approval, a question, or a takeover.
// Its arguments are frozen; on approval the system runs it and sends the result
// to the inbox.
type Action struct {
	ActionID   string          `json:"action_id"`
	SessionID  string          `json:"session_id"`
	RunID      string          `json:"turn_id,omitempty"`
	Kind       string          `json:"kind"`
	ToolCallID string          `json:"tool_call_id"`
	ToolName   string          `json:"tool_name"`
	Arguments  json.RawMessage `json:"arguments"`
	Reason     string          `json:"reason,omitempty"`
	Preview    json.RawMessage `json:"preview,omitempty"`
	Tainted    bool            `json:"tainted,omitempty"`
	// PreconditionHash fingerprints the file an edit targets when it was
	// asked for (sha256:<hex> or "absent"); the approved edit runs only if the
	// file is unchanged.
	PreconditionHash string `json:"precondition_hash,omitempty"`
	// Feedback is the user's note sent with the decision.
	Feedback string `json:"feedback,omitempty"`
	// Patched: the user edited the arguments when approving.
	Patched     bool   `json:"patched,omitempty"`
	Status      string `json:"status"`
	CreatedAtMs int64  `json:"created_at_ms"`
}

// Task is a background task: a long tool call or a remote job.
// RemoteSnapshot is fetched from the execution service under a task lease.
// A gate is an intermediate state, identified independently of the task.
type RemoteSnapshot struct {
	Status, Summary, GateID string
}

type Task struct {
	CancelRequested bool `json:"cancel_requested,omitempty"`
	// Internal routing data is never accepted from or exposed to a client.
	runnerID, runnerLease, launchKey string
	desktopKey, deviceRevision       string
	outputOffset, pollUntil          int64
	foreground                       bool
	Handle                           string `json:"handle"`
	SessionID                        string `json:"session_id"`
	Kind                             string `json:"kind"` // api.TaskRunnerTool | api.TaskVCoder
	Title                            string `json:"title"`
	RemoteID                         string `json:"remote_id,omitempty"`
	Status                           string `json:"status"`
	Result                           string `json:"result,omitempty"`
	TimeoutMs                        int64  `json:"timeout_ms"`
	StartedAtMs                      int64  `json:"started_at_ms"`
	EndedAtMs                        int64  `json:"ended_at_ms,omitempty"`
}

// Employee is what the host resolves for a session before each step.
type Employee struct {
	BotID         string
	Name          string
	Role          string
	IsChief       bool
	Provider      llm.Provider
	ContextWindow int
	// Instructions are the role instructions plus memories and connected apps.
	Instructions string
	// Tools are the host's service tools (memory, deliverables, skills, apps…).
	Tools []Tool
	// Source is an optional one-shot reader for a validated component.
	Source  *ComponentSource
	Managed ManagedAccess
	// RunnerTools are the catalogue operations allowed on the primary computer,
	// by model name (Read, Bash…).
	RunnerTools []llm.ToolSpec
	// Device is the user's own computer, when connected and granted.
	Device *policy.Device
	Rules  policy.Rules
	// Unsandboxed is set when the primary computer is not a sandbox.
	Unsandboxed bool
}

// Call is one tool call.
type Call struct {
	Session Session
	RunID   string
	ID      string
	Name    string
	Args    json.RawMessage
	// Approved is set only by the runtime when rechecking a stored action.
	// It is never decoded from model or client arguments.
	Approved *Action
	// MessageID is the id a streamed send to the user was shown under; the
	// final message must reuse it.
	MessageID string
}

// Preflight is a service tool's own view of a call before the gate.
type Preflight struct {
	Device        *policy.Device
	Operation     string
	Effect        protocol.ToolEffect
	Reason        string
	Preview       any
	AlwaysConfirm bool
	// Kind of action when the call needs the user: approval (default) or takeover.
	Kind string
}

// Result of a tool call.
type Result struct {
	Output  string
	IsError bool
	// Failure is optional metadata from the adapter, never inferred from
	// model-visible output. An unclassified error stays unknown.
	Failure FailureKind
	// Taint marks the output as untrusted: later external actions in this run ask.
	Taint bool
}

// DesktopTarget is resolved only after policy and approval checks.
type DesktopTarget struct {
	ID, Workspace, Revision, Operation string
	Args                               json.RawMessage
}

// Tool is a host service tool.
type Tool struct {
	Desktop func(context.Context, Call) (DesktopTarget, error)
	// Background is opt-in for long, interruptible service calls.
	Background bool
	// Fingerprint reads the current file state on the same device as Run.
	Fingerprint func(context.Context, Call) (string, error)
	Spec        llm.ToolSpec
	Prepare     func(ctx context.Context, c Call) (Preflight, error)
	Run         func(ctx context.Context, c Call) (Result, error)
}

// DeniedError makes a Prepare refuse a call outright.
type DeniedError struct{ Reason string }

func (e *DeniedError) Error() string { return e.Reason }

// Host connects the runtime to the rest of controld.
type Host interface {
	// Employee resolves the employee behind a session for the next step.
	Employee(ctx context.Context, s Session) (Employee, error)
	// BeforeRun checks the budget and repairs legacy bindings without booting a VM.
	BeforeRun(ctx context.Context, s Session, runID string) error
	// PrepareComputer authorizes the primary computer. Optional output storage
	// may use an online computer but must not wake one.
	PrepareComputer(ctx context.Context, s Session, runID string, wake bool) error
	// ResolveBot resolves a colleague named by the model to its bot id, name and session.
	ResolveBot(ctx context.Context, s Session, name string) (botID, botName, sessionID string, err error)
	// SentToUser runs after the employee sent the user a message (channel push).
	SentToUser(ctx context.Context, s Session, botName, text string)
	// ActionCreated runs when an action waits for the user (channel cards).
	ActionCreated(ctx context.Context, s Session, botName string, a Action)
	// ActionResolved runs when an action leaves the pending state (answered,
	// decided, released or expired), to close its cards on other channels.
	ActionResolved(ctx context.Context, a Action, decision, via string)
	// RunEnded runs when the loop goes to sleep; spoke reports whether the user
	// got a message during the run.
	RunEnded(ctx context.Context, s Session, lastSeq uint64, spoke bool)
	PollTask(ctx context.Context, s Session, t Task) (RemoteSnapshot, error)
}

// RunnerClient executes catalogue operations on a computer.
type RunnerClient interface {
	ExecuteTool(ctx context.Context, runnerID string, params protocol.ToolExecuteParams, onStream func(protocol.ToolStreamParams)) (protocol.ToolExecuteResult, error)
}
