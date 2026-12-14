package agent

import (
	"encoding/json"
	"reflect"

	"github.com/curu-labs/vbot-controld/control/api"
)

// Conversions from runtime records to the client wire shapes (contract C2).

func (s Session) View() api.SessionView {
	return api.SessionView{
		SessionID: s.SessionID, BotID: s.BotID, RunnerID: s.RunnerID, TurnStatus: s.Status,
		ActiveTurnID: s.ActiveRunID, NotesVersion: s.NotesVersion, CreatedAtMs: s.CreatedAtMs, UpdatedAtMs: s.UpdatedAtMs,
	}
}

func attachmentsOf(raw json.RawMessage) []api.AttachmentView {
	if len(raw) == 0 {
		return nil
	}
	var out []api.AttachmentView
	if json.Unmarshal(raw, &out) != nil {
		return nil
	}
	return out
}

func (m ChatMessage) View() api.ChatMessageView {
	return api.ChatMessageView{
		ID: m.ID, SessionID: m.SessionID, Direction: m.Direction, Peer: m.Peer, PeerName: m.PeerName,
		Text: m.Text, Attachments: attachmentsOf(m.Attachments), CreatedAtMs: m.CreatedAtMs,
	}
}

// Event is the payload of the message event for this chat message; inboxID is
// set for incoming messages that went through the inbox.
func (m ChatMessage) Event(inboxID string) api.Message {
	return api.Message{
		ID: m.ID, InboxID: inboxID, Direction: m.Direction, Peer: m.Peer, PeerName: m.PeerName,
		Text: m.Text, Attachments: attachmentsOf(m.Attachments), CreatedAtMs: m.CreatedAtMs,
	}
}

// PreviewView decodes the stored preview into the wire shape; service-private
// fields (connection ids…) are dropped.
func (a Action) PreviewView() *api.ActionPreview {
	if len(a.Preview) == 0 {
		return nil
	}
	var p api.ActionPreview
	if json.Unmarshal(a.Preview, &p) != nil || reflect.ValueOf(p).IsZero() {
		return nil
	}
	return &p
}

func (a Action) View() api.PendingActionView {
	return api.PendingActionView{
		ActionID: a.ActionID, Kind: a.Kind, SessionID: a.SessionID, TurnID: a.RunID, ToolCallID: a.ToolCallID,
		ToolName: a.ToolName, Arguments: a.Arguments, Reason: a.Reason, Tainted: a.Tainted,
		Preview: a.PreviewView(), CreatedAtMs: a.CreatedAtMs,
	}
}

// waitingPhase is the activity phase while the action waits for the user.
func waitingPhase(kind string) api.ActivityPhase {
	switch kind {
	case ActionQuestion:
		return api.PhaseWaitingQuestion
	case ActionTakeover:
		return api.PhaseWaitingTakeover
	}
	return api.PhaseWaitingApproval
}

func (t Task) View() api.BackgroundTaskView {
	return api.BackgroundTaskView{
		Handle: t.Handle, SessionID: t.SessionID, Kind: t.Kind, Title: t.Title, RemoteID: t.RemoteID,
		Status: t.Status, Result: t.Result, CancelRequested: t.CancelRequested, StartedAtMs: t.StartedAtMs, EndedAtMs: t.EndedAtMs,
	}
}

func (e Entry) View() api.StreamEntryView {
	blocks := make([]api.ContentBlockView, 0, len(e.Blocks))
	for _, b := range e.Blocks {
		blocks = append(blocks, api.ContentBlockView{
			Type: b.Type, Text: b.Text, ToolCallID: b.ToolCallID, ToolName: b.ToolName,
			Input: b.Input, Content: b.Content, IsError: b.IsError,
		})
	}
	return api.StreamEntryView{
		Seq: e.Seq, TurnID: e.RunID, Role: string(e.Role), Kind: e.Kind, Blocks: blocks,
		Thinking: e.Thinking, CreatedAtMs: e.CreatedAtMs,
	}
}

// ReminderView describes a pending reminder inbox item.
func (it InboxItem) ReminderView() api.ReminderView {
	var d reminderData
	_ = json.Unmarshal(it.Data, &d)
	return api.ReminderView{InboxID: it.ID, Note: it.Text, DeliverAtMs: it.DeliverAtMs, PromiseTo: d.PromiseTo, CreatedAtMs: it.CreatedAtMs}
}

// MessageData is the data of a message inbox item.
type MessageData struct {
	// Attachments are files sent with the message, as []api.AttachmentView.
	Attachments json.RawMessage `json:"attachments,omitempty"`
}

func (it InboxItem) messageData() MessageData {
	var d MessageData
	if it.Kind == KindMessage {
		_ = json.Unmarshal(it.Data, &d)
	}
	return d
}

// reminderData is the data of a reminder inbox item.
type reminderData struct {
	PromiseTo string `json:"promise_to,omitempty"`
}
