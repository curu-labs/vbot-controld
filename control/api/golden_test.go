package api

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"strconv"
	"testing"
)

type golden struct {
	Contract        string                     `json:"contract"`
	Version         string                     `json:"version"`
	RESTExamples    map[string]json.RawMessage `json:"rest_examples"`
	SSEEventExample map[string]json.RawMessage `json:"sse_event_examples"`
}

func loadGolden(t *testing.T) golden {
	t.Helper()
	raw, err := os.ReadFile("../../api/golden_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var g golden
	if err := json.Unmarshal(raw, &g); err != nil {
		t.Fatal(err)
	}
	if g.Contract != "vbot-client-api-c2" || g.Version != Version {
		t.Fatalf("golden vectors are %s %s, server implements C2 %s", g.Contract, g.Version, Version)
	}
	return g
}

// roundTrip decodes raw strictly into a value of out's type and checks that
// encoding it again yields the same JSON: no unknown, renamed or dropped fields.
func roundTrip(t *testing.T, name string, raw json.RawMessage, out any) {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	again, err := json.Marshal(out)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	var want, got any
	_ = json.Unmarshal(raw, &want)
	_ = json.Unmarshal(again, &got)
	if !reflect.DeepEqual(want, got) {
		t.Fatalf("%s does not round-trip:\nwant %s\ngot  %s", name, raw, again)
	}
}

type restRequest struct {
	Method string          `json:"method"`
	Path   string          `json:"path"`
	Body   json.RawMessage `json:"body"`
}

type restResponse struct {
	Status int             `json:"status"`
	Body   json.RawMessage `json:"body"`
}

type sseEventFrame struct {
	ID    string `json:"id,omitempty"`
	Event string `json:"event"`
	Data  struct {
		SessionID   string          `json:"session_id"`
		TurnID      string          `json:"turn_id"`
		Seq         uint64          `json:"seq"`
		TimestampMs uint64          `json:"timestamp_ms"`
		Kind        string          `json:"kind"`
		Payload     json.RawMessage `json:"payload"`
	} `json:"data"`
}

func TestGoldenREST(t *testing.T) {
	g := loadGolden(t)
	requests := map[string]struct {
		method string
		path   string
		body   any
	}{
		"turn_submit_request":      {"POST", "/api/v1/sessions/sess_chief_01/turns", &TurnSubmitParams{}},
		"device_set_grant_request": {"PUT", "/api/v1/devices/desktop:user_01:macbook/grant", &DeviceSetGrantParams{}},
		"approval_respond_request": {"POST", "/api/v1/actions/act_appr_01/approve", &ApprovalRespondParams{}},
		"question_respond_request": {"POST", "/api/v1/actions/act_q_01/answer", &QuestionRespondParams{}},
		"takeover_release_request": {"POST", "/api/v1/bots/bot_chief_01/takeover/release", &TakeoverReleaseParams{}},
	}
	responses := map[string]any{
		"turn_submit_response":      &TurnSubmitResult{},
		"session_history_response":  &SessionHistoryResult{},
		"session_stream_response":   &SessionStreamResult{},
		"takeover_acquire_response": &TakeoverLeaseView{},
		"device_set_grant_response": &DeviceSetGrantResult{},
	}
	for name, raw := range g.RESTExamples {
		if want, ok := requests[name]; ok {
			var req restRequest
			roundTrip(t, name, raw, &req)
			if req.Method != want.method || req.Path != want.path {
				t.Fatalf("%s: got %s %s, want %s %s", name, req.Method, req.Path, want.method, want.path)
			}
			roundTrip(t, name+".body", req.Body, want.body)
			continue
		}
		if out, ok := responses[name]; ok {
			var res restResponse
			roundTrip(t, name, raw, &res)
			if res.Status != 200 {
				t.Fatalf("%s: status %d, want 200", name, res.Status)
			}
			roundTrip(t, name+".body", res.Body, out)
			continue
		}
		t.Fatalf("golden REST example %q has no Go type", name)
	}
}

func TestGoldenSSEEvents(t *testing.T) {
	g := loadGolden(t)
	payloads := map[string]any{
		EventMessageDelta:      &MessageDelta{},
		EventMessage:           &Message{},
		EventActivity:          &Activity{},
		EventQuestionRequested: &QuestionRequested{},
		EventTakeoverRequested: &TakeoverRequested{},
		EventTaskStarted:       &TaskStarted{},
	}
	for name, raw := range g.SSEEventExample {
		var ev sseEventFrame
		roundTrip(t, name, raw, &ev)
		if ev.Event != "session.event" {
			t.Fatalf("%s: event %q, want session.event", name, ev.Event)
		}
		out, ok := payloads[ev.Data.Kind]
		if !ok {
			t.Fatalf("golden event %q (%s) has no Go payload type", name, ev.Data.Kind)
		}
		roundTrip(t, name+".data.payload", ev.Data.Payload, out)
		isTransient := Transient(ev.Data.Kind)
		if isTransient != (ev.Data.Kind == EventMessageDelta || ev.Data.Kind == EventActivity) {
			t.Fatalf("%s: wrong persistence class", ev.Data.Kind)
		}
		if isTransient && ev.ID != "" {
			t.Fatalf("%s: transient SSE event must not carry id, got %q", name, ev.ID)
		}
		if !isTransient && ev.ID != strconv.FormatUint(ev.Data.Seq, 10) {
			t.Fatalf("%s: persistent SSE event id=%q, want %d", name, ev.ID, ev.Data.Seq)
		}
	}
}
