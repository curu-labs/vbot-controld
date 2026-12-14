package api

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

type golden struct {
	Contract     string                     `json:"contract"`
	Version      string                     `json:"version"`
	RPCExamples  map[string]json.RawMessage `json:"rpc_examples"`
	EventExample map[string]json.RawMessage `json:"event_examples"`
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

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      string          `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      string          `json:"id"`
	Result  json.RawMessage `json:"result"`
}

type eventFrame struct {
	JSONRPC string `json:"jsonrpc"`
	Method  string `json:"method"`
	Params  struct {
		SessionID   string          `json:"session_id"`
		TurnID      string          `json:"turn_id"`
		Seq         uint64          `json:"seq"`
		TimestampMs uint64          `json:"timestamp_ms"`
		Kind        string          `json:"kind"`
		Payload     json.RawMessage `json:"payload"`
	} `json:"params"`
}

func TestGoldenRPCs(t *testing.T) {
	g := loadGolden(t)
	requests := map[string]struct {
		method string
		params any
	}{
		"turn_submit_request":      {"turn.submit", &TurnSubmitParams{}},
		"device_set_grant_request": {"device.set_grant", &DeviceSetGrantParams{}},
		"approval_respond_request": {"approval.respond", &ApprovalRespondParams{}},
		"question_respond_request": {"question.respond", &QuestionRespondParams{}},
		"takeover_release_request": {"takeover.release", &TakeoverReleaseParams{}},
	}
	responses := map[string]any{
		"turn_submit_response":      &TurnSubmitResult{},
		"session_history_response":  &SessionHistoryResult{},
		"session_stream_response":   &SessionStreamResult{},
		"takeover_acquire_response": &TakeoverLeaseView{},
		"device_set_grant_response": &DeviceSetGrantResult{},
	}
	for name, raw := range g.RPCExamples {
		if want, ok := requests[name]; ok {
			var req rpcRequest
			roundTrip(t, name, raw, &req)
			if req.Method != want.method {
				t.Fatalf("%s: method %q, want %q", name, req.Method, want.method)
			}
			roundTrip(t, name+".params", req.Params, want.params)
			continue
		}
		if out, ok := responses[name]; ok {
			var res rpcResponse
			roundTrip(t, name, raw, &res)
			roundTrip(t, name+".result", res.Result, out)
			continue
		}
		t.Fatalf("golden rpc example %q has no Go type", name)
	}
}

func TestGoldenEvents(t *testing.T) {
	g := loadGolden(t)
	payloads := map[string]any{
		EventMessageDelta:      &MessageDelta{},
		EventMessage:           &Message{},
		EventActivity:          &Activity{},
		EventQuestionRequested: &QuestionRequested{},
		EventTakeoverRequested: &TakeoverRequested{},
		EventTaskStarted:       &TaskStarted{},
	}
	for name, raw := range g.EventExample {
		var ev eventFrame
		roundTrip(t, name, raw, &ev)
		if ev.Method != "session.event" {
			t.Fatalf("%s: method %q", name, ev.Method)
		}
		out, ok := payloads[ev.Params.Kind]
		if !ok {
			t.Fatalf("golden event %q (%s) has no Go payload type", name, ev.Params.Kind)
		}
		roundTrip(t, name+".payload", ev.Params.Payload, out)
		if Transient(ev.Params.Kind) != (ev.Params.Kind == EventMessageDelta || ev.Params.Kind == EventActivity) {
			t.Fatalf("%s: wrong persistence class", ev.Params.Kind)
		}
	}
}
