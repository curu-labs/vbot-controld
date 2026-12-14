package protocol

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// CI pins the agent-core (vbot-runner) checkout. A standalone checkout can provide VBOT_C1_DIR.
func TestOfficeRunnerContract(t *testing.T) {
	root := os.Getenv("VBOT_C1_DIR")
	if root == "" {
		root = "../../../../agent-core/specs/agent-rpc/runner"
		if _, err := os.Stat(root); os.IsNotExist(err) {
			t.Skip("set VBOT_C1_DIR to the agent-core (vbot-runner) C1 contract directory")
		}
	}
	contract, err := loadOps(os.DirFS(root), "tools")
	if err != nil {
		t.Fatal(err)
	}
	if len(contract.All()) != len(Ops().All()) {
		t.Fatalf("C1 has %d operations, server has %d", len(contract.All()), len(Ops().All()))
	}
	for _, want := range contract.All() {
		// Compare the full JSON including result schemas, which the dispatch
		// catalog does not need to decode. Ignore formatting and object order.
		var embedded, upstream any
		for _, spec := range []struct {
			root string
			dest *any
		}{
			{"spec", &embedded}, {root, &upstream},
		} {
			path := filepath.Join(spec.root, "tools", want.Name+".json")
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(raw, spec.dest); err != nil {
				t.Fatal(err)
			}
		}
		if !reflect.DeepEqual(embedded, upstream) {
			t.Errorf("C1 operation %s differs from the embedded specification", want.Name)
		}
	}

	raw, err := os.ReadFile(filepath.Join(root, "golden_vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	embeddedRaw, err := os.ReadFile(filepath.Join("spec", "golden_vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var embeddedGolden, upstreamGolden any
	if err := json.Unmarshal(embeddedRaw, &embeddedGolden); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &upstreamGolden); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(embeddedGolden, upstreamGolden) {
		t.Errorf("C1 golden_vectors.json differs from the embedded specification")
	}

	var frames map[string]json.RawMessage
	if err := json.Unmarshal(raw, &frames); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		key, method string
		payload     any
	}{
		{"runner_register_cloud_vm_request", "runner.register", &RunnerRegisterParams{}},
		{"runner_register_desktop_local_request", "runner.register", &RunnerRegisterParams{}},
		{"runner_register_request_legacy_1_0", "runner.register", &RunnerRegisterParams{}},
		{"runner_register_response", "", &RunnerRegisterResult{}},
		{"runner_register_response_legacy_1_0", "", &RunnerRegisterResult{}},
		{"tool_execute_request", "tool.execute", &ToolExecuteParams{}},
		{"tool_execute_background_bash_request", "tool.execute", &ToolExecuteParams{}},
		{"tool_execute_response", "", &ToolExecuteResult{}},
		{"tool_cancel_request", "tool.cancel", &ToolCancelParams{}},
		{"tool_cancel_response", "", &ToolCancelResult{}},
		{"tool_stream_notification", "tool.stream", &ToolStreamParams{}},
	} {
		t.Run(tc.key, func(t *testing.T) {
			var frame RawFrame
			if err := json.Unmarshal(frames[tc.key], &frame); err != nil {
				t.Fatal(err)
			}
			if frame.Method != tc.method || frame.JSONRPC != "2.0" {
				t.Fatalf("unexpected C1 envelope: %s", frames[tc.key])
			}
			body := frame.Params
			if tc.method == "" {
				body = frame.Result
			}
			if err := json.Unmarshal(body, tc.payload); err != nil {
				t.Fatal(err)
			}
			encoded, err := json.Marshal(tc.payload)
			if err != nil {
				t.Fatal(err)
			}
			var got, want any
			if json.Unmarshal(encoded, &got) != nil || json.Unmarshal(body, &want) != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("C1 round trip changed payload\n got %s\nwant %s", encoded, body)
			}
		})
	}
}
