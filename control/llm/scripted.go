package llm

import (
	"context"
	"sync"
)

// ScriptedStep plays one model call in tests.
type ScriptedStep func(req StreamRequest) (StreamResult, error)

// ScriptedProvider replays steps in order and records the requests; past the
// last step it answers "Done.".
type ScriptedProvider struct {
	mu    sync.Mutex
	steps []ScriptedStep
	Reqs  []StreamRequest
}

func NewScriptedProvider(steps ...ScriptedStep) *ScriptedProvider {
	return &ScriptedProvider{steps: steps}
}

func (s *ScriptedProvider) StreamTurn(_ context.Context, req StreamRequest, cb StreamCallbacks) (StreamResult, error) {
	s.mu.Lock()
	s.Reqs = append(s.Reqs, req)
	var step ScriptedStep
	if len(s.Reqs) <= len(s.steps) {
		step = s.steps[len(s.Reqs)-1]
	}
	s.mu.Unlock()
	res := StreamResult{Text: "Done."}
	if step != nil {
		var err error
		if res, err = step(req); err != nil {
			return StreamResult{Usage: res.Usage}, err
		}
	}
	if res.Thinking != "" && cb.OnThinkingDelta != nil {
		cb.OnThinkingDelta(res.Thinking)
	}
	if res.Text != "" && cb.OnTextDelta != nil {
		cb.OnTextDelta(res.Text)
	}
	// Stream each call's arguments in small byte chunks, which may split a
	// UTF-8 character or an escape, as a real provider's deltas may split
	// JSON anywhere.
	for i := range res.ToolCalls {
		tc := &res.ToolCalls[i]
		tc.Index = i
		if cb.OnToolInputDelta == nil {
			continue
		}
		args := string(tc.Arguments)
		for len(args) > 0 {
			n := min(scriptedChunk, len(args))
			cb.OnToolInputDelta(ToolInputDelta{Index: i, ID: tc.ID, Name: tc.Name, Delta: args[:n]})
			args = args[n:]
		}
	}
	return res, nil
}

const scriptedChunk = 5
