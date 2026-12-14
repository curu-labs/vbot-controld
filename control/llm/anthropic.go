package llm

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
)

// Anthropic streams the Messages API.
type Anthropic struct {
	BaseURL string
	APIKey  string
	// BearerAuth sends the key as "Authorization: Bearer" (gateways) instead of x-api-key.
	BearerAuth bool
	Client     *http.Client
}

// NewAnthropic defaults an empty base URL to api.anthropic.com.
func NewAnthropic(baseURL, apiKey string) *Anthropic {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = "https://api.anthropic.com"
	}
	return &Anthropic{BaseURL: strings.TrimRight(baseURL, "/"), APIKey: apiKey}
}

func (p *Anthropic) IsConfigured() bool { return p != nil && strings.TrimSpace(p.APIKey) != "" }

func (p *Anthropic) StreamTurn(ctx context.Context, req StreamRequest, cb StreamCallbacks) (StreamResult, error) {
	model, maxTokens, err := budget(req)
	if err != nil {
		return StreamResult{}, err
	}
	body := map[string]any{
		"model":      model,
		"max_tokens": maxTokens,
		"stream":     true,
		"messages":   anthropicMessages(req.Messages),
	}
	if req.SystemPrompt != "" {
		body["system"] = req.SystemPrompt
	}
	if len(req.Tools) > 0 {
		tools := make([]map[string]any, 0, len(req.Tools))
		for _, t := range req.Tools {
			tools = append(tools, map[string]any{"name": t.Name, "description": t.Description, "input_schema": schemaOf(t.InputSchema)})
		}
		body["tools"] = tools
	}
	h := http.Header{}
	h.Set("anthropic-version", "2023-06-01")
	if p.BearerAuth {
		h.Set("Authorization", "Bearer "+p.APIKey)
	} else {
		h.Set("x-api-key", p.APIKey)
	}
	resp, err := post(ctx, p.Client, p.BaseURL+"/v1/messages", body, h, "anthropic")
	if err != nil {
		return StreamResult{}, err
	}
	defer resp.Body.Close()

	type usage struct {
		InputTokens   int `json:"input_tokens"`
		CacheRead     int `json:"cache_read_input_tokens"`
		CacheCreation int `json:"cache_creation_input_tokens"`
		OutputTokens  int `json:"output_tokens"`
	}
	type pending struct {
		id, name string
		args     strings.Builder
	}
	var (
		out      StreamResult
		text     strings.Builder
		thinking strings.Builder
		calls    = map[int]*pending{}
		done     bool
	)
	think := func(s string) {
		if s == "" {
			return
		}
		thinking.WriteString(s)
		if cb.OnThinkingDelta != nil {
			cb.OnThinkingDelta(s)
		}
	}
	err = eachEvent(resp.Body, func(data []byte) {
		var ev struct {
			Type  string `json:"type"`
			Index int    `json:"index"`
			Block struct {
				Type     string `json:"type"`
				ID       string `json:"id"`
				Name     string `json:"name"`
				Thinking string `json:"thinking"`
			} `json:"content_block"`
			Delta struct {
				Type        string `json:"type"`
				Text        string `json:"text"`
				Thinking    string `json:"thinking"`
				PartialJSON string `json:"partial_json"`
				StopReason  string `json:"stop_reason"`
			} `json:"delta"`
			Message struct {
				Usage usage `json:"usage"`
			} `json:"message"`
			Usage usage `json:"usage"`
		}
		if json.Unmarshal(data, &ev) != nil {
			return
		}
		switch ev.Type {
		case "message_start":
			// input_tokens excludes the cached part of the prompt.
			u := ev.Message.Usage
			out.Usage.InputTokens += u.InputTokens + u.CacheRead + u.CacheCreation
			out.Usage.CacheReadTokens += u.CacheRead
			out.Usage.OutputTokens = u.OutputTokens
		case "content_block_start":
			switch ev.Block.Type {
			case "tool_use":
				calls[ev.Index] = &pending{id: ev.Block.ID, name: ev.Block.Name}
			case "thinking":
				think(ev.Block.Thinking)
			}
		case "content_block_delta":
			switch ev.Delta.Type {
			case "text_delta":
				text.WriteString(ev.Delta.Text)
				if cb.OnTextDelta != nil && ev.Delta.Text != "" {
					cb.OnTextDelta(ev.Delta.Text)
				}
			case "thinking_delta":
				think(ev.Delta.Thinking)
			case "input_json_delta":
				if c := calls[ev.Index]; c != nil {
					c.args.WriteString(ev.Delta.PartialJSON)
					if cb.OnToolInputDelta != nil && ev.Delta.PartialJSON != "" {
						cb.OnToolInputDelta(ToolInputDelta{Index: ev.Index, ID: c.id, Name: c.name, Delta: ev.Delta.PartialJSON})
					}
				}
			}
		case "content_block_stop":
			if c := calls[ev.Index]; c != nil {
				out.ToolCalls = append(out.ToolCalls, ToolCall{ID: c.id, Name: c.name, Arguments: argsOrEmpty(c.args.String()), Index: ev.Index})
				delete(calls, ev.Index)
			}
		case "message_delta":
			out.Usage.OutputTokens = max(out.Usage.OutputTokens, ev.Usage.OutputTokens)
			if ev.Delta.StopReason != "" {
				out.StopReason = ev.Delta.StopReason
			}
		case "message_stop":
			done = true
		}
	})
	if err != nil {
		return StreamResult{Usage: out.Usage}, err
	}
	out.Text, out.Thinking = text.String(), thinking.String()
	if !done && out.StopReason == "" {
		return StreamResult{Usage: out.Usage}, ErrIncomplete
	}
	return out, nil
}

// anthropicMessages converts the conversation: system notes become user turns,
// adjacent turns of one role merge, and tool results lead a user turn.
func anthropicMessages(msgs []Message) []map[string]any {
	var out []map[string]any
	for _, m := range msgs {
		role := "user"
		if m.Role == RoleAssistant {
			role = "assistant"
		}
		var content []map[string]any
		for _, b := range m.Blocks {
			switch b.Type {
			case "text":
				if b.Text != "" {
					content = append(content, map[string]any{"type": "text", "text": b.Text})
				}
			case "tool_use":
				content = append(content, map[string]any{"type": "tool_use", "id": b.ToolCallID, "name": b.ToolName, "input": objectOf(b.Input)})
			case "tool_result":
				content = append(content, map[string]any{"type": "tool_result", "tool_use_id": b.ToolCallID, "content": b.Content, "is_error": b.IsError})
			}
		}
		if len(content) == 0 {
			continue
		}
		if n := len(out); n > 0 && out[n-1]["role"] == role {
			content = append(out[n-1]["content"].([]map[string]any), content...)
			out = out[:n-1]
		}
		if role == "user" {
			var results, rest []map[string]any
			for _, c := range content {
				if c["type"] == "tool_result" {
					results = append(results, c)
				} else {
					rest = append(rest, c)
				}
			}
			content = append(results, rest...)
		}
		out = append(out, map[string]any{"role": role, "content": content})
	}
	return out
}
