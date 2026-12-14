package llm

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
)

// OpenAI streams an OpenAI-compatible Chat Completions endpoint.
type OpenAI struct {
	BaseURL string
	APIKey  string
	Client  *http.Client
}

// NewOpenAI defaults an empty base URL to api.openai.com.
func NewOpenAI(baseURL, apiKey string) *OpenAI {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = "https://api.openai.com"
	}
	return &OpenAI{BaseURL: strings.TrimRight(baseURL, "/"), APIKey: apiKey}
}

func (p *OpenAI) IsConfigured() bool { return p != nil && strings.TrimSpace(p.APIKey) != "" }

func (p *OpenAI) StreamTurn(ctx context.Context, req StreamRequest, cb StreamCallbacks) (StreamResult, error) {
	model, maxTokens, err := budget(req)
	if err != nil {
		return StreamResult{}, err
	}
	body := map[string]any{
		"model":          model,
		"max_tokens":     maxTokens,
		"stream":         true,
		"stream_options": map[string]any{"include_usage": true},
		"messages":       openAIMessages(req.SystemPrompt, req.Messages),
	}
	if len(req.Tools) > 0 {
		tools := make([]map[string]any, 0, len(req.Tools))
		for _, t := range req.Tools {
			tools = append(tools, map[string]any{"type": "function", "function": map[string]any{
				"name": t.Name, "description": t.Description, "parameters": schemaOf(t.InputSchema),
			}})
		}
		body["tools"] = tools
	}
	h := http.Header{}
	h.Set("Authorization", "Bearer "+p.APIKey)
	resp, err := post(ctx, p.Client, p.BaseURL+"/v1/chat/completions", body, h, "openai-compat")
	if err != nil {
		return StreamResult{}, err
	}
	defer resp.Body.Close()

	// Some gateways report usage under the Anthropic names; both are read.
	type usage struct {
		PromptTokens     int `json:"prompt_tokens"`
		CompletionTokens int `json:"completion_tokens"`
		Details          struct {
			CachedTokens int `json:"cached_tokens"`
		} `json:"prompt_tokens_details"`
		InputTokens  int `json:"input_tokens"`
		OutputTokens int `json:"output_tokens"`
	}
	type pending struct {
		index    int
		id, name string
		args     strings.Builder
	}
	var (
		out      StreamResult
		text     strings.Builder
		thinking strings.Builder
		calls    []*pending
		byIndex  = map[int]*pending{}
		done     bool
	)
	err = eachEvent(resp.Body, func(data []byte) {
		if string(data) == "[DONE]" {
			done = true
			return
		}
		var chunk struct {
			Choices []struct {
				FinishReason string `json:"finish_reason"`
				Delta        struct {
					Content          string `json:"content"`
					ReasoningContent string `json:"reasoning_content"`
					ToolCalls        []struct {
						Index    int    `json:"index"`
						ID       string `json:"id"`
						Function struct {
							Name      string `json:"name"`
							Arguments string `json:"arguments"`
						} `json:"function"`
					} `json:"tool_calls"`
				} `json:"delta"`
			} `json:"choices"`
			Usage *usage `json:"usage"`
		}
		if json.Unmarshal(data, &chunk) != nil {
			return
		}
		if u := chunk.Usage; u != nil && (u.PromptTokens+u.InputTokens+u.CompletionTokens+u.OutputTokens) > 0 {
			out.Usage = Usage{
				InputTokens:     max(u.PromptTokens, u.InputTokens),
				CacheReadTokens: u.Details.CachedTokens,
				OutputTokens:    max(u.CompletionTokens, u.OutputTokens),
			}
		}
		for _, ch := range chunk.Choices {
			if s := ch.Delta.ReasoningContent; s != "" {
				thinking.WriteString(s)
				if cb.OnThinkingDelta != nil {
					cb.OnThinkingDelta(s)
				}
			}
			if s := ch.Delta.Content; s != "" {
				text.WriteString(s)
				if cb.OnTextDelta != nil {
					cb.OnTextDelta(s)
				}
			}
			for _, tc := range ch.Delta.ToolCalls {
				c := byIndex[tc.Index]
				if c == nil {
					c = &pending{index: tc.Index}
					byIndex[tc.Index] = c
					calls = append(calls, c)
				}
				if tc.ID != "" {
					c.id = tc.ID
				}
				c.name += tc.Function.Name
				c.args.WriteString(tc.Function.Arguments)
				if cb.OnToolInputDelta != nil && tc.Function.Arguments != "" {
					cb.OnToolInputDelta(ToolInputDelta{Index: tc.Index, ID: c.id, Name: c.name, Delta: tc.Function.Arguments})
				}
			}
			if ch.FinishReason != "" {
				out.StopReason = ch.FinishReason
			}
		}
	})
	if err != nil {
		return StreamResult{Usage: out.Usage}, err
	}
	if !done && out.StopReason == "" {
		return StreamResult{Usage: out.Usage}, ErrIncomplete
	}
	for _, c := range calls {
		out.ToolCalls = append(out.ToolCalls, ToolCall{ID: c.id, Name: c.name, Arguments: argsOrEmpty(c.args.String()), Index: c.index})
	}
	out.Text, out.Thinking = text.String(), thinking.String()
	return out, nil
}

// openAIMessages converts the conversation: tool results become "tool"
// messages, system notes user messages.
func openAIMessages(system string, msgs []Message) []map[string]any {
	var out []map[string]any
	if system != "" {
		out = append(out, map[string]any{"role": "system", "content": system})
	}
	for _, m := range msgs {
		var texts []string
		if m.Role != RoleAssistant {
			for _, b := range m.Blocks {
				switch b.Type {
				case "text":
					texts = append(texts, b.Text)
				case "tool_result":
					out = append(out, map[string]any{"role": "tool", "tool_call_id": b.ToolCallID, "content": b.Content})
				}
			}
			if len(texts) > 0 {
				out = append(out, map[string]any{"role": "user", "content": strings.Join(texts, "\n")})
			}
			continue
		}
		var calls []map[string]any
		for _, b := range m.Blocks {
			switch b.Type {
			case "text":
				texts = append(texts, b.Text)
			case "tool_use":
				calls = append(calls, map[string]any{"id": b.ToolCallID, "type": "function", "function": map[string]any{
					"name": b.ToolName, "arguments": string(argsOrEmpty(string(b.Input))),
				}})
			}
		}
		if len(texts) == 0 && len(calls) == 0 {
			continue
		}
		msg := map[string]any{"role": "assistant"}
		if len(texts) > 0 {
			msg["content"] = strings.Join(texts, "\n")
		}
		if len(calls) > 0 {
			msg["tool_calls"] = calls
		}
		out = append(out, msg)
	}
	return out
}
