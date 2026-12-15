package stdio

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strconv"
)

type info struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}
type initialized struct {
	Version      string `json:"protocolVersion"`
	Capabilities struct {
		Tools *struct{} `json:"tools"`
	} `json:"capabilities"`
	Server info `json:"serverInfo"`
}

// A separate public type keeps source and deployment details out of tools/list.
type descriptor struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Schema      json.RawMessage `json:"inputSchema"`
}
type listing struct {
	Tools []descriptor `json:"tools"`
	Next  string       `json:"nextCursor,omitempty"`
}
type callParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}
type content struct {
	Type string `json:"type"`
	Text string `json:"text"`
}
type callResult struct {
	Content []content `json:"content"`
	IsError bool      `json:"isError"`
}

func server(t Tool) info {
	version := t.Version
	if version == "" {
		version = "1"
	}
	return info{"vbot-managed-mcp", version}
}

// The worker returns the exact stored schema. Ignore insignificant JSON
// whitespace but never coerce IDs/numbers through floating-point values.
func sameSchema(a, b json.RawMessage) bool {
	var left, right bytes.Buffer
	return json.Compact(&left, a) == nil && json.Compact(&right, b) == nil && bytes.Equal(left.Bytes(), right.Bytes())
}

func exchange(in io.Writer, out io.Reader, t Tool, input json.RawMessage) (json.RawMessage, error) {
	w, r := encoder(in), frames(out)
	call := func(id int, method string, params, dst any) error {
		req := map[string]any{"jsonrpc": "2.0", "method": method, "params": params}
		if id != 0 {
			req["id"] = id
		}
		if w.Encode(req) != nil {
			return errWorker
		}
		if id == 0 {
			return nil
		}
		if !r.Scan() {
			return errWorker
		}
		var reply struct {
			RPC    string          `json:"jsonrpc"`
			ID     json.RawMessage `json:"id"`
			Result json.RawMessage `json:"result"`
			Error  json.RawMessage `json:"error"`
		}
		if json.Unmarshal(r.Bytes(), &reply) != nil || reply.RPC != "2.0" || string(reply.ID) != strconv.Itoa(id) ||
			len(reply.Error) != 0 || !object(reply.Result) || json.Unmarshal(reply.Result, dst) != nil {
			return errProtocol
		}
		return nil
	}
	var hello initialized
	if err := call(1, "initialize", map[string]any{"protocolVersion": protocol, "capabilities": struct{}{}, "clientInfo": info{"vbot-control", "1"}}, &hello); err != nil {
		return nil, err
	}
	if hello.Version != protocol || hello.Capabilities.Tools == nil || hello.Server != server(t) {
		return nil, errProtocol
	}
	if err := call(0, "notifications/initialized", struct{}{}, nil); err != nil {
		return nil, err
	}
	var list listing
	if err := call(2, "tools/list", struct{}{}, &list); err != nil {
		return nil, err
	}
	if len(list.Tools) != 1 || list.Next != "" {
		return nil, errProtocol
	}
	d := list.Tools[0]
	if d.Name != t.Name || d.Description != t.Description || !sameSchema(d.Schema, t.InputSchema) {
		return nil, errProtocol
	}

	var result callResult
	if err := call(3, "tools/call", callParams{t.Name, input}, &result); err != nil {
		return nil, err
	}
	if len(result.Content) != 1 || result.Content[0].Type != "text" {
		return nil, errProtocol
	}
	text := result.Content[0].Text
	if result.IsError {
		// The fixed worker emits only script diagnostics, never raw input.
		if len(text) > 512 || text == "" {
			return nil, errProtocol
		}
		return nil, errors.New("MCP 脚本执行失败，" + text)
	}
	if len(text) > 64<<10 || !json.Valid([]byte(text)) {
		return nil, errProtocol
	}
	return json.RawMessage(text), nil
}
