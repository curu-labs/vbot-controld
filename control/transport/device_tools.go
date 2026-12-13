package transport

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/agent/office"
	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/devices"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/policy"
	"github.com/curu-labs/vbot-controld/control/runner"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/google/uuid"
)

var desktopOps = map[string]string{
	"local__read": "fs.read", "local__write": "fs.write", "local__edit": "fs.edit",
	"local__glob": "search.glob", "local__grep": "search.grep", "local__bash": "bash.exec",
}

func (cp *ControlPlane) desktopTools(ctx context.Context, caller tenant.Principal, prof office.BotRuntimeProfile) ([]agent.Tool, error) {
	if cp.Runners == nil {
		return nil, nil
	}
	records, err := cp.desktopRecords(ctx, caller)
	if err != nil {
		return nil, err
	}
	var ids []string
	targets := map[string]devices.Record{}
	for _, d := range records {
		if d.Grant == api.GrantNever || !d.Online {
			continue
		}
		ids = append(ids, d.RunnerID)
		targets[d.RunnerID] = d
	}
	if len(ids) == 0 {
		return nil, nil
	}
	var tools []agent.Tool
	for _, base := range []string{"Read", "Write", "Edit", "Glob", "Grep", "Bash"} {
		name := "local__" + strings.ToLower(base)
		op, ok := protocol.Ops().Lookup(desktopOps[name])
		if !ok || !office.IsToolPermittedForBot(name, prof) {
			continue
		}
		var schema map[string]any
		if err := json.Unmarshal(op.Args, &schema); err != nil {
			return nil, err
		}
		props := schema["properties"].(map[string]any)
		delete(props, "run_in_background")
		props["runner_id"] = map[string]any{"type": "string", "enum": ids, "description": "目标桌面设备。多台在线时必填。"}
		if len(ids) > 1 {
			req, _ := schema["required"].([]any)
			schema["required"] = append(req, "runner_id")
		}
		spec := llm.ToolSpec{Name: name, Description: "仅在用户明确要求使用本机时，操作用户桌面的已连接目录。" + op.Activity}
		spec.InputSchema, err = json.Marshal(schema)
		if err != nil {
			return nil, err
		}
		target := func(ctx context.Context, c agent.Call) (devices.Record, json.RawMessage, error) {
			var args map[string]json.RawMessage
			if json.Unmarshal(c.Args, &args) != nil || args == nil {
				return devices.Record{}, nil, errors.New("参数无效")
			}
			if _, ok := args["run_in_background"]; ok {
				return devices.Record{}, nil, errors.New("本机操作不支持后台模式")
			}
			var id string
			if raw, ok := args["runner_id"]; ok {
				if json.Unmarshal(raw, &id) != nil {
					return devices.Record{}, nil, errors.New("runner_id 无效")
				}
			} else if len(ids) == 1 {
				id = ids[0]
			}
			frozen, ok := targets[id]
			if !ok {
				return devices.Record{}, nil, errors.New("请指定已授权的在线电脑")
			}
			delete(args, "runner_id")
			raw, err := json.Marshal(args)
			if err != nil {
				return devices.Record{}, nil, err
			}
			live, err := cp.desktopRecords(ctx, caller)
			if err != nil {
				return devices.Record{}, nil, err
			}
			for _, d := range live {
				if d.RunnerID == id && d.Revision == frozen.Revision && d.Grant != api.GrantNever {
					if !d.Online {
						return d, nil, runner.ErrRunnerOffline
					}
					return d, raw, nil
				}
			}
			return devices.Record{}, nil, devices.ErrChanged
		}
		tool := agent.Tool{Spec: spec}
		if op.Category == protocol.CategoryEdit || op.Name == "bash.exec" {
			tool.Desktop = func(ctx context.Context, c agent.Call) (agent.DesktopTarget, error) {
				d, args, err := target(ctx, c)
				return agent.DesktopTarget{ID: d.RunnerID, Workspace: d.WorkspaceKey, Revision: d.Revision, Operation: op.Name, Args: args}, err
			}
		}
		tool.Prepare = func(ctx context.Context, c agent.Call) (agent.Preflight, error) {
			d, _, err := target(ctx, c)
			if err != nil {
				return agent.Preflight{}, &agent.DeniedError{Reason: err.Error()}
			}
			return agent.Preflight{
				Device:    &policy.Device{RunnerID: d.RunnerID, Name: d.Name, Grant: policy.Grant(d.Grant), AllowRules: d.AllowRules},
				Operation: op.Name,
				Preview:   api.ActionPreview{Kind: "device_call", DeviceRunnerID: d.RunnerID, DeviceRevision: d.Revision, DeviceName: d.Name, ToolName: name},
			}, nil
		}
		exec := func(ctx context.Context, c agent.Call, d devices.Record, operation string, args json.RawMessage, key string) (protocol.ToolExecuteResult, error) {
			return cp.Runners.ExecuteDesktop(ctx, caller, d.RunnerID, d.WorkspaceKey, protocol.ToolExecuteParams{
				ExecutionID: "exec_" + uuid.NewString(), IdempotencyKey: c.Session.SessionID + ":" + key + ":" + operation,
				SessionID: c.Session.SessionID, TurnID: c.RunID, ToolName: operation, Arguments: args, TimeoutMs: 60000,
			})
		}
		tool.Run = func(ctx context.Context, c agent.Call) (agent.Result, error) {
			d, args, err := target(ctx, c)
			if err != nil {
				return agent.Result{}, err
			}
			out, err := exec(ctx, c, d, op.Name, args, c.ID)
			if err != nil {
				return agent.Result{}, err
			}
			return agent.Result{Output: out.Output, IsError: out.Status != protocol.ToolStatusOk, Taint: true}, nil
		}
		if op.Category == protocol.CategoryEdit {
			tool.Fingerprint = func(ctx context.Context, c agent.Call) (string, error) {
				ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
				defer cancel()
				d, args, err := target(ctx, c)
				if err != nil {
					return "", err
				}
				var input struct {
					Path string `json:"file_path"`
				}
				if json.Unmarshal(args, &input) != nil || input.Path == "" {
					return "", errors.New("缺少 file_path")
				}
				raw, _ := json.Marshal(input)
				res, err := exec(ctx, c, d, "fs.read_raw", raw, uuid.NewString())
				if err != nil {
					return "", err
				}
				state := "absent"
				switch {
				case res.Status == protocol.ToolStatusOk:
					bytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(res.Output))
					if err != nil {
						return "", err
					}
					state = fmt.Sprintf("%x", sha256.Sum256(bytes))
				case res.Status == protocol.ToolStatusError && strings.HasSuffix(res.Output, "(os error 2)"):
					// Runner 0.3.2 returns std::io::Error for a missing file.
				default:
					return "", errors.New("无法确认目标文件状态")
				}
				return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(d.Revision+"\x00"+input.Path+"\x00"+state))), nil
			}
		}
		tools = append(tools, tool)
	}
	return tools, nil
}

// DesktopTaskAuthorized rechecks the same device grant before exposing new
// output. A revoked grant only permits stopping the already approved job.
func (cp *ControlPlane) DesktopTaskAuthorized(ctx context.Context, caller tenant.Principal, id, key, revision string) (bool, error) {
	records, err := cp.desktopRecords(ctx, caller)
	if err != nil {
		return false, err
	}
	for _, d := range records {
		if d.RunnerID == id && d.WorkspaceKey == key && d.Revision == revision && d.Grant != api.GrantNever {
			return true, nil
		}
	}
	return false, nil
}
