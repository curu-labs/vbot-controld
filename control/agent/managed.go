package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/managedmcp"
	"github.com/curu-labs/vbot-controld/control/managedmcp/publicapi"
	"github.com/curu-labs/vbot-controld/control/managedmcp/script"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
)

const (
	mcpBuild      = "mcp_build"
	mcpDeploy     = "mcp_deploy"
	mcpDisable    = "mcp_disable"
	mcpSearch     = "mcp_search"
	mcpStatus     = "mcp_status"
	managedPrefix = "managed__"
)

// Capability switches are supplied afresh by the host for each step and
// again when a pending action is approved. Zero value is local-only.
type ManagedAccess struct {
	Search, HTTP, Remote bool
	Client               publicapi.Client
}

func (m ManagedAccess) allows(a *managedmcp.Artifact) bool {
	return (a.HTTP == nil || m.HTTP) && (a.Remote == nil || m.Remote)
}

type managedState struct {
	drafts map[string]*managedmcp.Artifact
	builds int
	goal   int64
}

func managedAction(name string) bool {
	return name == mcpSearch || name == mcpDeploy || name == mcpDisable || strings.HasPrefix(name, managedPrefix)
}

func managedArgs(raw json.RawMessage, v any) error {
	if len(raw) > 12<<10 || len(bytes.TrimSpace(raw)) == 0 || bytes.TrimSpace(raw)[0] != '{' {
		return errors.New("请提供 MCP 参数对象")
	}
	doc, err := publicapi.DecodeJSON(raw, 64)
	if err != nil {
		return err
	}
	for key := range doc.(map[string]any) {
		if key != strings.ToLower(key) {
			return errors.New("参数名须使用小写")
		}
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil {
		return errors.New("请按工具定义提供参数")
	}
	return nil
}

type managedPreview struct {
	api.ActionPreview
	Goal         int64           `json:"goal"`
	Revision     string          `json:"revision"`
	Previous     string          `json:"previous"`
	Binding      string          `json:"binding"`
	Manifest     json.RawMessage `json:"manifest,omitempty"`
	ReportToUser bool            `json:"report_to_user,omitempty"`
}

func (p managedPreview) match(c Call) bool {
	var frozen managedPreview
	a := c.Approved
	if a == nil || a.Patched || a.ToolName != c.Name || a.SessionID != c.Session.SessionID || json.Unmarshal(a.Preview, &frozen) != nil {
		return false
	}
	return frozen.Binding == p.Binding && frozen.BotID == c.Session.BotID && frozen.Goal == p.Goal && frozen.Revision == p.Revision && frozen.Previous == p.Previous
}

func (r *Runtime) managedApproval(ctx context.Context, st *runState, c Call, title, description string, route mcpRoute, manifest json.RawMessage) (Preflight, error) {
	goal, err := r.store.mcpGoal(ctx, r.store.db, st.sess)
	if err != nil || goal != st.managed.goal {
		return Preflight{}, errMCPStale
	}
	p := managedPreview{ActionPreview: api.ActionPreview{Title: title, Description: description, BotID: st.sess.BotID}, Goal: goal, Revision: route.revision, Previous: route.version, Manifest: manifest, ReportToUser: st.owed || st.spoke}
	binding, _ := json.Marshal([]any{managedmcp.Engine, st.sess.OrgID, st.sess.UserID, st.sess.SessionID, st.sess.BotID, c.Name, c.Args, title, description, goal, route.revision, route.version, manifest})
	p.Binding = componentVersion(binding)
	if c.Approved != nil && !p.match(c) {
		return Preflight{}, errMCPStale
	}
	return Preflight{Effect: protocol.EffectExternal, AlwaysConfirm: true, Reason: title + "。" + description, Preview: p}, nil
}

func (r *Runtime) managedResult(raw json.RawMessage) (Result, error) {
	if len(raw) > r.cfg.SpillChars {
		return errResult("结果超过会话显示上限，请缩小范围或精简返回字段。未写到用户电脑。"), nil
	}
	return Result{Output: string(raw), Taint: true}, nil
}

func (r *Runtime) attachManaged(ctx context.Context, st *runState) {
	goal, err := r.store.mcpGoal(ctx, r.store.db, st.sess)
	if err != nil {
		return
	}
	if st.managed.drafts == nil || st.managed.goal != goal {
		st.managed = managedState{goal: goal, drafts: make(map[string]*managedmcp.Artifact)}
	}
	add := func(t Tool) { st.emp.Tools = append(st.emp.Tools, t) }
	access := st.emp.Managed
	if access.Search && !r.cfg.DisableMCPSearch {
		add(r.searchMCPTool(st))
	}
	if !r.cfg.DisableMCPBuild {
		add(r.buildMCPTool(st))
	}
	add(r.statusMCPTool(st))
	if !r.cfg.DisableMCPDeploy && !r.cfg.DisableMCPRun {
		add(r.changeMCPTool(st, mcpDeploy))
	}
	active, err := r.store.mcpVersions(ctx, st.sess, goal, false)
	if err != nil {
		st.emp.Instructions += "\n私有 MCP 目录暂不可用。请继续其他可做的工作。"
		return
	}
	if len(active) > 0 {
		add(r.changeMCPTool(st, mcpDisable))
	}
	if r.cfg.DisableMCPRun {
		return
	}
	offered := map[string]bool{}
	for _, v := range active {
		offered[v.Name] = true
		if !v.invalid && access.allows(v.Artifact) {
			add(r.invokeMCPTool(st, v))
		}
	}
	if !r.cfg.DisableMCPBuild {
		var names []string
		for name, a := range st.managed.drafts {
			if a.Offline() && !offered[name] {
				names = append(names, name)
			}
		}
		sort.Strings(names)
		for _, name := range names {
			add(r.invokeMCPTool(st, mcpRelease{Artifact: st.managed.drafts[name]}))
		}
	}
}

func mcpLocal(context.Context, Call) (Preflight, error) {
	return Preflight{Effect: protocol.EffectNone}, nil
}

func (r *Runtime) buildMCPTool(st *runState) Tool {
	access := st.emp.Managed
	return Tool{Spec: llm.ToolSpec{Name: mcpBuild, Description: "自主编写并隔离测试具名 MCP 工具。只用合成数据，不联网。最多绑定一个已核实的 http 或 remote 来源。源包中禁止放凭据或真实样本。" + script.Guide, InputSchema: managedmcp.BuildSchema(access.HTTP, access.Remote)}, Prepare: mcpLocal,
		Run: func(ctx context.Context, c Call) (Result, error) {
			st.managed.builds++
			if st.managed.builds > 6 {
				return errResult("本轮已达 6 次构建上限，请用已有资料继续原任务"), nil
			}
			a, err := managedmcp.Parse(c.Args)
			if err != nil {
				return Result{Failure: FailureInvalid}, err
			}
			if !access.allows(a) {
				return Result{}, &DeniedError{Reason: "当前岗位无此来源权限"}
			}
			if err = a.Verify(ctx); err != nil {
				return Result{Failure: FailureInvalid, Taint: true}, err
			}
			route, err := r.store.mcpRoute(ctx, r.store.db, st.sess, a.Name, st.managed.goal)
			if err != nil {
				return Result{}, err
			}
			st.managed.drafts[a.Name] = a
			next := "草案仅本轮有效。现在用 mcp_deploy 提交 name 和完整 version，等确认后再调用。"
			if r.cfg.DisableMCPDeploy || r.cfg.DisableMCPRun {
				next = "当前部署或执行已关闭，保留验证结果，继续可独立完成的部分。"
			}
			if a.Offline() && !r.cfg.DisableMCPRun && route.version == "" {
				next = "本轮已临时挂载，下一步直接调用 " + a.ToolName() + "。用户明确要求复用才申请长期部署。"
			}
			if route.version == a.Version && !r.cfg.DisableMCPRun {
				next = "同版本已部署，检查当前工具列表并直接复用。"
			}
			return Result{Output: fmt.Sprintf("name=%s version=%s。%d 组合成测试、独立复测、参数边界及 MCP 握手通过；未访问真实服务。%s", a.Name, a.Version, len(a.Tests), next)}, nil
		}}
}

func (r *Runtime) statusMCPTool(st *runState) Tool {
	return Tool{Spec: llm.ToolSpec{Name: mcpStatus, Description: "核对本员工的 MCP 草案、已部署与历史版本，复用或回退前按 name 和 version 查看契约。大型定义用 page 从 1 起分段读取。", InputSchema: schema(`{"type":"object","additionalProperties":false,"properties":{"name":{"type":"string"},"version":{"type":"string"},"page":{"type":"integer","minimum":1}}}`)}, Prepare: mcpLocal,
		Run: func(ctx context.Context, c Call) (Result, error) {
			var q struct {
				Name    string `json:"name"`
				Version string `json:"version"`
				Page    int    `json:"page,omitempty"`
			}
			if err := managedArgs(c.Args, &q); err != nil {
				return Result{}, err
			}
			versions, err := r.store.mcpVersions(ctx, st.sess, st.managed.goal, true)
			if err != nil {
				return Result{}, err
			}
			out := []any{}
			add := func(a *managedmcp.Artifact, state string, verified, expires int64) {
				if q.Name != "" && q.Name != a.Name || q.Version != "" && q.Version != a.Version {
					return
				}
				item := map[string]any{"name": a.Name, "version": a.Version, "state": state, "expires_at_ms": expires, "verified_at_ms": verified, "tests": len(a.Tests)}
				if len(a.Version) != 64 || a.Source == "" {
					item["needs_rebuild"] = true
					out = append(out, item)
					return
				}
				if _, ok := findTool(st.emp.Tools, a.ToolName()); ok {
					item["tool"] = a.ToolName()
				}
				if q.Version != "" {
					raw := a.Raw()
					if len(raw) < r.cfg.SpillChars-1024 {
						item["definition"] = raw
					} else {
						code := []rune(string(raw))
						size := max(1, (r.cfg.SpillChars-1024)/6)
						pages := (len(code) + size - 1) / size
						page := min(max(q.Page, 1), pages)
						item["page"], item["pages"] = page, pages
						item["definition_part"] = string(code[(page-1)*size : min(page*size, len(code))])
					}
				}
				out = append(out, item)
			}
			seen := map[string]bool{}
			for _, v := range versions {
				seen[v.Version] = true
				state := "inactive"
				if v.active {
					state = "active"
				}
				add(v.Artifact, state, v.verified, v.expires)
			}
			for _, a := range st.managed.drafts {
				if !seen[a.Version] {
					add(a, "draft", 0, 0)
				}
			}
			raw, _ := json.Marshal(out)
			return r.managedResult(raw)
		}}
}
