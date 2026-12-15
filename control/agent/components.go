package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"

	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/component"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
)

const (
	componentCreate = "component_create"
	componentDelete = "component_delete"
	componentPrefix = "component__"
	maxComponents   = 8
)

// The lease holder owns this set for one wake. Only explicitly approved
// definitions survive sleep. Input snapshots are never part of the registry.
type componentSet map[string]*installedComponent

type installedComponent struct {
	*component.Program
	version string
	keep    bool
	rules   json.RawMessage
}

// Expose the rules for review and reuse, never the sample or invocation rows.
func installed(p *component.Program, raw json.RawMessage, keep bool) *installedComponent {
	var rules map[string]json.RawMessage
	_ = json.Unmarshal(raw, &rules) // Compile validated the complete definition.
	delete(rules, "sample")
	out, _ := json.Marshal(rules)
	return &installedComponent{Program: p, version: componentVersion(raw), keep: keep, rules: out}
}

func componentVersion(raw json.RawMessage) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func (r *Runtime) attachComponents(ctx context.Context, st *runState) {
	if r.cfg.DisableComponents || st.sess.BotID == "" || st.emp.BotID != st.sess.BotID {
		return
	}
	if st.components == nil {
		set, err := r.store.loadComponents(ctx, st.sess)
		if err != nil {
			st.emp.Instructions += "\n组件目录暂不可用，继续处理不依赖组件的部分。"
			return
		}
		st.components = set
	}
	// A Host may reuse the backing slice between employees.
	tools := append([]Tool(nil), st.emp.Tools...)
	tools = append(tools, r.createComponentTool(st))
	var names, retained []string
	for name, p := range st.components {
		names = append(names, name)
		if p.keep {
			retained = append(retained, name)
		}
	}
	sort.Strings(names)
	sort.Strings(retained)
	if len(names) > 0 {
		tools = append(tools, r.inspectComponentTool(st, names))
	}
	if len(retained) > 0 {
		tools = append(tools, r.deleteComponentTool(st, retained))
	}
	for _, name := range names {
		tools = append(tools, r.componentTool(st, st.components[name]))
	}
	st.emp.Tools = tools
	r.attachManaged(ctx, st)
}

func (s *Store) loadComponents(ctx context.Context, sess Session) (componentSet, error) {
	rows, err := s.db.QueryContext(ctx, s.rebind(`SELECT name,version,definition_json FROM agent_components
		WHERE session_id=? AND bot_id=? ORDER BY name LIMIT ?`), sess.SessionID, sess.BotID, maxComponents)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	set := make(componentSet)
	for rows.Next() {
		var name, version, raw string
		if err := rows.Scan(&name, &version, &raw); err != nil {
			return nil, err
		}
		if componentVersion([]byte(raw)) != version {
			continue
		}
		p, err := component.Compile([]byte(raw))
		if err == nil && p.Name() == name {
			set[name] = installed(p, []byte(raw), true)
		}
	}
	return set, rows.Err()
}

// ComponentSource binds an operation to the host's existing service account.
// The component receives only projected rows. It cannot issue requests.
type ComponentSource struct {
	Schema                   json.RawMessage
	Columns                  []string
	UniqueKey, ExcludeMarker string
	Prepare                  func(context.Context, Call, json.RawMessage) (SourceApproval, error)
	Read                     func(context.Context, Call, json.RawMessage, string) (Snapshot, error)
}

type SourceApproval struct {
	Summary  string
	Revision string
}

type Snapshot struct {
	Rows     json.RawMessage
	Pages    int
	Complete bool
	Gap      string
}

type createArgs struct {
	Source     json.RawMessage `json:"source,omitempty"`
	Definition json.RawMessage `json:"definition"`
	Keep       bool            `json:"keep"`
}

func parseComponent(raw json.RawMessage, set componentSet) (createArgs, *installedComponent, error) {
	var a createArgs
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if len(raw) > 34<<10 || !json.Valid(raw) || d.Decode(&a) != nil {
		return a, nil, errors.New("请提供 definition 和可选的 keep")
	}
	p, err := component.Compile(a.Definition)
	if err != nil {
		return a, nil, err
	}
	var compact bytes.Buffer
	_ = json.Compact(&compact, a.Definition)
	a.Definition = compact.Bytes()
	version := componentVersion(a.Definition)
	if old := set[p.Name()]; old != nil {
		if old.version != version {
			return a, nil, errors.New("同名组件已有其他版本。请使用新名称，不能覆盖旧版")
		}
		if old.keep && len(a.Source) == 0 {
			return a, nil, errors.New("已保存此版本，请直接调用 " + componentPrefix + p.Name())
		}
	} else if len(set) >= maxComponents {
		return a, nil, errors.New("当前员工最多同时挂载 8 个组件，请复用已有工具")
	}
	if a.Keep && len(a.Source) > 0 {
		return a, nil, errors.New("读取数据只限本次，长期保存请单独提交不含 source 的定义")
	}
	return a, installed(p, a.Definition, a.Keep), nil
}

func (r *Runtime) createComponentTool(st *runState) Tool {
	props := map[string]json.RawMessage{"definition": component.Schema(), "keep": schema(`{"type":"boolean","default":false}`)}
	desc := "已有工具不足时自行编写统计组件。先用合成样本验证，下一步用 component__<name> 处理已获准的数据并继续原任务。默认仅本轮使用，用户希望跨轮复用才设 keep=true 申请保存定义和测试。定义中不放凭据或业务样本。"
	if st.emp.Source != nil {
		props["source"] = st.emp.Source.Schema
		desc += " 缺少原始数据时可指定 source，单独确认后由平台只读取数并立即计算，不可同时 keep。"
	}
	fields, _ := json.Marshal(props)
	return Tool{
		Spec: llm.ToolSpec{Name: componentCreate, Description: desc, InputSchema: schema(`{"type":"object","additionalProperties":false,"required":["definition"],"properties":` + string(fields) + `}`)},
		Prepare: func(ctx context.Context, c Call) (Preflight, error) {
			a, p, err := parseComponent(c.Args, st.components)
			if err != nil {
				return Preflight{}, &ToolFailure{Kind: FailureInvalid, Err: err}
			}
			if len(a.Source) > 0 {
				if st.emp.Source == nil {
					return Preflight{}, &DeniedError{Reason: "当前没有获准使用的数据源"}
				}
				source := st.emp.Source
				if err := p.CheckInput(source.Columns, source.UniqueKey, source.ExcludeMarker); err != nil {
					return Preflight{}, &ToolFailure{Kind: FailureInvalid, Err: err}
				}
				src, err := source.Prepare(ctx, c, a.Source)
				if err != nil {
					return Preflight{}, err
				}
				return componentApproval(st, p, src.Summary, src.Revision), nil
			}
			if !p.keep {
				return Preflight{Effect: protocol.EffectNone}, nil
			}
			return componentApproval(st, p, "保存离线组件及其测试样本，供这位员工以后使用", ""), nil
		},
		Run: func(ctx context.Context, c Call) (Result, error) {
			a, p, err := parseComponent(c.Args, st.components)
			if err != nil {
				return Result{}, err
			}
			if len(a.Source) > 0 {
				return r.runWithSource(ctx, st, c, a.Source, p)
			}
			scope := "仅本轮可用"
			if p.keep {
				if pv, ok := approvedComponent(c, p); !ok || pv.SourceRevision != "" {
					return Result{}, errors.New("组件保存授权与版本不匹配")
				}
				if _, err := r.store.exec(ctx, `INSERT INTO agent_components
					(session_id,bot_id,name,version,definition_json,created_at_ms) VALUES (?,?,?,?,?,?)`,
					st.sess.SessionID, st.sess.BotID, p.Name(), p.version, string(a.Definition), nowMs()); err != nil {
					return Result{}, errors.New("组件未保存，无法确认同名版本是否已存在")
				}
				scope = "已私有保存"
			}
			st.components[p.Name()] = p
			return Result{Output: fmt.Sprintf("样本校验通过，%s。下一步调用 %s%s 分析原任务数据，核实覆盖范围后交付。", scope, componentPrefix, p.Name())}, nil
		},
	}
}

type componentPreview struct {
	api.ActionPreview
	Version        string `json:"component_version"`
	SourceRevision string `json:"source_revision,omitempty"`
	ReportToUser   bool   `json:"report_to_user,omitempty"`
}

func componentApproval(st *runState, p *installedComponent, action, sourceRevision string) Preflight {
	return Preflight{Effect: protocol.EffectExternal, AlwaysConfirm: true,
		Reason: fmt.Sprintf("%s（%s · %s）", action, p.Name(), p.version[:12]),
		Preview: componentPreview{
			ActionPreview: api.ActionPreview{Title: p.Name(), BotID: st.sess.BotID, Description: p.Description()},
			Version:       p.version, SourceRevision: sourceRevision, ReportToUser: st.owed || st.spoke,
		}}
}

// A progress message before approval cannot discharge the later obligation to
// report the result. Carry the obligation through the deduplicated inbox item.
const reportResult = `{"report_to_user":true}`

func resultData(a Action) json.RawMessage {
	if a.ToolName == componentCreate || a.ToolName == componentDelete || managedAction(a.ToolName) {
		var pv componentPreview
		if json.Unmarshal(a.Preview, &pv) == nil && pv.ReportToUser {
			return json.RawMessage(reportResult)
		}
	}
	return nil
}

func approvedComponent(c Call, p *installedComponent) (componentPreview, bool) {
	var preview componentPreview
	if c.Approved == nil || c.Approved.Patched || c.Approved.ToolName != c.Name || c.Approved.SessionID != c.Session.SessionID || json.Unmarshal(c.Approved.Preview, &preview) != nil {
		return preview, false
	}
	return preview, preview.BotID == c.Session.BotID && preview.Title == p.Name() && preview.Version == p.version
}

func (r *Runtime) runWithSource(ctx context.Context, st *runState, c Call, source json.RawMessage, p *installedComponent) (Result, error) {
	pv, ok := approvedComponent(c, p)
	if !ok || pv.SourceRevision == "" || st.emp.Source == nil {
		return Result{}, &DeniedError{Reason: "组件或读取授权已变化"}
	}
	snap, err := st.emp.Source.Read(ctx, c, source, pv.SourceRevision)
	if err != nil {
		return Result{Failure: classifyFailure(err)}, err
	}
	out, err := p.Run(snap.Rows)
	if err != nil {
		return Result{Failure: FailureInvalid, IsError: true, Taint: true, Output: err.Error()}, nil
	}
	if st.components[p.Name()] == nil {
		st.components[p.Name()] = p
	}
	msg, _ := json.Marshal(map[string]any{"component": componentPrefix + p.Name(), "pages": snap.Pages, "complete": snap.Complete, "gap": snap.Gap, "result": out})
	if len(msg) > r.cfg.SpillChars {
		return errResult("统计结果过大，请缩减示例字段。未写入工作区。"), nil
	}
	return Result{Output: string(msg), Taint: true}, nil
}

func (r *Runtime) inspectComponentTool(st *runState, names []string) Tool {
	enum, _ := json.Marshal(names)
	return Tool{
		Spec:    llm.ToolSpec{Name: "component_inspect", Description: "核对已验证的组件版本、留存范围和计算规则。复用前检查筛选日期和分组字段。", InputSchema: schema(`{"type":"object","required":["name"],"additionalProperties":false,"properties":{"name":{"type":"string","enum":` + string(enum) + `}}}`)},
		Prepare: func(context.Context, Call) (Preflight, error) { return Preflight{Effect: protocol.EffectNone}, nil },
		Run: func(_ context.Context, c Call) (Result, error) {
			var a struct {
				Name string `json:"name"`
			}
			if json.Unmarshal(c.Args, &a) != nil || st.components[a.Name] == nil {
				return errResult("未找到此组件"), nil
			}
			p := st.components[a.Name]
			out, err := json.Marshal(map[string]any{"name": p.Name(), "version": p.version, "kept": p.keep, "rules": p.rules, "sample_verified": true})
			if err != nil || len(out) > r.cfg.SpillChars {
				return errResult("组件规则超过显示上限"), nil
			}
			return Result{Output: string(out), Taint: true}, nil
		},
	}
}

func (r *Runtime) deleteComponentTool(st *runState, names []string) Tool {
	enum, _ := json.Marshal(names)
	resolve := func(c Call) (*installedComponent, error) {
		var a struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(c.Args, &a) == nil {
			if p := st.components[a.Name]; p != nil && p.keep {
				return p, nil
			}
		}
		return nil, errors.New("未找到该员工保存的组件")
	}
	return Tool{
		Spec: llm.ToolSpec{Name: componentDelete, Description: "申请删除已保存的离线组件。确认后停止后续调用，既有会话记录保留。", InputSchema: schema(`{"type":"object","required":["name"],"additionalProperties":false,"properties":{"name":{"type":"string","enum":` + string(enum) + `}}}`)},
		Prepare: func(_ context.Context, c Call) (Preflight, error) {
			p, err := resolve(c)
			if err != nil {
				return Preflight{}, err
			}
			return componentApproval(st, p, "删除这位员工保存的离线组件", ""), nil
		},
		Run: func(ctx context.Context, c Call) (Result, error) {
			p, err := resolve(c)
			if err != nil {
				return Result{}, err
			}
			if pv, ok := approvedComponent(c, p); !ok || pv.SourceRevision != "" {
				return Result{}, errors.New("删除授权与组件版本不匹配")
			}
			out, err := r.store.exec(ctx, `DELETE FROM agent_components WHERE session_id=? AND bot_id=? AND name=? AND version=?`, st.sess.SessionID, st.sess.BotID, p.Name(), p.version)
			if err != nil {
				return Result{}, err
			}
			if n, err := out.RowsAffected(); err != nil || n != 1 {
				return Result{}, errors.New("该版本已不在目录中")
			}
			delete(st.components, p.Name())
			return Result{Output: "已删除 " + p.Name()}, nil
		},
	}
}

func (r *Runtime) componentTool(st *runState, p *installedComponent) Tool {
	scope := "本轮"
	if p.keep {
		scope = "已保存"
	}
	return Tool{
		Fingerprint: func(context.Context, Call) (string, error) { return p.version, nil },
		Spec:        llm.ToolSpec{Name: componentPrefix + p.Name(), Description: "离线统计（" + scope + "）。仅覆盖传入的行。" + p.Description(), InputSchema: schema(`{"type":"object","required":["rows"],"properties":{"rows":{"type":"array","maxItems":5000,"items":{"type":"object"}}},"additionalProperties":false}`)},
		Prepare:     func(_ context.Context, _ Call) (Preflight, error) { return Preflight{Effect: protocol.EffectNone}, nil },
		Run: func(_ context.Context, c Call) (Result, error) {
			if st.components[p.Name()] != p {
				return Result{}, errors.New("组件已停用")
			}
			var a struct {
				Rows json.RawMessage `json:"rows"`
			}
			d := json.NewDecoder(bytes.NewReader(c.Args))
			d.DisallowUnknownFields()
			if len(c.Args) > (1<<20)+1024 || !json.Valid(c.Args) || d.Decode(&a) != nil {
				return errResult("请提供最多 1 MiB 的 rows 数组"), nil
			}
			out, err := p.Run(a.Rows)
			if err != nil {
				return Result{Failure: FailureInvalid, IsError: true, Output: err.Error()}, nil
			}
			if len(out) > r.cfg.SpillChars {
				return errResult("统计结果过大，请减少示例字段或分组。未写入工作区。"), nil
			}
			return Result{Output: string(out), Taint: true}, nil
		},
	}
}
