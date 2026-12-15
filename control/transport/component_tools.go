package transport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/agent/office"
	"github.com/curu-labs/vbot-controld/control/connectors/gitforge"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/tenant"
)

func classifyAppError(err error, invoked bool) error {
	if err == nil {
		return nil
	}
	var kind agent.FailureKind
	switch {
	case errors.Is(err, ecosystem.ErrMCPNotGranted), errors.Is(err, ecosystem.ErrMCPChanged):
		kind = agent.FailureDenied
	case errors.Is(err, ecosystem.ErrMCPCredentials):
		kind = agent.FailureAuth
	case errors.Is(err, ecosystem.ErrMCPRefreshRequired):
		kind = agent.FailureUnavailable
	case errors.Is(err, ecosystem.ErrMCPUnavailable):
		kind = agent.FailureTransient
		if invoked {
			kind = agent.FailureUnconfirmed
		}
	default:
		return err
	}
	return &agent.ToolFailure{Kind: kind, Err: err}
}

// Search and live discovery are distinct operations. Only an explicit refresh
// of an already granted connection can contact a server, via tools/list.
func appDiscoverTool(apps *ecosystem.AppStore, prof office.BotRuntimeProfile) agent.Tool {
	return agent.Tool{
		Spec: llm.ToolSpec{Name: "app_discover", Description: "按应用名称或用途查受信目录、连接与授权。仅在已有 MCP 工具缺失或缓存过期时用 refresh_connection_id 刷新该授权连接。下一步查看实际工具，不根据连接状态推断功能。", InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"query":{"type":"string","maxLength":100},"refresh_connection_id":{"type":"string","maxLength":128}}}`)},
		Prepare: func(context.Context, agent.Call) (agent.Preflight, error) {
			return agent.Preflight{Effect: protocol.EffectNone}, nil
		},
		Run: func(ctx context.Context, c agent.Call) (agent.Result, error) {
			var args struct {
				Query   string `json:"query"`
				Refresh string `json:"refresh_connection_id"`
			}
			d := json.NewDecoder(bytes.NewReader(c.Args))
			d.DisallowUnknownFields()
			if d.Decode(&args) != nil || len(args.Query) > 400 || len(args.Refresh) > 128 {
				return agent.Result{IsError: true, Failure: agent.FailureInvalid, Output: "请提供应用关键词或已有连接 ID。"}, nil
			}
			p := c.Session.Principal()
			if args.Refresh != "" {
				rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
				defer cancel()
				if _, err := apps.RefreshGrantedMCP(rctx, p, prof.BotID, args.Refresh); err != nil {
					return agent.Result{}, classifyAppError(err, false)
				}
			}
			entries, err := apps.BotAppDirectory(ctx, p, prof.BotID)
			if err != nil {
				return agent.Result{}, err
			}
			q := strings.ToLower(strings.TrimSpace(args.Query))
			matches := make([]ecosystem.BotAppEntry, 0)
			for _, e := range entries {
				if args.Refresh != "" && e.ConnectionID != args.Refresh {
					continue
				}
				if args.Refresh != "" || strings.Contains(strings.ToLower(e.Name+" "+e.Slug+" "+e.Kind+" "+e.Description), q) {
					matches = append(matches, e)
				}
			}
			out, err := json.Marshal(map[string]any{"entries": matches[:min(len(matches), 20)], "total": len(matches)})
			return agent.Result{Output: string(out), Taint: true}, err
		},
	}
}

type issueBinding struct {
	ConnectionID string `json:"connection_id"`
	Operation    string `json:"operation"`
	Repo         string `json:"repo"`
	MaxPages     int    `json:"max_pages"`
}

// The host chooses the protocol, path, fields and credentials. The declaration
// cannot supply an endpoint, arbitrary headers or an alternative HTTP verb.
func (cp *ControlPlane) issueSource(ctx context.Context, apps *ecosystem.AppStore, owner tenant.Principal, botID string) *agent.ComponentSource {
	conns, err := apps.ListConnections(ctx, owner)
	if err != nil {
		return nil
	}
	grants, err := apps.ListBotGrants(ctx, owner, botID)
	if err != nil {
		return nil
	}
	ids := make([]string, 0)
	for _, conn := range conns {
		if conn.Kind != ecosystem.ConnKindGitHub || !conn.HasSecret {
			continue
		}
		for _, g := range grants {
			if g.Enabled && g.ConnectionID == conn.ConnectionID {
				ids = append(ids, conn.ConnectionID)
			}
		}
	}
	if len(ids) == 0 {
		return nil
	}
	enum, _ := json.Marshal(ids)
	resolve := func(ctx context.Context, c agent.Call, raw json.RawMessage) (issueBinding, agent.SourceApproval, error) {
		var a issueBinding
		d := json.NewDecoder(bytes.NewReader(raw))
		d.DisallowUnknownFields()
		if d.Decode(&a) != nil || a.Operation != "github.open_issues" || a.MaxPages < 1 || a.MaxPages > 5 || a.ConnectionID == "" {
			return a, agent.SourceApproval{}, errors.New("请指定已授权的 GitHub 连接、仓库和 1–5 页的读取上限")
		}
		user, repo, err := gitforge.ValidateRepoSlug(a.Repo)
		if err != nil || user == "." || repo == "." || a.Repo != user+"/"+repo || len(user) > 100 || len(repo) > 100 {
			return a, agent.SourceApproval{}, errors.New("仓库应为 owner/repo")
		}
		pr := c.Session.Principal()
		refused := &agent.DeniedError{Reason: "当前无法核实 GitHub 连接与该员工的授权"}
		if pr.UserID != owner.UserID || pr.OrgID != owner.OrgID || c.Session.BotID != botID {
			return a, agent.SourceApproval{}, refused
		}
		conn, err := apps.LookupGrantedForgeConnection(ctx, pr, botID, a.ConnectionID)
		if err != nil || conn.Kind != ecosystem.ConnKindGitHub || !conn.HasSecret {
			return a, agent.SourceApproval{}, refused
		}
		u, err := url.Parse(conn.EndpointURL)
		if err != nil || u.User != nil || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/api/v3") {
			return a, agent.SourceApproval{}, refused
		}
		current, err := apps.ListBotGrants(ctx, pr, botID)
		if err == nil {
			for _, g := range current {
				if !g.Enabled || g.ConnectionID != conn.ConnectionID {
					continue
				}
				binding, _ := json.Marshal([]any{pr.OrgID, pr.UserID, botID, c.Session.SessionID, a, conn.UpdatedAtMs, g.UpdatedAtMs})
				return a, agent.SourceApproval{
					Summary:  fmt.Sprintf("仅本次通过 %s（%s）读取 %s 未关闭的 Issue 列表，最多 %d 页。按编号、标题、日期、状态、首个标签、链接与 PR 标记统计", conn.Name, u.Host, a.Repo, a.MaxPages),
					Revision: fmt.Sprintf("%x", sha256.Sum256(binding)),
				}, nil
			}
		}
		return a, agent.SourceApproval{}, refused
	}
	return &agent.ComponentSource{
		Columns:   []string{"id", "title", "created_at", "state", "topic", "url", "pull_request"},
		UniqueKey: "id", ExcludeMarker: "pull_request",
		Schema: json.RawMessage(`{"type":"object","additionalProperties":false,"description":"仅本次读取指定 GitHub 仓库当前开放条目。每页最多 100 行，字段 id（编号）、title、created_at、state、topic（首标签，缺失为 null）、url、pull_request（仅 PR 为 true）。主动排除 PR，按 id 去重。complete=false 时仅报告已取样本。","required":["connection_id","operation","repo","max_pages"],"properties":{"connection_id":{"type":"string","enum":` + string(enum) + `},"operation":{"type":"string","enum":["github.open_issues"]},"repo":{"type":"string"},"max_pages":{"type":"integer","minimum":1,"maximum":5}}}`),
		Prepare: func(ctx context.Context, c agent.Call, raw json.RawMessage) (agent.SourceApproval, error) {
			_, pv, err := resolve(ctx, c, raw)
			return pv, err
		},
		Read: func(ctx context.Context, c agent.Call, raw json.RawMessage, revision string) (agent.Snapshot, error) {
			a, pv, err := resolve(ctx, c, raw)
			changed := &agent.DeniedError{Reason: "读取范围、账号或授权已变化，未返回仓库数据"}
			if err != nil || pv.Revision != revision || c.Approved == nil || c.Approved.Patched {
				return agent.Snapshot{}, changed
			}
			check := func(ctx context.Context) error {
				_, now, err := resolve(ctx, c, raw)
				if err != nil || now.Revision != revision {
					return changed
				}
				return nil
			}
			var result gitforge.IssueSnapshot
			err = apps.WithGrantedForgeSecret(ctx, owner, botID, a.ConnectionID, func(conn ecosystem.AppConnection, token string) error {
				var readErr error
				result, readErr = cp.ensureForgeClient().IssueSnapshot(ctx, conn, token, a.Repo, a.MaxPages, check)
				return readErr
			})
			if err != nil {
				return agent.Snapshot{}, err
			}
			if err := check(ctx); err != nil {
				return agent.Snapshot{}, err
			}
			return agent.Snapshot{Rows: result.Rows, Pages: result.Pages, Complete: result.Complete, Gap: result.Gap}, nil
		},
	}
}
