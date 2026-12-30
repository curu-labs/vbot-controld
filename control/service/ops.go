package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/bot"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/control/devices"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/sandbox"
	providersvc "github.com/curu-labs/vbot-controld/sandbox-provider/service"
	"github.com/curu-labs/vbot-controld/telemetry"
	"github.com/google/uuid"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// Authorization represents a remembered per-bot tool authorization scope.
type Authorization struct {
	Kind  string `json:"action_kind"`
	Scope string `json:"scope"`
}

// AvailableScope pairs an Authorization with its human-readable label.
type AvailableScope struct {
	Authorization
	Label string `json:"label"`
}

// McpScope uses the immutable connection id, never a user-editable server slug.
func McpScope(rt ecosystem.ResolvedMcpRoute) Authorization {
	return Authorization{Kind: "mcp_call", Scope: rt.ConnectionID + ":" + rt.RemoteTool}
}

func (cp *ControlPlane) botAuthorized(ctx context.Context, p auth.Principal, botID string, a Authorization) bool {
	gdb, ok := cp.GORMDatabase()
	if !ok {
		return false
	}
	var count int64
	err := gdb.WithContext(ctx).
		Model(&controldb.BotAuthorizationRecord{}).
		Where("user_id = ? AND bot_id = ? AND action_kind = ? AND scope = ?",
			p.UserID, botID, a.Kind, a.Scope).
		Limit(1).
		Count(&count).Error
	return err == nil && count > 0
}

func WriteAuthorization(ctx context.Context, tx *gorm.DB, p auth.Principal, botID string, a Authorization) error {
	connID, tool, ok := strings.Cut(a.Scope, ":")
	if !ok || tool == "" || a.Kind != "mcp_call" {
		return auth.ErrForbidden
	}
	var grant controldb.BotAppGrantRecord
	res := tx.WithContext(ctx).
		Model(&grant).
		Clauses(clause.Returning{Columns: []clause.Column{{Name: "tool_perms_json"}}}).
		Where("user_id = ? AND bot_id = ? AND connection_id = ? AND enabled = 1",
			p.UserID, botID, connID).
		UpdateColumn("enabled", gorm.Expr("enabled"))
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return auth.ErrForbidden
	}
	var current map[string]string
	if json.Unmarshal([]byte(grant.ToolPermsJSON), &current) != nil || current[tool] == ecosystem.PermModeDeny {
		return auth.ErrForbidden
	}
	rec := controldb.BotAuthorizationRecord{
		UserID:      p.UserID,
		BotID:       botID,
		ActionKind:  a.Kind,
		Scope:       a.Scope,
		CreatedAtMs: time.Now().UnixMilli(),
	}
	return tx.WithContext(ctx).
		Clauses(clause.OnConflict{DoNothing: true}).
		Create(&rec).Error
}

func (cp *ControlPlane) SaveAuthorizations(ctx context.Context, p auth.Principal, id string, items []Authorization) error {
	gdb, ok := cp.GORMDatabase()
	if !ok {
		return auth.ErrForbidden
	}
	return gdb.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		res := tx.Model(&controldb.BotRecord{}).
			Where("user_id = ? AND bot_id = ?", p.UserID, id).
			UpdateColumn("bot_id", gorm.Expr("bot_id"))
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected != 1 {
			return auth.ErrForbidden
		}
		if err := tx.Where("user_id = ? AND bot_id = ?", p.UserID, id).
			Delete(&controldb.BotAuthorizationRecord{}).Error; err != nil {
			return err
		}
		for _, a := range items {
			if err := WriteAuthorization(ctx, tx, p, id, a); err != nil {
				return err
			}
		}
		return nil
	})
}

func (cp *ControlPlane) ResolveBotAuthScopes(ctx context.Context, caller auth.Principal, botID string) (map[Authorization]bool, []AvailableScope, error) {
	st := cp.Bots
	if st == nil || cp.Apps == nil {
		return nil, nil, auth.ErrForbidden
	}
	if _, err := st.GetBot(ctx, caller, botID); err != nil {
		return nil, nil, auth.ErrForbidden
	}
	_, routes := cp.Apps.ResolveBotMcpTools(ctx, caller, botID)
	allowed := map[Authorization]bool{}
	scopes := []AvailableScope{}
	for _, rt := range routes {
		if rt.Mode != ecosystem.PermModeAsk {
			continue
		}
		a := McpScope(rt)
		allowed[a] = true
		scopes = append(scopes, AvailableScope{a, rt.ServerName + " / " + rt.RemoteTool})
	}
	sort.Slice(scopes, func(i, j int) bool { return scopes[i].Scope < scopes[j].Scope })
	return allowed, scopes, nil
}

// StartScheduler runs the runtime tick (due inbox items, remote tasks, stale
// actions) and turns due routines into reminders.
func (cp *ControlPlane) StartScheduler(ctx context.Context, interval time.Duration) {
	if cp == nil || interval <= 0 || cp.Agent == nil {
		return
	}
	go cp.RunMemoryJobs(ctx, min(interval, time.Second))
	go func() {
		cp.TickScheduler(ctx, time.Now())
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				cp.TickScheduler(ctx, now)
			}
		}
	}()
}

// TickScheduler delivers due routines (bot_schedules) as reminders and ticks
// the runtime. It returns the number of routines delivered.
func (cp *ControlPlane) TickScheduler(ctx context.Context, now time.Time) int {
	if cp.Agent == nil {
		return 0
	}
	ctx, span := telemetry.Tracer("control/service").Start(ctx, "job.scheduler_tick", trace.WithNewRoot())
	defer span.End()

	fired := 0
	if st := cp.Bots; st != nil {
		fired = st.DispatchDue(ctx, now, func(tctx context.Context, sessionID, _, name, prompt string) error {
			sum := sha256.Sum256([]byte(name + "\x00" + prompt))
			_, err := cp.Agent.Deliver(tctx, agent.InboxItem{
				SessionID: sessionID,
				Kind:      agent.KindReminder,
				Text:      fmt.Sprintf("定时任务「%s」到点了：\n%s\n（若任务要求仅在有变化时汇报，无变化则不必 send；否则请按指令执行并回复。）", name, prompt),
				DedupeKey: fmt.Sprintf("routine:%s:%s:%d", sessionID, hex.EncodeToString(sum[:6]), now.Unix()/60),
			})
			return err
		})
	}
	span.SetAttributes(attribute.Int("routines_fired", fired))
	cp.Agent.Tick(ctx, now)
	cp.dispatchDelayedFeishuPushes(ctx, now)
	cp.reapIdleTakeovers(ctx, now)
	return fired
}

// ResolveDefaultBotRunner resolves the persistent cloud machine for a managed employee.
func (cp *ControlPlane) ResolveDefaultBotRunner(ctx context.Context, caller auth.Principal, requested string) (string, error) {
	id := strings.TrimSpace(requested)
	auto := id == "" || id == "auto:machine" || id == "auto:vm"
	if cp.Sandboxes != nil {
		cp.BindSandboxStore()
		if !auto && id != providersvc.UserMachineID(caller) {
			return "", fmt.Errorf("%w: 仅可使用用户的持久云电脑", auth.ErrForbidden)
		}
		inst, err := cp.Sandboxes.EnsureUserMachine(ctx, caller)
		if err != nil {
			return "", fmt.Errorf("云电脑暂不可用，请稍后重试: %w", err)
		}
		id = inst.SandboxID
	} else if auto {
		id = providersvc.UserMachineID(caller)
		if _, online := cp.Runners.RunnerInfo(ctx, id); !online {
			return id, nil
		}
	}
	if err := cp.CheckCloudRunner(ctx, caller, id); err != nil {
		return "", err
	}
	return id, nil
}

func (cp *ControlPlane) CheckCloudRunner(ctx context.Context, caller auth.Principal, id string) error {
	if err := cp.AuthorizeRunner(ctx, caller, id); err != nil {
		return err
	}
	info, online := cp.Runners.RunnerInfo(ctx, id)
	if online && !info.IsCloud() {
		return fmt.Errorf("%w: 本机设备不能作为员工主电脑", auth.ErrForbidden)
	}
	if cp.Sandboxes != nil {
		if id != providersvc.UserMachineID(caller) {
			return fmt.Errorf("%w: 员工需绑定用户的持久云电脑", auth.ErrForbidden)
		}
		return nil
	}
	if !online {
		return fmt.Errorf("%w: 无法确认云电脑身份，请检查云电脑连接", auth.ErrForbidden)
	}
	return nil
}

func (cp *ControlPlane) CreateBotWithPrimarySession(ctx context.Context, caller auth.Principal, in bot.CreateBotInput) (bot.Bot, error) {
	st := cp.Bots
	if st == nil {
		return bot.Bot{}, bot.ErrBotNotFound
	}
	runnerID, err := cp.ResolveDefaultBotRunner(ctx, caller, in.RunnerID)
	if err != nil {
		return bot.Bot{}, err
	}
	in.RunnerID = runnerID

	sessions := cp.Agent.Store()
	meta, err := sessions.CreateSession(ctx, agent.Session{
		UserID:   caller.UserID,
		RunnerID: runnerID,
	})
	if err != nil {
		return bot.Bot{}, err
	}
	created, err := st.CreateBot(ctx, caller, meta.SessionID, in)
	if err != nil {
		_ = sessions.DeleteSession(ctx, meta.SessionID)
		return bot.Bot{}, err
	}
	_ = sessions.SetBot(ctx, meta.SessionID, created.BotID)
	cp.authorizeBotPlugins(ctx, caller, created.BotID, in.Plugins)
	created.TurnStatus = meta.Status
	return created, nil
}

// authorizeBotPlugins grants the user-confirmed plugin tool list to a freshly
// created Bot. Only apps the user already connected are granted; unconnected
// slugs are skipped (the creation UI points the user at "现在连接"). Imported
// packages never set Plugins, so this path cannot fire for imports.
func (cp *ControlPlane) authorizeBotPlugins(ctx context.Context, caller auth.Principal, botID string, refs []bot.BotPluginRef) {
	apps := cp.Apps
	if apps == nil || len(refs) == 0 || strings.TrimSpace(botID) == "" {
		return
	}
	conns, err := apps.ListConnections(ctx, caller)
	if err != nil {
		slog.WarnContext(ctx, "plugin auto-grant skipped: list connections failed", "error", err)
		return
	}
	bySlug := make(map[string]ecosystem.AppConnection, len(conns))
	for _, c := range conns {
		bySlug[strings.ToLower(c.Slug)] = c
	}
	for _, ref := range refs {
		slug := strings.ToLower(strings.TrimSpace(ref.App))
		if slug == "" {
			continue
		}
		// 插件随宿主应用连接（github → github-mcp）；旧式独立插件连接仍按自身 slug 命中。
		hostSlug := slug
		if decl, derr := apps.LoadPluginDecl(ctx, slug); derr == nil && strings.TrimSpace(decl.HostApp) != "" {
			hostSlug = strings.ToLower(strings.TrimSpace(decl.HostApp))
		}
		conn, ok := bySlug[hostSlug]
		if !ok {
			continue
		}
		perms := make(map[string]string, len(ref.Tools))
		for _, t := range ref.Tools {
			perms[strings.TrimSpace(t)] = ecosystem.PermModeAllow
		}
		if decl, derr := apps.LoadPluginDecl(ctx, slug); derr == nil {
			// 模板未列出的声明工具显式 deny，避免默认暴露整包。
			for _, t := range decl.Tools {
				if _, listed := perms[t.Name]; !listed {
					perms[t.Name] = ecosystem.PermModeDeny
				}
			}
		}
		if gerr := apps.SaveBotGrant(ctx, caller, ecosystem.BotConnectionGrant{
			BotID:        botID,
			ConnectionID: conn.ConnectionID,
			Enabled:      true,
			ToolPerms:    perms,
		}); gerr != nil {
			slog.WarnContext(ctx, "plugin auto-grant failed", "slug", slug, "bot_id", botID, "error", gerr)
		}
	}
}

// reapIdleTakeovers ends desktop takeovers left idle and tells clients.
func (cp *ControlPlane) reapIdleTakeovers(ctx context.Context, now time.Time) {
	tk := cp.Takeovers
	if tk == nil {
		return
	}
	ctx, span := telemetry.Tracer("control/service").Start(ctx, "job.reap_idle_takeovers")
	defer span.End()

	idle, err := tk.ReapIdle(ctx, now)
	if err != nil {
		slog.ErrorContext(ctx, "reap idle takeovers failed", "error", err)
	}
	span.SetAttributes(attribute.Int("reaped_count", len(idle)))
	for _, l := range idle {
		if l.SessionID != "" {
			cp.EmitEvent(ctx, l.SessionID, "", api.EventDesktopReleased, api.DesktopTakeover{BotID: l.BotID, ConnID: l.ConnID, Reason: "idle"})
		}
	}
}

func (cp *ControlPlane) executeBrowserToolOnRunner(
	ctx context.Context,
	sessionID, botID, runnerID, op string,
	rawArgs json.RawMessage,
) (string, error) {
	if cp.BrowserExecutor != nil {
		return cp.BrowserExecutor(ctx, runnerID, op, rawArgs)
	}
	exec := cp.ResolveRunnerExecutor()
	if exec == nil || runnerID == "" {
		return "", errors.New("browser tools require an active persistent Cloud Machine runner")
	}
	var parsed sandbox.ActionArgs
	if len(rawArgs) > 0 {
		_ = json.Unmarshal(rawArgs, &parsed)
	}
	reqBytes, _ := json.Marshal(map[string]any{
		"bot_id": botID,
		"op":     op,
		"args":   parsed,
	})
	escapedJSON := strings.ReplaceAll(string(reqBytes), "'", `'\''`)
	var headerFlags strings.Builder
	for k, v := range telemetry.InjectHeaders(ctx) {
		fmt.Fprintf(&headerFlags, " -H '%s: %s'", k, v)
	}
	curlCmd := fmt.Sprintf("curl -sS -X POST http://127.0.0.1:9330/v1/browser/do -H 'Content-Type: application/json'%s -d '%s'", headerFlags.String(), escapedJSON)
	bashArgs, _ := json.Marshal(map[string]any{"command": curlCmd})
	res, err := exec.ExecuteTool(ctx, runnerID, protocol.ToolExecuteParams{
		ExecutionID: "brw_" + uuid.NewString()[:8],
		SessionID:   sessionID,
		ToolName:    "Bash",
		Arguments:   bashArgs,
		TimeoutMs:   30_000,
	}, nil)
	if err != nil {
		return "", err
	}
	if res.Status != protocol.ToolStatusOk {
		return "", fmt.Errorf("sandboxd invocation failed: %s", strings.TrimSpace(res.Output))
	}
	var bRes sandbox.ActionResult
	if json.Unmarshal([]byte(res.Output), &bRes) == nil && bRes.Snapshot != "" {
		return bRes.Snapshot, nil
	}
	return res.Output, nil
}

func (cp *ControlPlane) DesktopRecords(ctx context.Context, caller auth.Principal) ([]devices.Record, error) {
	gdb, ok := cp.GORMDatabase()
	if !ok {
		return nil, auth.ErrForbidden
	}
	records, err := (devices.Registry{GDB: gdb}).List(ctx, caller)
	if err != nil {
		return nil, err
	}
	for i := range records {
		d := &records[i]
		d.Online = cp.Runners != nil && cp.Runners.DesktopOnline(ctx, caller, d.RunnerID, d.WorkspaceKey)
	}
	return records, nil
}

// EnsureInitialAdmin creates the built-in administrator when none exists. Called once at startup.
func (cp *ControlPlane) EnsureInitialAdmin(ctx context.Context) (bool, error) {
	local := cp.LocalAuth
	if local == nil {
		return false, nil
	}
	return local.EnsureInitialAdmin(ctx)
}

func (cp *ControlPlane) IsAdminPrincipal(ctx context.Context, caller auth.Principal) bool {
	for _, entry := range cp.AdminUsers {
		t := strings.TrimSpace(entry)
		if t != "" && (strings.EqualFold(t, caller.UserID) || strings.EqualFold(t, caller.Email)) {
			return true
		}
	}
	if admins := strings.TrimSpace(os.Getenv("VBOT_ADMIN_USERS")); admins != "" {
		for _, entry := range strings.Split(admins, ",") {
			t := strings.TrimSpace(entry)
			if t != "" && (strings.EqualFold(t, caller.UserID) || strings.EqualFold(t, caller.Email)) {
				return true
			}
		}
	}
	if local := cp.LocalAuth; local != nil && local.IsUserAdmin(ctx, caller) {
		return true
	}
	return false
}
