package transport

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"

	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	sandboxprovider "github.com/curu-labs/vbot-controld/sandbox-provider"
	"github.com/curu-labs/vbot-controld/tenant"
)

// RPCHandler executes one client JSON-RPC method after authentication and account checks.
type RPCHandler func(ctx context.Context, caller tenant.Principal, params json.RawMessage) (any, *protocol.RpcError)

// rpcRegistry maps exact JSON-RPC method names to handlers in O(1) time and panics on
// duplicate registration so domain handlers can never silently shadow one another.
type rpcRegistry struct {
	handlers map[string]RPCHandler
}

func newRPCRegistry() *rpcRegistry {
	return &rpcRegistry{handlers: make(map[string]RPCHandler, 140)}
}

func (r *rpcRegistry) register(method string, h RPCHandler) {
	if method == "" || h == nil {
		panic("transport: invalid empty RPC method or nil handler")
	}
	if _, exists := r.handlers[method]; exists {
		panic(fmt.Sprintf("transport: duplicate RPC method registration %q", method))
	}
	r.handlers[method] = h
}

func (r *rpcRegistry) registerSet(methods []string, fn func(context.Context, tenant.Principal, string, json.RawMessage) (any, *protocol.RpcError, bool)) {
	for _, m := range methods {
		method := m
		r.register(method, func(ctx context.Context, caller tenant.Principal, params json.RawMessage) (any, *protocol.RpcError) {
			res, rpcErr, handled := fn(ctx, caller, method, params)
			if !handled {
				return nil, &protocol.RpcError{Code: protocol.CodeMethodNotFound, Message: method}
			}
			return res, rpcErr
		})
	}
}

func (r *rpcRegistry) registerDirectSet(methods []string, fn func(context.Context, tenant.Principal, string, json.RawMessage) (any, *protocol.RpcError)) {
	for _, m := range methods {
		method := m
		r.register(method, func(ctx context.Context, caller tenant.Principal, params json.RawMessage) (any, *protocol.RpcError) {
			return fn(ctx, caller, method, params)
		})
	}
}

func (r *rpcRegistry) lookup(method string) (RPCHandler, bool) {
	h, ok := r.handlers[method]
	return h, ok
}

func (r *rpcRegistry) methods() []string {
	out := make([]string, 0, len(r.handlers))
	for m := range r.handlers {
		out = append(out, m)
	}
	sort.Strings(out)
	return out
}

func (cp *ControlPlane) requireAdminRPC(next RPCHandler) RPCHandler {
	return func(ctx context.Context, caller tenant.Principal, params json.RawMessage) (any, *protocol.RpcError) {
		if !cp.isAdminPrincipal(ctx, caller) {
			return nil, &protocol.RpcError{Code: CodeForbidden, Message: "admin privilege required"}
		}
		return next(ctx, caller, params)
	}
}

func (cp *ControlPlane) rpcRegistry() *rpcRegistry {
	cp.rpcOnce.Do(func() {
		cp.rpcReg = cp.buildRPCRegistry()
	})
	return cp.rpcReg
}

// RegisteredRPCMethods returns the sorted list of all explicitly registered client RPC methods.
func (cp *ControlPlane) RegisteredRPCMethods() []string {
	return cp.rpcRegistry().methods()
}

func (cp *ControlPlane) buildRPCRegistry() *rpcRegistry {
	reg := newRPCRegistry()

	// Core identity, sandbox pool, runners, and workspace inspection
	reg.register("auth.whoami", cp.rpcAuthWhoami)
	reg.register("sandbox.provision", cp.rpcSandboxProvision)
	reg.register("sandbox.list", cp.rpcSandboxList)
	reg.register("sandbox.release", cp.rpcSandboxRelease)
	reg.register("runner.list", cp.rpcRunnerList)
	reg.register("workspace.files", cp.rpcWorkspaceFiles)
	reg.register("workspace.read_file", cp.rpcWorkspaceReadFile)

	// Sessions, turns, queues, background tasks, and approval/question gates
	reg.registerDirectSet([]string{
		"session.get", "session.list", "session.history", "session.notes", "session.stream",
		"turn.submit", "turn.cancel",
		"queue.remove", "queue.clear", "queue.update",
		"tasks.list", "tasks.cancel",
		"approval.respond", "question.respond",
	}, cp.handleSessionRPC)

	// Memory governance
	reg.registerSet([]string{
		"bot.memories.list", "bot.memories.save", "bot.memories.replace",
		"bot.memories.delete", "bot.memories.journal", "bot.memories.undo", "bot.memories.tidy",
	}, cp.handleMemoryGovRPC)

	// Desktop device pairing & grants
	reg.registerSet([]string{
		"device.list", "device.set_grant", "device.delete", "device.rules.delete",
	}, cp.handleDeviceRPC)

	// Per-bot standing authorizations
	reg.registerSet([]string{
		"bot.authorizations.list", "bot.authorizations.save",
	}, cp.handleAuthorizationsRPC)

	// Bot lifecycle, facts, schedules, deliverables, usage, spec, pending inbox, and persistent machine
	reg.registerSet([]string{
		"bot.templates", "bot.list", "bot.create", "bot.onboarding.start", "bot.update", "bot.delete",
		"user.facts.list", "user.facts.set",
		"bot.schedules.list", "bot.schedules.save", "bot.schedules.delete", "bot.schedules.run_now",
		"bot.deliverables.list", "bot.deliverables.delete",
		"bot.usage.get", "bot.usage.set_limit",
		"bot.spec.export", "bot.spec.import",
		"pending.list",
		"machine.status", "machine.wake",
	}, cp.handleBotRPC)

	// External connections & bot grants
	reg.registerSet([]string{
		"ecosystem.connections.list", "ecosystem.connections.save", "ecosystem.connections.test",
		"ecosystem.connections.delete", "ecosystem.connections.tools",
		"bot.grants.list", "bot.grants.save",
	}, cp.handleEcosystemRPC)

	// Interactive cloud desktop takeover
	reg.registerSet([]string{
		"takeover.status", "takeover.acquire", "takeover.touch", "takeover.release",
	}, cp.handleTakeoverRPC)

	// Feishu private channel bridge
	reg.registerSet([]string{
		"channel.feishu.status", "channel.feishu.configure", "channel.feishu.bind_code",
		"channel.feishu.set_away", "channel.feishu.push_policy",
		"channel.feishu.scan.start", "channel.feishu.scan.status",
	}, cp.handleFeishuRPC)

	// Skills management
	reg.registerSet([]string{
		"skills.list", "skills.get", "skills.save", "skills.undo", "skills.delete",
	}, cp.handleSkillsRPC)

	// App catalog, OAuth & GitHub device flow
	reg.registerSet([]string{
		"apps.catalog.list", "apps.catalog.connect", "apps.oauth.start",
		"apps.device.start", "apps.device.status", "apps.device.cancel",
	}, cp.handleAppCatalogRPC)

	// Bot sharing & template market
	reg.registerSet([]string{
		"bot.export_draft", "bot.share.get", "bot.share.publish", "bot.share.revoke",
		"bot.share.preview", "bot.share.import",
		"market.templates.list", "market.templates.import",
	}, cp.handleMarketShareRPC)

	// Chat export & transcripts
	reg.registerSet([]string{
		"session.export_markdown", "bot.chats.list",
	}, cp.handleExportChatRPC)

	// User usage dashboard
	reg.registerSet([]string{
		"user.usage.summary",
	}, cp.handleUserUsageRPC)

	// Local password change, Cursor login & Grok import
	reg.registerSet([]string{
		"auth.password.change",
		"cursor.status", "cursor.signin", "cursor.signout",
		"grok.preview", "grok.import",
	}, cp.handleLocalAuthAndGrokRPC)

	// Workspace uploads & deliverable content
	reg.registerSet([]string{
		"workspace.upload_file", "bot.deliverables.content",
	}, cp.handleWorkspaceFilesRPC)

	// Per-user BYOK LLM settings & platform catalog
	reg.registerSet([]string{
		"user.llm.get", "llm.models", "user.llm.save", "user.llm.probe_models",
	}, cp.handleUserLLMRPC)

	// Platform admin operations (all guarded by requireAdminRPC)
	for _, m := range []string{
		"admin.overview", "admin.hub.status", "admin.hub.sync",
		"admin.system.status", "admin.machines.list",
		"admin.settings.get", "admin.settings.save",
		"admin.operations.list", "admin.audit.list",
		"admin.users.create", "admin.users.update", "admin.users.delete", "admin.users.revoke_sessions",
		"admin.machines.control",
		"admin.skills.list", "admin.skills.save", "admin.skills.toggle", "admin.skills.delete",
		"admin.mcp.catalog.list", "admin.mcp.catalog.save", "admin.mcp.catalog.toggle", "admin.mcp.catalog.delete",
		"admin.market.list", "admin.market.save", "admin.market.toggle", "admin.market.import_batch", "admin.market.delete",
	} {
		method := m
		reg.register(method, cp.requireAdminRPC(func(ctx context.Context, caller tenant.Principal, params json.RawMessage) (any, *protocol.RpcError) {
			res, rpcErr, handled := cp.handleAdminRPC(ctx, caller, method, params)
			if !handled {
				return nil, &protocol.RpcError{Code: protocol.CodeMethodNotFound, Message: method}
			}
			return res, rpcErr
		}))
	}

	// VCoder Cloud & K8s Coder bridge
	reg.registerSet([]string{
		"coder.workspaces.list", "coder.workspaces.wake",
		"vcoder.tasks.list", "vcoder.tasks.get", "vcoder.tasks.dispatch",
		"vcoder.tasks.steer", "vcoder.tasks.approve", "vcoder.tasks.cancel",
	}, cp.handleVCoderCloudRPC)

	return reg
}

func (cp *ControlPlane) rpcAuthWhoami(ctx context.Context, caller tenant.Principal, _ json.RawMessage) (any, *protocol.RpcError) {
	hasLocalPass := false
	email := caller.Email
	name := caller.DisplayName
	dept := caller.Department
	authSource := ""
	if local := cp.ensureLocalAuthStore(); local != nil {
		hasLocalPass = local.HasLocalPassword(ctx, caller)
		if rec, ok, err := local.GetUser(ctx, caller.OrgID, caller.UserID); err == nil && ok {
			if rec.Email != "" {
				email = rec.Email
			}
			if rec.DisplayName != "" {
				name = rec.DisplayName
			}
			if rec.Department != "" {
				dept = rec.Department
			}
			authSource = rec.AuthSource
		}
	}
	res := map[string]any{
		"org_id":             caller.OrgID,
		"user_id":            caller.UserID,
		"email":              email,
		"name":               name,
		"is_admin":           cp.isAdminPrincipal(ctx, caller),
		"has_local_password": hasLocalPass,
		"auth_enabled":       cp.Authn != nil && cp.Authn.Enabled(),
		"sandbox_pool_ready": cp.Sandboxes != nil,
	}
	if dept != "" {
		res["department"] = dept
	}
	if authSource != "" {
		res["auth_source"] = authSource
	}
	return res, nil
}

func (cp *ControlPlane) rpcSandboxProvision(ctx context.Context, caller tenant.Principal, params json.RawMessage) (any, *protocol.RpcError) {
	if cp.Sandboxes == nil {
		return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "cloud sandbox pool is not enabled"}
	}
	var req sandboxprovider.ProvisionRequest
	if len(params) > 0 {
		_ = json.Unmarshal(params, &req)
	}
	inst, err := cp.Sandboxes.Provision(ctx, caller, req)
	if err != nil {
		return nil, mapDomainError(err)
	}
	return inst, nil
}

func (cp *ControlPlane) rpcSandboxList(_ context.Context, caller tenant.Principal, _ json.RawMessage) (any, *protocol.RpcError) {
	var list []sandboxprovider.SandboxInstance
	if cp.Sandboxes != nil {
		list = cp.Sandboxes.ListForUser(caller)
	}
	if list == nil {
		list = []sandboxprovider.SandboxInstance{}
	}
	return map[string]any{"sandboxes": list}, nil
}

func (cp *ControlPlane) rpcSandboxRelease(ctx context.Context, caller tenant.Principal, params json.RawMessage) (any, *protocol.RpcError) {
	if cp.Sandboxes == nil {
		return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "cloud sandbox pool is not enabled"}
	}
	var p struct {
		SandboxID string `json:"sandbox_id"`
	}
	if err := json.Unmarshal(params, &p); err != nil || p.SandboxID == "" {
		return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "missing sandbox_id"}
	}
	if err := cp.Sandboxes.Release(ctx, caller, p.SandboxID); err != nil {
		return nil, mapDomainError(err)
	}
	return map[string]any{"released": true}, nil
}

func (cp *ControlPlane) rpcRunnerList(ctx context.Context, caller tenant.Principal, _ json.RawMessage) (any, *protocol.RpcError) {
	runners := cp.Runners.ListRunners(ctx, caller)
	return map[string]any{"runners": runners}, nil
}

func (cp *ControlPlane) rpcWorkspaceFiles(ctx context.Context, caller tenant.Principal, params json.RawMessage) (any, *protocol.RpcError) {
	var p struct {
		RunnerID string `json:"runner_id"`
		MaxFiles int    `json:"max_files,omitempty"`
	}
	if err := json.Unmarshal(params, &p); err != nil || p.RunnerID == "" {
		return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "missing runner_id"}
	}
	if err := cp.authorizeRunner(ctx, caller, p.RunnerID); err != nil {
		return nil, mapDomainError(err)
	}
	maxFiles := p.MaxFiles
	if maxFiles <= 0 || maxFiles > 1000 {
		maxFiles = 300
	}
	snap, err := cp.Runners.WorkspaceSnapshot(ctx, p.RunnerID, protocol.WorkspaceSnapshotParams{
		MaxFiles:      maxFiles,
		IncludeGit:    true,
		IncludeSkills: true,
	})
	if err != nil {
		return nil, mapDomainError(err)
	}
	return snap, nil
}

func (cp *ControlPlane) rpcWorkspaceReadFile(ctx context.Context, caller tenant.Principal, params json.RawMessage) (any, *protocol.RpcError) {
	var p struct {
		RunnerID string `json:"runner_id"`
		Path     string `json:"path"`
	}
	if err := json.Unmarshal(params, &p); err != nil || p.RunnerID == "" || p.Path == "" {
		return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "missing runner_id or path"}
	}
	if err := cp.authorizeRunner(ctx, caller, p.RunnerID); err != nil {
		return nil, mapDomainError(err)
	}
	rawArgs, _ := json.Marshal(map[string]any{"file_path": p.Path})
	res, err := cp.Runners.ExecuteTool(ctx, p.RunnerID, protocol.ToolExecuteParams{
		ToolName:  "fs.read",
		Arguments: rawArgs,
		TimeoutMs: 15_000,
	}, nil)
	if err != nil {
		return nil, mapDomainError(err)
	}
	if res.Status != protocol.ToolStatusOk {
		return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: res.Output}
	}
	return map[string]any{"path": p.Path, "content": res.Output}, nil
}
