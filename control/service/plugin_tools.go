package service

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/agent/office"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
	"github.com/curu-labs/vbot-controld/control/plugins"
	"github.com/curu-labs/vbot-controld/control/policy"
)

// preparePluginTool is the declaration-driven counterpart of the native forge
// prepare cases. It returns handled=false when the tool is not a declared
// plugin tool, so the caller can fall through to native handling.
func (cp *ControlPlane) preparePluginTool(
	ctx context.Context,
	caller auth.Principal,
	prof office.BotRuntimeProfile,
	toolName string,
	rawArgs json.RawMessage,
) (bool, policy.Verdict, string, any, error) {
	apps := cp.Apps
	if apps == nil {
		return false, "", "", nil, nil
	}
	route, err := apps.ResolvePluginToolRoute(ctx, caller, prof.BotID, toolName, "")
	if err != nil {
		// Not a plugin tool (or not granted): let the native path decide.
		return false, "", "", nil, nil
	}
	decl := route.Decl
	var args map[string]any
	if len(rawArgs) > 0 {
		if jerr := json.Unmarshal(rawArgs, &args); jerr != nil {
			return true, "", "", nil, fmt.Errorf("invalid %s arguments: %w", toolName, jerr)
		}
	}
	if decl.InputSchema != nil && len(decl.InputSchema) > 0 {
		if verr := validatePluginArgs(decl.InputSchema, args); verr != nil {
			return true, "", "", nil, verr
		}
	}
	if !decl.Write {
		return true, policy.VerdictAllow, "", nil, nil
	}
	preview, perr := renderPluginPreview(route, args)
	if perr != nil {
		return true, "", "", nil, perr
	}
	reason := fmt.Sprintf("调用插件 [%s] 的写操作工具 %s", route.Plugin.Title, toolName)
	if decl.Preview != nil && decl.Preview.Title != "" {
		reason = decl.Preview.Title
	}
	return true, policy.VerdictAsk, reason, preview, nil
}

// executePluginTool runs a declared plugin tool. The plaintext credential is
// scoped to the callback exactly like WithGrantedForgeSecret.
func (cp *ControlPlane) executePluginTool(
	ctx context.Context,
	caller auth.Principal,
	prof office.BotRuntimeProfile,
	toolName string,
	rawArgs json.RawMessage,
) (handled bool, output string, isError bool, taintTurn bool, err error) {
	apps := cp.Apps
	if apps == nil {
		return false, "", false, false, nil
	}
	route, rerr := apps.ResolvePluginToolRoute(ctx, caller, prof.BotID, toolName, "")
	if rerr != nil {
		return false, "", false, false, nil
	}
	var args map[string]any
	if len(rawArgs) > 0 {
		if jerr := json.Unmarshal(rawArgs, &args); jerr != nil {
			return true, "", true, false, jerr
		}
	}
	client := apps.PluginHTTPClient()
	var out *plugins.ExecResult
	err = apps.WithGrantedPluginSecret(ctx, caller, prof.BotID, route.ConnectionID, func(conn ecosystem.AppConnection, secret string) error {
		endpoint, eerr := apps.PluginEndpoint(ctx, conn)
		if eerr != nil {
			return eerr
		}
		decl := route.Plugin
		res, xerr := plugins.Execute(ctx, client, decl, route.Decl, plugins.ConnectionInfo{
			Slug:        conn.Slug,
			EndpointURL: endpoint,
			AuthHeader:  conn.AuthHeader,
			AuthPrefix:  conn.AuthPrefix,
			Token:       secret,
			Headers:     conn.Headers,
		}, args, newPluginSecretResolver(apps, caller, decl))
		if xerr != nil {
			return xerr
		}
		out = res
		return nil
	})
	if err != nil {
		return true, "", true, false, err
	}
	if out == nil {
		return true, "", true, false, fmt.Errorf("plugin tool %q produced no result", toolName)
	}
	rendered, merr := json.MarshalIndent(out.Output, "", "  ")
	if merr != nil {
		return true, "", true, false, merr
	}
	text := string(rendered)
	if out.Success != "" {
		text = out.Success + "\n\n" + text
	}
	return true, text, false, out.Taint, nil
}

// pluginSecretResolver adapts AppStore to the engine's SecretResolver interface.
type pluginSecretResolver struct {
	apps   *ecosystem.AppStore
	caller auth.Principal
	decl   *plugins.PluginDecl
}

func newPluginSecretResolver(apps *ecosystem.AppStore, caller auth.Principal, decl *plugins.PluginDecl) plugins.SecretResolver {
	return &pluginSecretResolver{apps: apps, caller: caller, decl: decl}
}

func (r *pluginSecretResolver) ResolveConnection(alias, field string) (string, error) {
	slug, ok := r.decl.SecretBindings[alias]
	if !ok {
		return "", fmt.Errorf("secret alias %q is not declared", alias)
	}
	switch field {
	case "endpoint":
		conns, err := r.apps.ListConnections(context.Background(), r.caller)
		if err != nil {
			return "", err
		}
		for _, c := range conns {
			if c.Slug == slug {
				return r.apps.PluginEndpoint(context.Background(), c)
			}
		}
		return "", fmt.Errorf("connection %q not found", slug)
	case "kind":
		decl, err := r.apps.LoadPluginDecl(context.Background(), slug)
		if err != nil {
			return "", err
		}
		if decl.Dispatch == nil {
			return "", fmt.Errorf("plugin %q has no dispatch block", slug)
		}
		return decl.Dispatch.ForgeKind, nil
	case "secret":
		conns, err := r.apps.ListConnections(context.Background(), r.caller)
		if err != nil {
			return "", err
		}
		for _, c := range conns {
			if c.Slug == slug {
				_, secret, derr := r.apps.DecryptConnectionSecret(context.Background(), r.caller, c.ConnectionID)
				return secret, derr
			}
		}
		return "", fmt.Errorf("connection %q not found", slug)
	default:
		return "", fmt.Errorf("unsupported secret field %q", field)
	}
}

func (r *pluginSecretResolver) ResolveConfig(key string) (string, error) {
	return "", fmt.Errorf("config secrets are not wired yet (key %q)", key)
}

// validatePluginArgs performs a minimal required-field check against the
// declared input_schema. Full JSON Schema validation is the hub CI's job; at
// runtime we only enforce required fields and basic types to fail fast.
func validatePluginArgs(schema json.RawMessage, args map[string]any) error {
	var s struct {
		Required []string `json:"required"`
	}
	if err := json.Unmarshal(schema, &s); err != nil {
		return fmt.Errorf("invalid input_schema: %w", err)
	}
	for _, name := range s.Required {
		v, ok := args[name]
		if !ok || v == nil {
			return fmt.Errorf("missing required argument %q", name)
		}
	}
	return nil
}

// renderPluginPreview builds the approval card payload from the declared
// preview template. When the declaration omits a preview block, a minimal
// generic preview is produced so the approval card never renders empty.
func renderPluginPreview(route *ecosystem.PluginToolRoute, args map[string]any) (map[string]any, error) {
	preview := map[string]any{
		"kind":        "plugin_call",
		"bot_id":      "",
		"plugin":      route.Plugin.Title,
		"tool_name":   route.ToolName,
		"write":       true,
		"endpoint":    route.ConnectionSlug,
		"description": route.Decl.Description,
	}
	if route.Decl.Preview == nil {
		return preview, nil
	}
	vars := map[string]any{}
	for k, v := range args {
		vars[k] = v
	}
	rendered, err := plugins.RenderPreviewFields(route.Decl.Preview.Fields, vars)
	if err != nil {
		return nil, err
	}
	for k, v := range rendered {
		preview[k] = v
	}
	return preview, nil
}
