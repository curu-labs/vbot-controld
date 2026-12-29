package service

import (
	"context"
	"log/slog"
	"strings"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
)

// grantBotPlugins 按 Bot 从 hub 模板带来的插件声明自动授权已连接的应用：
//   - onlySlug 非空时只处理这个应用（用户刚连上它）；
//   - 只开放声明里列出的工具（通配 "*": "deny" + 列出的工具 "default"），写操作照样每次确认；
//   - 这个 Bot 对该连接已经有授权记录（包括用户手动关掉的）就不动，尊重用户自己的选择。
func (cp *ControlPlane) grantBotPlugins(ctx context.Context, caller auth.Principal, b bot.Bot, onlySlug string) {
	apps := cp.Apps
	if apps == nil || len(b.Plugins) == 0 {
		return
	}
	conns, err := apps.ListConnections(ctx, caller)
	if err != nil {
		return
	}
	grants, err := apps.ListBotGrants(ctx, caller, b.BotID)
	if err != nil {
		return
	}
	existing := make(map[string]bool, len(grants))
	for _, g := range grants {
		existing[g.ConnectionID] = true
	}
	for _, p := range b.Plugins {
		if onlySlug != "" && !strings.EqualFold(p.App, onlySlug) {
			continue
		}
		perms := map[string]string{"*": ecosystem.PermModeDeny}
		for _, t := range p.Tools {
			perms[t] = ecosystem.PermModeSelected
		}
		for _, c := range conns {
			if !strings.EqualFold(c.Slug, p.App) || existing[c.ConnectionID] {
				continue
			}
			if err := apps.SaveBotGrant(ctx, caller, ecosystem.BotConnectionGrant{
				BotID: b.BotID, ConnectionID: c.ConnectionID, Enabled: true, ToolPerms: perms,
			}); err != nil {
				slog.WarnContext(ctx, "auto grant template plugin failed", "bot_id", b.BotID, "app", p.App, "error", err)
				continue
			}
			existing[c.ConnectionID] = true
		}
	}
}

// grantPluginsForConnectedApp 用户刚连上某个应用：给所有声明了这个插件的 Bot 补上授权。
func (cp *ControlPlane) grantPluginsForConnectedApp(ctx context.Context, caller auth.Principal, slug string) {
	if cp.Bots == nil {
		return
	}
	bots, err := cp.Bots.ListBots(ctx, caller)
	if err != nil {
		return
	}
	for _, b := range bots {
		cp.grantBotPlugins(ctx, caller, b, slug)
	}
}
