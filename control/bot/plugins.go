package bot

import (
	"encoding/json"
	"slices"
	"strings"
)

// BotPlugin 是 Bot 模板里声明要用的插件：哪个应用（hub 目录里的 slug）、开放哪些工具。
//
// 只有 hub 里的官方模板会据此自动授权；从外部导入的 Bot 文件里的 plugins 一律不用，
// 防止别人借一个 Bot 文件悄悄拿到你令牌的使用权。
type BotPlugin struct {
	App   string   `json:"app"`
	Tools []string `json:"tools"`
}

// parseTemplatePlugins 从模板包的 plugins 字段读出插件声明；格式不对的条目直接跳过。
func parseTemplatePlugins(raw []any) []BotPlugin {
	var out []BotPlugin
	for _, item := range raw {
		b, err := json.Marshal(item)
		if err != nil {
			continue
		}
		var p BotPlugin
		if json.Unmarshal(b, &p) != nil {
			continue
		}
		if p = normalizePlugin(p); p.App != "" && len(p.Tools) > 0 {
			out = append(out, p)
		}
	}
	return out
}

func normalizePlugin(p BotPlugin) BotPlugin {
	out := BotPlugin{App: strings.ToLower(strings.TrimSpace(p.App))}
	for _, t := range p.Tools {
		if t = strings.TrimSpace(t); t != "" && !slices.Contains(out.Tools, t) {
			out.Tools = append(out.Tools, t)
		}
	}
	return out
}

// selectPlugins 处理用户在创建页的勾选：chosen 为 nil 表示全部接受模板声明；
// 否则只保留"模板声明里有、并且用户勾选了"的应用和工具，用户不能借此加入模板没有的工具。
func selectPlugins(declared []BotPlugin, chosen *[]BotPlugin) []BotPlugin {
	if chosen == nil {
		return declared
	}
	var out []BotPlugin
	for _, d := range declared {
		for _, c := range *chosen {
			c = normalizePlugin(c)
			if c.App != d.App {
				continue
			}
			keep := BotPlugin{App: d.App}
			for _, t := range d.Tools {
				if slices.Contains(c.Tools, t) {
					keep.Tools = append(keep.Tools, t)
				}
			}
			if len(keep.Tools) > 0 {
				out = append(out, keep)
			}
			break
		}
	}
	return out
}
