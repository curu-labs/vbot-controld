package office

import (
	"encoding/json"
	"strings"

	"github.com/curu-labs/vbot-controld/control/llm"
)

// BotRuntimeProfile is the resolved identity, prompt section, tool allowlist,
// and approval rules of an employee.
type BotRuntimeProfile struct {
	BotID          string
	Name           string
	Role           string
	PromptSection  string
	ToolsAllowlist []string
	RequireRules   []string
	AllowRules     []string
}

// TakeoverHandedBack is the result of an approved request_takeover: the user
// finished on the desktop and handed it back.
const TakeoverHandedBack = "用户已在远程桌面完成操作并交还控制权；可以先 browser_snapshot 再继续。"

const (
	ToolMemorySave      = "memory_save"
	ToolMemoryForget    = "memory_forget"
	ToolMemoryList      = "memory_list"
	ToolMemoryRecall    = "memory_recall"
	ToolDeliverFile     = "deliver_file"
	ToolScheduleList    = "schedule_list"
	ToolScheduleCreate  = "schedule_create"
	ToolScheduleUpdate  = "schedule_update"
	ToolScheduleDelete  = "schedule_delete"
	ToolNotifyFeishu    = "notify_feishu"
	ToolRequestTakeover = "request_takeover"

	ToolSkillList        = "skill_list"
	ToolSkillLoad        = "skill_load"
	ToolSkillSave        = "skill_save"
	ToolSkillDelete      = "skill_delete"
	ToolBotExport        = "bot_export"
	ToolBotUpdateProfile = "bot_update_profile"
	ToolCreateBot        = "create_bot"

	ToolAppConnect           = "app_connect"
	ToolAppGrant             = "app_grant"
	ToolAppRevoke            = "app_revoke"
	ToolRequestFeishuConnect = "request_feishu_connect"
	ToolRequestFeishuPair    = "request_feishu_pair_code"
	ToolSetAway              = "set_away"

	ToolRepoList        = "repo_list"
	ToolPRList          = "pr_list"
	ToolPRFetch         = "pr_fetch"
	ToolPRComment       = "pr_comment"
	ToolPRResolveThread = "pr_resolve_thread"

	ToolBrowserOpen       = "browser_open"
	ToolBrowserSnapshot   = "browser_snapshot"
	ToolBrowserClick      = "browser_click"
	ToolBrowserType       = "browser_type"
	ToolBrowserPress      = "browser_press"
	ToolBrowserTabs       = "browser_tabs"
	ToolBrowserScreenshot = "browser_screenshot"
	ToolBrowserUpload     = "browser_upload"

	ToolCoderWorkspacesList = "coder_workspaces_list"
	ToolCoderWorkspaceWake  = "coder_workspace_wake"
	ToolVCoderTaskDispatch  = "vcoder_task_dispatch"
	ToolVCoderTaskStatus    = "vcoder_task_status"
	ToolVCoderTaskSteer     = "vcoder_task_steer"
	ToolVCoderTaskCancel    = "vcoder_task_cancel"
)

// intrinsicColleagueTools are VBot's built-in colleague lifecycle & collaboration
// primitives (each enforcing its own least-privilege or approval gate). External
// engineering dispatch tools (coder_*, vcoder_task_*) are NOT force-allowed here so
// restricted read-only roles cannot dispatch remote coding tasks unless allowlisted.
var intrinsicColleagueTools = map[string]bool{
	ToolMemorySave:       true,
	ToolMemoryForget:     true,
	ToolMemoryList:       true,
	ToolMemoryRecall:     true,
	ToolDeliverFile:      true,
	ToolScheduleList:     true,
	ToolScheduleCreate:   true,
	ToolScheduleUpdate:   true,
	ToolScheduleDelete:   true,
	ToolNotifyFeishu:     true,
	ToolRequestTakeover:  true,
	ToolSkillList:        true,
	ToolSkillLoad:        true,
	ToolSkillSave:        true,
	ToolSkillDelete:      true,
	ToolBotExport:        true,
	ToolBotUpdateProfile: true,
	ToolCreateBot:        true,
	ToolAppConnect:       true,
	ToolAppGrant:         true,
	ToolAppRevoke:        true,
	ToolSetAway:          true,
}

// ComputerToolSpecs are the catalogue operations offered on the employee's computer.
func ComputerToolSpecs() []llm.ToolSpec {
	return []llm.ToolSpec{
		{
			Name: "Read",
			Description: `Reads a document, report, configuration, or data file from the Office VM workspace (/workspace).
- Reads up to 2000 lines by default; pass offset and limit for large files.
- Always Read an existing file at least once in the session before modifying it with Edit or Write.`,
			InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string","description":"Path to the file in /workspace"},"offset":{"type":"integer","description":"1-indexed starting line number"},"limit":{"type":"integer","description":"Maximum number of lines to read"}},"required":["file_path"],"additionalProperties":false}`),
		},
		{
			Name: "Write",
			Description: `Creates or overwrites a file in the Office VM workspace (/workspace), such as Markdown reports (*.md), meeting summaries, CSV/JSON tables, or automation scripts.
- If overwriting an existing file, Read it first.
- After generating a user-facing report or artifact, call deliver_file so it appears in the Deliverables panel.`,
			InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string","description":"Target path in /workspace"},"content":{"type":"string","description":"Complete file content"}},"required":["file_path","content"],"additionalProperties":false}`),
		},
		{
			Name:        "Edit",
			Description: `Performs exact string replacements in an existing workspace file (must have been Read first in this session).`,
			InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string","description":"Path to the file to update"},"old_string":{"type":"string","description":"Exact existing text to replace"},"new_string":{"type":"string","description":"Replacement text"},"replace_all":{"type":"boolean","description":"Replace all occurrences (default false)"}},"required":["file_path","old_string","new_string"],"additionalProperties":false}`),
		},
		{
			Name:        "Glob",
			Description: `Lists files in the Office VM workspace matching a glob pattern (e.g. "deliverables/*.md", "**/*.csv"), sorted by modification time.`,
			InputSchema: json.RawMessage(`{"type":"object","properties":{"pattern":{"type":"string","description":"Glob pattern"},"path":{"type":"string","description":"Optional subdirectory"}},"required":["pattern"],"additionalProperties":false}`),
		},
		{
			Name:        "Grep",
			Description: `Searches file contents in the Office VM workspace using regular expressions.`,
			InputSchema: json.RawMessage(`{"type":"object","properties":{"pattern":{"type":"string","description":"Regular expression pattern"},"path":{"type":"string","description":"Optional file or directory"},"glob":{"type":"string","description":"Optional file glob filter"},"output_mode":{"type":"string","enum":["content","files_with_matches","count"]},"case_insensitive":{"type":"boolean"},"context":{"type":"integer"},"head_limit":{"type":"integer"}},"required":["pattern"],"additionalProperties":false}`),
		},
		{
			Name: "Bash",
			Description: `Executes shell or data-processing commands (e.g. python3 scripts for CSV/Excel/JSON analysis, jq, curl, health checks) inside the user's Office VM (/workspace).
- For heavy multi-file repository compilation or software engineering tasks, dispatch to vcoder-cloud (K8s Coder Workspace) instead of compiling inside the Office VM.`,
			InputSchema: json.RawMessage(`{"type":"object","properties":{"command":{"type":"string","description":"Shell command to execute"},"cwd":{"type":"string","description":"Optional working directory within /workspace"},"description":{"type":"string","description":"Short 5-10 word summary"},"run_in_background":{"type":"boolean","description":"Run in background and inspect or cancel via tasks"}},"required":["command"],"additionalProperties":false}`),
		},
	}
}

func BotIntrinsicToolSpecs() []llm.ToolSpec {
	return []llm.ToolSpec{
		{
			Name:        ToolMemorySave,
			Description: "将值得跨会话长期保留的关键事实、用户偏好或工作约定写入记忆（单条不超过 500 字节；禁止存入密码或 API 密钥；常驻区满时较早条目会自动归档，不会丢失）。若新信息修正了已有记忆，请传 replace_id 原位替换避免新旧冲突。",
			InputSchema: json.RawMessage(`{"type":"object","required":["content"],"properties":{"content":{"type":"string","description":"简洁明确的长期记忆条目（<=500字节，严禁包含密钥或密码）"},"scope":{"type":"string","enum":["bot","team","group"],"description":"可选作用域：bot（默认，个人记忆）| team（团队共享记忆，仅首席 Bot 可写）| group"},"replace_id":{"type":"string","description":"可选：要原位替换的旧记忆 ID（如 mem_xxx），避免新旧矛盾并存"}}}`),
		},
		{
			Name:        ToolMemoryForget,
			Description: "根据记忆 ID 删除一条已过时或作废的记忆（记入变更流水，支持用户撤销）。",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"memory_id":{"type":"string","description":"要删除的记忆 ID，如 mem_xxx"},"id":{"type":"string","description":"memory_id 的兼容别名"},"scope":{"type":"string","enum":["bot","team","group"],"description":"可选作用域：bot | team | group（不填则按可读权限依次匹配）"}}}`),
		},
		{
			Name:        ToolMemoryList,
			Description: "列出指定作用域的记忆列表（含常驻记忆与已归档记忆，默认只列当前 Bot 的个人记忆）。",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"scope":{"type":"string","enum":["bot","team","all"],"description":"可选范围：bot（默认，个人记忆）| team（团队共享记忆）| all（全部可读记忆）"}}}`),
		},
		{
			Name:        ToolMemoryRecall,
			Description: "按关键词（空格分隔，不分大小写）跨个人与团队记忆检索相关条目，包含未注入系统提示的已归档（cold）历史记忆。",
			InputSchema: json.RawMessage(`{"type":"object","required":["query"],"properties":{"query":{"type":"string","description":"空格分隔的检索关键词"},"scope":{"type":"string","enum":["all","bot","team"],"description":"可选检索范围，默认 all（检索团队与个人全部常驻及归档记忆）"}}}`),
		},
		{
			Name:        ToolDeliverFile,
			Description: "将工作区（/workspace）中已生成的报告、脚本或文档登记为正式「交付物」，用户可在抽屉的交付物面板随时查看与下载（无需在回复里大段粘贴文件全文）。",
			InputSchema: json.RawMessage(`{"type":"object","required":["path"],"properties":{"path":{"type":"string","description":"/workspace 下的文件路径"},"note":{"type":"string","description":"简短说明该交付物的内容与用途"}}}`),
		},
		{
			Name:        ToolScheduleList,
			Description: "查询当前 Bot 的全部定时任务（例行工作）以及待触发的一次性提醒列表（返回 schedule_id / reminder_id、名称、调度周期、启用状态、下次执行时间与工作指令）。在修改或删除前应先调用此工具确认 ID。",
			InputSchema: json.RawMessage(`{"type":"object","properties":{}}`),
		},
		{
			Name:        ToolScheduleCreate,
			Description: "在用户明确要求创建定时任务或例行工作时，生成定时任务草案卡片请用户确认（确认后生效并展示在「例行工作」列表，每个 Bot 最多 5 个）。支持三种模式三选一：周期 Cron（cron_expr）、固定间隔（interval_minutes >= 3）、一次性定时（once_at 或 after_minutes）。用户明确说「创建定时任务」时应优先使用此工具，而不是只用 remind_me。",
			InputSchema: json.RawMessage(`{"type":"object","required":["name","prompt"],"properties":{"name":{"type":"string","description":"定时任务名称"},"cron_expr":{"type":"string","description":"周期任务：5段 Cron 表达式（最小间隔 >= 3 分钟），如 0 9 * * 1-5"},"interval_minutes":{"type":"integer","minimum":3,"description":"固定间隔任务：每隔多少分钟执行一次（>= 3）"},"once_at":{"type":"string","description":"一次性定时任务：本地时间 YYYY-MM-DD HH:MM 或 RFC3339"},"after_minutes":{"type":"integer","minimum":1,"description":"一次性定时任务：多少分钟后执行（>= 1，如 5 分钟后填 5）"},"once_at_ms":{"type":"integer","description":"一次性定时任务：目标执行的 Unix 毫秒时间戳"},"prompt":{"type":"string","description":"到点触发时执行的完整指令与汇报/静默规则"}}}`),
		},
		{
			Name:        ToolScheduleUpdate,
			Description: "按用户要求修改、暂停或恢复已有的定时任务（先用 schedule_list 获取 schedule_id）。未提供的字段保持原值，弹出定时任务修改卡片请用户确认后生效。",
			InputSchema: json.RawMessage(`{"type":"object","required":["schedule_id"],"properties":{"schedule_id":{"type":"string","description":"要修改的定时任务 ID，如 sched_xxx"},"name":{"type":"string","description":"可选：新的任务名称"},"cron_expr":{"type":"string","description":"可选：改为周期 Cron 表达式（5段，最小间隔 >= 3 分钟）"},"interval_minutes":{"type":"integer","minimum":3,"description":"可选：改为固定间隔分钟数（>= 3）"},"once_at":{"type":"string","description":"可选：改为一次性定时（本地时间 YYYY-MM-DD HH:MM 或 RFC3339）"},"after_minutes":{"type":"integer","minimum":1,"description":"可选：改为多少分钟后执行一次（>= 1）"},"once_at_ms":{"type":"integer","description":"可选：改为一次性定时（Unix 毫秒时间戳）"},"prompt":{"type":"string","description":"可选：新的工作指令"},"enabled":{"type":"boolean","description":"可选：true 启用 / false 暂停"}}}`),
		},
		{
			Name:        ToolScheduleDelete,
			Description: "按用户要求删除已有的定时任务（传入 schedule_id）或取消待触发的一次性提醒（传入 reminder_id）。先用 schedule_list 确认 ID，弹出确认卡片后生效。",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"schedule_id":{"type":"string","description":"要删除的定时任务 ID，如 sched_xxx"},"reminder_id":{"type":"string","description":"要取消的待触发一次性提醒 ID，如 in_xxx"}}}`),
		},
		{
			Name:        ToolNotifyFeishu,
			Description: "将关键告警、任务结论或进展摘要主动推送至用户绑定的飞书私聊（无需指定收件人）。",
			InputSchema: json.RawMessage(`{"type":"object","required":["message"],"properties":{"message":{"type":"string","description":"要发送到用户飞书私聊的正文"}}}`),
		},
		{
			Name:        ToolRequestTakeover,
			Description: "当网页操作遇到登录鉴权、人机验证（CAPTCHA / Turnstile）或支付确认时，挂起当前回合请求用户在远程桌面中亲自处理（严禁自行绕过验证），用户交还桌面后自动续跑。",
			InputSchema: json.RawMessage(`{"type":"object","required":["reason"],"properties":{"reason":{"type":"string","description":"需要用户接管桌面的具体原因，如：需要登录内部 SSO"},"url":{"type":"string","description":"可选当前页面 URL"}}}`),
		},
		{
			Name:        ToolSkillList,
			Description: "列出当前可用的云端技能目录（包含平台公共引导技能与用户自建技能，标注当前 Bot 用过的技能）。",
			InputSchema: json.RawMessage(`{"type":"object","properties":{}}`),
		},
		{
			Name:        ToolSkillLoad,
			Description: "按技能名称读取完整的云端技能操作规程（如 swe-onboarding、codereview-onboarding、plane-onboarding 等）。",
			InputSchema: json.RawMessage(`{"type":"object","required":["name"],"properties":{"name":{"type":"string","description":"技能名称，如 swe-onboarding"}}}`),
		},
		{
			Name:        ToolSkillSave,
			Description: "将一套与用户验证过的可复用 SOP 保存为用户自建云端技能（需经用户审批确认；严禁在技能正文中包含任何密钥或密码）。",
			InputSchema: json.RawMessage(`{"type":"object","required":["name","description","body"],"properties":{"name":{"type":"string","description":"小写字母、数字与连字符，如 release-check"},"description":{"type":"string","description":"一句话说明触发场景"},"body":{"type":"string","description":"Markdown 格式的可复用步骤与约束"}}}`),
		},
		{
			Name:        ToolSkillDelete,
			Description: "删除一条过时的用户自建云端技能（需经用户审批确认；公共技能不可删除）。",
			InputSchema: json.RawMessage(`{"type":"object","required":["name"],"properties":{"name":{"type":"string","description":"要删除的自建技能名称或 ID"}}}`),
		},
		{
			Name:        ToolBotExport,
			Description: "将当前 Bot 的岗位设定、脱敏后的长期记忆与精选自建技能生成分享导出草稿（用户可下载 JSON 或一键发布 XXXX-XXXX 分享码）。",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"memories":{"type":"array","items":{"type":"string"},"description":"可选：脱敏筛选后保留的记忆文本列表"},"skills":{"type":"array","items":{"type":"string"},"description":"可选：随包导出的自建技能名称列表"},"getting_started":{"type":"string","description":"可选：导入后推荐阅读的首轮技能名称"}}}`),
		},
		{
			Name:        ToolBotUpdateProfile,
			Description: "按用户明确指示更新你自己的名称、头像（emoji）或岗位工作准则（instructions）。",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"name":{"type":"string","description":"可选新名称（1..32字）"},"avatar":{"type":"string","description":"可选新 Emoji 头像"},"instructions":{"type":"string","description":"可选更新后的完整岗位准则"}}}`),
		},
		{
			Name:        ToolCreateBot,
			Description: "在用户直接要求新建专职同事时，在花名册中创建一位新 AI 同事（权限自动取当前 Bot 工具白名单的子集，禁止在委派或定时任务中调用）。",
			InputSchema: json.RawMessage(`{"type":"object","required":["name"],"properties":{"name":{"type":"string","description":"新同事名称（1..32字）"},"avatar":{"type":"string","description":"可选 Emoji 头像"},"role":{"type":"string","description":"可选角色标识，默认 general"},"instructions":{"type":"string","description":"新同事的岗位职责与工作准则"},"tools_allowlist":{"type":"array","items":{"type":"string"},"description":"可选工具白名单（自动裁剪为不高于当前 Bot 的权限交集）"}}}`),
		},
		{
			Name:        ToolAppConnect,
			Description: "当需要使用平台预置目录中用户尚未连接的外部应用（如 github / gitea / plane / jira / confluence / feishu / rancher / postman）时，弹出连接引导卡让用户安全配置凭据（你不会接触任何令牌）。",
			InputSchema: json.RawMessage(`{"type":"object","required":["app"],"properties":{"app":{"type":"string","description":"应用标识，如 plane、github、jira、feishu"}}}`),
		},
		{
			Name:        ToolAppGrant,
			Description: "向用户申请授权使用某个已连接但尚未授权给你的外部应用（用户批准后即可调用其 MCP 或代码仓库工具）。",
			InputSchema: json.RawMessage(`{"type":"object","required":["app"],"properties":{"app":{"type":"string","description":"已连接的应用标识或名称"}}}`),
		},
		{
			Name:        ToolAppRevoke,
			Description: "按用户要求立即取消当前 Bot 对某个外部应用的访问授权。",
			InputSchema: json.RawMessage(`{"type":"object","required":["app"],"properties":{"app":{"type":"string","description":"要取消授权的应用标识或名称"}}}`),
		},
		{
			Name:        ToolSetAway,
			Description: "切换用户的飞书外出模式（away=true 表示离开电脑需飞书推送；away=false 表示回到桌面免打扰）。",
			InputSchema: json.RawMessage(`{"type":"object","required":["away"],"properties":{"away":{"type":"boolean","description":"是否开启外出模式"}}}`),
		},
	}
}

func BotFeishuOnboardingToolSpecs() []llm.ToolSpec {
	return []llm.ToolSpec{
		{
			Name:        ToolRequestFeishuConnect,
			Description: "弹出飞书应用连接卡片（支持飞书扫码一键创建应用或填写 AppID/AppSecret，凭据仅存于控制面加密仓）。",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"replace":{"type":"boolean","description":"仅用户明确要求更换飞书应用时设为 true"}}}`),
		},
		{
			Name:        ToolRequestFeishuPair,
			Description: "为用户生成 10 分钟有效的一次性飞书私聊配对码卡片，用户在飞书私聊发送「绑定 <配对码>」即可完成绑定。",
			InputSchema: json.RawMessage(`{"type":"object","properties":{}}`),
		},
	}
}

func BotForgeToolSpecs() []llm.ToolSpec {
	return []llm.ToolSpec{
		{
			Name:        ToolRepoList,
			Description: "只读列出已授权 GitHub / Gitea 连接下可访问的最近更新代码仓库列表。",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"connection_id":{"type":"string","description":"可选指定代码托管连接 ID"},"limit":{"type":"integer","description":"返回数量上限（默认 30，最大 50）"}}}`),
		},
		{
			Name:        ToolPRList,
			Description: "只读列出指定 GitHub / Gitea 仓库的 Pull Request 列表，支持按状态、作者或标题关键词筛选。",
			InputSchema: json.RawMessage(`{"type":"object","required":["repo"],"properties":{"repo":{"type":"string","description":"目标仓库 owner/repo"},"state":{"type":"string","enum":["open","closed","all"],"description":"默认 open"},"author":{"type":"string","description":"可选按作者筛选"},"query":{"type":"string","description":"可选按标题关键词筛选"},"limit":{"type":"integer","description":"返回条数上限（默认 20，最大 50）"},"connection_id":{"type":"string","description":"可选指定连接 ID"}}}`),
		},
		{
			Name:        ToolPRFetch,
			Description: "只读拉取 GitHub / Gitea 仓库指定 Pull Request 的标题、描述、分支信息与文件级 Patch Diff（凭据留在控制面，不进入沙箱）。",
			InputSchema: json.RawMessage(`{"type":"object","required":["repo","pr_number"],"properties":{"repo":{"type":"string","description":"目标仓库 owner/repo"},"pr_number":{"type":"integer","description":"PR 编号（正整数）"},"connection_id":{"type":"string","description":"可选指定连接 ID"}}}`),
		},
		{
			Name:        ToolPRComment,
			Description: "向 GitHub / Gitea Pull Request 提交结构化审查结论与行级评审意见（触发待办收件箱审批，用户微调批准后发出）。",
			InputSchema: json.RawMessage(`{"type":"object","required":["repo","pr_number","body"],"properties":{"repo":{"type":"string","description":"目标仓库 owner/repo"},"pr_number":{"type":"integer","description":"PR 编号"},"event":{"type":"string","enum":["COMMENT","REQUEST_CHANGES","APPROVE"],"description":"评审结论类型，默认 COMMENT"},"body":{"type":"string","description":"结构化总评 Markdown"},"comments":{"type":"array","items":{"type":"object","required":["path","line","body"],"properties":{"path":{"type":"string"},"line":{"type":"integer"},"body":{"type":"string"}}}}}}`),
		},
		{
			Name:        ToolPRResolveThread,
			Description: "在二次评审 PR 并确认上一轮指出的问题已修复后，将对应的历史行内评审线程标记为已解决（Gitea resolve_thread / GitHub 确认回复）。",
			InputSchema: json.RawMessage(`{"type":"object","required":["repo","pr_number","thread_id"],"properties":{"repo":{"type":"string","description":"目标仓库 owner/repo"},"pr_number":{"type":"integer","description":"PR 编号"},"thread_id":{"type":"string","description":"pr_fetch 返回的 prior_threads[].thread_id"},"note":{"type":"string","description":"可选解决确认说明"},"connection_id":{"type":"string","description":"可选指定连接 ID"}}}`),
		},
	}
}

func BotBrowserToolSpecs() []llm.ToolSpec {
	return []llm.ToolSpec{
		{
			Name:        ToolBrowserOpen,
			Description: "在持久云电脑的伴生浏览器中打开指定 URL 并返回可交互元素快照（[e1], [e2]...）。遇到登录或验证码时请调用 request_takeover。",
			InputSchema: json.RawMessage(`{"type":"object","required":["url"],"properties":{"url":{"type":"string"}}}`),
		},
		{
			Name:        ToolBrowserSnapshot,
			Description: "获取云电脑浏览器当前标签页的可交互元素编号（[e1]...）与可见文本快照。",
			InputSchema: json.RawMessage(`{"type":"object","properties":{}}`),
		},
		{
			Name:        ToolBrowserClick,
			Description: "按最新快照中的元素编号（如 e1）点击云电脑浏览器页面元素并返回更新后的快照。",
			InputSchema: json.RawMessage(`{"type":"object","required":["ref"],"properties":{"ref":{"type":"string","description":"如 e1"}}}`),
		},
		{
			Name:        ToolBrowserType,
			Description: "向最新快照中的输入框编号（如 e2）填入文本，可选回车提交。",
			InputSchema: json.RawMessage(`{"type":"object","required":["ref","text"],"properties":{"ref":{"type":"string"},"text":{"type":"string"},"submit":{"type":"boolean"}}}`),
		},
		{
			Name:        ToolBrowserPress,
			Description: "在云电脑浏览器当前页面发送按键（如 Enter、Escape、PageDown）。",
			InputSchema: json.RawMessage(`{"type":"object","required":["key"],"properties":{"key":{"type":"string"}}}`),
		},
		{
			Name:        ToolBrowserTabs,
			Description: "管理云电脑浏览器多标签页：list 列出全部标签、new 新建标签（可选带 url）、select 按 1-based 序号切换标签、close 关闭标签。",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"action":{"type":"string","enum":["list","select","new","close"],"description":"默认 list"},"index":{"type":"integer","description":"标签序号（从 1 开始）"},"url":{"type":"string","description":"action=new 时打开的网址"}}}`),
		},
		{
			Name:        ToolBrowserScreenshot,
			Description: "截取云电脑浏览器当前页面保存到 /workspace/screenshots/ 供核查。",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"name":{"type":"string"}}}`),
		},
		{
			Name:        ToolBrowserUpload,
			Description: "向云电脑浏览器页面中的文件上传控件（如 e3）注入 /workspace 下的一个或多个文件（自动拦截系统文件选择框）。",
			InputSchema: json.RawMessage(`{"type":"object","required":["ref","paths"],"properties":{"ref":{"type":"string","description":"上传按钮或 input[type=file] 的元素编号，如 e3"},"paths":{"type":"array","items":{"type":"string"},"description":"/workspace 下的相对或绝对文件路径列表"}}}`),
		},
	}
}

func BotVCoderCloudToolSpecs() []llm.ToolSpec {
	return []llm.ToolSpec{
		{
			Name:        ToolCoderWorkspacesList,
			Description: "列出用户在现有 K8s Coder 集群中的常驻主力研发工作区（Workspace 名称、运行/休眠状态、Runner 在线状态与 Coder Web IDE 地址）。",
			InputSchema: json.RawMessage(`{"type":"object","properties":{}}`),
		},
		{
			Name:        ToolCoderWorkspaceWake,
			Description: "按需唤醒用户处于 stopped 休眠态的常驻 K8s Coder 研发工作区（触发 Coder transition=start，绝不新建或销毁工作区）。",
			InputSchema: json.RawMessage(`{"type":"object","required":["workspace_name"],"properties":{"workspace_name":{"type":"string","description":"Coder 工作区名称，如 dev-main"},"workspace_owner":{"type":"string","description":"可选所有者用户名"}}}`),
		},
		{
			Name:        ToolVCoderTaskDispatch,
			Description: "将仓库级代码开发、Bug 修复、编译测试或 PR 提审任务派发给 VCoder Cloud（自动唤醒用户的常驻 K8s Coder 工作区，并在物理锁定的独立 Git Worktree ~/.vcoder/worktrees/<repo>-<task_id> 内执行，不触碰开发者主工作树）。派发后任务在后台执行，完成时结果会作为消息进入你的收件箱，不需要轮询。",
			InputSchema: json.RawMessage(`{"type":"object","required":["workspace_name","repo_path","prompt"],"properties":{"workspace_name":{"type":"string","description":"目标常驻 Coder 工作区名称"},"workspace_owner":{"type":"string","description":"可选 Coder 用户名"},"repo_path":{"type":"string","description":"Coder $HOME 下的仓库相对路径，如 workspace/order-svc"},"base_branch":{"type":"string","description":"基准分支，默认 main"},"title":{"type":"string","description":"任务简短标题"},"prompt":{"type":"string","description":"完整的工程需求背景、修改边界与测试验收标准"},"forge_repo":{"type":"string","description":"可选远端 GitHub/Gitea owner/repo，用于单测通过后提交 swe/* PR 审批卡"}}}`),
		},
		{
			Name:        ToolVCoderTaskStatus,
			Description: "查询已派发给 VCoder Cloud 的编程任务进度、变更摘要、待审批门控（Plan / PR Diff）、PR 链接及一键打开 Coder Web IDE / VS Code 直连该 Worktree 的深链。",
			InputSchema: json.RawMessage(`{"type":"object","required":["task_id"],"properties":{"task_id":{"type":"string","description":"编程任务 ID，如 vct_xxx"}}}`),
		},
		{
			Name:        ToolVCoderTaskSteer,
			Description: "向正在 Coder 工作区中运行的 VCoder Cloud 编程任务追加补充指导意见或紧急调整方向（priority='now' 实时抢占，'next' 下一步生效）。",
			InputSchema: json.RawMessage(`{"type":"object","required":["task_id","prompt"],"properties":{"task_id":{"type":"string","description":"编程任务 ID"},"prompt":{"type":"string","description":"补充指导指令"},"priority":{"type":"string","enum":["now","next"]}}}`),
		},
		{
			Name:        ToolVCoderTaskCancel,
			Description: "取消正在运行的 VCoder Cloud 编程任务。",
			InputSchema: json.RawMessage(`{"type":"object","required":["task_id"],"properties":{"task_id":{"type":"string","description":"编程任务 ID"}}}`),
		},
	}
}

func IsVCoderCloudTool(toolName string) bool {
	switch toolName {
	case ToolCoderWorkspacesList, ToolCoderWorkspaceWake, ToolVCoderTaskDispatch, ToolVCoderTaskStatus, ToolVCoderTaskSteer, ToolVCoderTaskCancel:
		return true
	default:
		return false
	}
}

func IsBrowserTool(toolName string) bool {
	switch toolName {
	case ToolBrowserOpen, ToolBrowserSnapshot, ToolBrowserClick, ToolBrowserType, ToolBrowserPress, ToolBrowserTabs, ToolBrowserScreenshot, ToolBrowserUpload:
		return true
	default:
		return false
	}
}

func IsForgeCloudTool(toolName string) bool {
	switch toolName {
	case ToolRepoList, ToolPRList, ToolPRFetch, ToolPRComment, ToolPRResolveThread:
		return true
	default:
		return false
	}
}

func IsBotCloudDispatchedTool(toolName string) bool {
	switch toolName {
	case ToolDeliverFile, ToolScheduleList, ToolScheduleCreate, ToolScheduleUpdate, ToolScheduleDelete, ToolNotifyFeishu, ToolRequestTakeover,
		ToolSkillList, ToolSkillLoad, ToolSkillSave, ToolSkillDelete,
		ToolBotExport, ToolBotUpdateProfile, ToolCreateBot,
		ToolAppConnect, ToolAppGrant, ToolAppRevoke,
		ToolRequestFeishuConnect, ToolRequestFeishuPair, ToolSetAway:
		return true
	}
	return IsForgeCloudTool(toolName) ||
		IsBrowserTool(toolName) ||
		IsVCoderCloudTool(toolName) ||
		strings.HasPrefix(toolName, "mcp__")
}

// IsToolPermittedForBot checks whether toolName is permitted for prof.
// Note: MCP tools resolved by ControlPlane are already filtered to apps granted
// to prof.BotID; intrinsic colleague tools are shared across colleagues, while
// workspace, forge, browser, and VCoder Cloud dispatch tools obey ToolsAllowlist
// (matched case-insensitively).
func IsToolPermittedForBot(toolName string, prof BotRuntimeProfile) bool {
	if intrinsicColleagueTools[toolName] || strings.HasPrefix(toolName, "mcp__") || len(prof.ToolsAllowlist) == 0 {
		return true
	}
	for _, name := range prof.ToolsAllowlist {
		if strings.EqualFold(strings.TrimSpace(name), toolName) {
			return true
		}
	}
	return false
}
