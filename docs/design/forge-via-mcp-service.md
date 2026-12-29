# 插件式 MCP：GitHub / Gitea 代码一次性移出 controld 和 vcoder-cloud

- 状态：**讨论稿**
- 日期：2026-12-29
- 负责人：h-suyifei
- 涉及仓库：vbot-controld、vcoder-cloud、vbot-hub、vbot-deploy、vbot-app

## 1. 要解决的问题

GitHub/Gitea 的平台代码现在写死在两个服务里：

| 服务 | 写死的内容 |
|---|---|
| controld | 5 个评审工具（`repo_list`、`pr_list`、`pr_fetch`、`pr_comment`、`pr_resolve_thread`）的调用代码 |
| controld | 连接管理里的平台判断：类型白名单、默认地址、Gitea 补 `/api/v1`、令牌前缀、连通性测试地址、GitHub 设备码登录 |
| controld | vcoder 派单按"类型是 github 或 gitea"找连接 |
| vcoder-cloud | 提 PR 的代码（GitHub、Gitea 各一套） |
| vcoder-cloud | 接口只接受 `forge_kind` = github / gitea，类型为空时默认当 GitHub |

所以接一个新平台（比如 GitLab），或者某个平台的接口变了，两个服务都得改。

**目标：一次改完。**
- 平台相关的调用代码全部集中到 forge-mcp。
- 平台相关的配置全部写进 hub 声明。
- controld 和 vcoder-cloud 里不再出现任何平台判断。
- 改完后接 GitLab，只需要改 forge-mcp 和 hub。

## 2. 现在的调用关系

同一个 GitHub/Gitea 连接（用户填的令牌）有两种用法：

```
用法 A：Bot 自己查 PR、发评论
Bot ──→ controld ──(controld 自己的 gitforge 代码)──→ GitHub / Gitea

用法 B：Bot 派编程任务给 vcoder
Bot ──→ controld ──(把 类型 + 地址 + 令牌 交出去)──→ vcoder-cloud ──(它自己的 gitforge 代码)──→ GitHub / Gitea
```

**用法 A：Bot 评审代码**
- 用的就是那 5 个工具，主要给 pr-reviewer 这类 Bot。
- 全程由 controld 直接调 GitHub/Gitea。

**用法 B：vcoder 派单**
- controld 里的 vcoder 部分相当于"派单窗口"，负责四件事：
  1. 交任务。
  2. 从加密存储里取出令牌，一起交过去。
  3. 盯进度，最长 24 小时。
  4. 把产出的 PR 链接记成交付物。
- vcoder-cloud 在用户的 Coder 云工作区里让 vcoder 改代码。用户同意后，vcoder-cloud 拿着令牌**自己去提 PR**：建分支、提交改动、开 PR。
- vcoder-cloud 和 GitHub 打交道**只做提 PR 这一件事**。它代码里查 PR、发评审的函数没有任何地方调用。

## 3. 改完后的样子

```
             hub 声明：默认地址、令牌规则、登录方式、用途、工具别名、必须确认……
                         ↓  controld 只读声明，代码里不写平台判断
用法 A：Bot ──→ controld ──(MCP 公开入口)──→ forge-mcp ──→ GitHub / Gitea / 以后的 GitLab
用法 B：Bot ──→ controld ──→ vcoder-cloud ──(MCP 内部入口)──→ forge-mcp ──→ 同上
                                    └ 只转交"类型 + 地址 + 令牌"，不认识任何平台
```

- 调用代码：只剩 forge-mcp 一份。
- 平台配置：只在 hub。
- controld、vcoder-cloud：只有通用能力。

## 4. 主要设计

### 4.1 forge-mcp 服务

- 独立部署成一个 Pod，按 MCP 协议对外提供服务。
- **内部按平台分适配器**：定一个"代码托管平台"接口（列仓库、列 PR、拉 PR、发评审、标记已解决、提 PR），GitHub、Gitea 各写一个实现。以后新增平台，就是新增一个实现。
- 代码来源：
  - controld 的 gitforge：5 个评审工具。
  - vcoder-cloud 的提 PR 代码。
  - 两份都原样搬过去，不顺手改行为。
- **不存令牌**。调用方每次在请求头里带三样东西：
  - `X-Upstream-Token`：令牌（不带 `Bearer ` 等前缀，前缀由适配器按平台补）
  - `X-Upstream-Kind`：平台类型（如 `github`、`gitea`）
  - `X-Upstream-Endpoint`：平台真实地址（GitHub 可不带）
- 一个地址 `POST /mcp`，按是否带正确的服务令牌（`Authorization: Bearer <FORGE_MCP_INTERNAL_TOKEN>`）区分工具集：

| 请求 | 给谁用 | 工具 |
|---|---|---|
| 不带 `Authorization` | controld，即 Bot 使用 | 5 个评审工具 |
| 带正确的服务令牌 | 只给 vcoder-cloud | 提 PR 工具 `pr_publish`（请求体上限 16MB） |

  - 无令牌请求的 `tools/list` 不会出现 `pr_publish`，也不能调用它；网络上仍只放行 controld 和 vcoder-cloud。
  - 提 PR 工具不放在公开入口，所以 Bot 没法绕过 vcoder 的审批直接往仓库提交代码。
- 收到不支持的平台类型时，**明确报错**，不猜。

### 4.2 连接管理改成读 hub 声明

**核心做法：连接类型的值不改，只改判断方式。**

- 数据库里的连接类型还是 `github`、`gitea`，**一条数据都不迁移**。
- 代码里不再写 `if kind == "gitea"`，而是"拿这个类型去 hub 目录里查声明，照声明办"。
- 连接类型白名单改成"hub 目录里声明过的类型都认"，再加上内置的 `mcp_http`、`coder`。

原来写死在代码里的东西，都搬进 hub 声明：

| 原来写死的 | 代码位置 | hub 声明里的字段 |
|---|---|---|
| 默认连接名 | `app_connections.go:272` | `title`（已有） |
| GitHub 默认地址 | `app_connections.go:286` | `endpoint_url`（已有） |
| Gitea 令牌前缀 `token ` | `app_connections.go:313` | `token_prefix`（已有） |
| 必须填令牌 | `app_connections.go:475` | `auth_type`（已有） |
| Gitea 补 `/api/v1`、测试连通用的地址 | `app_connections.go:536-545` | `connection.api_path`、`connection.probe_path`（新增） |
| GitHub 设备码登录 | `catalog.go:180`、`oauth_flows.go:184` | `connection.device_flow`（新增） |
| vcoder 认代码托管连接 | `app_connections.go:780` | `provides`（新增） |

`mcp/github.json` 的示例：

```json
{
  "slug": "github",
  "kind": "github",
  "title": "GitHub · 代码评审",
  "provider": "vbot",
  "family": "github",
  "provides": ["code_host"],
  "auth_type": "token",
  "endpoint_url": "https://api.github.com",
  "token_prefix": "Bearer ",
  "connection": {
    "api_path": "",
    "probe_path": "/user",
    "device_flow": {
      "device_code_url": "https://github.com/login/device/code",
      "token_url": "https://github.com/login/oauth/access_token",
      "scope": "repo read:org"
    }
  },
  "plugin": {
    "version": 1,
    "tool_service_url": "http://forge-mcp/mcp",
    "tool_aliases": {
      "repo_list": "repo_list", "pr_list": "pr_list", "pr_fetch": "pr_fetch",
      "pr_comment": "pr_comment", "pr_resolve_thread": "pr_resolve_thread"
    },
    "always_confirm": ["pr_comment", "pr_resolve_thread"]
  }
}
```

Gitea 写法相同，不同的是：
- `api_path` 是 `/api/v1`
- `token_prefix` 是 `token `
- 没有 `device_flow`

几点说明：

- **设备码登录做成通用的**：设备码登录是公开标准（RFC 8628），GitHub、GitLab 都支持。只要声明了 `device_flow`，任何平台都能用，代码里不再写 `slug == "github"`。
  - 前端也要一起改：`AppsModal.tsx:199` 现在写死 `app.slug === 'github'` 才显示"设备码登录"按钮，改成"hub 声明了 `device_flow` 就显示"。
- **Coder 连接这次不碰**。它和代码托管无关，仍保留现有写法。
- **hub 校验脚本要加强**：类型、地址格式、`api_path`、`probe_path`、`device_flow` 的地址，都在 hub 发布前检查。因为 hub 声明写错，连接就建不起来。

### 4.3 vcoder 按用途找连接

- 现在：`LookupGrantedForgeConnection` 只认类型是 github 或 gitea 的连接。
- 改成：找 hub 声明里 `provides` 包含 `code_host` 的连接。
- 派单时把连接的**类型、真实地址、令牌**原样交给 vcoder-cloud，和现在交的内容完全一样。
- 原来"找不到连接时直接忽略错误"改成**打警告日志**。这样派单丢了代码托管信息时，至少能查出来。

### 4.4 vcoder-cloud 的改法

| 改动 | 说明 |
|---|---|
| 提 PR 改走 forge-mcp | 新增一个很小的 MCP 客户端，调 `pr_publish`，请求头格式和 controld 一致；地址和服务令牌由 controld 派单时随任务带来（hub 插件声明的 `tool_service_url` + controld 的 `VBOT_FORGE_MCP_TOKEN`），vcoder-cloud 自身不配置 |
| 删除原来的提 PR 代码 | GitHub、Gitea 两套，约 200 行 |
| 删除没人调用的代码 | 查 PR、发评审 |
| 接口放开平台类型 | `openapi.yaml:463` 的 `forge_kind` 从"只能是 github/gitea"放开为任意字符串，原样转给 forge-mcp |
| 类型为空时不再默认当 GitHub | `server.go:433` 改成报错 |
| 分支名规范化、敏感文件检测 | 不调 GitHub，只处理名字。**保留**，挪出 gitforge 包 |
| 容器里屏蔽 `GITHUB_TOKEN` 等变量 | 安全防护，**保留** |

需要注意：

- **令牌流转不变**：
  - controld 派单时把令牌交给 vcoder-cloud。
  - vcoder-cloud 加密存起来，跟着任务走，任务结束就清除。
  - 提 PR 时再交给 forge-mcp。
- **放开类型限制是兼容的改动**：controld 传的仍是原来那两个值，所以 vcoder-cloud 可以先于 controld 发布。
- 改动的文件用 base64 传输，限制如下，forge-mcp 内部入口要设相同的上限：
  - 单个文件最大 10MB
  - 整个请求最大 16MB
- 日志里不能打印令牌和文件内容。
- forge-mcp 不可用时，提 PR 要给出清楚的报错。审批通过后，允许用户重试。

### 4.5 插件（对用户的叫法）

插件 = 一个 MCP 服务 + 用户的令牌 + 选给 Bot 的工具。

- **MCP 服务地址**：hub 里写默认值，用户可以自己改。
- **选工具**：装给 Bot 时，可以选一个，也可以选多个。
- **工具名**：用别名保持原名，模型看到的还是 `pr_fetch` 这些。现有 Bot 的提示词、工具白名单都不用改。
  - 别名只有 hub 或管理员能声明。
  - Bot 同时装了 GitHub 和 Gitea 插件时，只出现一个 `pr_fetch`，用 `connection_id` 参数区分平台。这和现在的行为一致。
- **必须确认**：满足下面任意一条，工具每次调用都必须由用户确认。用户把它设成"自动"，或者已有常驻授权，都绕不过去。
  - hub 的 `always_confirm` 里列了这个工具。
  - MCP 服务明确把这个工具标为"危险操作"（`destructiveHint: true`）。
- 令牌只由 controld 注入，模型全程看不到。

### 4.6 数据库改动

| 表 | 改动 |
|---|---|
| `app_catalog` | 加一列 `plugin_json`，存 hub 的 `plugin` 块；再加一列 `connection_json`，存 `connection` 块、`provides`、`provider`、`family` |
| `app_connections` | 加一列 `tool_service_url`，存用户自己改过的 MCP 地址 |
| `bot_app_grants` | 不变。选工具复用现有的工具权限字段，约定 `"*": "deny"` 表示"没选的都不开放" |

- 新列默认为空，老数据不用迁移。
- **不新建"插件"表**。"插件"复用现有的"连接 + Bot 授权"两层。

### 4.7 创建 Bot 时自动开启插件

启用 Bot 模板里预留的 `plugins` 字段（现在所有模板都是空的，代码也没用到）。以 pr-reviewer 为例：

```json
"plugins": [
  {"app": "github", "tools": ["repo_list", "pr_list", "pr_fetch", "pr_comment", "pr_resolve_thread"]},
  {"app": "gitea",  "tools": ["repo_list", "pr_list", "pr_fetch", "pr_comment", "pr_resolve_thread"]}
]
```

| 情况 | 处理 |
|---|---|
| 用户已连接 GitHub | 直接授权给新 Bot，只开放模板里列出的工具 |
| 用户还没连接 | 创建页提供"现在连接"入口。跳过也可以，Bot 会记住这份声明，以后在任何地方连上都按声明自动授权 |

- 创建页要列出这个 Bot 会用到哪些插件和工具，默认勾选，用户可以取消。
- **只对 hub 里的模板自动授权**。从外部导入的 Bot 文件必须让用户逐项确认，防止别人借一个 Bot 文件悄悄拿到你令牌的使用权。
- 写操作照样每次确认。

### 4.8 自建插件和官方 MCP 在用户端怎么区分

hub 里现在已经同时有两套，界面上只是两张并排的卡片（"GitHub"和"GitHub (MCP)"），用户只能靠括号去猜区别。forge-mcp 上线后要把这件事处理清楚。

| | 自建插件 | 官方 MCP |
|---|---|---|
| hub 条目 | `github`、`gitea` | `github-mcp`、`gitea-mcp` |
| 谁提供 | 我们的 forge-mcp | GitHub / Gitea 官方 |
| 能做什么 | 评审的 5 个工具，写操作强制确认 | 功能更全：改文件、管 Issue 等 |
| vcoder 派单用不用 | 用（`provides: code_host`） | 不用 |

**原则：按用途区分，来源只当辅助标签。** 用户关心的是"这个能干什么、我该选哪个、选错了会怎样"，不关心背后是哪个服务。

**1. 用户看不到"forge-mcp"这个名字**
- 用户看到的就是"GitHub · 代码评审"这个插件，forge-mcp 只是它背后的服务。
- "MCP 服务地址"输入框放进"高级设置"，默认折叠。普通用户不用碰，只有自建部署或调试时才改。

**2. 标题按用途起**

| 现在 | 改成 |
|---|---|
| GitHub | GitHub · 代码评审 |
| GitHub (MCP) | GitHub · 完整操作 |
| Gitea | Gitea · 代码评审 |
| Gitea (MCP) | Gitea · 完整操作 |

**3. 同一平台的放在一起**
- hub 新增 `family` 字段（如 `"github"`），四个条目都写上。
- 前端按 `family` 分组：一个"GitHub"分组，里面两个选项上下排列，方便对比。
- 没写 `family` 的条目照旧单独显示。

**4. 用标签说清楚差别**

```
GitHub
 ├─ 代码评审   [平台提供] [推荐] [支持编程任务派单] [写操作每次确认]
 │    看仓库、看 PR、发评审意见、标记已解决
 └─ 完整操作   [GitHub 官方] [写操作需审批]
      改文件、建分支、管 Issue、看 Actions
```

| 标签 | 从哪来 |
|---|---|
| 平台提供 / GitHub 官方 | `provider`：`vbot` / `official` |
| 支持编程任务派单 | `provides` 含 `code_host` |
| 推荐 | 被 hub 里的 Bot 模板 `plugins` 引用 |
| 写操作每次确认 | `plugin.always_confirm` 非空 |

"支持编程任务派单"最关键：vcoder 派单只认自建插件，只连了官方的就拿不到仓库权限，必须让用户一眼看出来。

**5. 防止选错的提醒**
- 同一个 Bot 两个都授权了：提示"这两个插件功能有重叠，Bot 可能会混用"。
- 用户没有 `code_host` 连接却派编程任务：提示"编程任务需要连接「GitHub · 代码评审」或「Gitea · 代码评审」"（配合 4.3 的警告日志）。
- Bot 工具权限页按插件分组显示工具，让用户看出 `pr_fetch` 属于"代码评审"、`create_or_update_file` 属于"完整操作"。

**6. 模板只声明自建插件。** 官方 MCP 由用户按需自己加。

**7. 以后合并成一个（二期，本期不做）**
- 现在两者是两条独立连接，令牌要填两次。
- 二期让 forge-mcp 兼做网关，把官方工具代理进来。到时用户只看到一个"GitHub"插件、只填一次令牌，里面按"评审工具 / 完整操作工具"分组勾选，"两类"的问题从根上消失。

## 5. 之前"连接不能改"的问题，这次怎么解决

之前担心改了连接会出这些问题。这次做法是：连接类型的值和存的数据都不动，只改代码怎么判断。

| 之前的顾虑 | 这次怎么处理 |
|---|---|
| vcoder 按类型找连接，类型一改就找不到 | 类型的值不改；找连接改成按 `provides: code_host` |
| vcoder-cloud 要真实平台地址 | 连接的 `endpoint_url` 仍存真实地址；MCP 服务地址单独存在 `tool_service_url` |
| vcoder-cloud 要区分 github / gitea | 类型原样传，由 forge-mcp 区分；vcoder-cloud 自己不再需要区分 |
| 找不到连接时不报错，派单会悄悄丢信息 | 改成打警告日志，并加测试 |
| 连接管理里一堆平台判断 | 全部改成读 hub 声明（4.2 节） |
| 老数据要迁移 | 不迁移，类型的值没变 |

## 6. 以后新的特殊工具怎么接

边界是固定的：
- 服务之间只说 MCP 协议。
- 凭据统一用"令牌 + 平台类型 + 平台地址"三个请求头。
- 平台配置和工具规则写在 hub 声明里。

| 新需求 | 例子 | 改哪里 | controld / vcoder-cloud 要改吗 |
|---|---|---|---|
| 已有平台加新工具 | GitHub 加"查 CI 结果" | forge-mcp 加工具；hub 加别名，写操作加进"必须确认" | **不用** |
| 新代码托管平台 | GitLab | forge-mcp 加 GitLab 适配器；hub 加 `gitlab` 条目（地址、令牌规则、登录方式、`provides: code_host`） | **不用** |
| 新领域的特殊工具 | 内部发布系统、Jenkins | 新建一个 MCP 服务，沿用同一套请求头约定和部署模板；hub 加条目 | **不用** |
| 第三方已有官方 MCP | Sentry 官方 MCP | hub 加一个直连型条目 | **不用** |
| 只给后台服务用的工具 | 类似 `pr_publish` | 放在工具服务的内部入口 | **不用** |
| 新的通用能力 | 新登录方式（OAuth 自动续期）、要跟踪几小时的长任务、大文件流式传输 | controld 加一次通用能力，之后同类不再改 | 要，但只改一次 |

工具服务怎么组织：
- forge-mcp 只放代码托管相关的工具。
- 其他领域的工具各自建 MCP 服务，避免 forge-mcp 变成一个什么都管的大服务。

### 兼容规则

1. **hub 声明带版本号**。controld 遇到 `plugin` / `connection` 块里不认识的字段或不合法的值时，本次同步跳过这个条目并打警告日志：已有记录保持上一版有效声明，新条目不会入库（效果等同未启用），不静默忽略，避免漏掉新加的安全字段。`plugin` / `connection` 都没写的旧条目照常同步，只是没有插件能力。
2. **别名发布后永不改名、不回收**。下线工具走 hub 的下架流程。
3. **工具参数只增不改**。新参数必须是可选的；返回结果只能加字段，不能删字段。
4. **"必须确认"只能加，不能减**。从列表里去掉某个工具要单独评审。
5. **三个请求头的名字和含义固定不变**。要传新信息，只能新增请求头。
6. **内部工具（`pr_publish`）永远不能被无服务令牌的请求看到或调用。**（现在与评审工具共用 `/mcp` 地址，靠服务令牌区分）
7. **发布顺序固定**：forge-mcp → vcoder-cloud → controld → hub。老版本读到新声明会忽略新字段，所以顺序错了不会出事故，只是新功能暂时不生效。
8. **工具服务新旧版本要能同时在线**。升级时新旧副本会并存一段时间，新版本不能改坏已有工具的行为。

## 7. 实施步骤

开发可以并行，上线按固定顺序：

1. **forge-mcp**：
   - 写好平台适配器，提供公开入口（5 个工具）和内部入口（`pr_publish`）。
   - 部署并配置网络策略。
   - 用 MCP 客户端逐个调用，和原来的输出做对比。
2. **vcoder-cloud**：
   - 加 MCP 客户端，放开平台类型限制，删除旧的提 PR 代码和没人调用的代码。
   - 在测试环境跑通"派单 → 改代码 → 审批 → 提 PR"，包括"审批时工作区已休眠"的情况。
3. **controld**：
   - 插件声明、选工具、必须确认、别名、请求转发。
   - 连接管理改成读 hub 声明，vcoder 按用途找连接。
   - 创建 Bot 时按模板自动授权。
   - 删除 gitforge 调用代码和所有平台判断。
4. **hub 一次性切换**：
   - GitHub、Gitea 同时加上 `plugin`、`connection`、`provides`、`provider`、`family`。
   - `github-mcp`、`gitea-mcp` 加上 `provider: official` 和 `family`。
   - 四个条目按 4.8 改标题，在 pr-reviewer 等模板里写好 `plugins`。
5. **app 端**：
   - 改叫"插件"，加选工具的入口；"MCP 服务地址"放进高级设置。
   - 创建 Bot 时列出要用到的插件。
   - 按 `family` 分组显示，加来源、派单、推荐、确认等标签和防选错提醒（4.8）。
   - 设备码登录按钮改成按 `device_flow` 显示。

**回退**：
- 因为是一次性改完，controld 和 vcoder-cloud 都不保留旧路径，**出了问题只能整版回滚**，四个服务退回上一版本。
- 所以第 4 步切换前，要在测试环境把第 8 节的验证清单全部跑通。

## 8. 主要风险与验证

**风险**：

- **改动面大，一次上线**。四个服务一起变，出问题时要靠前面的逐步验证来定位，回退只能整版回滚。
- **提 PR 搬家**。提 PR 会真的往仓库写代码，失败时可能留下只建了一半的分支。GitHub、Gitea 的行为要逐项对比。
- **测试环境**。集群里目前没有部署 vcoder-cloud，要先把环境搭起来。
- **hub 声明变成关键配置**。默认地址、登录方式写错，连接就建不起来，靠 hub 校验脚本兜底。
- **设备码登录改成通用写法**。这部分需要单独测，确认 GitHub 登录的行为和现在一致。
- **"空类型默认当 GitHub"改成报错**。上线前要确认现网有没有空类型的派单。
- **令牌集中经过 forge-mcp**。日志不能打印令牌和文件内容。网络上只放行 controld 和 vcoder-cloud；内部入口只放行 vcoder-cloud。
- **用户手工建的 Gitea 连接**：它的标识可能不是 `gitea`，查不到 hub 声明。要查现网数据，必要时补一步：按连接类型匹配目录条目。
- **导入的 Bot 文件**：文件里带的 `plugins` 不能自动授权。

**必须通过的验证**：

- [ ] 5 个工具在切换前后输出一致，GitHub、Gitea 各测一遍。
- [ ] `pr_comment`、`pr_resolve_thread` 在任何设置下都要确认。
- [ ] 令牌失效时，连接被标为"过期"，表现和现在一致。
- [ ] vcoder 派单仍然带齐类型、真实地址和令牌；完整的提 PR 流程（包括工作区休眠后再提）GitHub、Gitea 都能跑通。
- [ ] 新建 GitHub、Gitea 连接（填令牌、改地址、GitHub 设备码登录）和现在的行为一致。
- [ ] 现有的连接、授权不做任何迁移，可以继续使用。
- [ ] hub 里的 Bot 模板不改提示词也能正常用。
- [ ] 应用列表里 GitHub、Gitea 各显示为一组；"代码评审"带"支持编程任务派单"标签；同一 Bot 授权两者时出现重叠提醒。
- [ ] forge-mcp 日志里搜不到令牌。
- [ ] controld、vcoder-cloud 的代码里搜不到 `github`、`gitea` 的平台判断（Go 模块路径和安全屏蔽名单除外）。

## 9. 待讨论

1. **Coder 连接要不要一起改成按用途找？** 它和代码托管无关，本方案先不碰。
2. **forge-mcp 放在哪个仓库？**（已定）代码独立放在 `DS-Bot/forgemcp`，自带 `go.mod`、`Dockerfile`，和 controld 分开构建、分开部署；controld 仓库里不再保留 forge-mcp 代码和构建配置。
3. **要不要保留旧路径作为回退开关？** 一次性改完的回退只能整版回滚。如果希望保留开关，代价是新旧两份代码要共存一段时间。
