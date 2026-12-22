# 客户端契约 C2 v3：HTTP REST + SSE 收敛方案

> 状态：Implemented（2026-12-16 已在 `vbot-controld` 完成全部三阶段落地与去 RPC 清理）  
> 适用范围：客户端与控制面（`controld`）之间的 **C2 契约**（`api/README.md`、`api/golden_vectors.json`、`control/api/`）  
> 不受影响范围：`controld <-> vbot-runner`（`/ws/runner`，C1 双向 WS JSON-RPC）、`/internal/runner-rpc`、`provisionerd`、`sandboxd`、外部 Webhook（`/webhooks/*`）

---

## 1. 背景与目标

### 1.1 现状问题
1. **单端点 RPC 过度承载**：当前 `controld` 将 137 个客户端业务方法全部收口在 `POST /rpc` 与 `/ws/client`（另加 WS 独占的 `session.subscribe`，共 138 个方法），其中绝大多数为无状态 CRUD 与管理后台查询。
2. **协议风格分裂**：部分能力（如记忆管理、用量、文件上传/下载、会话导出）同时存在零散 REST 端点（`/api/usage`、`/api/bots/:botID/memories/*`、`/api/team-memories/*`）与 RPC 方法两套入口。
3. **基础设施层可见性缺失**：`POST /rpc` 统一返回 HTTP 200，业务方法名与错误码藏在 JSON Body 中，Ingress / 网关 / 限流器 / APM 无法零成本按接口维度统计延迟、错误率与实施限流。
4. **长连接职责混杂**：`/ws/client` 同时承担事件推送与普通请求/响应，重连状态管理复杂，且增加后续可观测性（链路追踪按帧拆 Span）的特殊补偿成本。

### 1.2 终态目标（C2 v3.0.0）
- **职责彻底分离**：
  - **所有客户端请求/响应业务** → 标准 HTTP REST（`/api/v1/...`，基于 Gin 路由与标准 HTTP 状态码）。
  - **会话实时事件推送（`session.event`）** → 标准 SSE（`GET /api/v1/sessions/:id/events`），单向推送 + 游标断线续传。
- **一步到位、无过渡债务**：废除 `POST /rpc`、`/ws/client` 与 `rpc_registry.go`，合并/清理零散历史 `/api/*` 端点，统一对外只暴露一套 `/api/v1/...` 契约。
- **数据模型零破坏复用**：现有 `control/api` 与 `api/golden_vectors.json` 中的业务 Payload 结构（如 `SessionView`、`Message`、`PendingActionItem`、`TakeoverLeaseView` 等）保持原样，仅切换传输层（JSON-RPC → HTTP REST + SSE）。

---

## 2. 协议规范基线

### 2.1 错误码映射（原 C2 JSON-RPC → HTTP 状态码）

| 原 JSON-RPC 错误码 | HTTP 状态码 | 错误体 `code` | 典型场景 |
| ---: | :---: | :--- | :--- |
| `-32700` / `-32600` / `-32602` | `400 Bad Request` | `invalid_argument` | JSON 解析失败、参数缺失/非法、跨门禁误调 |
| `-32001` | `401 Unauthorized` | `unauthorized` | 未登录或 JWT 失效 |
| `-32003` | `403 Forbidden` | `forbidden` | 越权、账号禁用、非管理员、污点态请求永久免审 |
| `-32004` / `-32601` | `404 Not Found` | `not_found` | 会话/员工/待办/设备/路由不存在 |
| `-32009` | `409 Conflict` | `conflict` | 待办已决、乐观锁冲突、前置快照漂移、设备离线 |
| `-32029` | `429 Too Many Requests` | `quota_exceeded` | 日 Token 预算、并发上限、TPM 限流 |
| `-32603` | `500 Internal Server Error` | `internal_error` | 服务端内部错误 |

### 2.2 SSE 实时事件流规范

替代原 WS 独占方法 `session.subscribe` 及服务端 `session.event` 推送：

- **端点**：`GET /api/v1/sessions/:id/events`
- **鉴权与 CORS**：与全部 REST 接口统一使用 `Authorization: Bearer <jwt>`（服务端直接复用 `middleware.RequireAuthJSON`，无额外 ticket 端点与状态）。客户端为纯 Tauri 桌面应用（`vbot-app`），通过 WebView `fetch` 流式读取或 Tauri Rust 侧 HTTP 客户端携带 `Authorization` 与 `Last-Event-ID`；服务端 CORS 需同步配置：
  - `Access-Control-Allow-Headers` 放行 `Authorization, Content-Type, Last-Event-ID`；
  - `Access-Control-Expose-Headers` 暴露 `X-Request-ID, X-Trace-ID`（供 WebView `fetch` 读取链路标识）。
- **响应头**：
  - `Content-Type: text/event-stream; charset=utf-8`
  - `Cache-Control: no-cache, no-transform`
  - `Connection: keep-alive`
  - `X-Accel-Buffering: no`（禁止 Nginx/Ingress 缓冲）
- **续传游标**：
  - 优先读取标准请求头 `Last-Event-ID`，其次读取查询参数 `?after_seq=<uint64>`；
  - 仅订阅实时流（原 `MAX_SAFE_INTEGER` 语义）：支持 `?mode=live`（或 `?after_seq=latest`），语义更清晰。
- **帧格式**（复用现有 `api.Event*` 类型与 Payload，统一 `event: session.event`）：
  ```text
  # 持久化事件：携带单调递增 id（供 Last-Event-ID 续传）
  id: 42
  event: session.event
  data: {"session_id":"sess_01","turn_id":"run_...","seq":42,"timestamp_ms":1765435200000,"kind":"message","payload":{"id":"msg_...","direction":"out","text":"你好"}}

  # 瞬态事件（message_delta / thinking_delta / tool_stream / activity）：不携带 id，不推进持久化游标
  event: session.event
  data: {"session_id":"sess_01","turn_id":"run_...","seq":43,"timestamp_ms":1765435200500,"kind":"message_delta","payload":{"message_id":"msg_...","delta":"你"}}

  # 心跳保活注释帧（每 18 秒）
  : ping
  ```
  - 仅持久化事件携带 `id: <seq>`（与原 `api.Transient()` 语义一致）。
  - 服务端每 18 秒发送 `: ping\n\n` 心跳注释帧，防止反向代理空闲断连。

---

## 3. 完整接口映射表（138 个旧 RPC → 新 REST / SSE）

> 说明：以下路径均以 `/api/v1` 为前缀；`[Admin]` 标注需管理员权限（复用 `middleware.RequireAdminJSON`）；其余均需普通登录鉴权（复用 `middleware.RequireAuthJSON`）。

### 3.1 认证、用户画像与用量（10 个）

| 原 RPC / 旧 HTTP | 新方法与路径 | 说明 |
| :--- | :--- | :--- |
| `auth.whoami` | `GET /api/v1/auth/me` | 获取当前登录用户信息（账号禁用时仍可查询状态） |
| `auth.password.change` | `POST /api/v1/auth/password` | 修改本地密码（合并原 `POST /api/auth/password`） |
| `user.facts.list` | `GET /api/v1/user/facts` | 获取用户画像事实 |
| `user.facts.set` | `PUT /api/v1/user/facts` | 更新用户画像事实 |
| `user.usage.summary` | `GET /api/v1/user/usage` | 用户用量汇总（合并原 `GET /api/usage`） |
| `user.llm.get` | `GET /api/v1/user/llm` | 获取用户 BYOK LLM 配置 |
| `user.llm.save` | `PUT /api/v1/user/llm` | 保存用户 BYOK LLM 配置 |
| `user.llm.probe_models` | `POST /api/v1/user/llm/probe` | 探测自定义 LLM 可用模型列表 |
| `llm.models` | `GET /api/v1/llm/models` | 获取平台可用模型目录 |
| `pending.list` | `GET /api/v1/pending` | 聚合当前用户全部待处理审批/提问/接管 |

> 原浏览器跳转与登录端点统一收口在 `/auth/*`（`/auth/config`、`/auth/login`、`/auth/oidc/*`、`/auth/local/login`、`/auth/refresh`、`/auth/logout`、`/auth/logout-all`、`/auth/callback`、`/auth/token/exchange`、`/auth/mcp/oauth/callback`），移除原重复别名 `/api/auth/*`。

### 3.2 会话、消息流、排队与后台任务（16 个）

| 原 RPC / 旧 HTTP | 新方法与路径 | 说明 |
| :--- | :--- | :--- |
| `session.subscribe` *(原 WS)* | `GET /api/v1/sessions/:id/events` | **SSE** 实时事件流（支持 `Last-Event-ID` / `?after_seq=` / `?mode=live`） |
| `session.list` | `GET /api/v1/sessions` | 列出当前用户所有员工常驻会话（`?limit=`） |
| `session.get` | `GET /api/v1/sessions/:id` | 获取单个会话摘要 |
| `session.history` | `GET /api/v1/sessions/:id/history` | 主聊天视图历史快照（`?before_ms=&limit=`） |
| `session.notes` | `GET /api/v1/sessions/:id/notes` | 获取员工工作笔记 |
| `session.stream` | `GET /api/v1/sessions/:id/stream` | 按需展开完整消息流（`?before_seq=&run_id=&limit=`） |
| `session.export_markdown` | `GET /api/v1/sessions/:id/export` | 导出会话 Markdown（合并原 `/api/sessions/:id/export(.md)`，支持 `Accept` 或 `?format=md\|json`） |
| `turn.submit` | `POST /api/v1/sessions/:id/turns` | 提交用户消息入收件箱并唤醒 Loop |
| `turn.cancel` | `POST /api/v1/sessions/:id/turns/cancel` | 取消当前运行步 |
| `queue.update` | `PATCH /api/v1/sessions/:id/queue/:inboxID` | 修改未认领的排队消息 |
| `queue.remove` | `DELETE /api/v1/sessions/:id/queue/:inboxID` | 移除排队消息或未来 reminder |
| `queue.clear` | `DELETE /api/v1/sessions/:id/queue` | 清空待消费排队消息 |
| `tasks.list` | `GET /api/v1/sessions/:id/tasks` | 查询会话最近后台任务 |
| `tasks.cancel` | `POST /api/v1/sessions/:id/tasks/:handle/cancel` | 取消后台任务 |
| `approval.respond` | `POST /api/v1/actions/:actionID/approve` | 响应 `approval` 待办 |
| `question.respond` | `POST /api/v1/actions/:actionID/answer` | 响应 `question` 待办 |

### 3.3 员工（Bot）生命周期、日程、交付物、授权与分享（31 个）

| 原 RPC / 旧 HTTP | 新方法与路径 | 说明 |
| :--- | :--- | :--- |
| `bot.templates` | `GET /api/v1/bots/templates` | 获取内置岗位模板列表 |
| `bot.list` | `GET /api/v1/bots` | 列出用户的员工 |
| `bot.create` | `POST /api/v1/bots` | 创建员工（自动建 1:1 常驻会话） |
| `bot.update` | `PATCH /api/v1/bots/:botID` | 更新员工配置 |
| `bot.delete` | `DELETE /api/v1/bots/:botID` | 删除员工及关联会话（可选 `?force=true`） |
| `bot.onboarding.start` | `POST /api/v1/bots/:botID/onboarding` | 启动员工入职引导 |
| `bot.chats.list` | `GET /api/v1/bots/:botID/chats` | 列出员工聊天记录摘要 |
| `bot.spec.export` | `GET /api/v1/bots/:botID/spec` | 导出员工 Spec |
| `bot.spec.import` | `POST /api/v1/bots/import-spec` | 通过 Spec 导入创建员工 |
| `bot.authorizations.list` | `GET /api/v1/bots/:botID/authorizations` | 查询员工常驻授权 |
| `bot.authorizations.save` | `PUT /api/v1/bots/:botID/authorizations` | 保存员工常驻授权 |
| `bot.grants.list` | `GET /api/v1/bots/:botID/grants` | 查询员工外部连接授权 |
| `bot.grants.save` | `PUT /api/v1/bots/:botID/grants` | 保存员工外部连接授权 |
| `bot.usage.get` | `GET /api/v1/bots/:botID/usage` | 查询单员工 Token 用量与限额 |
| `bot.usage.set_limit` | `PUT /api/v1/bots/:botID/usage/limit` | 设置单员工日 Token 限额 |
| `bot.schedules.list` | `GET /api/v1/bots/:botID/schedules` | 列出员工定时任务 |
| `bot.schedules.save` | `PUT /api/v1/bots/:botID/schedules` | 创建/更新定时任务 |
| `bot.schedules.delete` | `DELETE /api/v1/bots/:botID/schedules/:scheduleID` | 删除定时任务 |
| `bot.schedules.run_now` | `POST /api/v1/bots/:botID/schedules/:scheduleID/run` | 立即触发一次定时任务 |
| `bot.deliverables.list` | `GET /api/v1/bots/:botID/deliverables` | 列出员工交付物 |
| `bot.deliverables.content` | `GET /api/v1/deliverables/:id/content` | 获取交付物内容（合并原 `/api/deliverables/:id/content`） |
| `bot.deliverables.delete` | `DELETE /api/v1/deliverables/:id` | 删除交付物 |
| `bot.export_draft` | `POST /api/v1/bots/:botID/export-draft` | 生成分享导出草稿 |
| `bot.export_draft.get` | `GET /api/v1/bots/:botID/export-draft` | 获取分享导出草稿 |
| `bot.share.get` | `GET /api/v1/bots/:botID/share` | 获取员工分享配置 |
| `bot.share.publish` | `POST /api/v1/bots/:botID/share` | 发布员工分享链接 |
| `bot.share.revoke` | `DELETE /api/v1/bots/:botID/share` | 撤销员工分享 |
| `bot.share.preview` | `GET /api/v1/shares/:token` | 预览分享卡片 |
| `bot.share.import` | `POST /api/v1/shares/:token/import` | 从分享链接导入员工 |
| `market.templates.list` / `import` | `GET /api/v1/market/templates`<br>`POST /api/v1/market/templates/:id/import` | 浏览/导入模板市场员工 |

### 3.4 记忆治理（7 个，合并原零散 REST）

| 原 RPC / 旧 HTTP | 新方法与路径 | 说明 |
| :--- | :--- | :--- |
| `bot.memories.list` | `GET /api/v1/bots/:botID/memories` | 列出员工记忆（团队记忆走 `GET /api/v1/team-memories`） |
| `bot.memories.save` | `POST /api/v1/bots/:botID/memories` | 新增记忆（团队记忆走 `POST /api/v1/team-memories`） |
| `bot.memories.replace` | `PATCH /api/v1/bots/:botID/memories/:memoryID` | 更新/替换记忆（团队记忆走 `PATCH /api/v1/team-memories/:memoryID`） |
| `bot.memories.delete` | `DELETE /api/v1/bots/:botID/memories/:memoryID` | 删除记忆（团队记忆走 `DELETE /api/v1/team-memories/:memoryID`） |
| `bot.memories.journal` | `GET /api/v1/bots/:botID/memories/journal` | 查询记忆变更流水（团队走 `GET /api/v1/team-memories/journal`） |
| `bot.memories.undo` | `POST /api/v1/memory-journal/:id/undo` | 撤销指定记忆变更流水 |
| `bot.memories.tidy` | `POST /api/v1/bots/:botID/memories/tidy` | 手动触发记忆整理 |

### 3.5 云电脑、沙箱、工作区、远程桌面接管与本机设备（17 个）

| 原 RPC / 旧 HTTP | 新方法与路径 | 说明 |
| :--- | :--- | :--- |
| `machine.status` | `GET /api/v1/machine` | 查询当前用户持久云电脑状态 |
| `machine.wake` | `POST /api/v1/machine/wake` | 唤醒当前用户持久云电脑 |
| `sandbox.provision` | `POST /api/v1/sandboxes` | 供给沙箱 |
| `sandbox.list` | `GET /api/v1/sandboxes` | 列出沙箱 |
| `sandbox.release` | `DELETE /api/v1/sandboxes/:sandboxID` | 释放沙箱 |
| `runner.list` | `GET /api/v1/runners` | 列出在线 Runner |
| `workspace.files` | `GET /api/v1/workspaces/files` | 列出工作区文件（`?runner_id=&path=`） |
| `workspace.read_file` | `GET /api/v1/workspaces/file` | 读取工作区文件（`?runner_id=&path=`） |
| `workspace.upload_file` | `POST /api/v1/bots/:botID/upload` | 上传文件至工作区（合并原 `PUT/POST /api/bots/:botID/upload`） |
| `takeover.status` | `GET /api/v1/bots/:botID/takeover` | 查询远程桌面接管状态 |
| `takeover.acquire` | `POST /api/v1/bots/:botID/takeover/acquire` | 获取接管租约 |
| `takeover.touch` | `POST /api/v1/bots/:botID/takeover/touch` | 续期接管租约 |
| `takeover.release` | `POST /api/v1/bots/:botID/takeover/release` | 交还桌面控制权 |
| `device.list` | `GET /api/v1/devices` | 列出已配对本机设备 |
| `device.set_grant` | `PUT /api/v1/devices/:runnerID/grant` | 设置设备授权档位/显示名 |
| `device.delete` | `DELETE /api/v1/devices/:runnerID` | 解绑设备 |
| `device.rules.delete` | `DELETE /api/v1/devices/:runnerID/rules?rule=...` | 删除设备始终允许规则（通过 `?rule=` 查询参数传递） |

### 3.6 生态连接、应用目录、技能、飞书、外部导入与 VCoder Bridge（36 个）

| 分组 | 原 RPC | 新方法与路径 |
| :--- | :--- | :--- |
| **生态连接 (5)** | `ecosystem.connections.list` / `save` / `test` / `delete` / `tools` | `GET /api/v1/ecosystem/connections`<br>`PUT /api/v1/ecosystem/connections`<br>`POST /api/v1/ecosystem/connections/:id/test`（保存前试连：`POST /api/v1/ecosystem/connections/test`）<br>`DELETE /api/v1/ecosystem/connections/:id`<br>`GET /api/v1/ecosystem/connections/:id/tools` |
| **应用目录与 OAuth (6)** | `apps.catalog.list` / `connect`<br>`apps.oauth.start`<br>`apps.device.start` / `status` / `cancel` | `GET /api/v1/apps/catalog`<br>`POST /api/v1/apps/catalog/:appID/connect`<br>`POST /api/v1/apps/oauth/start`<br>`POST /api/v1/apps/device/start`<br>`GET /api/v1/apps/device/:flowID`<br>`POST /api/v1/apps/device/:flowID/cancel` |
| **技能管理 (5)** | `skills.list` / `get` / `save` / `undo` / `delete` | `GET /api/v1/skills`<br>`GET /api/v1/skills/:id`（按名查询：`GET /api/v1/skills/by-name/:name`）<br>`PUT /api/v1/skills`<br>`POST /api/v1/skills/:id/undo`<br>`DELETE /api/v1/skills/:id` |
| **飞书私聊桥接 (7)** | `channel.feishu.status` / `configure` / `bind_code` / `set_away` / `push_policy` / `scan.start` / `scan.status` | `GET /api/v1/channels/feishu`<br>`PUT /api/v1/channels/feishu`<br>`POST /api/v1/channels/feishu/bind-code`<br>`PUT /api/v1/channels/feishu/away`<br>`PUT /api/v1/channels/feishu/push-policy`<br>`POST /api/v1/channels/feishu/scan`<br>`GET /api/v1/channels/feishu/scan/:flowID` |
| **Cursor & Grok (5)** | `cursor.status` / `signin` / `signout`<br>`grok.preview` / `import` | `GET /api/v1/integrations/cursor`<br>`POST /api/v1/integrations/cursor/signin`<br>`POST /api/v1/integrations/cursor/signout`<br>`POST /api/v1/imports/grok/preview`<br>`POST /api/v1/imports/grok/import` |
| **VCoder & Coder (8)** | `coder.workspaces.list` / `wake`<br>`vcoder.tasks.list` / `get` / `dispatch` / `steer` / `approve` / `cancel` | `GET /api/v1/coder/workspaces`<br>`POST /api/v1/coder/workspaces/:id/wake`<br>`GET /api/v1/vcoder/tasks`<br>`GET /api/v1/vcoder/tasks/:id`<br>`POST /api/v1/vcoder/tasks`<br>`POST /api/v1/vcoder/tasks/:id/steer`<br>`POST /api/v1/vcoder/tasks/:id/approve`<br>`POST /api/v1/vcoder/tasks/:id/cancel` |

### 3.7 平台管理后台 `[Admin]`（21 个）

| 原 RPC | 新方法与路径 |
| :--- | :--- |
| `admin.overview` | `GET /api/v1/admin/overview` |
| `admin.hub.status` / `admin.hub.sync` | `GET /api/v1/admin/hub` / `POST /api/v1/admin/hub/sync`（Hub 设置：`GET` / `PUT /api/v1/admin/hub/settings`，见 `hub-remote-sync.md`） |
| `admin.users.create` / `update` / `delete` / `revoke_sessions` | `POST /api/v1/admin/users`（合并原 `POST /api/admin/users`）<br>`PATCH /api/v1/admin/users/:userID`<br>`DELETE /api/v1/admin/users/:userID`<br>`POST /api/v1/admin/users/:userID/revoke-sessions` |
| `admin.machines.control` | `POST /api/v1/admin/machines/:id/control` |
| `admin.skills.list` / `save` / `toggle` / `delete` | `GET /api/v1/admin/skills`<br>`PUT /api/v1/admin/skills`<br>`POST /api/v1/admin/skills/:id/toggle`<br>`DELETE /api/v1/admin/skills/:id` |
| `admin.mcp.catalog.list` / `save` / `toggle` / `delete` | `GET /api/v1/admin/mcp-catalog`<br>`PUT /api/v1/admin/mcp-catalog`<br>`POST /api/v1/admin/mcp-catalog/:id/toggle`<br>`DELETE /api/v1/admin/mcp-catalog/:id` |
| `admin.market.list` / `save` / `toggle` / `import_batch` / `delete` | `GET /api/v1/admin/market`<br>`PUT /api/v1/admin/market`<br>`POST /api/v1/admin/market/:id/toggle`<br>`POST /api/v1/admin/market/import-batch`<br>`DELETE /api/v1/admin/market/:id` |

---

## 4. 对 `observability.md` 与后续工程的影响

完成本收敛后，`docs/design/observability.md` 可同步简化：
- 移除 `serveHTTPRPC`（`POST /rpc`）与 `/ws/client` 的特殊 Span 覆写与帧级解耦补偿代码；
- 客户端全部 REST 请求天然由 `otelgin` 自动生成 `<METHOD> /api/v1/...` Span 与按路由维度的 AccessLog/网关指标；
- SSE 端点 `GET /api/v1/sessions/:id/events` 按长连接处理（记录建连与断连日志、不把数小时流推送挂进普通慢请求告警）。

---

## 5. 跨仓协同事项（与 `vbot-app` 团队对齐）

1. **路径与方法映射审阅**：确认第 3 节 138 个接口的路径设计、查询参数与请求方法是否符合前端调用习惯。
2. **SSE 客户端消费方式**：`vbot-app` 侧确认采用 WebView `fetch` 流式读取或 Tauri Rust 侧 HTTP 客户端消费 `GET /api/v1/sessions/:id/events`（统一携带 `Authorization: Bearer <jwt>` 与 `Last-Event-ID`，遇 `401` 刷新 JWT 后原游标重连）。
3. **跨仓切换节奏**：本仓废除 `/rpc` 与 `/ws/client` 属于破坏性契约升级（C2 v2 → v3），需与 `vbot-app` 约定联调分支与同步合入窗口。

---

## 6. 实施分期（待评审通过后启动）

1. **阶段 1（契约锁定）**：对齐第 5 节跨仓协同事项，更新 `api/README.md` 与 `api/golden_vectors.json` 至 C2 v3.0.0，同步给 `vbot-app`。
2. **阶段 2（服务端路由重构）**：按第 3 节在 `control/http/` 落地 `/api/v1/...` REST 处理器与 SSE 端点，统一使用 `middleware.RequireAuthJSON` / `RequireAdminJSON` 与 `response` 错误辅助，移除 `POST /rpc`、`/ws/client`、`rpc_registry.go` 与冗余旧 `/api/*` 路由。
3. **阶段 3（测试与跨仓联调）**：将 `control/http/*_test.go` 与 `e2e/*_test.go` 切换至 REST + SSE，与 `vbot-app` 完成端到端联调后合并主干；随后继续推进 `observability.md` 实施。
