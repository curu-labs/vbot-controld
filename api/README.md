# VBot 客户端 API 与事件流契约（契约 C2）

- **版本**：`v3.0.0`（2026-12-16 升级为纯 HTTP REST `/api/v1/...` + SSE 事件流，完整映射见 [`docs/design/c2-rest-sse.md`](../docs/design/c2-rest-sse.md)；移除 `POST /rpc`、`/ws/client` 以及 `/api/*`、`/api/auth/*` 旧重复路由）
- **唯一权威源**：`vbot-controld/api/`（对应 [`ARCHITECTURE.md`](../../ARCHITECTURE.md) §1.3 C2、[`docs/design/c2-rest-sse.md`](../docs/design/c2-rest-sse.md) 与 [`docs/design/digital-employee.md`](../docs/design/digital-employee.md) §7）
- **服务端实现**：`vbot-controld`（Go / Gin）
- **客户端消费**：`vbot-app`（TypeScript / React 19 工作台，通过 `fetch` + `Authorization: Bearer <jwt>` 消费 REST 与 SSE，并跑 `golden_vectors.json` 校验）

---

## 1. 传输、鉴权与错误码基线

### 1.1 端点与协议

| 通道 | 路径 | 用途 | 鉴权方式 |
| :--- | :--- | :--- | :--- |
| HTTP REST API | `/api/v1/...` | 全量客户端业务查询与写操作（2xx 直接返回业务 JSON，无外层 Envelope） | `Authorization: Bearer <jwt>`（**废除 URL `?token=<jwt>`**） |
| SSE 事件流 | `GET /api/v1/sessions/:id/events` | 替代原 `/ws/client` `session.subscribe` → `session.event` 实时推送；支持 `Last-Event-ID`、`?after_seq=<n>`、`?mode=live`（或 `?after_seq=latest`）；仅持久事件写 `id: <seq>`，每 18 秒发 `: ping\n\n` 心跳 | `Authorization: Bearer <jwt>` |
| 身份与登录 | `/auth/*`（`config`、`login`、`oidc/login`、`local/login`、`refresh`、`logout`、`logout-all`、`callback`、`oidc/callback`、`token/exchange`、`mcp/oauth/callback`） | 平台认证、OIDC/SSO 回调、Token 刷新与登出 | 公开或 Bearer（`/auth/logout-all`） |
| 文件上传 / 预览 / 导出 | `POST /api/v1/bots/:id/upload`<br>`GET /api/v1/deliverables/:id/content`<br>`GET /api/v1/sessions/:id/export` | 工作区文件上传（≤10MB，支持 raw/multipart/JSON base64）、防 XSS 交付物预览下载（`?format=json` 返回 JSON）、聊天记录导出（`?format=json` 返回 JSON） | `Authorization: Bearer <jwt>` |

- **Origin / CORS 强制白名单**：`Access-Control-Allow-Origin` 仅放行配置的 `VBOT_ALLOWED_ORIGINS`（默认含 Tauri 桌面端来源 `tauri://localhost`、`http://tauri.localhost`、`https://tauri.localhost` 及桌面回环端口 `18787`/`18788`/`18789`）；`Access-Control-Allow-Headers` 允许 `Authorization, Content-Type, Last-Event-ID`，`Access-Control-Expose-Headers` 暴露 `X-Request-ID, X-Trace-ID`。

### 1.2 统一 HTTP 错误体（4xx / 5xx）

所有非 2xx 响应统一返回 JSON：

```json
{
  "code": "INVALID_ARGUMENT",
  "message": "human readable error message",
  "request_id": "req_..."
}
```

| HTTP 状态码 | `code` | 含义 |
| ---: | :--- | :--- |
| `400` | `INVALID_ARGUMENT` | 参数缺失、格式不合法或跨门禁类型误调（如对 `takeover` 调审批接口） |
| `401` | `UNAUTHORIZED` | 未登录或令牌失效 |
| `403` | `FORBIDDEN` | 跨租户/跨用户越权、账号禁用、非管理员调用管理接口或污点态下请求永久免审 |
| `404` | `NOT_FOUND` | 路由、会话、员工、待办动作或设备不存在 |
| `409` | `CONFLICT` | 状态冲突（待办已处理、乐观锁冲突、前置文件快照漂移、重复用户名等） |
| `429` | `QUOTA_EXCEEDED` | 超出单员工日 Token 预算、单用户并发上限或 TPM 速率限制 |
| `500` | `INTERNAL_ERROR` | 服务端内部错误 |

> **v3.0.0 路由总表**：原 v2 全部 138 个 RPC / WS 方法已完整映射至 `/api/v1/...` REST 与 SSE 端点，完整对照清单见 [`docs/design/c2-rest-sse.md`](../docs/design/c2-rest-sse.md) §3。下方 §2 保留按业务域的载荷语义说明。

---

## 2. RPC 方法变更总表（`vbot-controld` × `vbot-app` 联调对账单）

### 2.1 正式移除的方法（服务端返回 `-32601`，`vbot-app` 必须清理全部调用点）

| 已移除方法 | 移除原因 | 客户端替代行为 |
| :--- | :--- | :--- |
| `session.create` | 无独立裸编程会话；每个员工有且仅有一个常驻会话 | 由 `bot.create` / `bot.spec.import` / `bot.share.import` 自动创建 1:1 常驻会话 |
| `session.delete` | 常驻会话生命周期与员工严格绑定 | 删除员工调用 `bot.delete` 级联清理 |
| `session.fork` | 数字员工不做对话树分支 | 移除前端 Fork 按钮与处理分支 |
| `session.rewind` | 数字员工不做历史回滚改写 | 移除历史消息回退编辑重跑逻辑 |
| `session.set_mode` | 取消会话级权限模式（plan / bypass / auto） | 移除 `PermissionModePicker`；改用入职授权 + “我的电脑”4 档设备授权 |
| `session.set_model` | 用户不手动选模型（控制面按 `main/compact/memory` 自动路由） | 移除对话框 `ModelPicker`；BYOK 用户统一在 `user.llm.save` 配置 |
| `queue.steer` | 每步很短且步初一次性认领全部到期收件箱消息，无需插队调整顺序 | 移除排队区“立即插话”按钮；需中断当前长步骤时调用 `turn.cancel` |
| `bot.handoff_fork` | 委派即同事间 `send` 消息，不再克隆用户前端会话 | 移除顶栏 Handoff Fork 交互（用户可直接切到目标同事对话，或让首席代为协调） |
| `bot.wakeups.cancel` | 旧 `bot_wakeups` 表已由收件箱未来 `reminder` 统一取代 | 调用 `queue.remove({ session_id, inbox_id })` 取消待触发的 `reminders[]` 项 |

### 2.2 新增与签名更新的核心 RPC

#### (1) 常驻会话、消息投递与展开详情

| 方法 | 请求参数 (`params`) | 响应 (`result`) | 说明 |
| :--- | :--- | :--- | :--- |
| `session.subscribe` *(仅 WS)* | `{ session_id: string, after_seq: number }` | `{ replayed: number, last_seq: number }` | 订阅 `session.event`；`after_seq = 9007199254740991` (`MAX_SAFE_INTEGER`) 时仅订阅实时流并返回当前 `last_seq` |
| `session.get` | `{ session_id: string }` | `SessionView` | 返回常驻会话摘要（**不再含 `model` 与 `permission_mode`**） |
| `session.list` | `{ limit?: number }` | `{ sessions: SessionView[] }` | 当前用户全部员工常驻会话列表 |
| `session.history` | `{ session_id: string, before_ms?: number, limit?: number }` | `SessionHistoryResult` | 主聊天视图初始化快照（见 §3.1 结构定义） |
| `session.notes` | `{ session_id: string }` | `{ notes: string, notes_version: number }` | 读取员工当前一页四节工作笔记 |
| `session.stream` *(新增)* | `{ session_id: string, before_seq?: number, run_id?: string, limit?: number }` | `{ entries: StreamEntryView[], tasks: BackgroundTaskView[], window_start_seq: number }` | **按需展开查看详情**：拉取完整消息流（含模型私密思考、工具入参/结果、后台任务） |
| `turn.submit` | `{ session_id: string, prompt: string, attachments?: AttachmentInput[], client_message_id?: string }` | `{ inbox_id: string, message_id: string, queued: true }` | 写入员工收件箱并唤醒 Loop；`client_message_id` 用作 `dedupe_key` 幂等去重 |
| `turn.cancel` | `{ session_id: string }` | `{ cancelled: boolean }` | 取消当前运行步（跨 Pod 生效；收件箱中未消费消息保留） |
| `queue.remove` | `{ session_id: string, inbox_id: string }` | `{ removed: boolean }` | 取消尚未被认领的排队用户消息或未来 `reminder` |
| `queue.clear` | `{ session_id: string }` | `{ removed_ids: string[] }` | 清空待消费的用户排队消息 |
| `queue.update` | `{ session_id: string, inbox_id: string, prompt: string }` | `{ updated: boolean }` | 修改尚未被认领的排队用户消息文本 |
| `tasks.list` | `{ session_id: string }` | `{ tasks: BackgroundTaskView[] }` | 查询最近 50 条任务及已收集的输出。运行中优先。 |
| `tasks.cancel` *(新增)* | `{ session_id: string, handle: string }` | `{ cancelled: boolean, task: BackgroundTaskView }` | 仅确认执行已停止后返回 `cancelled: true`。通过 `task.cancel_requested` 识别等待停止的请求，重连后使用会话快照核对。 |

#### (2) 三态异步待办（审批 / 结构化提问 / 远程桌面接管严格分离）

| 方法 | 适用 `kind` | 请求参数 (`params`) | 响应 (`result`) | 契约约束 |
| :--- | :--- | :--- | :--- | :--- |
| `pending.list` | 全部三类 | `{}` | `{ items: PendingActionItem[] }` | 聚合当前用户所有员工待处理的 `approval`、`question`、`takeover` |
| `approval.respond` | 仅 `approval` | `{ action_id: string, decision: "allow_once" \| "allow_with_patch" \| "allow_always" \| "deny", modified_arguments?: object, feedback?: string, remember_scope?: "bot_authorization" \| "device_rule" }` | `{ ok: true, action_id: string, status: "approved" \| "denied" }` | • 对 `question` 或 `takeover` 调用返回 `-32602`<br>• `tainted=true` 时传 `allow_always` / `remember_scope` 返回 `-32003`<br>• 批准后服务端异步唤醒云电脑、加锁校验 `precondition_hash` 后执行，结果入收件箱 |
| `question.respond` | 仅 `question` | `{ action_id: string, answers: Record<string, string>, feedback?: string }` | `{ ok: true, action_id: string, status: "answered" }` | 回答 `AskUserQuestion`（单选/多选以值字符串或 JSON 数组字符串表示，日期为 `YYYY-MM-DD`）<br>• `answers` 的键必须是该提问的 `QuestionSpec.id`；未知 id 或 `required` 问题未答返回 `-32602`<br>• `answers` 为空对象表示用户跳过提问（可附 `feedback` 说明），员工会收到“已跳过” |
| `takeover.acquire` | `takeover` / 主动查看 | `{ bot_id: string, conn_id: string, target_url?: string }` | `TakeoverLeaseView` | 获取 DB 持久化的云电脑远程桌面接管租约；`conn_id` 必填（每个接管窗口唯一），同一员工再次 acquire 会替换旧租约；租约有效期间员工的 `browser_*` 工具让位于用户 |
| `takeover.touch` | `takeover` | `{ bot_id: string, conn_id: string }` | `{ ok: boolean, lease_until_ms: number }` | 续期接管租约；`conn_id` 不是当前持有者或租约已闲置失效时 `ok=false` |
| `takeover.release` | 仅 `takeover` 解锁入口 | `{ bot_id: string, conn_id: string, note?: string }` | `{ released: boolean, resolved_action_ids: string[] }` | **唯一合法的 `takeover` 待办完成入口**；交还控制权并将结果送回员工收件箱<br>• 缺 `conn_id` 返回 `-32602`<br>• 仅最近一次 acquire 的 `conn_id` 能交还（租约闲置失效后仍可交还）；不匹配时 `released=false`、不完成待办、不发 `desktop_released` |

#### (3) “我的电脑”设备管理与 4 档授权（新增，取代 `<RunnerSwitcher />`）

| 方法 | 请求参数 (`params`) | 响应 (`result`) | 说明 |
| :--- | :--- | :--- | :--- |
| `device.list` | `{}` | `{ devices: DeviceView[] }` | 列出用户名下登记过的桌面端 `desktop_local` 设备、在线状态、当前授权档位与细粒度放行规则（首次接入自动初始化为 `grant: "ask"`） |
| `device.set_grant` | `{ runner_id: string, grant: "never" \| "ask" \| "edit" \| "all", name?: string }` | `{ device: DeviceView }` | 修改设备授权档位或自定义设备显示名 |
| `device.rules.delete` | `{ runner_id: string, rule: string }` | `{ runner_id: string, allow_rules: string[] }` | 删除某条审批时勾选沉淀的设备级“始终允许”规则 |
| `device.delete` | `{ runner_id: string }` | `{ deleted: boolean }` | 解绑离线旧设备记录 |

> **硬约束**：`bot.create` 与 `bot.update` **不再接受将员工主 `runner_id` 设为 `desktop_local` 设备**；主工作区固定为云端持久办公电脑（`machine.status` / `machine.wake` 管理）。

首次注册绑定已登录用户和工作目录。本机设备使用 `desktop_local`，云电脑使用与 `runner_id` 一致的设备令牌。员工可调用 `local__read`、`local__glob`、`local__grep`、`local__write`、`local__edit` 和 `local__bash`。仅一台可用设备时可省略参数 `runner_id`，多台时必须明确选择。未连接或关闭访问的设备不出现在工具中。

- `never` 关闭访问并清除已记住的规则。`ask` 默认放行读取，`edit` 增加普通文件编辑，`all` 增加普通命令。敏感操作和岗位强制审批始终优先。
- `device_call` 预览包含 `device_runner_id`、`device_name`、`device_revision` 和 `can_remember`。权限版本由服务端核对。审批时设备离线则返回 `-32009`，保留待办。设备、授权或目标文件状态变化后，原审批无法继续执行。
- `remember_scope` 仅与 `allow_always` 一起使用。设备规则只记住同一目录、同一操作及同一组参数。规则中的参数摘要避免保存命令明文。

#### (4) 员工入职授权（新增，对齐 `bot_authorizations`）

| 方法 | 请求参数 (`params`) | 响应 (`result`) | 说明 |
| :--- | :--- | :--- | :--- |
| `bot.authorizations.list` | `{ bot_id: string }` | `{ authorizations: BotAuthorizationItem[], available_scopes: AvailableAuthorizationScope[] }` | 查询该员工已勾选的入职免审外部动作范围，以及已连接应用声明的可授权范围清单 |
| `bot.authorizations.save` | `{ bot_id: string, authorizations: Array<{ action_kind: string, scope: string }> }` | `{ authorizations: BotAuthorizationItem[] }` | 保存入职授权配置（污点态运行时仍强制降级为需人工审批） |

目前支持已连接应用声明的 MCP 操作。授权项为 `{action_kind: "mcp_call", scope: "<connection_id>:<remote_tool>"}`，可选项另含供界面展示的 `label`。仅接受本员工有权使用且需要询问的范围。保存用完整列表替换，空数组撤销全部。停用连接授权或删除连接同步撤销对应的免审范围。

#### (5) 保持兼容沿用的业务域 RPC

以下业务域 RPC 保持既有方法名与语义不变（其中 `bot.schedules.list` 响应中的 `wakeups` 字段升级为 `reminders: ReminderView[]`；`bot.usage.get` 与 `user.usage.summary` 增加按 `purpose: "main" | "compact" | "memory"` 的分类统计）：
- `user.llm.get` 和 `user.llm.save` 响应包含 `llm_ready: boolean`，表示已配置平台凭据或已启用可用的个人凭据。桌面端据此判断是否提示配置模型。
- **身份与账户**：`auth.whoami`、`auth.password.change`、`user.facts.list`、`user.facts.set`、`user.llm.get`、`user.llm.probe_models`、`user.llm.save`、`user.usage.summary`
- **员工花名册与日常治理**：`bot.templates`、`bot.list`、`bot.create`、`bot.update`、`bot.delete`、`bot.onboarding.start`、`bot.chats.list`、`session.export_markdown`
- **记忆、技能、例行任务、交付物与账单**：`bot.memories.{list,save,replace,delete,journal,undo,tidy}`、`skills.{list,get,save,undo,delete}`、`bot.schedules.{list,save,delete,run_now}`、`bot.deliverables.{list,content,delete}`、`workspace.{files,read_file,upload_file}`、`bot.usage.{get,set_limit}`
- **连接器、集市分享、飞书、云电脑、VCoder 派单与管理后台**：`apps.catalog.{list,connect}`、`apps.oauth.start`、`apps.device.{start,status,cancel}`、`ecosystem.connections.{list,save,test,delete,tools}`、`bot.grants.{list,save}`、`bot.spec.{export,import}`、`bot.share.{get,publish,revoke,preview,import}`、`market.templates.{list,import}`、`grok.{preview,import}`、`channel.feishu.{status,configure,bind_code,set_away,scan.start,scan.status}`、`machine.{status,wake}`、`coder.workspaces.{list,wake}`、`vcoder.tasks.{list,get,dispatch,steer,approve,cancel}`、`admin.*`

---

## 3. 核心数据结构定义（TypeScript / JSON Wire Shapes）

### 3.1 `SessionView` 与 `SessionHistoryResult`

```ts
export type SessionTurnStatus = 'idle' | 'running' | 'awaiting_action';

export interface SessionView {
  session_id: string;
  bot_id: string;
  runner_id: string; // 恒为云端办公电脑 ID（如 "vm-..."）或空字符串
  turn_status: SessionTurnStatus;
  active_turn_id?: string;
  notes_version: number;
  created_at_ms: number;
  updated_at_ms: number;
}

export interface AttachmentView {
  kind: 'file' | 'deliverable' | 'link';
  name: string;
  path?: string;           // 云工作区内路径
  deliverable_id?: string; // 对应 /api/deliverables/{id}/content
  url?: string;
  mime_type?: string;
  size_bytes?: number;
}

export interface ChatMessageView {
  id: string;
  session_id: string;
  direction: 'in' | 'out';
  peer: string; // 主聊天视图固定为 "user"
  peer_name?: string;
  text: string;
  attachments?: AttachmentView[];
  created_at_ms: number;
}

export interface PendingActionView {
  action_id: string;
  kind: 'approval' | 'question' | 'takeover';
  session_id: string;
  turn_id?: string;
  tool_call_id: string;
  tool_name: string;
  arguments?: Record<string, unknown>;
  reason?: string;
  tainted?: boolean;
  preview?: ActionPreview;
  created_at_ms: number;
}

export interface PendingActionItem extends PendingActionView {
  bot_id: string;
  bot_name: string;
  bot_avatar?: string;
}

export interface QuestionOptionSpec {
  label: string;
  value?: string;
  description?: string;
  recommended?: boolean;
}

export interface QuestionSpec {
  id: string;
  question: string;
  input_type?: 'single_select' | 'multi_select' | 'text' | 'date' | 'datetime';
  options?: QuestionOptionSpec[];
  placeholder?: string;
  required?: boolean;
}

export interface ActionPreview {
  kind?: 'mcp_call' | 'app_connect' | 'app_grant' | 'feishu_connect' | 'feishu_pair' | 'web_search' | 'device_call' | 'questions' | 'takeover';
  server_name?: string;
  tool_name?: string;
  description?: string;
  app_id?: string;
  slug?: string;
  title?: string;
  auth_type?: string;
  endpoint_url?: string;
  token_hint?: string;
  needs_user_client?: boolean;
  bot_id?: string;
  code?: string;
  instruction?: string;
  expires_in_min?: number;
  device_runner_id?: string;
  device_name?: string;
  questions?: QuestionSpec[];
  target_url?: string;
}

export interface QueuedInboxView {
  inbox_id: string;
  prompt: string;
  created_at_ms: number;
}

export interface ReminderView {
  inbox_id: string;
  note: string;
  deliver_at_ms: number;
  promise_to?: string;
  created_at_ms: number;
}

export interface BackgroundTaskView {
  cancel_requested?: boolean;
  handle: string;
  session_id: string;
  kind: 'runner_tool' | 'vcoder';
  title: string;
  remote_id?: string;
  status: 'running' | 'done' | 'failed' | 'unknown' | 'cancelled';
  result?: string;
  started_at_ms: number;
  ended_at_ms?: number;
}

export interface SessionHistoryResult {
  session: SessionView;
  messages: ChatMessageView[];
  last_seq: number;
  pending_actions: PendingActionView[];
  queue: QueuedInboxView[];
  reminders: ReminderView[];
  notes: string;
  notes_version: number;
  tasks: BackgroundTaskView[];
  inflight?: {
    turn_id: string;
    activity?: {
      turn_id: string;
      step?: string;
      phase: ActivityPhase;
    };
    streaming_message?: {
      message_id: string;
      text: string;
    };
  };
}

// session.stream：展开视图的完整消息流（模型可见条目），按 seq 升序。
export interface ContentBlockView {
  type: 'text' | 'tool_use' | 'tool_result';
  text?: string;          // type = text
  tool_call_id?: string;  // type = tool_use | tool_result
  tool_name?: string;     // type = tool_use
  input?: unknown;        // type = tool_use：工具入参（JSON）
  content?: string;       // type = tool_result：工具结果正文
  is_error?: boolean;     // type = tool_result
}

export interface StreamEntryView {
  seq: number;
  turn_id?: string;
  role: 'user' | 'assistant' | 'system';
  kind: 'inbox' | 'assistant' | 'tool_result' | 'system';
  blocks: ContentBlockView[];
  thinking?: string;      // 模型私密思考，仅展开视图展示
  created_at_ms: number;
}

export interface SessionStreamResult {
  entries: StreamEntryView[];
  tasks: BackgroundTaskView[];
  window_start_seq: number;  // 当前上下文窗口起点；seq 更小的条目已被压缩出窗口
}
```

### 3.1b `TakeoverLeaseView`（远程桌面接管租约，DB 持久化）

```ts
export interface TakeoverLeaseView {
  bot_id: string;
  conn_id: string;          // 持有租约的接管窗口
  target_url?: string;
  active: boolean;          // 当前是否持有（闲置超时后为 false）
  taken_at_ms: number;
  last_touch_ms: number;
  lease_until_ms: number;   // 不再 touch 时的失效时刻（默认闲置 3 分钟）
}
```

租约闲置超时由服务端回收并发 `desktop_released`（`reason: "idle"`），**不会**完成 `takeover` 待办——只有用户 `takeover.release` 交还才算完成。

### 3.2 `DeviceView`（“我的电脑”4 档授权）

```ts
export type DeviceGrant = 'never' | 'ask' | 'edit' | 'all';

export interface DeviceView {
  runner_id: string;
  name: string;
  hostname: string;
  os: string;
  arch: string;
  online: boolean;
  grant: DeviceGrant; // 新设备默认 'ask'
  allow_rules: string[];
  last_seen_ms: number;
}
```

---

## 4. `session.event` SSE 事件流目录（单调递增 `seq`）

`GET /api/v1/sessions/:id/events` 按标准 Server-Sent Events 格式推送事件（持久事件附带 `id: <seq>`，瞬态事件不写 `id:`）：

```text
id: 18
event: session.event
data: {"session_id":"sess_01","turn_id":"run_01","seq":18,"timestamp_ms":1765435200000,"kind":"<event_kind>","payload":{}}

```

| `kind` | 持久化 | 主视图消费方 | `payload` 契约 |
| :--- | :---: | :--- | :--- |
| `message_delta` | 瞬态（仅总线） | 主聊天框（流式气泡） | `{ message_id: string, delta: string }` —— 模型正在调用 `send(recipient="user")` 时流式解析出的正文增量；同一 `message_id` 的增量按到达顺序拼接为草稿。若该轮结束（`turn_completed` / `turn_failed` / `turn_cancelled`）仍未收到同 id 的 `message`（如发送失败），客户端丢弃该草稿 |
| `message` | 持久 | 主聊天框（收口/新增气泡） | `{ id: string, inbox_id?: string, direction: "in" \| "out", peer: string, peer_name?: string, text: string, attachments?: AttachmentView[], created_at_ms: number }` —— `direction="out"` 且 `peer="user"` 时，`id` 与前置 `message_delta.message_id` 相同，客户端据此将流式草稿收口为正式气泡 |
| `activity` | 瞬态（仅总线） | 底部一行状态条 | `{ turn_id: string, step?: string, phase: "working" \| "waiting_approval" \| "waiting_question" \| "waiting_takeover" \| "idle" }` |
| `turn_started` | 持久 | 会话运行态 | `{ turn_id: string }` |
| `turn_completed` | 持久 | 会话运行态 & 用量 | `{ turn_id: string, spoke: boolean, usage?: { input_tokens: number, output_tokens: number, cache_read_tokens?: number } }` |
| `turn_cancelled` | 持久 | 会话运行态 | `{ turn_id: string, reason: string }` |
| `turn_failed` | 持久 | 错误提示条 | `{ turn_id: string, code?: string, error: string, retry_after_ms?: number }` —— `retry_after_ms` 为服务端自动续跑前的退避；`code="retry_exhausted"` 表示连续失败已停止自动重试，用户发新消息即重新开始 |
| `approval_requested` | 持久 | 审批卡 & 待办箱 | `PendingActionView`（`kind: "approval"`） |
| `approval_resolved` | 持久 | 审批卡 & 待办箱 | `{ action_id: string, tool_call_id: string, decision: string, via: "desktop" \| "feishu" \| "system" }` |
| `question_requested` | 持久 | 提问卡（含日期组件）& 待办箱 | `{ action_id: string, kind: "question", tool_call_id: string, questions: QuestionSpec[], created_at_ms: number }` |
| `question_answered` | 持久 | 提问卡 & 待办箱 | `{ action_id: string, tool_call_id: string, answers?: Record<string, string>, decision?: "answered" \| "expired", via: string }` |
| `takeover_requested` | 持久 | 远程桌面接管提示卡 & 待办箱 | `{ action_id: string, kind: "takeover", tool_call_id: string, bot_id: string, reason: string, url?: string, created_at_ms: number }` |
| `takeover_resolved` | 持久 | 远程桌面接管提示卡 & 待办箱 | `{ action_id: string, tool_call_id: string, bot_id: string, decision: "released" \| "expired", via: string }` |
| `desktop_taken` / `desktop_released` | 持久 | noVNC 接管模态窗 | `{ bot_id: string, conn_id?: string, reason?: string }` —— `desktop_released.reason`：`manual`（用户交还）或 `idle`（闲置超时回收） |
| `inbox_updated` | 持久 | 排队消息条 | `{ inbox_id: string, prompt: string }` |
| `messages_cancelled` | 持久 | 排队消息条 / 提醒列表 | `{ inbox_ids: string[] }` |
| `reminder_set` | 持久 | 员工抽屉“巡检与提醒” | `ReminderView` |
| `notes_updated` | 持久 | 员工抽屉/展开页“工作笔记” | `{ notes_version: number, reason: "tool" \| "window" }` |
| `task_started` | 持久 | 后台任务指示器 / 展开页 | `{ handle: string, kind: "runner_tool" \| "vcoder", title: string, tool_call_id?: string, remote_id?: string }` |
| `task_finished` | 持久 | 后台任务指示器 / 展开页 | `{ handle: string, kind: "runner_tool" \| "vcoder", title: string, status: "done" \| "failed" \| "unknown" \| "cancelled" }` |
| `deliverable_added` | 持久 | 交付物面板 | `{ deliverable_id: string, kind: "file" \| "link" \| "pr", name: string, target_ref: string, note?: string }` |
| `machine_woken` | 持久 | 云电脑状态徽标 | `{ runner_id: string }` |
| `memory_changed` | 持久 | 记忆面板刷新 | `{ bot_id?: string, scope?: string }` |
| `thinking_delta` / `thought` / `tool_started` / `tool_stream` / `tool_finished` / `model_retry` | 仅展开视图 | **主聊天视图忽略**；仅在用户打开“展开消息流”面板时实时展示 | 与 `session.stream` 明细条目一一对应 |

### 模型用途与用量

控制面为主循环、笔记整理、记忆整理分别选择 `main`、`compact`、`memory` 模型。平台主模型来自 `VBOT_DEFAULT_MODEL`，旧账户已保存且仍在目录内的默认模型继续生效。可用 `VBOT_COMPACT_MODEL` 和 `VBOT_MEMORY_MODEL` 指定平台目录内的模型，留空则跟随主模型。创建或更新员工时传入非空 `model` 会返回参数错误，旧库 Bot 和会话模型列保留但不参与路由。

个人网关启用后，三种用途统一使用 `user.llm.save` 配置的 `default_model`。可选整数 `context_window` 以 Token 为单位，省略保留上次值，0 使用默认窗口。窗口预算按请求字节数估算，实际用量取网关返回值。缺少密钥或模型时，`llm_ready` 为 false。

`user.usage.summary` 返回 `by_purpose`，每个 `cells` 元素增加 `purpose`。历史未分类调用标为 `legacy`。输入已含缓存读取，总量等于输入与输出之和。流中断时也会记录网关已回报的用量。
