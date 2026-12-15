# VBot 数字员工运行时设计

- 日期：2026-12-11
- 状态：定稿（对齐上位架构）
- 上位文档为跨仓 `ARCHITECTURE.md` §0、§1.3、§3.2、§5。本仓参见[架构与开发指南](../DEVELOPMENT.md)及[交付计划与验收记录](digital-employee-rollout.md)。
- 跨仓联动：`vbot-controld`（运行时与 C2 API）、`vbot-app`（客户端事件流、`local__*` 执行器宿主与 C1 `specs/agent-rpc/runner` 权威源）、`vbot-hub`（C5 岗位与技能原语）、`vcoder-cloud`（C3 研发派单与 Webhook）
- 方法：第一性原理。一个人类同事由一个大脑、一个收件箱、笔记和记忆、一台办公电脑、一本日历构成。下面每个机制都从这五样推导，并补齐多 Pod 无状态分布式与安全隔离约束。

当前实现的故障恢复、按需唤醒、应用检索与组件机制见[数字员工试点](goal-oriented-pilot.md)。

## 0. 已定决策（与 `ARCHITECTURE.md` §0 对齐）

| # | 决策 |
|---|------|
| 1 | **员工归个人**：每个员工只属于一个用户，记忆、凭据、审批人与日预算由此确定 |
| 2 | **主工作区固定云端，“我的电脑”仅作连接器**：员工的主工作区永远绑定云端持久办公电脑（一人一机持久卷，员工私有目录按 `/workspace/bots/<bot_id>/` 隔离，共享交付区 `/workspace/shared/`）；用户桌面在线且设备授权非 `never` 时，仅额外挂载 `local__read / local__write / local__edit / local__glob / local__grep / local__bash` 连接器工具，**严禁把会话主 `RunnerID` 切到本机** |
| 3 | **设备 4 档授权默认 `ask`**：按用户与设备设定 `never / ask / edit / all`，默认每次询问（`ask`），取消会话级权限模式，**严禁默认或暂行设为 `all`** |
| 4 | **彻底去编程化**：`vbot-controld` 移除 `profiles/coding`、`ScenarioSWE`、本机裸编程会话、`swe_propose_pr` 与 `worktree.*`；GitForge 仅保留只读查询与轻量 PR 评审（`repo_list / pr_list / pr_fetch / pr_comment / pr_resolve_thread`），代码修改、编译单测与提 PR 一律派单 `vcoder-cloud` |
| 5 | **入职授权**：雇用或配置员工时勾选它在非污点态下可自主执行的外部动作（`bot_authorizations`），范围内的动作直接执行 |
| 6 | **用户不手动选模型**：移除 `session.set_model` 及会话/Bot 模型字段；控制面按用途（`main` 主循环、`compact` 滑窗整理、`memory` 记忆沉淀）自动路由模型（BYOK 走用户配置的模型与窗口上限） |
| 7 | **首席是岗位而非特权机制**：保留直接和专职员工聊天，界面默认引导到首席；首席仅额外拥有只读查看同用户其他员工笔记的协调工具 |
| 8 | **可见性分层**：默认聊天视图只显示与员工经 `send` 收发的对话（实时流式推送正文增量）、零成本的一行 `activity` 和交付物；完整消息流（含私密思考、工具调用、后台任务）默认折叠不推送，可按需展开查看 |
| 9 | **主动性与拟人边界**：可主动联系用户和同用户的其他员工，联系外部对象仅限入职授权范围；行为拟人、守信有判断，不模拟情绪 |

## 1. 构成：一个员工 = 一个单线程 Loop + 一个两阶段收件箱 + 笔记与双层记忆 + 云工作区

```text
 你（桌面 / 飞书） / 其他员工 ──┐
 后台任务通知 / VCoder Webhook ─┼─▶ 收件箱（agent_inbox：pending → processing → consumed）
 三态门禁结果（审批/提问/接管） ┤     写入即发跨 Pod 通知；可带未来 deliver_at_ms
 给自己定的提醒 / 例行任务 ─────┘
                                  │ 每步开始前认领已到期消息（processing）；写入消息流的同一事务内确认（consumed）
                                  ▼
 唯一的单线程 Loop（DB 租约互斥，每步一次 main 模型流式调用 + 若干短同步动作）
   上下文 = 身份 + 工作笔记 + 滑动窗口内的消息流 + 按需检索的双层记忆 + 本批新消息
   动作   = 立即工具 | 启动后台任务 | send | AskUserQuestion | remind_me | notes_update | 记忆工具
   模型本步不再调用工具，且收件箱无新到期消息 → 释放租约休眠，新消息到达即唤醒
```

- **短步硬约束**：每一步都必须很短，单线程 Loop 才能随时响应新消息，无需多 Loop、工作项或注意力预算。
- **两阶段消费与持久化续跑**：收件箱消息在步初认领为 `processing`（绑定 `claimed_run_id`），**在把它们写入消息流的同一事务内标记为 `consumed`**，并置 `agent_sessions.resume_at_ms`（“流里有未处理完的输入”）。认领后未提交即崩溃的消息，在下一次取得租约时回退为 `pending` 重新投递；已写入流的输入不再回退，而由 `resume_at_ms` 驱动续跑——本轮正常结束或用户取消时清零，模型或基础设施调用失败时按数据库级指数退避推迟（`fail_count`，1 分钟起翻倍、上限 30 分钟），连续失败 8 次停止自动重试并发 `turn_failed(code=retry_exhausted)`，人类新消息会重置退避。这样消息既不会“先消费后失败”永久丢失，也不会因回退而重复进流；工具执行中途崩溃时由 `pairToolCalls` 补“执行被中断”结果，交由模型决定是否重做。退避与续跑都在库里，跨 Pod 一致，重启不丢。

## 2. 五条规则

| # | 规则 | 说明与工程约束 |
|---|------|----------------|
| R1 | **说话是一个动作（支持流式增量）** | `send(recipient, text, attachments?)`，`recipient` 为 `"user"`、同事名字/ID 或入职授权范围内的外部渠道（参数名取 `recipient` 而非 `to`：它按字母序排在 `text` 之前，模型和会按键名重排参数的网关都会先写收件人，引擎才能尽早判定是否对用户流式推送；旧调用里的 `to` 仍兼容）。模型输出的裸文本是私密思考（存入 `agent_entries` 并发 `thinking_delta`/`thought`，不进聊天框）。默认即静默。<br>• **流式打字体验**：当模型生成 `send(to="user", ...)` 的参数流时，引擎实时增量解析 `text` 字段推送 `message_delta`，执行完成发出含 `attachments` 的 `message` 事件，消除长回复干等。<br>• **门禁与污点传染**：`send` 发往同事或外部对象必须经 `policy.Decide` 校验；当前运行处于 `tainted` 时，发往外部对象强制需审批，发往同事必须携带 `taint=true` 传染给接收方（禁止跨 Bot 洗白污点）。 |
| R2 | **长动作异步化（Runner 托管 + Webhook）** | • **云电脑/本机长耗时命令**：仅声明为可后台化的工具（如 `Bash` 数据脚本、长连接器任务）超过前台等待阈值（默认 30 秒）自动转入后台并返回句柄；原子文件编辑（`Write`/`Edit`）同步完成，不半截转后台。后台命令依托 `vcoder-runner` 自身的持久化任务句柄（`bash.exec` background + `bash.task_output / bash.task_stop`）托管，支持任意 Pod 跨节点执行 `tasks(cancel)` 终止进程，且 Pod 重启后秒级探活恢复（无需空等 30 分钟超时）。有运行中后台写任务时，对同一员工工作区的冲突写操作做互斥保护。<br>• **`vcoder-cloud` 研发任务**：由 `/webhooks/vcoder`（HMAC 验签）推送状态入收件箱，带 DB 租约的低频巡检仅作兜底补偿；严格区分**中间等待态**（`awaiting_approval / awaiting_question`：发收件箱提醒员工转告用户，但任务保持 `running` 继续追踪）与**终态**（`completed / failed / cancelled`：结单并投递最终结果）。 |
| R3 | **等待就是休眠（无检查点，三态门禁分离）** | 废除序列化 `TurnCheckpoint`，不挂起阻塞整个员工 Loop。需人工介入时登记 `agent_actions` 并立即返回，员工可继续做无关事务或休眠。三类门禁严格区分闭环：<br>1. **动作审批（`approval`）**：冻结工具参数，文件修改类动作同时记录目标前置摘要（`precondition_hash`，防 TOCTOU 状态漂移）。用户批准（或改参批准）后，系统在会话租约内复核当前权限与操作目标。对依赖电脑的动作按需准备设备、检查互斥和文件前置摘要后执行，结果（保留 `taint` 属性）作为 `action_result` 投回收件箱；若前置文件已变则拒绝裸跑并通知员工重新确认。<br>2. **结构化提问（`question`）**：保留正式内置工具 `AskUserQuestion`（单选/多选/日期选择/补充说明，桌面端与飞书提问卡双向幂等同步），发 `question_requested` 事件，用户作答后答案入收件箱。<br>3. **远程桌面接管（`takeover`）**：`request_takeover` 创建 `kind=takeover` 待办（发 `takeover_requested` 事件）并在 DB 锁定桌面接管租约；**仅允许由远程桌面 `takeover.release` 交还控制权触发完成回调**，严禁 `approval.respond` 普通审批接口直接放行。 |
| R4 | **时间就是发给未来的消息** | `remind_me(at 或 after_minutes, note, promise_to?)` 写入带 `deliver_at_ms` 的收件箱消息（对用户的承诺可标记 `promise_to="user"` 供履约度量）。岗位例行任务（`bot_schedules`）由调度器按期投递为提醒消息，**去重键精确到调度项：`routine:<schedule_id>:<scheduled_run_ms>`**，防止同员工同分钟多任务互相覆盖。 |
| R5 | **委派就是给同事发消息** | `send` 发到同用户目标员工的收件箱（携带连续跳数 `depth+1` 与当前 `taint` 标记），对方完成后用 `send` 回消息，无需委派状态表与互等锁链。 |

## 3. 上下文：工作笔记 + 滑动窗口 + 双层记忆

| 部分 | 内容 | 预算与规则 |
|------|------|------------|
| 身份与工具 | 行为规范（§6）+ 岗位指令 + 已授权连接器说明 + 工具 JSON Schema（各模块按统一 `Contributor{Prompt, Tools}` 注入） | 优先扣减实际占用 Token |
| 工作笔记 | 员工维护的一页 Markdown，固定四节：**在做**、**答应了谁什么**、**在等什么**、**下一步** | 上限约 2k token（6,000 字），带 `notes_version` 乐观锁 |
| 消息流窗口 | 最近的收件箱批次、思考、工具调用与工具结果（`agent_entries`） | **扣除身份与工具 Schema 后的剩余窗口预算（且不超过模型总窗口 40%）** |
| 双层长期记忆 | 用户事实（`user_facts`）与员工记忆（`bot_memories`，含团队共享与冷归档按需检索） | 常驻摘要 + 按发件人/话题动态检索 |

- **成对切分与滑出前整理（`compact` 模型 + 工具化沉淀）**：
  - 窗口超预算时计算切分点 `cut`，**切分边界严禁拆散 `assistant(tool_use)` 与对应的 `user(tool_result)`**（窗口首条绝不允许出现孤立 `tool_result`；消息组装层 `pairToolCalls` 同时兜底补齐崩溃中断缺失的 `tool_result` 并剔除异常孤立的头部 `tool_result`）。
  - 丢弃 `entries[:cut]` 前，调用 **`compact` 用途路由模型**执行整理步骤，挂载 `notes_update(expected_version, notes)`（CAS 乐观锁防并发覆写丢项）与 `memory_save` 工具，将短期在办事项合入四节笔记、将长期事实/经验写入双层记忆，成功后推进 `window_start_seq`。
- **大块输出落盘（员工目录隔离）**：超过阈值的工具输出自动写入云电脑 `/workspace/bots/<bot_id>/.vbot/outputs/<call_id>.txt`，上下文中仅保留首尾摘要与文件路径。
- **全量按需回看**：`history(with?, query?, include_stream?, limit?)` 默认按收发对象查询 `agent_messages` 对话往来；传入 `include_stream=true` 时可按关键词检索已滑出窗口的 `agent_entries`（含历史工具输出与思考），避免滑窗后工具调研结果永久不可查。
- **首席只读协同**：仅首席员工（`is_chief=true`）额外挂载只读工具 `colleague_notes_read(bot?)`，查看同用户其他员工的当前笔记、在线/专注状态与待办摘要。

## 4. 授权与安全红线

1. **硬拦截**：高危破坏性命令正则、受保护分支直推、SSRF 内网/元数据地址阻断等一律直接拒绝。
2. **污点强制升级（Taint）**：本轮消费过 `taint=true` 的收件箱消息（如网页/搜索后台任务结果、已批外部操作返回、被污染同事发来的消息）或本步读取过不可信外部内容后，一切外部动作（`EffectExternal`）、连接器写操作、对外/跨同事 `send` 及“我的电脑”`local__*` 写/执行动作**一律强制需要人工审批**（入职授权与设备 `edit/all` 均不得豁免）。
3. **入职授权**：`bot_authorizations(org_id, user_id, bot_id, action_kind, scope)` 范围内的动作，在非污点态下免审执行。连接器与服务工具显式声明可授权的 `(action_kind, scope)`。
4. **设备 4 档授权（“我的电脑”）**：`local__*` 工具按设备表 `never / ask / edit / all`（默认 `ask`）加审批卡勾选的细粒度设备规则判定；主工作区固定留在云端办公电脑。
5. **浏览器受控通道**：云电脑内 `browser_*` 工具由控制面经正式协议请求 `sandboxd`，纳入 `Effect` 门禁与 `taint=true` 标记，**严禁拼装 `Bash + curl` 绕过审批**。
6. **控制面 Fail-closed 基线**：缺失 JWT Secret 或 Vault KEK 启动即报错退出（移除空密钥默认放行与明文 `Bearer org:user` 后门）；JWT、Vault KEK、OIDC/OAuth State 三密钥物理分离；CORS 与 WS `CheckOrigin` 强制白名单，废除 URL `?token=` 传参；派单 `vcoder-cloud` 不得在请求体明文落库驻留用户长期密钥。

## 5. 同事与租户护栏

- **跨同事频控与防环**：每对员工之间单位时间主动消息数设持久化上限（如 10 分钟内不超过 N 条）；连续无人类参与的跨同事转发深度超过 `MaxBotHops`（默认 6）时自动暂停往来并通知用户。
- **租户配额与并发保护**：保留并执行单用户并发活跃 Loop 上限、单租户 TPM 速率限制与单员工每日 Token 预算熔断（防止首席扇出唤醒过多员工击穿模型网关）。

## 6. 行为规范（写入基础 Prompt 并纳入评测）

- **有问必回 & 终态必报**：
  - 收到人类消息，**或**收到由用户委托触发的后台任务终态（`task_done`）/ 人工门禁处理结果（`action_result`）时，标记 `owed=true`，必须用 `send` 向用户交代进展或结论。
  - **两级兜底**：本轮即将休眠而 `owed=true` 未清零时，引擎先补一条系统提醒让模型再走一步；若该步仍未对用户调用 `send`（或达到步数上限），引擎自动向用户发出系统级状态兜底通知，确保零静默吞单。例行巡检（`routine`）无异常时默认静默不打扰。
- **守信**：答应他人的事项，必须同时写入工作笔记“答应了谁什么”并调用 `remind_me(..., promise_to="user")` 设定跟进提醒。
- **有判断**：目标存在实质歧义时用 `AskUserQuestion`（结构化选项/日期）或 `send` 先澄清；有风险先挑明；超出岗位或授权时说明并建议找哪位同事；多件事冲突时主动协商优先级。
- **状态与工作时段**：由 Loop 状态、后台任务与用户工作时段配置推出 **在线 / 专注 / 下班**；非工作时段（下班）内非紧急的例行巡检通知自动静默沉淀为交付物或顺延至工作时段汇总推送。
- **边界**：不演情绪，不编造进度、URL、工单号或代码事实，不知道就直说不知道。

## 7. 可见性与客户端契约（对齐 `vbot-app` C2）

- **聊天视图**：只渲染与该员工之间的 `send` 往来——实时订阅 `message_delta`（流式正文增量）与 `message`（完整消息及 `attachments` 附件），历史拉取 `session.history`。
- **一行 `activity`**：订阅瞬态 `activity` 事件（当前工具一句话摘要、“整理笔记”或待办等待态），零额外模型成本。
- **三态待办交互**：订阅并区分 `approval_requested`（支持参数微调放行）、`question_requested`（渲染单选/多选/日期卡片）、`takeover_requested`（唤起 noVNC 云桌面接管窗，交还时调 `takeover.release`）。
- **交付物与展开详情**：展示 `send` 附件与 `deliver_file` 登记文件；用户点击“查看详情/展开”时按需拉取完整消息流（含 `thought`、工具调用明细与 `agent_tasks` 后台任务列表）。
- **废弃旧会话树接口**：客户端同步移除 `session.create / session.fork / session.rewind / session.set_model` 调用；跨仓契约 `specs/agent-rpc/runner`（C1）唯一权威源归属 `vbot-app`，本仓仅通过 golden vectors 校验协议兼容，不维护独立 spec 拷贝。

## 8. 存储、版本化迁移与多 Pod 调度

所有数据库表统一纳入 `control/storage/migrations/` 版本化 SQL 管理（生产环境强制 Postgres，单机开发 SQLite 共用迁移；**禁止各业务包散装 `CREATE TABLE IF NOT EXISTS`**，并提供旧 `sessions / entries / bots` 历史对话平滑迁移脚本）：

| 表 | 作用 | 关键字段与约束 |
|----|------|----------------|
| `agent_sessions` | 每个员工唯一的常驻会话、租约、退避与笔记 | `session_id PK, org_id, user_id, bot_id UNIQUE, runner_id, status, active_run_id, loop_owner, lease_until_ms, cancel_requested, fail_count, resume_at_ms, notes_md, notes_version, window_start_seq` |
| `agent_inbox` | 两阶段统一收件箱（取代旧 `pending_messages / bot_wakeups / session_waits / bot_delegations`） | `id PK, session_id, kind(message/task_done/action_result/reminder/system), sender, sender_name, text, data_json, depth, taint, deliver_at_ms, dedupe_key UNIQUE(非空), status(pending/processing/consumed/cancelled), claimed_run_id, consumed_at_ms, created_at_ms` |
| `agent_entries` | 模型上下文完整消息流（支持滑窗与 `history(include_stream=true)` 检索） | `(session_id, seq) PK, run_id, role, kind(inbox/assistant/tool_result/system), blocks_json, thinking, created_at_ms` |
| `agent_messages` | 员工经 `send` 收发的聊天记录与附件 | `id PK, session_id, direction(in/out), peer, peer_name, text, attachments_json, created_at_ms` |
| `agent_events` | 客户端单调 `seq` 持久化事件流（瞬态 `message_delta / thinking_delta / tool_stream / activity` 仅走总线） | `(session_id, seq) PK, run_id, kind, payload_json, created_at_ms` |
| `agent_tasks` | 后台任务（Runner 持久化后台任务句柄与 `vcoder` 远端任务） | `handle PK, session_id, kind(runner_tool/vcoder/…), runner_id, runner_lease, launch_key, remote_id, output_offset, title, status(running/done/failed/unknown/cancelled), result, cancel_requested, timeout_ms, poll_until_ms, next_poll_ms, started_at_ms, ended_at_ms` |
| `agent_actions` | 三态待人工处理项（取代 `turn_checkpoints`） | `id PK, session_id, kind(approval/question/takeover), tool_call_id, tool_name, args_json, precondition_hash, reason, preview_json, tainted, status, created_at_ms, decided_at_ms` |
| `bot_authorizations` | 入职授权范围 | `(bot_id, action_kind, scope) PK, org_id, user_id, created_at_ms` |
| `user_devices` & `desktop_takeovers` | “我的电脑”4 档授权（默认 `ask`）与远程桌面接管租约（落库取代内存 `Takeovers`） | 设备级规则列表；接管租约带 `lease_until_ms` 行锁 |
| `vbot_jobs` | 记忆整理、岗位目录同步与最近一次结果 | `(kind, target) PK, revision, due_ms, lease_id, lease_until_ms, failures, result_json` |
| `vbot_token_limits` | 按请求开始时的 UTC 分钟记录预留和实际用量，空用户代表组织总量 | `(org_id, user_id) PK, minute_id, tokens` |
| `bot_schedules`、双层记忆表、`bot_deliverables`、`bot_usage_calls` | 例行任务、记忆、交付物与按 `purpose(main/compact/memory)` 分账的用量表 | 沿用并补齐 `purpose` 字段 |

**多 Pod 无状态调度**：

- **单员工单 Loop 租约**：通过 `agent_sessions(loop_owner, lease_until_ms)` 原子 CAS 抢占与心跳续租；跨 Pod 取消通过 `cancel_requested` + 总线广播即时中断。
- **实时唤醒 + 低频补偿**：`Deliver` 写入收件箱后立即通过 Redis Pub/Sub（或 PG `LISTEN/NOTIFY`）广播 `session_wake` 信号，由任一空闲 Pod 抢租约执行；定时 `Tick` 仅负责扫描到期的未来 `deliver_at_ms` 提醒、远端任务兜底探活（`poll_until_ms` 保证互斥，`next_poll_ms` 限定各副本共享的编程任务轮询间隔）及过期 `agent_actions` 清理。

## 9. 度量

按员工、按周基于持久化事件与账单自动统计：

- **打扰度**：发起的审批数（`approval`）、向人提问数（`question`）、入职授权自动放行占比；
- **响应可靠性**：未及时回应的人类消息与终态通知数（触发 `owed` 引擎提醒或系统兜底的次数，目标为 0）；
- **守信度**：违约承诺数（带 `promise_to="user"` 的 `remind_me` 到期后宽限期内未向用户产出 `send` 或交付物的次数）；
- **对齐质量**：审批被拒（`denied`）或改参放行次数、回复后紧邻用户否定纠正的频次，以及定期抽检工作笔记四节完整性；
- **成本效率**：按 `purpose`（`main / compact / memory`）拆分的 Token 消耗与后台任务完成率。

## 10. 落地步骤与合入门禁（对齐 `ARCHITECTURE.md` §5）

| 阶段 | 内容 | 合入与验收门禁 |
|------|------|----------------|
| **P0 安全与迁移底座** | Fail-closed 鉴权与三密钥分离、Origin/CORS 白名单与去 `?token=`、`control/storage/migrations` 版本化 SQL（含旧会话迁移）、持久化 `vbot_jobs` 与 `desktop_takeovers` 消除 `ControlPlane` 进程内状态 | 空密钥启动必败；多 Pod 并发记忆整理与接管互斥测试全绿 |
| **P1 跨服务契约与 Webhook** | `vcoder-cloud` 接入 `/webhooks/vcoder` HMAC 推送入收件箱（区分 `awaiting_*` 中间态与终态，兜底探活共用 `poll_until_ms` 租约和 `next_poll_ms` 间隔）；移除 `swe_propose_pr` 与 `worktree.*` | 研发派单等审批不断联、N 副本零重复轮询 |
| **P2-A 运行时可靠性闭环** | 两阶段收件箱（`processing → consumed` + DB 退避）、`send` 流式 `message_delta` + `attachments` + 污点传递门禁、Runner 托管可跨 Pod 取消的后台任务、三态门禁（批准前唤醒机器+执行锁+`precondition_hash`、补齐 `AskUserQuestion`、`takeover.release` 专属解锁）、`compact` 模型滑窗整理（防孤立 `tool_result`、扣减 Schema 预算、`notes_version` CAS、`history(include_stream=true)`）、首席 `colleague_notes_read`、员工工作区子目录隔离、恢复租户并发/TPM 限流 | `go test -count=1 -race ./...` 及休眠后批准、崩溃恢复、滑窗边界、污点传染 E2E 全绿 |
| **P2-B 授权与客户端/岗位库同步** | `bot_authorizations` 入职授权、`local__*` 连接器与设备 4 档授权（默认 `ask`，废除暂行 `all`）、`browser_*` 直通 `sandboxd`；**同步升级 `vbot-app`（C1 权威 spec + C2 事件流适配）与 `vbot-hub`（C5 全量岗位/技能迁移至新原语）** | **跨仓合入门禁**：`vbot-controld`、`vbot-app`、`vbot-hub` 三仓联调通过后方可合入主干 |

## 11. 不做

工作项表、注意力预算、流式抢占拆半截思考、按交流对象拆分多个会话、单员工多并行 Loop、对话树分支（fork/rewind）、会话级权限模式与手动选模型、plan 模式、通用 scenario 元框架、本地/办公沙箱内重度 SWE 编译与代码分支提 PR、情绪模拟。

## 12. 关键校准参数

1. **笔记与滑窗质量**：将 `compact` 整理后的四节笔记留存率（尤其“答应了谁什么”与“在等什么”零丢失）纳入自动化回归评测。
2. **模型调用期间的紧急插话**：单步控制在秒级；若真实岗位数据显示单步模型流式耗时影响紧急消息响应，再按需为进行中的单步增加安全中断（保持收件箱消息处于 `processing` 回退重取即可）。
3. **默认阈值校准**：剩余窗口占比上限（40%）、笔记上限（2k token / 6,000 字）、可后台化工具前台等待阈值（30 秒）、同对员工消息频控阈值，上线后按真实岗位遥测数据微调。
