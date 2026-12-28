# OpenHands 与 Grok Bot 架构演进及社区实战对 vbot 的参考启示

- **整理日期**：2026-12-01（2026-12-02 同步增补 M1–M4 落地对账）
- **后续架构设计**：[VCoder × bot-lite 融合与 vbot 架构设计方案](vcoder-bot-lite-unification-design.md)
- **关联架构基线**：[vbot 架构与开发指南](../DEVELOPMENT.md)、[Cloud 控制面说明](../../cloud/README.md)、[Native & Runner 说明](../../crates/README.md)、[Agent RPC 规范](../../specs/agent-rpc/README.md)

## 背景与评估约束

结合 `vbot` 已确认的产品与工程边界，所有外部方案的吸收均以以下三条刚性前提为准绳：

1. **极简研发维护半径**：整条产品线（原 `VCoder` 的 CLI + VSCode 插件，以及本仓 `vbot` 的 Tauri 桌面工作台 + 同构 Runner + 云端常驻 Bot 平台）由 **1～2 人长期开发和维护**，任何设计必须同时计入实现、验证、发布与线上排障成本。
2. **云端控制与边缘/VM 执行分离**：Bot 的模型请求与 Agent Loop 位于云端无状态 Go 控制层（[`cloud/`](../../cloud/README.md)），工具执行位于零依赖同构 Rust 执行层（[`crates/`](../../crates/README.md) `vcoder-runner`），目标支撑 **1000+ 并发用户**。
3. **纯 Tauri 桌面统一入口**：桌面端采用纯 Tauri 2 + 内嵌本地 Rust Runner + 云端控制面（[`apps/desktop-web`](../../apps/desktop-web/README.md)），覆盖本地工程直连与云端持久 AI 同事的**身份岗位、长期任务（Routines）、单会话协作边界、双层记忆、统一待办收件箱与声明式模板市场**。

在这个坐标系下，**OpenHands** 提供了“云端编程沙箱与事件驱动执行引擎”的工程参考，而 **Grok Bot**（及其活跃社区复盘）则提供了“7×24 常驻岗位型数字同事”的产品演进与避坑样本。

---

## 第一部分：OpenHands 架构演进（V0 → V1 SDK）解析与借鉴

### 1.1 OpenHands 核心设计拆解

OpenHands（原 OpenDevin）经历了从 **V0 单体框架** 到 **V1 Software Agent SDK** 的模块化重构，核心设计包含五个支柱：

1. **Event-Sourced（事件溯源）状态模型（`EventStream` / `EventLog`）**
   - 所有交互收敛为单调递增、不可变的事件序列：**`Action`**（Agent 或用户的动作意图）与 **`Observation`**（环境执行后的反馈）。
   - 控制循环、持久层、安全拦截器、前端 WebSocket 均围绕同一事件流订阅与回放，天然解耦了“全量真实历史”与“送往 LLM 的上下文视图”。
2. **V1 四层包解耦**
   - V0 曾将控制器、Web 路由和重型 Docker 沙箱紧耦合，导致镜像臃肿（10GB+）、本地 CLI 难以复用。
   - V1 拆分为 `sdk`（核心推理与状态原语）、`tools`（动作与观察定义）、`workspace`（本地/容器环境抽象）、`agent_server`（沙箱内 HTTP/WS 服务），通过 `LocalConversation` 与 `RemoteConversation` 统一本地与远程调用语义。
3. **分层上下文压缩器（`Condenser` 管道）**
   - 将记忆压缩做成可组合管道：先执行零模型开销的 **Observation Masking**（掩码或折叠久远轮次的大体积终端/网页输出），再按需触发 `LLMSummarizingCondenser`，并内置防压缩死循环保护。
4. **旁路死循环检测器（`StuckDetector`）**
   - 专门面向无人值守执行，实时监控事件流中的 5 类退化模式：
     1. 重复完全相同的 `Action-Observation` 循环；
     2. 重复触发同一编译/命令报错（`Action-Error`）；
     3. 连续纯文本自言自语而不调用工具（Agent Monologue）；
     4. A↔B 交替乒乓震荡修改；
     5. 上下文窗口超限重试死循环。
5. **按需激活的微技能（Microagents）与沙箱生命周期池**
   - **Microagents**：除仓库常驻规范外，支持通过 Prompt 关键词触发加载 `.openhands/microagents/` 下的特定领域 SOP，避免常驻 System Prompt 膨胀。
   - **Warm Pool + Pause/Resume**：云端维护预热沙箱池消除冷启动等待，并在会话空闲时休眠归档、续聊时唤醒恢复。

### 1.2 OpenHands V1 与 `vbot` 的架构取舍对比

| 维度 | OpenHands V1 远程模式 | `vbot` 设计 | 评估结论 |
| :--- | :--- | :--- | :--- |
| **Agent Loop 运行位置** | `agent_server` 运行在**沙箱容器内部** | Agent Loop 在**云端无状态 Go Pod**（`cloud/internal/loop/engine.go`），Machine 内仅跑极简 Rust Runner 与可选 `vm-browserd` | **坚持控制面外置**。将模型密钥、Git/MCP 凭据、用户与全局配额及状态机留在受信任控制面，彻底杜绝不可信代码沙箱接触敏感凭证 |
| **等待审批/追问时的资源占用** | 依赖容器内进程挂起与容器保活 | `TurnCheckpoint` 序列化写入 SQL，**立即释放 Worker Goroutine**，任意 Pod 可原子认领恢复 | **`vbot` 明显领先**，契合 1000+ 用户长尾等待审批/接管的资源密度要求 |
| **工具副作用容错** | HTTP/WS 请求沙箱接口 | 出站 WS + `idempotency_key` 幂等缓存 + Turn 级文件历史 `/rewind` | **`vbot` 更扎实**，可免疫网络闪断重连引发的重复写入或重复执行 |
| **无人值守防跑飞、长程上下文降本、沙箱预热休眠** | 具备成熟 `StuckDetector`、分层 `Condenser`、Warm Pool 与休眠恢复 | 原底座仅依赖 `MaxIterations=25`、单次截断 + 全量 LLM `Autocompact`、按需建销毁型沙箱 | **重点向 OpenHands 吸收补强的区间** |

### 1.3 从 OpenHands 提炼的 6 项工程借鉴

1. **在 Go `loop.Engine` 内置零成本 `StuckDetector`**（已在 `cloud/internal/loop/stuck_detector.go` 落地）
   - 针对异步/后台运行的 Bot，每步迭代末尾增加滑动窗口规则检测（对最近 4～6 步的 `tool_name + 归一化参数哈希 + 错误指纹` 判重，以及连续空转计数）。命中后先注入一次纠偏 `<system-reminder>`，若仍重复则直接中断 Turn 推送人工介入，避免白烧满 25 轮 TPM 配额。
2. **引入“存储与视图分离”的陈旧 Observation 掩码**（已在 `cloud/internal/loop/observation_mask.go` 落地）
   - 数据库完整保留原始 `tool_result` 供前端回看与审计；但在组装发往模型的消息视图时，对距今超过 $N$ 步且已被后续动作消费的大体积 `Bash`/`Grep`/`Read` 输出做确定性首尾折叠（提示需要时可重读），显著推迟昂贵的 LLM `Autocompact` 触发时机。
3. **沙箱池从“冷启动 + 到期销毁”升级为“Warm Pool + 持久卷休眠唤醒 + 工作区增量归档”**（休眠唤醒已落地，Warm Pool 与增量归档列入 M5）
   - 在 `cloud/internal/sandboxpool/` 中支持持久 `/workspace` 卷的 `Stop` 休眠与 `Start` 唤醒；进一步引入少量已启动 `vcoder-runner` 的空白预热池消除首轮冷启动等待，并在回收前将未提交代码增量（Git patch/bundle）归档至控制面存储，确保机器重建零丢资产。
4. **用单一单调 `seq` 闭合“历史快照 + 实时订阅”竞态窗口**（已在 M1 落地）
   - 将审批门、插话队列变更、Turn 状态统一纳入单调递增 `seq`：历史快照返回 `snapshot_seq`，随后订阅从 `snapshot_seq + 1` 经 Redis Stream / 内存总线无缝回放。
5. **扩展关键词/上下文触发型 Skills（类 Microagents）**（列入 M5）
   - 岗位 Bot 只保留极简“身份与权限红线”常驻提示词，具体排障、发版、特定业务 API 规程按每轮输入关键词或涉及路径动态注入，控制常驻上下文体积。
6. **声明式跨端协议与工具契约先行**（基线已在 [`specs/agent-rpc`](../../specs/agent-rpc/README.md) 落地）
   - 吸取 OpenHands V0 多处维护提示词与工具导致漂移的教训，将跨边界 RPC 协议、错误码与黄金测试向量收敛为唯一声明式资产。

---

## 第二部分：Grok Bot 演进方向与社区实战复盘

### 2.1 Grok Bot 的核心演进脉络（2026.08 公测 → 2026.11 1.0 正式版）

如果说传统 Coding Agent 聚焦于“单次工程会话”，xAI 的 **Grok Bot** 则代表了向 **“7×24 常驻岗位的云端数字同事（Persistent AI Teammate）”** 的转型：

1. **从“临时会话”转向“带持久化环境的常驻角色”**：每个 Bot 拥有长期岗位职责，背后挂载云端持久化 Linux VM（用户关机断网后依然在后台推进多步任务）。
2. **“账户级能力共享 vs 单 Bot 记忆隔离”的分层边界**：
   - **Capabilities（共享）**：工具、MCP 连接器、Git 凭据与底层云电脑在账户级配置并按需授权，免去重复录入。
   - **Memory & Routines（隔离）**：记忆库与例行任务严格绑定在单个 `bot_id` 下，防止不同岗位之间发生上下文串味（Context Bleeding）。
3. **Routines（例行职责）+ 关键节点 HITL 审批门**：通过定时或外部事件触发日常巡检/跟单，后台静默执行，仅在推代码、外发消息、付费、鉴权等不可逆节点挂起等待人工审批。
4. **Team Bots（部门级共享模板）**：1.0 支持将调教好的专职 Bot 导出分享给团队复用，并接入企业 IM。
5. **本地极速终端与云端常驻协同**：形成“前台本地编码深潜 + 后台云端异步托管”互补。

### 2.2 社区实战暴露的四类高频失效模式（`grokbot-field-notes` 等复盘）

| 社区高频翻车点 | 具体故障表现 | 社区验证有效的治理规范 |
| :--- | :--- | :--- |
| **1. 单 VM 多 Bot 共享踩踏**<br>*(Shared VM Collisions)* | 同账号多个 Bot 共用一台云 VM 且不设隔离边界，多 Bot 并行时互相覆盖文件、切乱 Git 分支、抢端口或串用登录态 | 严格执行 **One Bot, One Job**，强制切分独立 Git Worktree / 目录锁，敏感写操作严禁开启全局 `Always Allow` |
| **2. Routine 刷爆配额与通知噪音** | 定时任务上一轮卡住未退、下一轮又重叠拉起，一夜烧穿周额度；或每次巡检“一切正常”也发长篇汇报造成通知麻木 | **`Routine` 六要素契约**（时区、输入窗口、输出路径、禁止动作、异常降级、幂等防重）+ **Quiet Success（无异常则 `no_update` 静默结束）** |
| **3. 多 Bot 群聊死循环与传话失真** | 多个 Bot 同群自由接话引发无限客套循环，或跨轮自然语言转述丢失关键报错上下文 | 废除自由抢麦，改为**单主控调度 + 基于结构化文件/工件（Artifact）的显式交接** |
| **4. 长期运行“记忆漂移”**<br>*(Memory Drift)* | 运行数天后依赖压缩后的聊天摘要行事，开始“脑补”已被修改的旧状态或遗忘输入文件路径 | 每次 Routine 或新周期启动时，强制先重读仓库内**权威事实文件**（如 `VCODER.md`、`AGENTS.md`、状态清单） |

### 2.3 专题剖析：为什么 Grok Bot 在 2026-11-30 紧急下架“多 Bot 群聊”？

2026 年 11 月 30 日（距 1.0 正式版发布仅 19 天），Grok Bot 在桌面端（v1.3.0+）与移动端将全部 **Multi-Bot Group Chats** 强制切为只读（*"This group chat is now read-only. Group chats are going away"*），关闭新建群聊入口，并通过 **"Continue with a Bot"** 按钮引导用户迁回 1 对 1 单聊或改用后台委托。

#### 下架背后的四大根因
1. **无法根治的互聊死循环与发言权失控**：官方工单直接确认，多 Agent 共享同一聊天流极易触发无限互聊（Infinite Chat Loops）——模型难以稳定区分同伴是在“派活”、“汇报”还是“礼貌确认”，导致要么互相客套烧光额度，要么互相推诿无人响应。
2. **$O(K)$ 倍算力放大与 Prompt Cache 崩溃**：1 对 1 会话前缀单调追加，KV Cache 命中率极高；而多 Bot 群聊中每个 Bot 有独立岗位 System Prompt、私有记忆及不同的角色视角（自己在自身上下文中是 `assistant`，其他 Bot 是外部消息），每条新消息唤醒 $K$ 个 Bot 就需构造 $K$ 份异构上下文投影，缓存大面积失效，推理成本失控。
3. **记忆、VM 状态与审批归属全面串味**：多个岗位混在同一线程后，自动记忆提炼极易把其他岗位的噪音吸入自身私有记忆；两个 Bot 并发修改背后同一台 VM 导致文件锁与回滚混乱；交错弹出的审批卡也让用户难以分辨归属。
4. **产品定位重叠**：真正的多人协作本就在企业现有 IM（飞书 / Slack / Teams）频道内发生；而单人指挥多专业角色时，用户要的是**确定性的交付结果**，而非观看多个 Bot 在前台群聊演戏。

#### 对 `vbot` 的四条决定性启示
1. **果断不做“Desktop 端内原生多 Bot 群聊室”**：不在前端和 `cloud/internal/loop` 中引入“单 `session_id` 多 `bot_id` 并发驻留”的复杂模型，完整保住现有的单调 `seq`、单会话独占 `TurnCheckpoint`、高缓存命中率以及原子 `/rewind` 优势。
2. **用“前台 1-on-1 主责 Bot + 后台工具化跨 Bot 委托”替代群聊**：提供 SQL 持久化防环（最大深度 `<= 3` + 有向等待图传递死锁检测）的 `send_message(bot, message)` 与 `handoff(bot, task)` 工具，让专职同事在各自独立主会话中执行并回传明确结论。
3. **提供轻量的“带着上下文转交（Handoff Fork）”**：支持在桌面顶栏一键将当前对话上下文摘要转交给另一位专职 Bot（`bot.handoff_fork`），平滑切换到对方的 1-on-1 会话继续推进。
4. **企业群聊仅做外部 IM 薄网关**：飞书私聊默认对接首席助理并双向同步审批卡；后续若扩展企业群聊，仅响应显式 `@某岗位Bot`，并将外部话题线程（Thread ID）一对一映射为云端独立单会话。

---

## 第三部分：Grok Bot 社区深度启示录（10 条补充实战经验）

除上述主线外，从 `r/GrokBot`、Cursor 社区与安全评测中提炼出以下 10 条具体设计启示及 `vbot` 落地规范：

### 3.1 安全、凭据与审批体验（Trust & HITL UX）

1. **凭据保险箱“零明文可见（Vault Zero-Knowledge）”与前端防呆拦截**
   - **社区经验**：*“Bot 只知道某个凭据句柄存在，但模型上下文与聊天日志永远看不到密钥明文”*（运行时盲注入）最能打消企业顾虑；但若凭据入口不直观，用户仍会顺手把 Token 直接贴进聊天框。
   - **`vbot` 落地**：控制面 `cloud/internal/ecosystem/vault.go` 以 AES-256-GCM 保管全部 MCP/Git/飞书密钥并在出网侧盲注，沙箱零明文；桌面聊天输入框进一步增加高熵密钥（`sk-`、`ghp_`、`glpat-`、JWT 等）粘贴防呆检测提示，引导存入「连接授权」面板。
2. **审批交互从生硬的 `Approve / Deny` 升级为“草稿微调放行（Draft-and-Pause）”**
   - **社区经验**：对外发评论、建 Issue、提 PR 或执行复杂命令时，用户最喜欢 **Inbox Draft 模式**——当 Bot 做对 90% 但差一个参数、分支名或措辞时，打回重跑极其低效。
   - **`vbot` 落地**：`approval.respond` 原生支持 `allow_with_patch`，`PendingInboxModal.tsx` 支持直接在线编辑命令参数或 PR 分支/标题/描述后一键放行续跑。
3. **动态污点追踪（Taint Tracking）破解“通知疲劳 → 盲点 Always Allow → 间接提示词注入”**
   - **社区经验**：后台 Bot 频繁读取外部网页、PR、搜索结果等不可信输入，极易遭受间接提示词注入（Goal Hijacking）；而高频弹窗引发通知疲劳后，用户往往盲目点击 `Always Allow` 导致防线失守。
   - **`vbot` 落地**：当本轮上下文摄入过 `WebSearch` 或 `browser_*` 外部不可信源时，控制面自动将该 Turn 标记为 `tainted`——涉及外部写操作或敏感命令时强制降级为单次审批并**禁用 `Always Allow`**；前端审批卡片醒目展示污点来源与行为 Diff。

### 3.2 自动化演进与人机协同（Progressive Autonomy & UX）

4. **渐进式自治五步漏斗：严禁跳过“单次跑通与试跑”直接建定时任务**
   - **社区经验**：高成功率自动化均遵循：**手动 1-on-1 跑通一次 → 提炼为草稿 Routine/Skill → 立即试跑（Dry Run）验证 → 固化边界 → 最后开启周期调度**。一句话直接手写空白后台定时任务的翻车率极高。
   - **`vbot` 落地**：在成功完成的会话与岗位抽屉中提供 **“从当前对话提炼例行任务”** 与 **“立即试跑一次（Run Now）”** 能力，验证无误后再开启周期触发。
5. **交付物一等公民化（Deliverables / Library）：将结论从冗长工具流中剥离**
   - **社区经验**：没人愿意翻几百条后台 `bash/grep` 记录找巡检结论或 PR 链接。将报告、PR、变更集提升为独立聚合的交付物列表广受好评，且必须遵循单 Bot 归属与只读回看。
   - **`vbot` 落地**：在桌面端岗位抽屉与工作台右侧聚合展示单 Bot 的 **Deliverables（交付物）**（PR 链接、巡检结论摘要、产出的文档/脚本路径），与底层执行流水日志分层。
6. **轻量 PTY 终端接管与按需远程桌面握手（Takeover & Continue）**
   - **社区经验**：遇到 CLI 交互鉴权、SSO 登录、2FA 验证码或人机验证时，提供“人工接管操作 → 交回 Bot 继续执行”能低成本打通自动化最后一公里，严禁尝试自动绕过验证码。
   - **`vbot` 落地**：网页遇到登录或人机验证时由 `browser_snapshot` 主动提示调用 `request_takeover` 挂起，用户在 `DesktopTakeoverModal` 完成操作点击「已完成并交还」即自动续跑；CLI 交互式鉴权则优先复用 `vcoder-runner` 原生有状态 PTY 接管。

### 3.3 稳定性、成本治理与产品边界克制（Reliability, Cost & Scope）

7. **根绝“云端环境重置惨案（The Wipe Incidents）”：把 Machine 当随时可换的算力节点**
   - **社区经验**：`r/GrokBot` 用户最痛恨后台 VM 维护重置导致数周积累的脚本、笔记与未提交代码清空，且重建环境还要倒扣用户自己的配额。
   - **`vbot` 落地**：严守 **Machine 无孤本状态原则**——岗位设定、双层记忆、例行任务均持久化在控制面数据库；持久 `/workspace` 卷休眠保留，且休眠/回收前支持将未提交 Git 增量与 `.vcoder/skills` 快照备份回控制面存储，平台重建绝不扣减用户配额。
8. **坚持“CLI / MCP / 确定性脚本”路线，克制重型浏览器 GUI 录制**
   - **社区经验**：录屏学任务（`Teach-a-Task`）虽炫酷，但依赖网页 DOM 极易因前端改版而失效，且截图推理巨耗 Token；真正长期稳跑数月的岗位 Bot 几乎全靠 CLI、API 与确定性脚本。
   - **`vbot` 落地**：充分匹配 **1～2 人维护团队** 约束，不涉足高维护成本的浏览器 GUI 录制，专注打磨 **Rust Runner 高速 CLI 执行 + 受控 Streamable HTTP MCP + 让 Bot 编写可测试脚本固化在 `/workspace`**，仅用轻量 CDP 可访问性树快照覆盖必要网页操作。
9. **单 Bot 级配额账单透明化与“模型/提示词版本锁定（Pinning）”**
   - **社区经验**：重度用户的两大不满是“查不出哪个后台 Routine 偷烧光了额度”以及“静默升级提示词导致线上稳跑数周的 Bot 突然行为漂移”。
   - **`vbot` 落地**：按 **Bot / Routine** 统计展示输入/输出 Token 消耗明细，支持设置**单 Bot 每日 Token 预算熔断上限**；岗位实例创建后独立保存自身的 `model` 与 `instructions` 快照，不受模板后续默认文案变更的静默干扰。
10. **冷启动遵循“Start Lean”：内置 4 个高确定性研发岗位模板 + 纯声明式 `BotSpec` 分享**
    - **社区经验**：第一天建十几个角色搞“AI 公司”的新手极易流失；高留存用户均从 **1 个边界清晰、高频刚需的单职责 Bot** 起步，市场最受欢迎的也是轻量声明式 Playbook 模板。
    - **`vbot` 落地**：以纯声明式 **`BotSpec` JSON 清单**支持岗位导入导出分享（零动态后端插件负担），随仓内置 **首席助理**、**SWE 工程师**、**代码评审员**、**巡检值班员** 四套高确定性模板。

---

## 第四部分：`vbot` 吸收落地全景对账表

| 优先级 | 演进模块 | 核心设计要求 | `vbot` 当前状态与代码落点 |
| :--- | :--- | :--- | :--- |
| **P0** | 会话与协作模型 | 放弃端内多 Bot 群聊；确立 **1-on-1 主会话 + SQL 防死锁 `send_message / handoff` + 一键 `Handoff Fork`** | **已落地（M2/M4）**：`cloud/internal/bot/store.go`、`cloud/internal/delegate/store.go`、`cloud/internal/server/m4_rpc.go` |
| **P0** | 快照与订阅一致性 | 单调递增 `seq` 闭合 `session.history` 快照与 `session.subscribe` 实时流竞态窗口 | **已落地（M1）**：`cloud/internal/session/store.go`、`apps/desktop-web/src/cloudBotBridge.ts` |
| **P0** | 共享云电脑防踩踏 | 仓库编码任务强制独立 Git Worktree（`.vcoder/worktrees/swe-<id>`）与整机级 `Read-Before-Edit` 防盲覆写 | **基础已落地（M1/M3），控制面强制自动切 Worktree 列入 M5** |
| **P1** | 防死循环与上下文降本 | `loop.Engine` 内置滑动窗口 `StuckDetector` + 陈旧大体积 `Observation` 首尾折叠掩码 | **已落地（M1）**：`cloud/internal/loop/stuck_detector.go`、`cloud/internal/loop/observation_mask.go` |
| **P1** | 零密钥安全与微调审批 | `Vault` AES-256-GCM 盲注、`allow_with_patch` 在线微调放行、`tainted` 污点态禁用会话免审、前端粘贴密钥防呆拦截 | **后端与微调 UI 已落地（M2/M3），前端粘贴密钥拦截与污点醒目提示列入 M5** |
| **P2** | 持久机器与防丢盘 | 持久 `/workspace` 休眠唤醒（`process_exit` 豁免）、容器供给守护 `provisionerd`、Warm Pool 预热与休眠前增量归档 | **休眠唤醒与 `provisionerd` 已落地（M2/M4），Warm Pool 与增量归档列入 M5** |
| **P2** | 渐进式自治、交付物与账单 | 一键提炼 Routine + Dry Run 试跑、Deliverables 独立交付物视图、单 Bot Token 账单与日预算熔断、纯声明式 `BotSpec` JSON 导入导出 | **基础定时与内置模板已落地（M2），渐进式提炼/Deliverables/单 Bot 预算/`BotSpec` 导入导出列入 M5** |
