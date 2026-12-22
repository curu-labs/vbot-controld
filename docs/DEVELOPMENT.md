# VBot Control Plane (`vbot-controld`) 架构与开发指南

维护日期：2026-12-09。本文汇总自 [《VBot 办公化重构与 K8s Coder × VCoder 协同架构方案》](reports/vbot-office-and-coder-vcoder-architecture.md)、[《VCoder × bot-lite 融合与 vbot 架构设计方案》](reports/vcoder-bot-lite-unification-design.md) 与 [《OpenHands 与 Grok Bot 架构演进及社区实战启示》](reports/openhands-and-grok-bot-analysis.md)，统一维护 `vbot-controld` 的北极星目标、多仓职责切分、模块边界、历史迁移台账与门禁标准。

> **北极星目标**：在 **1～2 人长期维护整条产品线** 且支撑 **1000+ 并发云端用户** 的约束下，将产品线按运行时与职责清晰拆分为 **`vbot-app`（纯 Tauri 2 桌面客户端 + 内嵌本地 Rust Runner）**、**`vbot-controld`（100% 纯 Go 7×24 轻办公 AI 同事控制面 + 沙箱供给守护 + 沙箱内环境服务，编译与镜像构建在仓内自包含闭环）**、**`vcoder-cloud`（运行于用户既有 K8s `Coder` 常驻主力工作区的云端 SWE 编程控制面）**、**`agent-core`（纯 Rust `vbot-runner` 执行器 + `agent-rpc` 协议）**、**`vbot-hub`（声明式岗位包 / Skills / MCP JSON 目录）** 与 **`vbot-deploy`（Helm Chart 与集群部署编排，仅负责部署不负责构建）**，配合本地 `vcoder`（CLI + VSCode），实现各司其职与单源复用。

---

## 1. 产品定位与仓库切分决策

### 1.1 Curu Labs 多仓分工矩阵

为消除同一仓库内 Go / Rust / Node / Docker 四套工具链混居的维护负担，产品线切分为以下聚焦仓库：

| 仓库 | 定位与覆盖范围 | 技术栈 | 演进策略 |
| :--- | :--- | :--- | :--- |
| **`curu-labs/vbot-app`** | **VBot 桌面客户端**：Tauri 2 原生壳（`crates/vbot-desktop`）、`apps/desktop-web` 工作台界面、本机内嵌 `vbot-runner` | TypeScript（React 19 / Vite）+ Rust（Tauri 2） | 按版本（Cargo `git + tag`）单向引用 `agent-core`（`vbot-runner`）与 `vbot-controld` C2；`packages/{core-contracts,shared,ui}`（`@vbot/*`）自主维护 |
| **`curu-labs/vbot-controld`（本仓）** | **7×24 轻办公 AI 同事控制面、沙箱环境供应商与沙箱内环境服务**：`controld`、`provisionerd`、`sandboxd` 及多阶段 `Dockerfile` | 100% Go + Docker | 编译、测试与 GHCR 镜像构建在本仓内部完全自包含闭环，不依赖其他仓库；定义客户端契约 C2，内嵌消费 C1 契约 |
| **`curu-labs/vcoder-cloud`** | **K8s Coder 云端 SWE 编程控制面**：`vcoder-cloudd` | 100% Go | 过渡期锁定 `agent-core v0.3.2`，终态在 Coder Workspace 内直接运行官方 headless `vcoder cli` |
| **`curu-labs/agent-core`** | **纯 Rust 执行器与 C1 契约底座**：`crates/vbot-*` 6 个 Crate、`vbot-runner` 二进制、`specs/agent-rpc/runner`（C1 1.1） | 100% Rust + JSON Spec | 历史 `v0.3.2` tag 冻结供 `vcoder-cloud` 过渡；`v0.4.0+` 仅保留办公执行器与 C1，仓库名保持不变，所有下游单向依赖本仓 |
| **`curu-labs/vbot-hub`** | **声明式集市**：官方与社区 `bots/*.json`、`skills/*.md`、`mcp/*.json` 与 `catalog.json` | JSON + Markdown | 不编译打入二进制或控制面镜像；controld 按管理后台配置的仓库从 GitHub 下载、校验后同步入库（`docs/design/hub-remote-sync.md`） |
| **`curu-labs/vbot-deploy`** | **集群部署编排（Helm Chart 仓库）**：Helm Charts、K8s 部署编排与 Coder Terraform 自启动模块 | Helm / K8s YAML / HCL | 仅负责部署编排，不负责二进制或镜像构建；统一编排云工作区与沙箱 `NetworkPolicy` |
| **`VCoder`（原仓）** | 开发者本地轻量编码工具：**CLI + VSCode 插件** + 自用对话 UI（`@vcoder/shared`、`@vcoder/ui`，与 `vbot-app` 的 `@vbot/*` 各自独立演进） | 100% TypeScript（Node / Bun） | 专注本地进程内实时结对编码体验 |

### 1.2 已确认的架构基线

1. **纯 Tauri 2 桌面端 + 统一云端大脑**：
   - 桌面端由 `crates/vbot-desktop` 驱动窗口、托盘、安全凭据持久化与本机内嵌 `vbot-runner`，前端为 `apps/desktop-web`。
   - **不保留兼容 Electron 壳，不打包本地 Node/TS `agent-core`**。
   - 用户在桌面端可自由选择执行目标：**本地工作区 Runner**（直接读写本机打开的项目目录与终端）或 **云端持久 Machine Runner**（合上电脑仍 7×24 运行）；两者的模型推理与 Agent Loop 均统一由云端 `controld` 驱动。
2. **桌面端前端底座自主维护**：
   - `vbot-app/packages/{core-contracts,shared,ui}` 最初从 `VCoder` 单向镜像而来；自 2026-12 起已移除 `pnpm sync:ui` 与 `check:ui-sync`，包名改为 `@vbot/*`，由 `vbot-app` 独立演进，不再与 `VCoder` 保持源码同步。
3. **1000+ 并发无状态控制面 + 每用户持久云电脑**：
   - 控制面（`controld`）基于 Go + PostgreSQL + Redis Streams 水平扩展；每个员工一个单线程循环；等待审批或桌面接管时，冻结参数的待批动作（`agent_actions`）落盘，循环**立即休眠释放 Goroutine**，批准后由系统执行、结果作为消息进入收件箱。
   - 云端执行环境采用 **一人一机持久 Machine**（空闲 30 分钟 `Stop` 休眠保留 `/workspace` 磁盘卷，有任务或连接时自动 `Start` 唤醒，辅以少量预热池消除首次冷启动）。
4. **办公（`vbot`）与云端重度研发（`vcoder-cloud` × K8s `Coder`）双仓协同**：
   - **日常办公去 SWE 化（`vbot`）**：常驻 Bot 会话默认采用办公系统提示词（`BuildOfficeBotSystemPrompt`）与精简办公工具集（`OfficeBotToolSpecs`），运行在 `VBot` 独立的轻量办公/浏览器容器池（`1~2C / 2Gi` + `5Gi` 持久办公 PVC，空闲 30 分钟删计算 Pod 保卷）。
   - **重度研发独立成 `vcoder-cloud` 并复用 K8s Coder**：新建独立仓库 `curu-labs/vcoder-cloud`，与本仓共用 `agent-core` 发布的 Rust `vcoder-runner`（由 Coder 模板 `coder_script` `run_on_start = true` 在用户常驻主力 Coder Workspace Pod 内自启动反向连接）；`VBot` 遇到编程需求时派单给 `vcoder-cloud`，按需唤醒用户的 Coder Workspace 并在 `WorkspaceGuard` 硬锁定的 `~/.vcoder/worktrees/<repo>-<task_id>` 独立 Git Worktree 内完成编译测试、受控提 PR 及一键跳转 Coder Web IDE / VS Code Remote 现场接手（详见 [双核分仓架构方案](reports/vbot-office-and-coder-vcoder-architecture.md)）。
5. **协作模型克制务实**：
   - 坚持 **单 Bot 唯一主会话**（不做同角色多并行会话）与 **双层记忆**（用户维护的 `user_facts` + Bot 维护的 `bot_memories`）。
   - 跨岗位协同采用 **前台 1-on-1（首席/专职 Bot）+ 后台同事间 `send` 消息（进入对方收件箱，带跳数防环）**；一期不做端内原生多 Bot 群聊界面（原因见 [OpenHands 与 Grok Bot 调研报告](reports/openhands-and-grok-bot-analysis.md)）。

### 1.3 与 `agent-core`、`vcoder-cloud` 的代码边界

- **数字员工运行时在本仓**：`control/agent`（一个员工 = 一个单线程循环 + 收件箱 + 笔记 + 一台电脑；设计见 [数字员工设计](design/digital-employee.md)），以及 `control/{llm,policy,runner}`、`control/runner/protocol`、`control/storage/cluster`、`control/agent/websearch` 与 `tenant` 均为本仓包，**不依赖 `agent-core` Go 模块**。`ControlPlane` 通过实现 `agent.Host` 接入业务（岗位、记忆、技能、飞书、VCoder 派单等）。
- **协议兼容**：与 `vbot-runner` 之间的线上协议（C1）以 `agent-core/specs/agent-rpc/runner/` 为唯一权威源，保持单向依赖（不反向依赖 `vbot-app`）。
- **与 `vcoder-cloud` 的关系**：仅保留运行时服务调用——`control/vcoder` 通过 HTTP 向 `vcoder-cloudd` 派发编程任务（未配置 `VBOT_VCODER_CLOUD_URL` 时不启用）。两仓之间不存在源码同步、Go module 依赖或 CI 依赖。
- **单仓自包含构建与可选 Runner E2E**：本仓库的编译、单元测试、CI 与 Docker 镜像构建完全在本仓内部闭环，不检出或读取其他仓库；`e2e/` 可选通过 `VBOT_RUNNER_BIN` 指定外部预编译 `vbot-runner` 二进制运行，未设置时自动跳过。

---

## 2. 本仓模块职责与代码放置规则

本仓库按三大服务领域拆分为顶层公开包（`control/`、`sandbox/`、`sandbox-provider/`），不使用 `internal/`，保持高内聚与单向低耦合。依赖方向由根目录 [`deps_test.go`](../deps_test.go) 在 `go test ./...` 中强制校验：`sandbox/*` 与 `sandbox-provider/*` 互不依赖且均不反向依赖 `control/*`；`tenant`、`control/api`、`control/db` 为无业务反向依赖的底座包；`control/http` 仅单向依赖 `control/service`；`control/service` 禁止引入 `gin` 或反向依赖 `control/http`；其余 `control/*` 领域包不得反向依赖 `control/service` 或 `control/http`。

| 目录 | 职责边界 | 禁止事项 |
| :--- | :--- | :--- |
| [`cmd/controld`](../cmd/controld/main.go) | 无状态办公协同控制面入口：装配 OIDC/JWT、Vault、GORM/SQL 双栈数据库（`control/db`）、Redis Streams、声明式 `vbot-hub/mcp` 同步、沙箱池驱动与飞书/Coder 桥接 | 禁止在 `ControlPlane` 上导出明文主密钥字段 |
| [`cmd/provisionerd`](../cmd/provisionerd/main.go) | K8s 部署的沙箱供给守护入口：强制校验 `PROVISIONER_TOKEN`，通过 `-driver=k8s\|docker` 装配双渠道 `sandbox-provider/api/http.Server` | 控制面通过 `sandbox-provider/api/http/client`（纯 `net/http`，零 Gin 依赖）调用，不直接耦合底层容器运行时 |
| [`cmd/sandboxd`](../cmd/sandboxd/main.go) | 云端 Office Machine 沙箱内环境服务入口：承载沙箱容器内本地应用与远程桌面回环 API（调用 `sandbox` 包） | 本地桌面端不打包该守护，仅随云端 Machine 镜像按需启动 |
| [`control/db`](../control/db/) | 控制面 GORM 双方言（PostgreSQL / SQLite）连接底座、声明式实体 Schema（`entity_*.go`）与带 `pg_advisory_xact_lock` 的单事务原子迁移流水线（`AutoMigrate` + 条件部分索引） | 严禁依赖 `control/*` 业务包、`control/service`、`control/http`、`sandbox` 或 `sandbox-provider` |
| [`control/service`](../control/service/) | `ControlPlane` 编排层：实现 `agent.Host`、工具准备与执行、例行调度、Hub 同步、Onboarding、Memory Tidy、模型网关与目录、Boot Config 及飞书/VCoder 业务桥接 | 严禁引入 `gin` 或依赖 `control/http`；禁止跨请求单机内存锁；禁止在工具列表准备阶段解密 Vault |
| [`control/http`](../control/http/) + [`middleware`](../control/http/middleware/) / [`response`](../control/http/response/) | HTTP 接口层（`package controlhttp`，`Server` 内嵌 `*service.ControlPlane`）：基于 Gin 分层的 REST v1 + SSE 路由引擎（`router.go`）、分层中间件（RequestID / Recovery / CORS / Bearer & Admin 鉴权）、统一 JSON 响应辅助以及按资源拆分的 HTTP 处理器 | 只做协议绑定、鉴权、SSE 推送与错误映射，不承载领域编排状态 |
| [`control/api`](../control/api/) | 客户端 API 契约 C2（[`api/`](../api/)）的 Go 镜像与黄金样本往返测试 | 只随 C2 规范变更，禁止引入本仓其他包 |
| [`control/agent`](../control/agent/) + [`office`](../control/agent/office/) / [`websearch`](../control/agent/websearch/) | 数字员工运行时（单线程循环 + 收件箱 + 笔记 + 待批动作，见 [设计](design/digital-employee.md)）、办公提示词与工具、联网搜索 | 业务能力经 `agent.Host` 接入，禁止反向依赖 `control/service` 或 `control/http` |
| [`control/llm`](../control/llm/)、[`control/policy`](../control/policy/) | 模型网关（流式、重试、Prompt Caching、Thinking 签名）；Effect + Taint 审批策略 | 禁止在日志或事件中输出模型密钥 |
| [`control/runner`](../control/runner/) + [`protocol`](../control/runner/protocol/) | `vbot-runner` WSS Hub 与跨 Pod 转发；`agent-rpc` 协议类型与内嵌 spec（C1 消费方，权威定义在 `agent-core/specs/agent-rpc/runner`） | 协议变更须与 C1 规范和黄金样本保持一致 |
| [`control/identity/sso`](../control/identity/sso/) | 企业 OIDC 登录（授权码 + PKCE、跨 Pod 无状态 state、外部 ID Token 校验），签发 `tenant` JWT | 禁止在 state 中存放明文令牌；跨 Pod 部署必须共享 `StateSecret`（默认取 JWT secret） |
| [`control/bot`](../control/bot/) | 岗位/记忆/技能/调度/市场与用量汇总 | 禁止反向依赖 `control/service` 或 `control/http` |
| [`control/devices`](../control/devices/) | 远程桌面接管租约协调与设备 4 档授权（`user_devices` / `device_rules`） | 接管只能由远程桌面 `takeover.release` 交还 |
| [`control/connectors`](../control/connectors/)：[`channel`](../control/connectors/channel/) / [`gitforge`](../control/connectors/gitforge/) / [`ssrf`](../control/connectors/ssrf/) | 飞书渠道、GitHub/Gitea 只读查询与 PR 评审、外部端点校验与防 DNS 重绑定 HTTP 客户端 | 外部地址一律经 `ssrf` 校验 |
| [`control/ecosystem`](../control/ecosystem/)、[`control/models`](../control/models/)、[`control/identity/local`](../control/identity/local/) | `AppStore`（Streamable HTTP MCP 连接与授权、OAuth 应用目录与 Cursor/Grok 导入）、`models.Store`（BYOK 模型配置与 `/v1/models` 探测）以及 `localauth.Store`（本地 PBKDF2 账号、会话吊销与权威 `users` 管理员控制） | 禁止将明文凭据拼入工具返回值或日志 |
| [`control/vault`](../control/vault/) | AES-256-GCM 凭据金库（构造即擦除原始密钥缓冲） | 明文仅在使用点解密，禁止落盘或进入沙箱 |
| [`control/vcoder`](../control/vcoder/) | K8s Coder `/api/v2` 客户端与 `vcoder-cloud` 远端 SWE 任务派发桥接 | 仅使用用户授权凭据查询/唤醒既有常驻 Workspace，禁止擅自创建或销毁用户环境 |
| [`control/storage`](../control/storage/)：[`cluster`](../control/storage/cluster/) / [`redis`](../control/storage/redis/) / [`jobs`](../control/storage/jobs/) / [`quota`](../control/storage/quota/) | 跨 Pod 事件总线与 Runner 路由目录（内存实现 + Redis Streams 实现）、GORM 持久化后台作业队列与分钟级 Token 配额账本 | 跨 Pod 协调状态只落 PostgreSQL / Redis |
| [`tenant`](../tenant/) | 租户主体、JWT 签发校验与鉴权错误；控制面与沙箱供应商共用的叶子包 | 禁止依赖本仓其他包 |
| [`sandbox`](../sandbox/) | Bot 和用户沙箱环境内服务（`package sandbox`）：每 Bot 独立 Xvnc + XFCE 桌面生命周期管理、CDP 可访问性树浏览器控制与 URL 安全边界校验 | 严禁依赖 `control/*` 或 `sandbox-provider/*` |
| [`sandbox-provider/model`](../sandbox-provider/model/) + [`service`](../sandbox-provider/service/) / [`api/http`](../sandbox-provider/api/http/) / [`db`](../sandbox-provider/db/) / [`kubernetes`](../sandbox-provider/kubernetes/) / [`docker`](../sandbox-provider/docker/) | 沙箱环境供应商：共享领域模型与契约（`model`）、多租户生命周期编排服务（`service`）、按 Gin 标准分层的 HTTP 接口层（`api/http/{handler,middleware,response,client}`，同级预留 `api/rpc`）、基于 GORM `AutoMigrate` + `Migrator` 双方言（PostgreSQL / SQLite）声明式字段演进与分布式租约存储（`db`），以及 `client-go` K8s Pod/PVC 驱动（`kubernetes`）和远端多节点 Docker TCP `IP:Port` 驱动（`docker`） | 严禁依赖 `control/*` 或 `sandbox/*` |
| [`e2e/`](../e2e/e2e_test.go) | 控制面与外部 `vbot-runner` 二进制的可选端到端集成测试（需显式设置 `VBOT_RUNNER_BIN`，未设置时自动跳过） | 禁止依赖公网外部服务或隐式读取相邻仓库目录 |

---

## 3. 双源仓迁移台账（Source-to-Target Ledger）

迁移执行期间，原 `VCoder` 与 `bot-lite` 保持可读参考，按子能力逐项迁入并勾选验收：

### 3.1 来自 `VCoder` 的迁入与同步项

| 来源路径（`VCoder`） | 目标路径（`vbot`） | 迁移处理说明 | 状态 |
| :--- | :--- | :--- | :--- |
| `specs/agent-rpc/*` | `specs/agent-rpc/` | 迁入基础协议规范与 `golden_vectors.json`，后续按需扩展 Bot / Pending / Takeover 契约 | 已完成（M1） |
| `crates/vcoder-*`（全部 7 个 crate） | `crates/` | 原样迁入 Cargo Workspace，保持无 WebView 环境下 `cargo test --workspace` 可直接运行 | 已完成（M1） |
| `packages/{shared,ui}`（剥离 `cloudBotBridge` 与 Node 专属入口后） | `packages/{core-contracts,shared,ui}` | 已落地 `pnpm sync:ui` 单向同步脚本与 `pnpm check:ui-sync` SHA-256 只读守卫（2026-12 已移除，收归 `@vbot/*` 自主维护） | 已完成（M1） |
| `apps/desktop-shell/webview` + `packages/ui/src/cloudBotBridge.ts` | `apps/desktop-web/` | 收敛桌面壳桥接与云端 Bot 专属视图，配置 Tailwind v4 `@source` 与 React/Zustand `dedupe` | 已完成（M1） |
| `services/agent-core/*` | `cloud/` | 作为 `bot-controld` 底座迁入，并补齐滑动窗口 `StuckDetector` 与陈旧 `Observation` 掩码 | 已完成（M1） |

### 3.2 来自 `bot-lite` 的迁入与淘汰项

| 来源路径（`bot-lite`） | 目标路径（`vbot`） | 迁移处理说明 | 状态 |
| :--- | :--- | :--- | :--- |
| `control/internal/{store,run}`：Bot 实体与 `botpkg` | `cloud/internal/bot/{store,templates}.go` | SQLite/PostgreSQL 双栈 DAO；1:1 唯一主会话、单首席置顶约束与 4 套官方声明式岗位模板 | 已完成（M2） |
| `control/internal/{store,run}`：`user_facts` & `bot_memories` | `cloud/internal/bot/store.go` | 双层记忆读写、单条 500B 限制及 50 条 / 4KB 注入截断与超限提示 | 已完成（M2） |
| `control/internal/run/pending.go` | `cloud/internal/server/bot_rpc.go` + `loop/` | 聚合全局 `pending.list` 收件箱，接入 `allow_with_patch` 参数微调放行与外部 `WebSearch` 污点态确认 | 已完成（M2） |
| `control/internal/run`：`schedules`、`wakeups`、`no_update` | `cloud/internal/bot/scheduler.go` + `loop/bot_hooks.go` | 5 段 Cron/间隔任务（≥3m 保护）、`wait_for(timer \| process_exit)` 自唤醒（豁免休眠）与 `no_update` 静默结束 | 已完成（M2） |
| `provisioner/*`（持久机器休眠唤醒语义） | `cloud/internal/sandboxpool/` | `HibernatableDriver`（`StopSandbox`/`StartSandbox` 保留 `/workspace`）、`EnsureUserMachine` 与按需自动唤醒 | 已完成（M2） |
| `control/internal/run/delegate.go` | `cloud/internal/delegate/` + `server/delegation_rpc.go` | 落地跨 Pod SQL 持久化防死锁（深度 `≤3` + 传递互等环检测）的 `send_message` / `handoff` 与桌面一键 `bot.handoff_fork` | 已完成（M4） |
| `control/internal/mcp` + 自定义 HTTP MCP（`0009`） | `cloud/internal/{ecosystem,gitforge,server}/` | 落地 AES-256-GCM 凭据仓、DNS 重绑定 SSRF 拦截、Streamable HTTP MCP（JSON/SSE + 会话续期 + 写操作必审）与零密钥进沙箱的 GitHub/Gitea PR 拉取/评审/分支发布 | 已完成（M3） |
| `control/internal/feishu`（`0006`） | `cloud/internal/channel/feishu.go` + `server/feishu_rpc.go` | 飞书私聊一次性绑定码、Webhook 事件去重、`notify_feishu` 主动通知与 Pending 审批卡片桌面/飞书双向幂等同步 | 已完成（M4） |
| `machine/internal/{browser,desktop}` + `provisioner/*` | `cloud/cmd/{vm-browserd,provisionerd}/` + `cloud/internal/{browser,takeover}/` + `deploy/` | 封装 CDP 无障碍树浏览器守护（含 `browser_tabs` 多标签与工作区受限 `browser_upload`）、容器供给守护、`request_takeover` 挂起续跑与桌面接管模态窗 | 已完成（M4 / M6） |
| `control/internal/{skills,store}` + `0003-skill` | `cloud/internal/bot/skills.go` + `server/skills_rpc.go` | 9 篇内置公共引导/元技能、用户自建 `bot_skills`、SHA-256 乐观锁 `undo`、`skill_list / skill_load / skill_save / skill_delete` 与 `BotSpec` 技能随包导出 | 已完成（M6） |
| `control/internal/mcp/{catalog,oauth,github_device}` + `web/src/mcpPaste.ts` | `cloud/internal/ecosystem/catalog_oauth.go` + `apps/desktop-web/src/mcpPaste.ts` | 8 款内置外部应用目录、OAuth 授权码回调、GitHub 设备码登录、对话内 `app_connect / app_grant / app_revoke`（连接后自动恢复挂起轮次）及额外 4 套官方岗位模板（共 8 套） | 已完成（M6） |
| `control/internal/store/{market,share}` + `run/export.go` | `cloud/internal/bot/market_share.go` + `BotCreatorModal.tsx` | `bot_export` 脱敏草稿、`XXXX-XXXX` 8 位稳定分享码发布/预览/跨用户导入撤销、岗位市场模板目录与管理员维护 | 已完成（M6） |
| `control/internal/feishu/{scan,away}` | `cloud/internal/channel/feishu_advanced.go` | 飞书开放平台扫码一键创建自建应用（`channel.feishu.scan.*`）、`away` 外出模式（桌面发消息自动复位）及 `request_feishu_connect / request_feishu_pair_code / set_away` | 已完成（M6） |
| `control/internal/prreview/followup.go` | `cloud/internal/gitforge/followup.go` | `pr_fetch` 注入历史未解决行内评审线程（`prior_threads`）+ `pr_resolve_thread` 复查解决闭环 | 已完成（M6） |
| `control/internal/server/{upload,deliverable_content}` | `crates/vcoder-runner` (`fs.write_raw`/`fs.read_raw`) + `server/workspace_files_rpc.go` | 云工作区文件上传（`PUT /api/bots/{id}/upload` ≤10MB 自动唤醒写入 `/workspace/uploads/`）与防 XSS 交付物内容安全预览/下载（`nosniff` + `inlineSafe`） | 已完成（M6） |
| `control/internal/{llmcfg,admin}` + `run/{botrole,botcreate}` (`0004-admin`) | `cloud/internal/ecosystem/user_llm_admin.go` + `PlatformSettingsModal.tsx` | 用户级 BYOK 自定义网关/模型配置与 `/v1/models` 探测、Bot 自我演进（`bot_update_profile` + 最小权限交集 `create_bot`）及平台管理员接口（`admin.*`） | 已完成（M6） |
| `machine/internal/{pty,files,conn}`、`protocol/` | **不迁移（废弃）** | 由 Rust `crates/vcoder-runner` 与 `specs/agent-rpc` 完整替代 | 已定废弃 |
| `control/internal/{openhands,prreview}` | **不迁移（废弃）** | 由原生 SWE Loop + Worktree + 单卡 Diff 审批 PR 发布替代 | 已定废弃 |
| `web/` 及 `0011` 多 Bot 群聊界面 | **一期不迁移** | 桌面 UI 统一由 `apps/desktop-web` 承载；一期聚焦 1-on-1 + B2 后台委派 | 已定缓做 |

---

## 4. 分阶段开发里程碑与验收标准

下表记录早期融合阶段的验收结果。数字员工运行时重构后的工作顺序、跨仓依赖与验收场景见 [数字员工交付计划](design/digital-employee-rollout.md)。

| 阶段 | 状态 | 交付范围 | 独立验收条件 |
| :--- | :--- | :--- | :--- |
| **M1：基础骨架迁入与桌面端云闭环** | **已完成** | 迁入 `crates/*`、`specs/agent-rpc`、`cloud/`（原 `agent-core` 底座）、`apps/desktop-web` 并打通 `packages/{core-contracts,shared,ui}` 单向同步；闭合 `last_seq` 历史快照与实时流衔接；内置滑动窗口 `StuckDetector` 与陈旧 `Observation` 掩码 | `cargo test --workspace`、Tauri `tauri-shell,custom-protocol` 检查、`go test -race ./...`（含真 Runner E2E）与前端构建全绿 |
| **M2：持久 Machine 与 AI 同事自治闭环** | **已完成** | 落地持久云电脑 `/workspace` 休眠唤醒（`StopSandbox`/`StartSandbox` + `EnsureUserMachine` + 后台进程豁免）；云端落地 `bots`、双层记忆（`user_facts` + `bot_memories`）、全局 `pending.list`（含 `allow_with_patch` 微调放行）、`schedules + wait_for + no_update`；桌面端重构为 `BotRosterSidebar`、`PendingInboxModal`、`BotCreatorModal` 与 `BotDetailDrawer` | 云端 Bot 可按 cron 或 `process_exit` 自唤醒执行，无变化调用 `no_update` 静默结束；高危正则或外部污点态（`tainted`）自动挂起进入待办收件箱，桌面端支持在线修改命令参数后一键续跑 |
| **M3 研发与评审** | **已完成** | 办公侧负责 GitForge 查询和轻量评审。仓库写入、分支发布和 PR 创建由 vcoder-cloud 在独立工作树执行 | 办公工具白名单、授权撤销、编程派单回调和审批回归 |
| **M4：跨 Bot 协作、飞书入口与浏览器伴生** | **已完成** | 落地 SQL 持久化防环 `send_message / handoff` 与桌面一键 `bot.handoff_fork`；飞书私聊绑定与双向幂等审批卡片同步；集成 `vm-browserd`（CDP 快照）、`provisionerd`（容器供给）与 `request_takeover` 云桌面人工接管续跑 | 首席 Bot 可跨 Pod 安全问询与移交专职同事；飞书与桌面端审批状态实时互相同步且防双批；遇网页登录/人机验证自动挂起请求人工接管，交还桌面后自动续跑 |
| **M5：实战体验与高并发无人值守护栏精炼** | **已完成** | 闭合两份前置调研/设计文档中的实战留存细节与 1000+ 并发机制：复用 `bot-lite` 多桌面守护与 `repo_list / pr_list`、Deliverables 独立交付物视图、从对话提炼 Routine + Dry Run 试跑、单 Bot Token 账单与日预算熔断、兼容 `vcoderbot.grok/1` 的 `BotSpec` JSON 导入导出、前端密钥粘贴防呆与 `tainted` 审批横幅、`send_message` 零协程/零槽位检查点化、`now` 级紧急插话 `step_cut` 流式切断 + 1s 前台命令礼让、Pending 24h TTL 清理与飞书提问卡片同步 | 单用户并发槽位上限为 1 时跨同事 `send_message` 仍零阻塞跑通；`now` 插话实时切断保留半截输出；单 Bot 日预算超限自动熔断；导入岗位包例行任务默认暂停待试跑 |
| **M6：双源仓纯化减负与 `bot-lite` 全量能力收口** | **已完成** | 将原 `VCoder` 仓纯化为 100% 纯 TypeScript 的 `CLI + VSCode 插件 + 共享 UI 上游源`（`ed36a928`）；将 `bot-lite` 剩余全部 7 项实用能力（云端技能库、8 应用目录与 OAuth/设备码、岗位市场与 `XXXX-XXXX` 分享码、飞书扫码建应用与外出模式、PR 评审线程复查关闭、工作区上传与安全交付物预览、用户 BYOK 自定义模型与平台管理）完整合入 `vbot` | `VCoder` 纯 TS 构建/403 单测全绿；`vbot` `check:ui-sync`、前端构建、Rust 全工作区单测与 Go `-race` 全包测试（含 M6 7 项端到端测试）全绿，`bot-lite` 具备随时归档/移除条件 |

---

## 5. 前置方案深度对账与 M5 精炼台账

对照 [《融合架构设计方案》](reports/vcoder-bot-lite-unification-design.md) 与 [《OpenHands & Grok Bot 实战启示》](reports/openhands-and-grok-bot-analysis.md)，M1～M4 已跑通全部核心链路，以下细项在 M5 按序闭合：

| 编号 | 模块归属 | 来源依据 | 闭合内容与落地状态 | 代码落点 |
| :--- | :--- | :--- | :--- | :--- |
| **G1** | **交付物一等公民化（Deliverables）** | 调研报告 §3.2-5 / 融合方案 §3.5 | **已完成**：`deliver_file` 防越界路径登记 + 派单完成后登记 PR 交付物，抽屉「产物·账单」独立展示 | `control/bot/m5_features.go`、`BotDetailDrawer.tsx` |
| **G2** | **渐进式自治漏斗（提炼 + Dry Run）** | 调研报告 §3.2-4 | **已完成**：支持 `schedule_create` 审批创建、从最近对话一键提炼草稿及 `bot.schedules.run_now` 立即试跑 | `cloud/internal/server/bot_rpc.go`、`BotDetailDrawer.tsx` |
| **G3** | **单 Bot 账单透明化与日预算熔断** | 调研报告 §3.3-9 / 融合方案 §3.5 | **已完成**：按日累计单 Bot 输入输出 Token 与轮次，支持设置每日 Token 上限自动熔断保护 | `cloud/internal/bot/m5_features.go`、`cloud/internal/loop/engine.go` |
| **G4** | **纯声明式 `BotSpec` 导入导出** | 调研报告 §3.3-10 / 融合方案 §3.5 | **已完成**：兼容 `vcoderbot.grok/1` 格式导出/导入（含 2MB 守卫，导入例行任务默认暂停待试跑） | `cloud/internal/bot/m5_features.go`、`BotCreatorModal.tsx` |
| **G5** | **前端密钥粘贴防呆与污点审批提示** | 调研报告 §3.1-1 & §3.1-3 | **已完成**：输入框拦截 `sk-` / `ghp_` / JWT 粘贴引导进 Vault；`tainted` 审批卡显式高亮预警并禁用免审 | `DesktopChatStage.tsx`、`PendingInboxModal.tsx` |
| **G6** | **`send_message` 零协程挂起与 `now` 流式抢占** | 融合方案 §3.2-5 & §3.4-1 | **已完成**：`send_message` 落盘 `delegation` 检查点释放协程与槽位；`now` 插话实时 `step_cut` 保留半截输出并 1s 礼让前台工具 | `cloud/internal/loop/engine.go`、`cloud/internal/server/delegation_rpc.go` |
| **G7** | **Pending 24h 过期、飞书提问卡与多桌面守护** | 调研报告 §1.3-3 / 融合方案 §3.2-3 & §3.3 | **已完成**：检查点 24h 超时自动清理、飞书 `AskUserQuestion` 交互卡同步、复用 `bot-lite` 多桌面守护与 `repo_list / pr_list` | `cloud/internal/session/store.go`、`cloud/internal/browser/desktop.go`、`cloud/internal/gitforge/list.go` |

---

## 6. 常用开发与门禁命令

在本仓库（`vbot-controld`）根目录执行：

```sh
# 1. 运行全量自包含 Go 单元测试与竞态检查（零外部仓库依赖）
go test -count=1 -race ./...

# 2. 编译三大纯 Go 服务端守护进程
go build -o bin/controld ./cmd/controld
go build -o bin/provisionerd ./cmd/provisionerd
go build -o bin/sandboxd ./cmd/sandboxd

# 3. 本地单机启动办公控制面（启动后在管理后台 Hub 设置里填写 vbot-hub 仓库并立即同步）
mkdir -p data
./bin/controld \
  -addr 127.0.0.1:8787 \
  -db ./data/controld.sqlite \
  -jwt-secret "local-dev-jwt-secret-at-least-32b" \
  -vault-key "local-dev-vault-key-at-least-32b!" \
  -admin-username admin \
  -admin-password "change-me-local-admin"
```

---

## 7. 专项参考文档

- [VBot 办公化重构与 K8s Coder × VCoder 协同架构方案](reports/vbot-office-and-coder-vcoder-architecture.md)
- [VCoder × bot-lite 融合与 vbot 架构设计方案](reports/vcoder-bot-lite-unification-design.md)
- [OpenHands 与 Grok Bot 架构演进及社区实战启示](reports/openhands-and-grok-bot-analysis.md)
