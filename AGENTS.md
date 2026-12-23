# AGENTS.md

本文件是 `vbot-controld` 仓库内开发助手的入口。架构决策、模块职责、多仓协同关系与阶段验收要求统一维护在 [架构与开发指南](docs/DEVELOPMENT.md)，动手修改前先阅读对应章节。

## 核心架构红线

- **纯 Go 办公控制面纯度**：本仓库固定为 **100% 纯 Go 服务端仓库**（`cmd/controld`、`cmd/provisionerd`、`cmd/sandboxd` + 按领域划分的公开包 `control/*`、`sandbox/*`、`sandbox-provider/*`，不使用 `internal/`）。严禁在本仓重新引入前端 Web 构建（桌面客户端独立于 `curu-labs/vbot-app`）、Rust 工作区（`vbot-runner` 与 C1 权威源位于纯 Rust 底层仓 `curu-labs/agent-core`，后续更名为 `vbot-runner`）或嵌入式静态网页托管。
- **控制与执行隔离**：模型请求、办公 Agent Loop、会话持久化、多用户协调与凭据保管全部位于 Go 控制面；工具副作用在 `vbot-runner`（桌面端内嵌本地 Runner 或云端持久 Office VM）执行。**模型密钥与第三方明文 Token 严禁进入 Machine 镜像或终端环境变量**，且外部连接发现/准备阶段不得读取或解密 Vault 密文。
- **数字员工运行时在本仓**：Agent 循环（一个员工 = 一个单线程循环 + 收件箱 + 笔记 + 一台电脑）、模型网关、审批策略、Runner Hub、会话存储与 `agent-rpc` 协议类型均在本仓 `control/*`（`control/agent` 为运行时，设计见 [数字员工设计](docs/design/digital-employee.md)），**不再依赖 `agent-core` Go 模块**。`vbot-runner` 执行器与 C1 规范由瘦身后的 `curu-labs/agent-core`（`v0.4.0+`，后续更名为 `vbot-runner`）单向发布。
- **契约与声明式目录外置**：与 `vbot-runner` 之间的线上协议（C1）以 `curu-labs/agent-core/specs/agent-rpc/runner/` 为唯一权威源（单向依赖，不反向依赖 `vbot-app`）；预置岗位包、技能与 MCP 应用连接模板统一沉淀在 `curu-labs/vbot-hub`，**严禁硬编码或 `go:embed` 编译打包进控制面二进制**（控制面按管理后台配置的仓库从 GitHub 下载、校验后增量入库，见 `docs/design/hub-remote-sync.md`；或由管理员通过 `/api/v1/admin/*` 接口在线维护）。
- **双核云端分工**：日常办公与跨系统协同由本仓 `controld` 驱动；仓库级重度代码开发、编译单测与 PR 提审通过 `control/vcoder` 以 HTTP 派发至 `curu-labs/vcoder-cloud`（唤醒用户常驻 K8s Coder Workspace + 锁定独立 Git Worktree）。两者只有这一条运行时服务调用，**不存在源码、Go module 或 CI 依赖**。

## 开发与修改约定

1. 修改前检查 `git status`，保留无关工作区改动；按可独立验收的粒度拆分提交。
2. 严禁在多 Pod 控制面（`controld`）中引入单机进程锁承载跨请求业务状态；协调状态统一落入 PostgreSQL / Redis。
3. 本仓库的编译、单元测试与镜像构建必须在本仓内部自包含闭环，禁止依赖或隐式读取外部/相邻仓库目录（`vbot-deploy` 仅负责 Helm Chart 与部署编排，不负责构建）。提交前确保 `go test -count=1 -race ./...` 全绿；可选的跨进程 Runner E2E 仅在显式设置 `VBOT_RUNNER_BIN` 时运行，未设置时自动跳过。纯文档改动检查相对链接有效性、命令准确性及 `git diff --check`。
