# VBot Controld (`vbot-controld`)

[![CI](https://github.com/curu-labs/vbot-controld/actions/workflows/ci.yml/badge.svg)](https://github.com/curu-labs/vbot-controld/actions/workflows/ci.yml)
[![License: PolyForm Noncommercial](https://img.shields.io/badge/License-PolyForm%20Noncommercial%201.0.0-blue.svg)](LICENSE)

**100% 纯 Go 实现的无状态 AI 同事办公控制面、沙箱环境供应商与沙箱内环境服务。**

`vbot-controld` 承载常驻 AI 同事的会话循环（Agent Loop）、SSO 登录与用户鉴权、双层记忆、统一待办收件箱（Pending Hub）、周期与事件自唤醒调度、跨同事防环委派、AES-256-GCM 凭据金库、飞书渠道以及外部 MCP 连接；桌面客户端统一由独立仓库 **[`vbot-app`](https://github.com/curu-labs/vbot-app)** 提供，仓库级软件工程任务可委托 **[`vcoder-cloud`](https://github.com/curu-labs/vcoder-cloud)**（依托 K8s Coder）执行。

数字员工运行时（`control/agent`：一个员工 = 一个单线程循环 + 收件箱 + 笔记 + 一台电脑，见 [设计](docs/design/digital-employee.md)）在本仓实现；`vbot-runner` 执行器与 C1 协议规范来自纯 Rust 底层仓 **[`agent-core`](https://github.com/curu-labs/agent-core)**（后续更名为 `vbot-runner`）。

## 目录结构

本仓库为开源纯 Go 项目，按三大服务领域划分顶层目录（不使用 `internal/`，支持外部复用与扩展），保持高内聚、单向低耦合：

- **`control/`（Bot 与用户管理）**：Gin 分层 HTTP/WS/JSON-RPC 控制面编排（`transport`、`transport/{middleware,response}`）、GORM 双方言（PostgreSQL / SQLite）声明式 Schema 与事务化自动演进底座（`db`）、C2 客户端契约镜像（`api`）、数字员工运行时与办公提示词/联网搜索（`agent`、`agent/office`、`agent/websearch`）、模型网关（`llm`）、审批策略（`policy`）、Runner Hub 与协议（`runner`、`runner/protocol`）、企业 OIDC 与统一身份（`identity/{sso,local}`）、岗位/记忆/技能/调度/市场（`bot`）、BYOK 模型配置（`models`）、远程桌面接管（`devices`）、飞书与 SSRF 防护（`connectors/{channel,ssrf}`）、MCP/OAuth 应用目录与岗位包导入（`ecosystem`）、凭据金库（`vault`）、`vcoder-cloud` 远端桥接（`vcoder`）及跨 Pod 总线与 SQL/Redis 存储（`storage`）。
- **`auth/`**：用户主体与 JWT 鉴权原语，控制面与沙箱供应商共用的无依赖叶子包。
- **`sandbox/`（Bot 和用户沙箱环境）**：持久办公沙箱内的桌面与应用环境服务（`package sandbox`，含每 Bot 独立 Xvnc + XFCE 远程桌面生命周期、CDP 浏览器控制及后续沙箱内应用扩展），零控制面依赖。
- **`sandbox-provider/`（沙箱环境供应商）**：沙箱核心契约（`model`）、用户配额与休眠唤醒生命周期编排（`service`）、Gin 分层 HTTP 供给接口与零依赖客户端（`api/http`）、GORM 双方言元数据与分布式租约存储（`db`），以及 Kubernetes Pod + 持久 PVC 驱动（`kubernetes`）和远端多节点 Docker TCP `IP:Port` 驱动（`docker`）。

## 二进制入口（`cmd/`）

| 二进制 | 职责 | 部署位置 |
| :--- | :--- | :--- |
| [`cmd/controld`](cmd/controld/) | 无状态控制面服务（PostgreSQL/SQLite + Redis Streams）：账号鉴权、数字员工循环与收件箱、待批动作、岗位/记忆/技能、Pending 审批、Cron 调度、飞书与 MCP、轻办公 VM 生命周期控制 | K8s / Docker 控制层（`:8787`） |
| [`cmd/provisionerd`](cmd/provisionerd/) | 独立 K8s 部署的沙箱供给守护（基于 Gin，强制 `PROVISIONER_TOKEN` 鉴权）：对外暴露 `/api/v1/machines/:id` 统一状态机 API，后端支持 `-driver=k8s`（`client-go` Pod/PVC）与 `-driver=docker`（远端 Docker `IP:Port` 节点池）双渠道 | K8s 集群（`:8795`） |
| [`cmd/sandboxd`](cmd/sandboxd/) | 沙箱内环境服务守护：承载沙箱容器内的本地应用与桌面管理（当前含 CDP 浏览器 `browser_*`、Xvnc 远程桌面与人工接管回环接口，可按应用子包扩展） | 持久办公 VM 容器内（`127.0.0.1:9330`） |

## 本地构建与启动

需要 **Go ≥ 1.26.2**（见 [`go.mod`](go.mod)）。本仓库编译与单元测试完全自包含闭环，不依赖其他仓库；若本机需启用本地进程执行器模式或运行可选的跨进程 E2E，可从 [`agent-core` Releases](https://github.com/curu-labs/agent-core/releases) 下载预编译 `vbot-runner` 二进制。

```bash
go build -o bin/controld ./cmd/controld

mkdir -p data
./bin/controld \
  -addr 127.0.0.1:8787 \
  -db ./data/vbot.sqlite \
  -jwt-secret "local-dev-jwt-secret-at-least-32b" \
  -vault-key "local-dev-vault-key-at-least-32b!"
```

首次启动若库中没有管理员，会自动创建内置账号 `admin` / `vbot123456`，请登录后立即修改密码；之后重启不会覆盖该密码。

岗位模板、公共技能与 MCP 目录来自 [`vbot-hub`](https://github.com/curu-labs/vbot-hub)：以管理员登录后在管理后台的 Hub 设置里填写仓库（如 `curu-labs/vbot-hub`）并点"立即同步"，controld 会从 GitHub 下载、校验后入库，之后按设置的间隔自动拉取（见 [`docs/design/hub-remote-sync.md`](docs/design/hub-remote-sync.md)）。

随后启动 **[`vbot-app`](https://github.com/curu-labs/vbot-app)** 桌面工作台连接 `http://127.0.0.1:8787`。

## 运行全量竞态测试

```bash
go test -count=1 -race ./...

# （可选）连同外部 vbot-runner 二进制的端到端测试；未设置时 e2e 用例自动跳过
VBOT_RUNNER_BIN=/absolute/path/to/vbot-runner go test -count=1 -race ./e2e/...
```

## 关联仓库

- **[`vbot-app`](https://github.com/curu-labs/vbot-app)**：Tauri 2 原生桌面工作台客户端与内嵌本地执行器
- **[`agent-core`](https://github.com/curu-labs/agent-core)**（后续更名为 `vbot-runner`）：纯 Rust `vbot-*` 执行器与 C1（`specs/agent-rpc/runner`）协议规范唯一权威源
- **[`vcoder-cloud`](https://github.com/curu-labs/vcoder-cloud)**：K8s Coder 云端编程控制面
- **[`vbot-hub`](https://github.com/curu-labs/vbot-hub)**：声明式岗位包（`bots/`）、技能（`skills/`）与 MCP 应用目录（`mcp/*.json`）
- **[`vbot-deploy`](https://github.com/curu-labs/vbot-deploy)**：Helm Chart 与集群部署编排仓库（仅负责部署，镜像构建在本仓库内闭环完成）

基于 [PolyForm Noncommercial License 1.0.0](LICENSE) 发布，仅限非商业用途。

### 研发派单

设置 `VBOT_VCODER_CLOUD_URL` 和服务间凭证 `VCODER_SERVICE_TOKEN`，并给员工授权 Coder 工作区。需要建 PR 时另授 GitHub 或 Gitea 连接，并配置 `VBOT_FORGE_MCP_TOKEN`（forge-mcp 的服务令牌，随任务交给 vcoder-cloud 调 `pr_publish`；forge-mcp 的地址来自 hub 插件声明，不需要另外配置）。默认按数据库租约轮询。启用回调需同时设置 `VBOT_VCODER_WEBHOOK_URL`（本服务可达的完整 `/webhooks/vcoder` 地址）和 `VBOT_VCODER_WEBHOOK_SECRET`（独立随机密钥，至少 32 字节，各副本一致）。建议使用 HTTPS。内网地址需符合编程服务的出站限制。

签名覆盖原始请求体，允许五分钟时钟差。收到回调后按用户和任务号重新读取服务端状态。用户通过 `vcoder.tasks.get` 读取 `pending_gate`，再向 `vcoder.tasks.approve` 提交相同的 `task_id`、`gate_id` 和明确的决定或回答。提问和审批期间后台任务保持运行，每个关卡只提醒一次。停用回调或更换密钥后，旧任务可通过轮询完成。

### 多副本调度和配额

所有副本应使用相同配置和同步的时钟。以下正整数配置也可用同名命令行参数覆盖。

| 环境变量 | 参数 | 默认值 | 行为 |
| --- | --- | ---: | --- |
| `VBOT_MAX_TURNS_PER_USER` | `-max-turns-per-user` | 5 | 每个用户同时持有的活跃员工租约。超出时保留收件箱，后续调度继续尝试 |
| `VBOT_MAX_TPM_PER_USER` | `-max-tpm-per-user` | 250000 | 每用户固定 UTC 分钟的模型额度 |
| `VBOT_MAX_TPM_GLOBAL` | `-max-tpm-global` | 2500000 | 全局共享的模型额度 |

主模型、压缩和记忆调用共用 SQL 额度。按请求内容的 UTF-8 字节数除以三向上取整估算输入，并预留输出上限。额度不足时先缩小输出，无法容纳输入则拒绝本次模型调用。返回后按服务商报告的输入与输出结算，缓存读取包含在输入中。估算误差可能让实际用量高于预留值，后续请求按结算后的余额准入。跨分钟返回的结果只调整请求开始时的窗口。进程退出后，未结算的占用最迟在下一分钟失效。账单仍以模型报告的用量为准。

记忆整理的 45 秒空闲等待、目录摘要、执行租约和重试时间保存在 `vbot_jobs`。每个实例每秒查找待整理的会话，最多并行处理 4 个。单次执行限时 2 分钟，150 秒后可由其他实例接管。失败从 1 分钟起指数退避，最长 30 分钟。目录同步依赖所有实例挂载同一版本的 Hub。作业租约避免并发消费，进程在写入部分记忆后退出仍可能导致模型重算。

### 日志与链路追踪

`controld`、`provisionerd`、`sandboxd` 共用 `telemetry/` 可观测底座（`log/slog` + OpenTelemetry OTLP/HTTP，详见 [observability.md](docs/design/observability.md)）。未配置 `OTEL_EXPORTER_OTLP_ENDPOINT` 时仅在本地生成合规 W3C `trace_id`/`span_id` 并写入结构化日志，零远程导出开销。

| 环境变量 | 默认值 | 说明 |
| --- | --- | --- |
| `LOG_LEVEL` | `info` | 日志级别：`debug` / `info` / `warn` / `error` |
| `LOG_FORMAT` | `json` | 日志格式：`json`（容器采集）/ `text`（本地开发） |
| `OTEL_SERVICE_NAME` | 按二进制默认 | 默认分别为 `controld`、`provisionerd`、`sandboxd` |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | 空 | OTLP/HTTP 接收端地址（如 `http://tempo:4318`）；为空时关闭远程导出 |
| `OTEL_EXPORTER_OTLP_HEADERS` | 空 | 可选 OTLP 请求头（`k1=v1,k2=v2`） |
| `OTEL_EXPORTER_OTLP_INSECURE` | `false` | 内网非 TLS OTLP 开关 |
| `OTEL_TRACES_SAMPLER_ARG` | `1.0` | 采样率（`0.0` ~ `1.0`），`ParentBased(TraceIDRatioBased)` |
| `DB_SLOW_THRESHOLD` | `200ms` | GORM 慢查询告警阈值 |

