# VBot Controld (`vbot-controld`)

[![CI](https://github.com/curu-labs/vbot-controld/actions/workflows/ci.yml/badge.svg)](https://github.com/curu-labs/vbot-controld/actions/workflows/ci.yml)
[![License: PolyForm Noncommercial](https://img.shields.io/badge/License-PolyForm%20Noncommercial%201.0.0-blue.svg)](LICENSE)

**100% 纯 Go 实现的无状态多租户 AI 同事办公控制面、沙箱环境供应商与沙箱内环境服务。**

`vbot-controld` 承载常驻 AI 同事的会话循环（Agent Loop）、SSO 登录与租户鉴权、双层记忆、统一待办收件箱（Pending Hub）、周期与事件自唤醒调度、跨同事防环委派、AES-256-GCM 凭据金库、飞书渠道以及外部 MCP 连接；桌面客户端统一由独立仓库 **[`vbot-app`](https://github.com/curu-labs/vbot-app)** 提供，仓库级软件工程任务可委托 **[`vcoder-cloud`](https://github.com/curu-labs/vcoder-cloud)**（依托 K8s Coder）执行。

Agent 内核（Agent Loop、模型网关、提示词、审批策略、Runner Hub、会话存储）与 `vcoder-runner` 执行器来自共享库 **[`agent-core`](https://github.com/curu-labs/agent-core)**，本仓通过 `loop.BotHooks` 接入办公业务。

## 目录结构

本仓库为开源纯 Go 项目，按三大服务领域划分顶层目录（不使用 `internal/`，支持外部复用与扩展），保持高内聚、单向低耦合：

- **`control/`（Bot 与用户管理）**：承载企业 OIDC 登录与租户鉴权、Bot 生命周期/记忆/技能/调度/市场、办公提示词与工具解析、跨同事防环委派、飞书渠道、凭据金库与 MCP/BYOK 生态、PR 评审、人工接管租约、远端桥接、存储及 HTTP/JSON-RPC 控制面服务。
- **`sandbox/`（Bot 和用户沙箱环境）**：承载持久办公沙箱内的远程桌面与应用环境服务，零控制面反向依赖。
- **`sandbox-provider/`（沙箱环境供应商）**：承载沙箱核心契约、多租户生命周期编排、对外供给接口、元数据持久化，以及 Kubernetes 与远端 Docker 双渠道计算后端。

## 二进制入口（`cmd/`）

| 二进制 | 职责 | 部署位置 |
| :--- | :--- | :--- |
| [`cmd/controld`](cmd/controld/) | 无状态控制面服务（PostgreSQL/SQLite + Redis Streams）：账号鉴权、办公 Agent Loop、`TurnCheckpoint` 挂起恢复、岗位/记忆/技能、Pending 审批、Cron 调度、飞书与 MCP、轻办公 VM 生命周期控制 | K8s / Docker 控制层（`:8787`） |
| [`cmd/provisionerd`](cmd/provisionerd/) | 独立 K8s 部署的沙箱供给守护（基于 Gin，强制 `PROVISIONER_TOKEN` 鉴权）：对外暴露 `/api/v1/machines/:id` 统一状态机 API，后端支持 `-driver=k8s`（`client-go` Pod/PVC）与 `-driver=docker`（远端 Docker `IP:Port` 节点池）双渠道 | K8s 集群（`:8795`） |
| [`cmd/sandboxd`](cmd/sandboxd/) | 沙箱内环境服务守护：承载沙箱容器内的本地应用与桌面管理（当前含 CDP 浏览器 `browser_*`、Xvnc 远程桌面与人工接管回环接口，可按应用子包扩展） | 持久办公 VM 容器内（`127.0.0.1:9330`） |

## 本地构建与启动

需要 **Go ≥ 1.26.2**（见 [`go.mod`](go.mod)）。若本机使用本地进程执行器模式，还需准备一个 `vcoder-runner` 二进制：从 [`agent-core` Releases](https://github.com/curu-labs/agent-core/releases) 下载与 `go.mod` 中 agent-core 版本一致的预编译文件，或在 agent-core 仓库内用 `cargo build -p vcoder-runner` 编译。

```bash
go build -o bin/controld ./cmd/controld

mkdir -p data
./bin/controld \
  -addr 127.0.0.1:8787 \
  -db ./data/vbot.sqlite \
  -hub-dir ../vbot-hub \
  -dev-sso
```

随后启动 **[`vbot-app`](https://github.com/curu-labs/vbot-app)** 桌面工作台连接 `http://127.0.0.1:8787`。

## 运行全量竞态测试

```bash
go test -count=1 -race ./...

# （可选）连同真实 Rust Runner 的端到端测试；未设置时 e2e 用例自动跳过（CI 始终运行）
VCODER_RUNNER_BIN=/absolute/path/to/vcoder-runner go test -count=1 -race ./e2e/...
```

## 关联仓库

- **[`vbot-app`](https://github.com/curu-labs/vbot-app)**：Tauri 2 原生桌面工作台客户端与内嵌本地执行器
- **[`agent-core`](https://github.com/curu-labs/agent-core)**：共享 Go Agent 内核、Rust `vcoder-runner` 执行器与 `agent-rpc` 协议
- **[`vcoder-cloud`](https://github.com/curu-labs/vcoder-cloud)**：K8s Coder 云端编程控制面
- **[`vbot-hub`](https://github.com/curu-labs/vbot-hub)**：声明式岗位包（`bots/`）、技能（`skills/`）与 MCP 应用目录（`mcp/*.json`）
- **[`vbot-deploy`](https://github.com/curu-labs/vbot-deploy)**：Docker 镜像、Helm / K8s 部署清单与 Coder Terraform 模块

基于 [PolyForm Noncommercial License 1.0.0](LICENSE) 发布，仅限非商业用途。
