# 统一结构化日志与分布式链路追踪设计

> 状态：Draft（待审阅）  
> 适用范围：本仓库三大服务域及对应二进制 —— `controld`（`control/`）、`provisionerd`（`sandbox-provider/`）、`sandboxd`（`sandbox/`）  
> 技术选型：Go 标准库 `log/slog` + OpenTelemetry Go SDK + OTLP/HTTP（`otlptracehttp`）+ 官方埋点插件（`otelgin` / `otelhttp` / `gorm.io/plugin/opentelemetry/tracing`）

---

## 1. 背景与目标

### 1.1 现状问题
1. **日志非结构化**：全仓 19 个 Go 文件共 54 处使用标准库 `log.Printf` / `log.Fatalf`，无日志级别控制、无统一 JSON Schema、无法在日志采集系统中按字段检索。
2. **上下文割裂**：`controld` 与 `provisionerd` 虽已有 `X-Request-ID` 中间件，但仅存入 Gin Context，未透传到 `r.Context()`、业务层、GORM 查询、出站 HTTP 或异步任务，日志无法按请求/会话/租户关联。
3. **跨服务与跨协议链路断层**：一次用户请求可能跨越 `Client WS -> controld -> DB agent_inbox -> 后台 Agent Loop -> peer pod -> vbot-runner -> sandboxd`，或 `controld -> provisionerd -> K8s/Docker`，目前缺少 W3C Trace Context 透传与 Span 埋点，故障排查与耗时定位困难。
4. **单端点 RPC 导致 HTTP 层语义折叠**：`controld` 约 115 个客户端业务方法收口在 `POST /rpc` 与 `/ws/client`（且不走 `middleware.RequireAuth`）。若仅依赖默认 HTTP 中间件，Trace 与 AccessLog 中绝大多数请求都会被折叠为 `POST /rpc 200`，业务方法名与错误码均不可见。

### 1.2 设计目标
- **云原生标准终态**：不保留旧文本日志格式兼容层，不自造追踪协议；采用 W3C `traceparent`/`tracestate` + Baggage，天然兼容未来 Rust `vbot-runner`（`tracing-opentelemetry`）、Tauri 前端、`vcoder-cloudd` 与网关 Ingress。
- **官方生态优先、依赖克制**：HTTP/Gin/GORM 埋点直接复用官方 OTel 插件，由上游维护语义约定；日志坚持纯 Go 标准库 `log/slog`（不引入 `zapslog`），导出协议收敛为 `otlptracehttp`（不引入 gRPC 依赖树，保持 `sandboxd` 镜像精简）。
- **零外部强依赖可运行**：未配置 `OTEL_EXPORTER_OTLP_ENDPOINT` 时，本地仍运行 OTel `TracerProvider` 生成合规的 W3C `trace_id`/`span_id`，实现跨服务透传和日志自动关联，仅关闭远程导出（零网络开销）。
- **闭合本仓特有异步与长连接断点**：通过 `agent_inbox` 持久化 `traceparent` + OTel Span Link 闭合多 Pod 异步消费断链；WebSocket 按每帧 JSON-RPC 开启独立 Span，避免挂在长达数小时的握手 Span 上。
- **严格遵守单向依赖边界**：通过根目录零业务依赖的叶子包 `telemetry/` 承载全部可观测能力，保持 `deps_test.go` 规定的三域隔离。

---

## 2. 总体架构与包结构

### 2.1 新增公共叶子包 `telemetry/`（核心与框架适配分层）

与 `tenant/` 同级，位于仓库根目录，零业务依赖。为避免仅依赖标准库 `net/http` 的 `sandboxd` 被迫链接 Gin（含 `sonic`/`validator`/`quic-go` 等依赖树）与 GORM，将框架适配拆分为独立子包：

```text
telemetry/
├── config.go        # Config 结构、环境变量解析、默认值与校验
├── init.go          # Init(ctx, Config) / Shutdown(ctx)：初始化全局 slog、OTel TracerProvider 与 W3C Propagator
├── context.go       # Context 业务字段挂载与读取（request_id、org_id、user_id、session_id、bot_id、run_id 等）
├── slog_handler.go  # 包装 slog.Handler，自动从 ctx 提取 trace_id、span_id 与业务字段注入日志
├── http.go          # 基于 otelhttp 的 net/http 入站包装（sandboxd）+ 统一出站 RoundTripper（同步注入 traceparent 与 X-Request-ID）+ Header 注入辅助（供 curl 透传）
├── ginmw/           # 独立子包（仅 controld / provisionerd 引入）
│   └── gin.go       # 基于 otelgin 的 Gin 追踪包装 + X-Trace-ID 回写 + 结构化 GinAccessLog 中间件
└── gormotel/        # 独立子包（仅 control/db / sandbox-provider/db 引入）
    └── gorm.go      # GORM slog Logger（慢查询/错误/trace_id 关联）+ 官方 gorm opentelemetry tracing 插件注册
```

### 2.2 依赖方向约束（`deps_test.go` 同步更新）

保持三域单向隔离不变，引入 `telemetry` 作为底层叶子包：

```text
control ──► sandbox-provider ──► tenant
   │               │
   ▼               ▼
telemetry ◄──── sandbox
```

`deps_test.go` 调整规则：
- 新增禁令：`{"telemetry", "", "telemetry is a dependency-free observability leaf"}`（禁止 `telemetry` 及其子包导入仓库内任何其他包）。
- 放行 `control/transport/middleware` 导入 `telemetry` 及子包（更新 `deps_test.go:70` 白名单判断：`!under(rel, "telemetry")`）；`control/db` 当前规则本就不禁止导入根级叶子包 `telemetry`，无需放宽。

### 2.3 新增第三方依赖（`go.mod`）

- `go.opentelemetry.io/otel`
- `go.opentelemetry.io/otel/sdk`
- `go.opentelemetry.io/otel/trace`
- `go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp`
- `go.opentelemetry.io/contrib/instrumentation/github.com/gin-gonic/gin/otelgin`
- `go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp`
- `gorm.io/plugin/opentelemetry`

---

## 3. 配置规范

三个二进制共用同一套配置项，优先级：`CLI Flag > 环境变量 > 默认值`。

| 环境变量 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `LOG_LEVEL` | `info` | 日志级别：`debug` / `info` / `warn` / `error` |
| `LOG_FORMAT` | `json` | 输出格式：`json`（默认，适配容器采集）/ `text`（本地开发） |
| `OTEL_SERVICE_NAME` | 按二进制默认 | 默认分别为 `controld`、`provisionerd`、`sandboxd` |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | 空 | OTLP/HTTP 接收端地址（如 `http://tempo:4318`）；为空时仅本地生成 TraceID/SpanID，不导出 |
| `OTEL_EXPORTER_OTLP_HEADERS` | 空 | 可选 OTLP 请求头（`k1=v1,k2=v2`） |
| `OTEL_EXPORTER_OTLP_INSECURE` | `false` | 内网非 TLS OTLP 开关 |
| `OTEL_TRACES_SAMPLER_ARG` | `1.0` | 采样率（`0.0` ~ `1.0`），策略为 `ParentBased(TraceIDRatioBased(ratio))` |
| `DB_SLOW_THRESHOLD` | `200ms` | GORM 慢查询告警阈值 |

初始化生命周期：
- 各服务 `main()` 启动早期调用 `shutdown, err := telemetry.Init(appCtx, cfg)`。
- `Init` 设置全局 `slog.SetDefault(logger)`、`otel.SetTracerProvider(tp)` 与全局 W3C Propagator（`TraceContext` + `Baggage`）。
- 服务收到退出信号完成 `http.Server.Shutdown` 后，调用 `shutdown(flushCtx)`（超时 5s）刷出内存中的 Span 批处理队列。

---

## 4. 结构化日志规范

### 4.1 输出目标与格式
- 统一输出到 `os.Stdout`，不内置日志文件轮转，由集群侧采集器（Fluent Bit / Vector / Loki 等）统一收集。
- 时间格式：RFC3339Nano（UTC）。

### 4.2 标准字段字典

| 类别 | 字段名 | 来源 | 说明 |
| :--- | :--- | :--- | :--- |
| 基础 | `time`、`level`、`msg` | `slog` 原生 | 标准日志头 |
| 资源 | `service`、`pod_id` | `Init` 静态附加 | 区分服务名与 K8s Pod 实例（`pod_id` 非空时输出） |
| 链路 | `trace_id`、`span_id`、`request_id` | `slog_handler` 自动从 `ctx` 提取 | 32位 hex `trace_id`、16位 hex `span_id` |
| 业务 | `org_id`、`user_id`、`session_id`、`bot_id`、`run_id`、`runner_id`、`sandbox_id`、`execution_id` | `telemetry.WithAttrs(ctx, ...)` 按需挂载 | 仅在当前上下文存在且非空时输出（单租部署时 `org_id` 为默认组织标识，多租时区分租户） |
| HTTP | `http.method`、`http.route`、`http.path`、`http.status`、`duration_ms`、`client_ip`、`bytes_out` | Access Log 中间件 | `http.route` 使用路由模板防指标基数爆炸 |
| RPC | `rpc.method`、`rpc.error_code` | RPC 分发层（`POST /rpc`、`/ws/client`、`/ws/runner`） | 展开单端点 JSON-RPC 的实际方法名与业务错误码 |
| 数据库 | `db.system`、`db.operation`、`db.table`、`duration_ms`、`rows` | GORM Logger | 仅慢查询、错误或 `LogQueries=true` 时输出 |

### 4.3 日志级别约定
- `DEBUG`：`/healthz`、`/readyz` 探针请求、全量 SQL（开启 `LogQueries` 时）、详细协议帧调试信息。
- `INFO`：服务启停、正常 HTTP/RPC 请求（2xx/3xx）、Agent Run 启停、沙箱生命周期状态变更。
- `WARN`：HTTP 4xx、慢 SQL、可重试的外部调用失败、配额拒绝、空闲资源回收异常。
- `ERROR`：HTTP 5xx、Panic 恢复（含堆栈）、不可恢复的 DB/IO 错误、Agent Run 失败。

### 4.4 敏感信息脱敏边界
严禁将以下内容写入日志或 Span 属性：
- `Authorization`、`Cookie`、`X-Internal-Secret`、`PROVISIONER_TOKEN` 等请求头与密钥；
- JWT、OIDC Client Secret、Vault Master Key、LLM API Key；
- 用户对话正文、工具执行的完整 stdout/stderr（仅记录字节长度、状态码或截断后的错误摘要）。

---

## 5. 链路追踪与本仓特有断点闭合设计

### 5.1 传播协议与响应头
- 跨服务统一使用 W3C Trace Context：`traceparent`、`tracestate` + `Baggage`，同步透传 `X-Request-ID` 作兼容回显。
- 所有 HTTP 响应自动回写 `X-Request-ID` 与 `X-Trace-ID`，方便客户端报错时直接关联服务端日志与 Trace。

### 5.2 本仓两大特有断点的终态解法

#### 断点 A：客户端请求 → DB `agent_inbox` 落盘 → 后台协程异步唤醒 Agent Loop（多 Pod Producer/Consumer 断链）
- **根因**：用户通过 HTTP `/rpc` 或 `/ws/client` 调用 `turn.submit` 时，请求协程只将消息写入 `agent_inbox` 表即返回；真正的 LLM 推理与工具调用在后台 `agent.Runtime.run` 协程中异步执行，且多副本集群下写 inbox 与消费 inbox 可能不在同一个 Pod。
- **时序约束（对照 `control/agent/loop.go:46-88`）**：`Runtime.run` 先执行 `GetSession` → `ReleaseClaims` → `recoverExecuting` → `BeforeRun`（可能触发沙箱拉起）→ `SetStatus`，进入 `for step := 0` 循环后才调用 `r.takeInbox(ctx, st)`，且一轮 `run` 可能在多个 step 中多次领取中途新到达的 inbox 消息。
- **终态解法**：
  1. **Schema 扩展**：在 `agent_inbox` 表（`control/db/entity_agent.go`）新增列 `traceparent`（`gorm:"column:traceparent;type:text;not null;default:''"`，与该表其他字符串列风格保持一致），由 GORM AutoMigrate 自动演进。
  2. **Producer 写入**：`(*Store).Enqueue`（`control/agent/store_inbox.go:37`）自动调用 `telemetry.ExtractTraceparent(ctx)` 将当前入站请求的 `traceparent` 持久化到该条 inbox 记录。
  3. **Consumer 关联**：`Runtime.run`（`control/agent/loop.go:46`）在**入口处**即启动独立 Root Span `agent.run`（覆盖 `BeforeRun` 沙箱拉起等准备阶段）；每次 `takeInbox` 领到带 `traceparent` 的条目时，解析构造 `trace.Link` 并通过 `span.AddLink(...)`（OTel Go SDK 1.28+ 支持）动态追加到当前 `agent.run`（及对应的 `agent.step`）Span 上；内部按阶段创建子 Span：`agent.step` → `llm.generate`（记录 `model`、`input_tokens`、`output_tokens`） / `tool.execute` / `mcp.call`。
  - *注：使用 Span Link 而非父子 Span，避免数分钟的长循环阻塞入站请求 Trace 闭合或导致 Trace 树膨胀；动态 `AddLink` 也能覆盖一轮循环内多个 step 陆续到达的消息。*

#### 断点 B：单端点 JSON-RPC 与 WebSocket 长连接帧级传播（`POST /rpc`、`/ws/client`、`/ws/runner`）
- **根因**：
  1. `POST /rpc` 与 `/ws/client` 承载了约 115 个业务方法，且均**不经过** `middleware.RequireAuth`（在 handler 内部自行鉴权）。默认 `otelgin` 会把 `POST /rpc` 全部记为 `POST /rpc 200`，业务方法名与错误码被藏在 JSON body 中。
  2. WebSocket 仅在 HTTP Upgrade 握手时经过 HTTP 中间件，后续数百次 RPC 调用若继承 `r.Context()`，将全部挂在长达数小时的握手 Span 下。
- **终态解法**：
  1. **`POST /rpc` 入站**：在 `serveHTTPRPC`（`control/transport/client_ws_rpc.go:164`）解析出 `method` 并鉴权成功后，向 `r.Context()` 与当前 HTTP Server Span 注入 `org_id`、`user_id`、`rpc.method`，覆写 Span Name 为 `rpc/<method>`；业务返回 `RpcError` 时记录 `rpc.error_code`、设置 Span Status 为 Error（`-32603` 等服务端错误记 `ERROR`，客户端参数/权限类记 `WARN`），确保单端点 HTTP RPC 在应用侧 Trace 与日志中具备按方法维度的完整可见性。
  2. **`/ws/client` 入站**：在每帧 JSON-RPC 分发入口（`control/transport/client_ws_rpc.go` / `dispatchClientMethod`）使用**脱离握手 Span 的新 Context**（`trace.ContextWithSpanContext(ctx, trace.SpanContext{})` 或基于连接取消信号派生），按每次 RPC 调用开启独立的 Server Span `ws.rpc/<method>`，注入 `org_id`、`user_id`、`rpc.method`，结束时记录 `rpc.error_code` 与结构化 RPC 耗时日志。
  3. **`/ws/runner` 出站与跨 Pod 转发**：
     - 跨 Pod `/internal/runner-rpc` 转发通过 `telemetry.NewHTTPTransport` 自动携带 `traceparent` 与 `X-Request-ID`；
     - 控制面下发给 `vbot-runner` 的 `ExecuteTool` / `WorkspaceSnapshot` 创建独立子 Span `runner.rpc/<method>`（附 `runner_id`、`tool_name`、`execution_id`），并在协议参数/外层扩展位预留 `traceparent` 字段，后续与 Rust `vbot-runner`（`tracing-opentelemetry`）无缝贯通。

### 5.3 HTTP 与 RPC 协议边界及可观测性权衡（评审说明）

本节用于技术方案评审对齐，说明本仓当前 HTTP/RPC 协议划分对可观测性的影响及方案取舍：

1. **当前协议分布现状**：
   - `provisionerd` 与 `sandboxd` 均为纯 HTTP REST；
   - `controld` 仅认证跳转（`/auth/*`）、文件上传/下载/导出、外部 Webhook（`/webhooks/*`）、探针（`/healthz`）及少量历史接口（`/api/usage`、`/api/bots/:botID/memories/*`）走 HTTP REST；其余约 115 个业务接口（含 CRUD、管理后台、配置查询等）全部收口在 `POST /rpc` 与 `/ws/client` JSON-RPC 2.0。
2. **协议划分与可观测性的关系（非前提关系，但影响基础设施层可见性）**：
   - **应用层可观测性不以重构协议为前提**：通过在 `serveHTTPRPC` 与 `dispatchClientMethod` 两个统一分发点做标准化埋点（提取 `rpc.method`/`rpc.error_code`、覆写 Span Name、按错误码分级），应用内部的日志与分布式 Trace 即可达到与 REST 同等的按接口维度观测精度，无需因上可观测性而前置重构 C2 契约。
   - **网关/基础设施层的客观局限（评审需知情）**：由于常规 CRUD 与查询也走 `POST /rpc` 且统一返回 HTTP 200，应用外部的 Ingress / Nginx / Envoy / 网关限流器无法直接按业务方法做路由级指标统计、错误率告警或细粒度限流（外部视角全部聚合为 `POST /rpc 200`）；同时本仓部分能力（如记忆管理、用量）存在 REST 与 RPC 两套入口并存的历史现象。
3. **长期演进建议（不在本次可观测性改造范围内）**：
   - **真正需要 WS / 双向 RPC 的场景**：`controld <-> vbot-runner`（`/ws/runner`，NAT 后双向反向调用与流式输出）、客户端实时事件推送（`session.event`）及强状态会话控制指令（`turn.submit`/`turn.cancel`/`takeover.*`）。
   - **适合标准 HTTP REST 的场景**：无状态资源 CRUD 与管理后台（`bot.*`、`admin.*`、`skills.*`、`market.*`、`user.llm.*` 等）。若后续 C2 契约演进至大版本升级，可按此边界逐步收敛，以获得网关层零成本指标、状态码语义与路由级限流能力。

### 5.4 全链路覆盖矩阵

| 链路场景 | 入口/起点 | 机制与组件 | Span 命名与关键属性 |
| :--- | :--- | :--- | :--- |
| **HTTP REST 入站（`controld`、`provisionerd`）** | Gin 路由 | `ginmw.Trace`（`otelgin`）+ `X-Trace-ID` 回写 + `ginmw.AccessLog` | `<METHOD> <gin.FullPath()>`；跳过 `/healthz`、`/readyz` 追踪采样噪音 |
| **HTTP JSON-RPC 入站（`POST /rpc`）** | `control/transport/client_ws_rpc.go` | 在 `serveHTTPRPC` 鉴权与分发处覆写 Span Name 并注入属性 | `rpc/<method>`；`org_id`、`user_id`、`rpc.method`、`rpc.error_code` |
| **HTTP 入站（`sandboxd`）** | `cmd/sandboxd/main.go` | `telemetry.HTTPMiddleware`（`otelhttp.NewHandler`）+ 轻量 AccessLog/Recovery | `<METHOD> <path>`；`bot_id`、`op` |
| **`controld -> provisionerd`** | `sandbox-provider/api/http/client` | `telemetry.NewHTTPTransport`（`otelhttp.NewTransport` 外包薄层同步注入 `X-Request-ID`） | Client Span + `provisionerd` Server Span 串联 |
| **`controld -> peer pod`** | `control/runner/call.go` (`peerClient`) | `telemetry.NewHTTPTransport` 注入 `traceparent` + `X-Request-ID` 至 `/internal/runner-rpc` | Client Span + 对端 Server Span 自动衔接 |
| **`controld -> 外部 HTTP`** | LLM / WebSearch / Feishu / vcoder-cloud / OIDC / MCP | 统一复用 `telemetry.NewHTTPTransport` | Client Span；路径与敏感 Header 脱敏 |
| **`controld -> sandboxd`** | `control/transport/takeover_browser_rpc.go` | `telemetry.InjectHeaders(ctx)` 拼接 `curl -H 'traceparent: ...' -H 'X-Request-ID: ...'` | 串联 `tool.execute` 与 `sandboxd` `/v1/browser/do` |
| **WebSocket JSON-RPC（`/ws/client`）** | `control/transport/client_ws_rpc.go` | 脱离握手 Span，每帧开启独立 Server Span | `ws.rpc/<method>`；`org_id`、`user_id`、`rpc.method`、`rpc.error_code` |
| **WebSocket Runner（`/ws/runner`）** | `control/runner/call.go` | 每次出站调用开启子 Span（预留 `traceparent` 帧扩展） | `runner.rpc/<method>`；`runner_id`、`tool_name`、`execution_id` |
| **异步 Agent Loop** | `control/agent/loop.go` | `agent_inbox.traceparent` 持久化 + `Runtime.run` 入口 Root Span + `takeInbox` 动态 `AddLink` | `agent.run` → `agent.step` → `llm.generate` / `tool.execute` / `mcp.call` |
| **后台周期任务** | Scheduler / Memory Tidy / Hub Sync / Sandbox Reaper | 每次 Tick 开启独立 Root Span | `job.<name>`；记录处理数量与错误 |
| **数据库（GORM）** | `control/db`、`sandbox-provider/db` | `telemetry/gormotel`（官方 `gorm.io/plugin/opentelemetry/tracing` + `slog` GORM Logger） | 自动生成 SQL Span（区分 PostgreSQL / SQLite），与慢 SQL 日志共享 `trace_id` |

---

## 6. 各服务接入清单

### 6.1 `controld`
- `cmd/controld/main.go`：接入 `telemetry.Init` 与优雅关闭；替换 15 处 `log.*`。
- `control/transport/router.go`：中间件链调整为 `ginmw.Trace("controld")`（基于 `otelgin`）→ `middleware.RequestID()`（同步写 `r.Context()` 与 `X-Trace-ID`）→ `ginmw.AccessLog()` → `middleware.Recovery()` → `middleware.CORS()`。
- `control/transport/middleware/auth.go`：鉴权成功后将 `org_id`、`user_id` 注入 `r.Context()` 与当前 Span 属性。
- `control/transport/middleware/recovery.go`：改用 `slog.ErrorContext` 并向当前 Span 记录异常。
- `control/transport/client_ws_rpc.go`：
  - `serveHTTPRPC`：鉴权后注入 `org_id`/`user_id` 与 `rpc.method`，覆写 Span Name 为 `rpc/<method>`，按 `rpc.error_code` 标记 Span Status 并记录结构化 RPC 日志；
  - `/ws/client`：每帧 JSON-RPC 脱离握手 Span 开启独立 Server Span `ws.rpc/<method>`，注入租户与方法属性并记录耗时日志。
- `control/transport/takeover_browser_rpc.go`：`curl` 命令注入 `traceparent` / `X-Request-ID`。
- `control/runner/hub.go` & `control/runner/call.go`：`peerClient` 接入 `telemetry.NewHTTPTransport`，`ExecuteTool` 等调用增加 Span。
- `control/db/entity_agent.go` & `control/agent/store_inbox.go`：`agent_inbox` 增加 `traceparent` 列（`type:text;not null;default:''`），在 `(*Store).Enqueue` 中持久化。
- `control/agent/loop.go` & `runtime.go`：`Runtime.run` 入口启动 Root Span `agent.run`，`takeInbox` 消费时动态 `AddLink`，埋点 `agent.step` / `llm.generate` / `tool.execute` / `mcp.call` 并注入上下文属性。
- `control/db/dialector.go`：替换 `logger.Default` 为 `gormotel.NewLogger`，注册官方 `tracing.NewPlugin()`。

### 6.2 `provisionerd`
- `cmd/provisionerd/main.go`：接入 `telemetry.Init` 与优雅关闭；替换 4 处 `log.*`。
- `sandbox-provider/api/http/router.go`：中间件链调整为 `ginmw.Trace("provisionerd")` → `middleware.RequestID()` → `ginmw.AccessLog()` → `middleware.Recovery()` → `middleware.MaxBodyBytes`。
- `sandbox-provider/api/http/middleware/access_log.go` & `recovery.go`：迁移至 `telemetry` / `telemetry/ginmw` 结构化日志实现。
- `sandbox-provider/api/http/response/envelope.go`：`Envelope` 增加 `TraceID string \`json:"trace_id,omitempty"\``。
- `sandbox-provider/api/http/client/client.go`：默认 `http.Client` 挂载 `telemetry.NewHTTPTransport`（同时注入 `traceparent` 与 `X-Request-ID`）。
- `sandbox-provider/kubernetes/` & `sandbox-provider/docker/`：在 Create/Start/Stop/Destroy/Status 增加 Driver 子 Span。
- `sandbox-provider/db/dialector.go`：接入 `gormotel.NewLogger` 与官方 `tracing.NewPlugin()`。

### 6.3 `sandboxd`
- `cmd/sandboxd/main.go`：仅引入 `telemetry` 核心包（不引入 Gin/GORM），接入 `telemetry.Init` 与信号优雅关闭；用 `telemetry.HTTPMiddleware("sandboxd", mux)`（基于 `otelhttp.NewHandler`）包裹 `ServeMux`；`/v1/browser/do` 与 `/v1/desktop/*` 补充 `bot_id`/`op` 属性与 Span。
- `sandbox/desktop.go`：替换现有 `log.Printf` 为 `slog`。

### 6.4 全仓标准库 `log` 清理
将剩余 Go 文件中的 `log.Printf` / `log.Fatalf`（全仓共 19 个文件 54 处）统一替换为 `slog`（有 `ctx` 优先使用 `*Context` 方法），确保全仓不再混用标准库 `log`。

---

## 7. 分阶段实施计划

1. **阶段 1（底座）**：更新 `go.mod` 引入 OTel SDK 及官方插件（`otelgin`、`otelhttp`、`gorm.io/plugin/opentelemetry`），实现 `telemetry/` 核心包及 `telemetry/ginmw`、`telemetry/gormotel` 子包与单元测试（覆盖 `slog` 上下文字段提取、W3C 与 `X-Request-ID` 透传、Gin/HTTP 中间件、GORM Logger/Plugin），更新 `deps_test.go`。
2. **阶段 2（三服务接入）**：接入三个 `cmd/*/main.go`、HTTP/Gin 中间件、GORM、以及 `controld <-> provisionerd / peer pod / sandboxd` 出站透传。
3. **阶段 3（异步断点闭合与全量日志替换）**：`agent_inbox` 持久化 `traceparent` + Agent Loop 入口 Root Span 与动态 Span Link + `POST /rpc` 与 WS 帧级埋点 + 后台任务 Span，完成全仓 54 处 `log.*` 替换，同步更新 `README.md` 与 `.env.example`。

---

## 8. 验证策略

- **单元测试**：
  - `telemetry/` 单元测试验证：`trace_id`/`span_id`/业务字段自动出现在 JSON 日志中；HTTP 入站与出站正确传递 `traceparent` 与 `X-Request-ID`；未配置 OTLP Endpoint 时不报错且仍生成合法 32 位 `trace_id`。
  - `control/agent` 测试验证：`agent_inbox` 写入与读取 `traceparent` 正常，消费端 `agent.run` Span 携带对应 Span Link。
  - `go test -count=1 -race ./...` 全量通过（含 `deps_test.go` 依赖方向检查）。
- **端到端验证（真实环境）**：
  - 本地无 OTLP 后端模式启动 `controld` + `provisionerd`，发起请求验证日志 JSON 格式与跨服务 `trace_id` 一致性。
  - 配置 `OTEL_EXPORTER_OTLP_ENDPOINT` 指向 Tempo/Jaeger，验证完整 Trace 瀑布图（Client WS RPC → `agent_inbox` Span Link → `agent.run` → LLM / Tool / Provisioner / DB / Sandboxd）。
