# 统一结构化日志与分布式链路追踪设计

> 状态：Reviewed（已对照代码审阅，实施基线）  
> 适用范围：本仓库三大服务域及对应二进制 —— `controld`（`control/`）、`provisionerd`（`sandbox-provider/`）、`sandboxd`（`sandbox/`）  
> 覆盖范围：本期聚焦 **Logs + Traces**；Metrics 后续在同一 `telemetry/` 包内扩展，不另起初始化入口  
> 技术选型：Go 标准库 `log/slog` + OpenTelemetry Go SDK + OTLP/HTTP（`otlptracehttp`）+ 官方埋点插件（`otelgin` / `otelhttp` / `gorm.io/plugin/opentelemetry/tracing`）

---

## 1. 背景与目标

### 1.1 现状问题
1. **日志非结构化**：全仓多处使用标准库 `log.Printf` / `log.Fatalf`，无日志级别控制、无统一 JSON Schema、无法在日志采集系统中按字段检索。
2. **上下文割裂**：`controld` 与 `provisionerd` 虽已有 `X-Request-ID` 中间件，但仅存入 Gin Context，未透传到 `r.Context()`、业务层、GORM 查询、出站 HTTP 或异步任务，日志无法按请求/会话/租户关联。
3. **跨服务与跨协议链路断层**：一次用户请求可能跨越 `Client REST -> controld -> DB agent_inbox -> 后台 Agent Loop -> peer pod -> vbot-runner -> sandboxd`，或 `controld -> provisionerd -> K8s/Docker`，目前缺少 W3C Trace Context 透传与 Span 埋点，故障排查与耗时定位困难。
4. **长连接与流式推送边界**：客户端契约 C2 已收敛为纯 HTTP REST（`/api/v1/...`）+ SSE（`GET /api/v1/sessions/:id/events`），但 SSE 长连接与 `/ws/runner` 节点双向 WS 仍需区分“建连/断连日志”与“单次调用 Span”，避免将数小时长流混入普通慢请求告警。

### 1.2 设计目标
- **云原生标准终态**：不保留旧文本日志格式兼容层，不自造追踪协议；采用 W3C `traceparent`/`tracestate` + Baggage，天然兼容未来 Rust `vbot-runner`（`tracing-opentelemetry`）、Tauri 前端、`vcoder-cloudd` 与网关 Ingress。
- **官方生态优先、依赖克制**：HTTP/Gin/GORM 埋点直接复用官方 OTel 插件，由上游维护语义约定；日志坚持纯 Go 标准库 `log/slog`（不引入 `zapslog`），导出协议收敛为 `otlptracehttp`（不引入 gRPC 依赖树，保持 `sandboxd` 镜像精简）。
- **零外部强依赖可运行**：未配置 `OTEL_EXPORTER_OTLP_ENDPOINT` 时，本地仍运行 OTel `TracerProvider` 生成合规的 W3C `trace_id`/`span_id`，实现跨服务透传和日志自动关联，仅关闭远程导出（零网络开销）。
- **闭合本仓特有异步与长连接断点**：通过 `agent_inbox` 持久化 `traceparent` + OTel Span Link 闭合多 Pod 异步消费断链；SSE 端点按长连接流处理；`/ws/runner` 按单次工具调用开启独立子 Span，避免挂在长达数小时的握手 Span 上。
- **严格遵守单向依赖边界**：通过根目录零业务依赖的叶子包 `telemetry/` 承载全部可观测能力，保持 `deps_test.go` 规定的三域隔离。

---

## 2. 总体架构与包结构

### 2.1 新增公共叶子包 `telemetry/`（核心与框架适配分层）

与 `tenant/` 同级，位于仓库根目录，零业务依赖。为避免仅依赖标准库 `net/http` 的 `sandboxd` 被迫链接 Gin（含 `sonic`/`validator`/`quic-go` 等依赖树）与 GORM，将框架适配拆分为独立子包：

```text
telemetry/
├── config.go        # Config 结构、环境变量解析、默认值与校验
├── init.go          # Init(ctx, Config) / Shutdown(ctx)：初始化全局 slog、OTel TracerProvider 与 W3C Propagator（不修改全局 http.DefaultTransport，避免类型断言 panic 与 OTLP 导出自激递归）
├── context.go       # 强类型定长结构体 TraceAttrs（request_id、org_id、user_id、session_id、bot_id、run_id、runner_id、sandbox_id、execution_id）值拷贝挂载与读取，零 map 分配、零重复键
├── slog_handler.go  # 包装 slog.Handler，自动从 ctx 提取 trace_id、span_id 与 TraceAttrs 非空字段注入日志
├── http.go          # 基于 otelhttp 的 net/http 入站包装（sandboxd）+ 统一出站 NewHTTPTransport(base)（同步注入 traceparent 与 X-Request-ID）+ Header 安全注入辅助（供 curl 透传）
├── ginmw/           # 独立子包（仅 controld / provisionerd 引入），统一收口双服务公共 Gin 中间件
│   └── gin.go       # Trace（otelgin + 长连接过滤 + X-Trace-ID 回写）、RequestID（同步写 r.Context 与响应头）、AccessLog、Recovery（支持各服务自定义错误响应回调）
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
- 新增独立规则：`if under(dir, "telemetry") && !under(rel, "telemetry")`（允许 `telemetry/ginmw`、`telemetry/gormotel` 依赖根包 `telemetry`，禁止 `telemetry` 及其子包导入仓库内任何其他包；注意不可套用 `forbidden` 表 `to == ""` 的写法，否则会误杀子包互引）。
- 放行 `control/http/middleware` 导入 `telemetry` 及子包（更新 `deps_test.go:74` 白名单判断，追加 `&& !under(rel, "telemetry")`）；`control/db` 当前规则本就不禁止导入根级叶子包 `telemetry`，无需放宽。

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
| `DB_SLOW_THRESHOLD` | `200ms` | GORM 慢查询告警阈值（`gormotel` 默认 `Warn` 级别记录慢查询与非 `ErrRecordNotFound` 错误，`LogQueries=true` 时降为 `Info` 输出全量 SQL；未调用 `telemetry.Init` 时自动回退默认值 `200ms`，避免单测零值误报） |

初始化生命周期：
- 各服务 `main()` 启动早期调用 `shutdown, err := telemetry.Init(appCtx, cfg)`。
- `Init` 设置全局 `slog.SetDefault(logger)`、`otel.SetTracerProvider(tp)` 与全局 W3C Propagator（`TraceContext` + `Baggage`）；不替换 `http.DefaultTransport`（规避 `cursor_auth.go` 对 `http.DefaultTransport.(*http.Transport)` 的类型断言 panic 及 `otlptracehttp` exporter 自身上报触发的追踪死循环），各业务出站 `http.Client` 显式挂载 `telemetry.NewHTTPTransport(base)`。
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
| 业务 | `org_id`、`user_id`、`session_id`、`bot_id`、`run_id`、`runner_id`、`sandbox_id`、`execution_id` | `telemetry.WithAttrs(ctx, ...)`（更新定长 `TraceAttrs` 结构体） | 仅在当前上下文存在且非空时输出，天然防多层挂载产生重复 JSON 键（单租部署时 `org_id` 为默认组织标识，多租时区分租户） |
| HTTP | `http.method`、`http.route`、`http.path`、`http.status`、`duration_ms`、`client_ip`、`bytes_out` | Access Log 中间件 | `http.route` 使用路由模板防指标基数爆炸 |
| RPC | `rpc.method`、`rpc.error_code` | C1 节点通道（`/ws/runner`、`/internal/runner-rpc`） | 记录控制面与 `vbot-runner` 间 JSON-RPC 调用方法与错误码 |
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
- **根因**：用户通过 `POST /api/v1/sessions/:id/turns` 提交消息时，请求协程只将消息写入 `agent_inbox` 表即返回；真正的 LLM 推理与工具调用在后台 `agent.Runtime.run` 协程中异步执行，且多副本集群下写 inbox 与消费 inbox 可能不在同一个 Pod。
- **时序约束（对照 `control/agent/loop.go:46-88`）**：`Runtime.run` 先执行 `GetSession` → `ReleaseClaims` → `recoverExecuting` → `BeforeRun`（可能触发沙箱拉起）→ `SetStatus`，进入 `for step := 0` 循环后才调用 `r.takeInbox(ctx, st)`，且一轮 `run` 可能在多个 step 中多次领取中途新到达的 inbox 消息。
- **终态解法**：
  1. **Schema 扩展**：在 `agent_inbox` 表（`control/db/entity_agent.go`）新增列 `traceparent`（`gorm:"column:traceparent;type:text;not null;default:''"`，与该表其他字符串列风格保持一致），由 GORM AutoMigrate 自动演进。
  2. **Producer 写入**：`(*Store).Enqueue`（`control/agent/store_inbox.go:37`）自动调用 `telemetry.ExtractTraceparent(ctx)` 将当前入站请求的 `traceparent` 持久化到该条 inbox 记录。
  3. **Consumer 关联**：`Runtime.run`（`control/agent/loop.go:46`）在**入口处**即启动独立 Root Span `agent.run`（覆盖 `BeforeRun` 沙箱拉起等准备阶段）；每次 `takeInbox` 领到带 `traceparent` 的条目时，解析构造 `trace.Link` 并通过 `span.AddLink(...)`（OTel Go SDK 1.28+ 支持）动态追加到当前 `agent.run`（及对应的 `agent.step`）Span 上；内部按阶段创建子 Span：`agent.step` → `llm.generate`（记录 `model`、`input_tokens`、`output_tokens`） / `tool.execute` / `mcp.call`；`keepLease`、`failRun`、`endRun` 由 `context.Background()` 改为 `context.WithoutCancel(ctx)`，在防止取消信号中断收尾的同时保持 `agent.run` Span 与 `TraceAttrs` 不断链。
  - *注：使用 Span Link 而非父子 Span，避免数分钟的长循环阻塞入站请求 Trace 闭合或导致 Trace 树膨胀；动态 `AddLink` 也能覆盖一轮循环内多个 step 陆续到达的消息。*

#### 断点 B：SSE 实时流与 `/ws/runner` 长连接（C2 SSE & C1 双向 WS）
- **根因**：
  1. 客户端事件流 `GET /api/v1/sessions/:id/events`（SSE）属于可持续数小时的长连接流，不应与普通 REST 接口混用同一个慢请求阈值，也不应在单条 SSE 握手 Span 内挂载后台业务处理。
  2. `/ws/runner` 仅在 HTTP Upgrade 握手时经过 HTTP 中间件，后续数百次节点工具调用若继承 `r.Context()`，将全部挂在握手 Span 下。
- **终态解法**：
  1. **客户端 REST 接口（`/api/v1/...`）**：由 `otelgin` 自动生成 `<METHOD> /api/v1/...` Server Span，配合 `middleware.RequireAuthJSON` / `RequireAdminJSON` 注入 `org_id`/`user_id`，天然具备路由级可观测性与标准 HTTP 状态码语义，无需任何特殊 RPC 覆写。
  2. **长连接路由过滤与 SSE 生命周期日志**：`otelgin` 过滤器显式跳过 `/healthz`、`/readyz`、`/ws/runner` 以及 SSE 事件流（注意 `otelgin.WithFilter` 接收的是实际请求路径 `r.URL.Path` 而非 Gin 路由模板，需按路径结构匹配 `strings.HasPrefix(p, "/api/v1/sessions/") && strings.HasSuffix(p, "/events")`，或使用 `otelgin.WithGinFilter` 匹配 `c.FullPath()`），避免产生持续数小时不闭合的 HTTP Server Span；`ginmw.AccessLog` 对 SSE 路由豁免普通慢请求告警，由 `serveSessionEventsSSE` 在建连与断连时记录结构化生命周期日志（携带 `request_id`、`session_id`、`after_seq`、`duration_ms`；跳过 Server Span 后不强求 `trace_id`）。
  3. **`/ws/runner` 出站与跨 Pod 转发**：
     - 跨 Pod `/internal/runner-rpc` 转发通过 `telemetry.NewHTTPTransport` 自动携带 `traceparent` 与 `X-Request-ID`；
     - 控制面下发给 `vbot-runner` 的 `ExecuteTool` / `WorkspaceSnapshot` 创建独立子 Span `runner.rpc/<method>`（附 `runner_id`、`tool_name`、`execution_id`），并在协议参数/外层扩展位预留 `traceparent` 字段，后续与 Rust `vbot-runner`（`tracing-opentelemetry`）无缝贯通。

### 5.3 全链路覆盖矩阵

| 链路场景 | 入口/起点 | 机制与组件 | Span 命名与关键属性 |
| :--- | :--- | :--- | :--- |
| **HTTP REST 入站（`controld`、`/api/v1/*`、`/auth/*`、`provisionerd`）** | Gin 路由 | `ginmw.Trace`（`otelgin`）+ `X-Trace-ID` 回写 + `ginmw.AccessLog` | `<METHOD> <gin.FullPath()>`；跳过 `/healthz`、`/readyz`、`/ws/runner` 与 SSE 事件流（按实际路径结构或 `WithGinFilter` 匹配 `FullPath`） |
| **SSE 实时事件流（`GET /api/v1/sessions/:id/events`）** | `control/http/rest_v1.go` | 长连接建连/断连结构化日志，跳过长周期 HTTP Server Span 并豁免普通慢请求告警 | 记录 `request_id`、`session_id`、`org_id`、`user_id`、`after_seq`、`duration_ms` |
| **HTTP 入站（`sandboxd`）** | `cmd/sandboxd/main.go` | `telemetry.HTTPMiddleware`（`otelhttp.NewHandler`）+ 轻量 AccessLog/Recovery | `<METHOD> <path>`；`bot_id`、`op` |
| **`controld -> provisionerd`** | `sandbox-provider/api/http/client` | `telemetry.NewHTTPTransport`（`otelhttp.NewTransport` 外包薄层同步注入 `X-Request-ID`） | Client Span + `provisionerd` Server Span 串联 |
| **`controld -> peer pod`** | `control/runner/call.go` (`peerClient`) | `telemetry.NewHTTPTransport` 注入 `traceparent` + `X-Request-ID` 至 `/internal/runner-rpc` | Client Span + 对端 Server Span 自动衔接 |
| **`controld -> 外部 HTTP`** | `control/connectors/ssrf`、`identity/sso`、`ecosystem/cursor_auth`、`connectors/channel`、`vcoder`、`sandbox-provider/docker` | 各出站 `http.Client` 显式用 `telemetry.NewHTTPTransport(base)` 包裹（保留各自 `DialContext` / `TLSClientConfig` / `Proxy` 配置，不修改全局 `http.DefaultTransport`） | Client Span；路径与敏感 Header 脱敏 |
| **`controld -> sandboxd`** | `control/service/ops.go` | `telemetry.InjectHeaders(ctx)` 经安全字符集白名单（`[A-Za-z0-9._-]`）校验后拼接 `curl -H` | 串联 `tool.execute` 与 `sandboxd` `/v1/browser/do` |
| **WebSocket Runner（`/ws/runner`）** | `control/runner/call.go` | 每次出站调用开启子 Span（预留 `traceparent` 帧扩展） | `runner.rpc/<method>`；`runner_id`、`tool_name`、`execution_id` |
| **异步 Agent Loop** | `control/agent/loop.go` | `agent_inbox.traceparent` 持久化 + `Runtime.run` 入口 Root Span + `takeInbox` 动态 `AddLink` | `agent.run` → `agent.step` → `llm.generate` / `tool.execute` / `mcp.call` |
| **后台周期任务** | Scheduler / Memory Tidy / Hub Sync / Sandbox Reaper | 每次 Tick 开启独立 Root Span | `job.<name>`；记录处理数量与错误 |
| **数据库（GORM）** | `control/db`、`sandbox-provider/db` | `telemetry/gormotel`（官方 `gorm.io/plugin/opentelemetry/tracing` + `slog` GORM Logger） | 自动生成 SQL Span（区分 PostgreSQL / SQLite），与慢 SQL 日志共享 `trace_id` |

---

## 6. 各服务接入清单

### 6.1 `controld`
- `cmd/controld/main.go`：接入 `telemetry.Init` 与优雅关闭；替换 15 处 `log.*`。
- `control/http/router.go`：中间件链统一收口到 `telemetry/ginmw` —— `ginmw.Trace("controld")`（基于 `otelgin` + 长连接过滤 + `X-Trace-ID` 回写）→ `ginmw.RequestID()`（同步写 `r.Context()`、`gin.Context` 与 `X-Request-ID`）→ `ginmw.AccessLog()` → `ginmw.Recovery(onPanic)` → `middleware.CORS()`；消除与 `provisionerd` 重复的 `RequestID` / `Recovery` 实现。
- `control/http/middleware/auth.go`：鉴权成功后将 `org_id`、`user_id` 写入 `TraceAttrs`（`r.Context()`）与当前 Span 属性。
- `control/connectors/ssrf/ssrf.go`：`NewSafeHTTPClient` 内部用 `telemetry.NewHTTPTransport(transport)` 包裹带防 DNS 重绑定 `DialContext` 的 `*http.Transport`。
- `control/identity/sso/oidc.go`、`control/ecosystem/cursor_auth.go`、`control/connectors/channel/feishu.go`、`control/vcoder/client.go`：出站 `http.Client` 显式挂载 `telemetry.NewHTTPTransport(base)`（保留各自 `TLSClientConfig` / `Proxy` 配置）。
- `control/http/rest_v1.go`：SSE 端点 `serveSessionEventsSSE` 记录建连/断连结构化日志并豁免普通慢请求告警。
- `control/service/ops.go`：`curl` 命令经安全字符集校验（仅允许 `[A-Za-z0-9._-]`）后注入 `traceparent` / `X-Request-ID`；`StartScheduler` / `TickScheduler` / `reapIdleTakeovers` 每次 Tick 启动 `job.<name>` Root Span。
- `control/service/{control_plane,hub_sync,memory_tidy,model_gateway}.go`：后台周期任务（Memory Tidy / Hub Sync）每次 Tick 启动 `job.<name>` Root Span，并替换 `log.Printf` 为 `slog`。
- `control/runner/hub.go` & `control/runner/call.go`：`peerClient` 显式挂载 `telemetry.NewHTTPTransport(nil)`，`ExecuteTool` / `WorkspaceSnapshot` 等调用增加 Span。
- `control/db/entity_agent.go` & `control/agent/store_inbox.go`：`agent_inbox` 增加 `traceparent` 列（`type:text;not null;default:''`），在 `(*Store).Enqueue` 中持久化。
- `control/agent/loop.go` & `runtime.go`：`Runtime.run` 入口启动 Root Span `agent.run`，`takeInbox` 消费时动态 `AddLink`，`keepLease` / `failRun` / `endRun` 改用 `context.WithoutCancel(ctx)` 防止收尾断链；埋点 `agent.step` / `llm.generate` / `tool.execute` / `mcp.call` 并注入上下文属性。
- `control/db/dialector.go`：替换 `logger.Default` 为 `gormotel.NewLogger`（默认 `Warn` 级别记录慢 SQL 与非 `ErrRecordNotFound` 错误，`LogQueries=true` 时输出全量 SQL），注册官方 `tracing.NewPlugin()`。

### 6.2 `provisionerd`
- `cmd/provisionerd/main.go`：接入 `telemetry.Init` 与优雅关闭；替换 4 处 `log.*`。
- `sandbox-provider/api/http/router.go`：中间件链统一收口到 `telemetry/ginmw` 并修正顺序 —— `ginmw.Trace("provisionerd")` → `ginmw.RequestID()` →（`if accessLog` 时注册 `ginmw.AccessLog()`）→ `ginmw.Recovery(onPanic)` → `middleware.MaxBodyBytes`（确保 panic 500 响应同样记录 AccessLog，同时兼容现有单测开关）。
- `sandbox-provider/api/http/middleware/{access_log,recovery,request_id}.go`：委托或收敛至 `telemetry/ginmw` 公共实现，仅保留 `provisionerd` 专属错误响应回调。
- `sandbox-provider/api/http/response/json.go`：错误响应 `ErrorBody` 保持 `request_id`，同步通过 HTTP 响应头回写 `X-Trace-ID`。
- `sandbox-provider/api/http/client/client.go`：默认 `http.Client` 挂载 `telemetry.NewHTTPTransport`（同时注入 `traceparent` 与 `X-Request-ID`）。
- `sandbox-provider/kubernetes/` & `sandbox-provider/docker/`：在 Create/Start/Stop/Destroy/Status 增加 Driver 子 Span；`docker/driver.go` 自建 `*http.Transport` 外包 `telemetry.NewHTTPTransport(tr)`。
- `sandbox-provider/service/reap_sandbox.go`：空闲沙箱回收周期任务每次 Tick 启动 `job.sandbox_reaper` Root Span。
- `sandbox-provider/db/dialector.go`：`OpenDialector` 与 `WrapSQLDB` 均接入 `gormotel.NewLogger` 与官方 `tracing.NewPlugin()`。

### 6.3 `sandboxd`
- `cmd/sandboxd/main.go`：仅引入 `telemetry` 核心包（不引入 Gin/GORM），接入 `telemetry.Init` 与信号优雅关闭；用 `telemetry.HTTPMiddleware("sandboxd", mux)`（基于 `otelhttp.NewHandler`）包裹 `ServeMux`；`/v1/browser/do` 与 `/v1/desktop/*` 补充 `bot_id`/`op` 属性与 Span。
- `sandbox/desktop.go`：替换现有 `log.Printf` 为 `slog`。

### 6.4 全仓标准库 `log` 清理
将剩余 Go 文件中的 `log.Printf` / `log.Fatalf`（全仓共 19 个文件 54 处）统一替换为 `slog`（有 `ctx` 优先使用 `*Context` 方法），确保全仓不再混用标准库 `log`。

---

## 7. 分阶段实施计划

1. **阶段 1（底座）**：更新 `go.mod` 引入 OTel SDK 及官方插件（`otelgin`、`otelhttp`、`gorm.io/plugin/opentelemetry`），实现 `telemetry/` 核心包及 `telemetry/ginmw`、`telemetry/gormotel` 子包与单元测试（覆盖 `slog` 上下文字段提取、W3C 与 `X-Request-ID` 透传、Gin/HTTP 中间件、GORM Logger/Plugin），更新 `deps_test.go`。
2. **阶段 2（三服务接入）**：接入三个 `cmd/*/main.go`、HTTP/Gin 中间件、GORM、以及 `controld <-> provisionerd / peer pod / sandboxd` 出站透传。
3. **阶段 3（异步断点闭合与全量日志替换）**：`agent_inbox` 持久化 `traceparent` + Agent Loop 入口 Root Span 与动态 Span Link + SSE 长连接日志与 `/ws/runner` 出站 Span + 后台任务 Span，完成全仓 `log.*` 替换，同步更新 `README.md` 与 `.env.example`。

---

## 8. 验证策略

- **单元测试**：
  - `telemetry/` 单元测试验证：`trace_id`/`span_id`/业务字段自动出现在 JSON 日志中；HTTP 入站与出站正确传递 `traceparent` 与 `X-Request-ID`；未配置 OTLP Endpoint 时不报错且仍生成合法 32 位 `trace_id`。
  - `control/agent` 测试验证：`agent_inbox` 写入与读取 `traceparent` 正常，消费端 `agent.run` Span 携带对应 Span Link。
  - `go test -count=1 -race ./...` 全量通过（含 `deps_test.go` 依赖方向检查）。
- **端到端验证（真实环境）**：
  - 本地无 OTLP 后端模式启动 `controld` + `provisionerd`，发起请求验证日志 JSON 格式与跨服务 `trace_id` 一致性。
  - 配置 `OTEL_EXPORTER_OTLP_ENDPOINT` 指向 Tempo/Jaeger，验证完整 Trace 瀑布图（Client REST `POST /api/v1/sessions/:id/turns` → `agent_inbox` Span Link → `agent.run` → LLM / Tool / Provisioner / DB / Sandboxd）。
