# 数字员工如何在工具缺失时继续工作

本次试点保留原有收件箱、会话与审批机制。日常讨论直接用主模型答复。遇到阻塞，优先保留已有成果，核对用户限定的来源和允许的操作。新增机制不要求用户为任务选择模式。

新增的[自主编写与部署 MCP](managed-mcp.md)覆盖公开服务检索、受限程序、隔离测试、部署授权、原任务续办、复用和撤销。

## 三种可验证的体验

| 场景 | 运行时行为 | 测试入口 |
| --- | --- | --- |
| Plane 超时，已有计划和纪要 | 将失败原因交给下一步主模型。只读失败后先暂存候选消息，若回复只有报错，给一次复查机会。未取得证据时不能声称已查看实时状态 | [错误恢复](../../control/agent/recovery_test.go) |
| 云电脑离线，用户要求整理并保存纪要 | 先处理原文。只有电脑动作需要准备设备。未派出的主电脑动作可留下恢复通知，连接恢复后重新评估。新消息或取消会让旧通知失效 | [电脑恢复](../../control/agent/computer_test.go)和[真实 Runner](../../e2e/e2e_test.go) |
| 没有现成的统计工具 | 员工自行生成声明和合成样本。平台校验后在下一步暴露具名工具，支持同一会话继续执行。保留版本和读取新数据分别确认 | [组件生命周期](../../control/agent/components_test.go)和[连接与续办](../../control/transport/component_tools_test.go) |

## 缺少外部数据时

1. `app_discover` 可以检索已启用目录、用户连接及本员工授权。目录准备只用元数据和缓存，不读取凭据。已授权的 MCP 可通过 `refresh_connection_id` 显式刷新。枚举工具本身不代表业务请求成功。
2. 对未连接的目录服务使用原有 `app_connect` 卡。凭据通过受信界面录入。连接与授权分开处理。需要时使用 `app_grant` 指定实际连接 ID。默认授权模式为询问，保留明确禁用的操作。服务端自报只读无法免除确认。
3. 有 `X-MCP-Tools` 的连接还会在本地过滤工具清单。选择的操作缺失时不发布这次清单。批准前后核对连接、账号授权与工具定义。改变端点需另建连接，更换凭据需重新授权。部分缺少绑定信息的旧审批、登录流程需要重新发起。
4. GitHub 有两个独立入口。Hub 中的 GitHub Issues MCP 使用[官方远程服务](https://github.com/github/github-mcp-server/blob/main/docs/remote-server.md)，选择 `list_issues`，需要单独连接。连接本身长期保存，实际可读仓库由用户提供的令牌限制。已有 GitHub 连接可走下方的单次只读路径，无需再连接 MCP。不会在两者间转移密钥。

## 声明式组件

以下是模型可构造的 `component_create` 参数。业务用户只需提出目标。合成数据应覆盖容易出错的条件。完整语法见[输入契约](../../control/component/schema.go)。

```json
{
  "definition": {
    "name": "open_by_topic",
    "description": "按首个标签统计六月至十一月创建且取数时仍未关闭的 Issue",
    "filters": [
      {"field": "pull_request", "op": "missing"},
      {"field": "state", "op": "eq", "value": "open"},
      {"field": "created_at", "op": "date_gte", "value": "2026-06-01"},
      {"field": "created_at", "op": "date_lt", "value": "2026-12-01"}
    ],
    "dedupe_by": "id",
    "group_by": "topic",
    "age_days": {"field": "created_at", "as_of": "2026-12-01"},
    "project": ["id", "url"],
    "sample": {
      "rows": [
        {"id": 1, "state": "open", "created_at": "2026-06-01", "topic": "A"},
        {"id": 1, "state": "open", "created_at": "2026-06-01", "topic": "A"},
        {"id": 2, "pull_request": true}
      ],
      "expected": [{"key": "A", "count": 1}]
    }
  }
}
```

- 不含 `source` 时，下一步用 `component__open_by_topic` 的 `rows` 参数处理当前获准使用的数据。定义限 32 KiB，合成样本至多 32 行，输入至多 1 MiB、5000 行、128 组。超限明确返回错误，不自动写到用户电脑。固定算子只在内存处理 JSON，无法执行任意程序、打开文件或自行发请求。
- 只有岗位允许 `component_read`（含工具列表不限的岗位）且当前 Bot 已获 GitHub 连接授权，才会提供可选的 `source`。指定 `operation=github.open_issues`、实际 `connection_id`、`repo` 和 `max_pages`（1–5）。先核对字段、排除 PR、按编号去重，再对本次读取单独申请确认。控制面逐页复核授权，按[仓库 Issues 接口](https://docs.github.com/en/rest/issues/issues#list-repository-issues)获取开放条目，只传入规定字段，直接返回计算结果。未标注主题归入空值。等待时长按每满 24 小时计算。跨页去重不能保证事务一致性，`complete=false` 时只允许报告已取样本。
- 每位员工最多挂载 8 个版本。默认随本次唤醒结束卸载。需要复用时单独以 `keep=true` 提交定义和合成测试，批准后写入当前会话、Bot 私有的 `agent_components`。不可携带 `source` 保存。取数权限、业务输入行和结果不写入组件表，工具调用和审批仍按普通会话策略留存。用 `component_inspect` 检查版本和筛选条件，日期窗口不会自动滚动。同名不能覆盖，改规则需使用新名称。用户可通过对话要求 `component_delete`，确认后删除所选版本。

## 发布和边界

- 启动时依次运行[声明式组件迁移 012](../../control/storage/migrations/012_components.sql)和[自建 MCP 迁移 014](../../control/storage/migrations/014_managed_mcp.sql)等数据库变更。先备份数据库，迁移后旧二进制会拒绝较新的数据库版本。要停用组件可在所有控制面实例设置 `VBOT_DISABLE_COMPONENTS=true` 并重启。存量记录保留，停止新建、挂载和调用。MCP 目录与刷新独立于这一开关。
- 更新 Hub 目录后，新建员工采用新岗位指令。已创建员工继续保留自己的指令、权限和记忆，共享运行时与公共技能的改动会生效。桌面端同步更新能力提示和审批卡。
- 声明式统计的内置数据源仍为 GitHub。其他公开服务可用自建 MCP 工具接入。当前未开放任意原生代码、常驻服务托管或跨用户分享。受阻回复复查只覆盖可识别的简单失败。写入结果未确认时按规范化参数阻止同次唤醒内重复提交，不能代替外部系统的业务幂等。用户在审批后用自然语言更改原委托、跨轮多项委托并行和条件通知仍需进一步的版本关联。
- 脚本模型验证控制面可达路径、证据与授权，不能推算真实模型的任务成功率。上线前仍需固定案例做模型对照，在目标环境验证 PostgreSQL、多实例与实际服务。
