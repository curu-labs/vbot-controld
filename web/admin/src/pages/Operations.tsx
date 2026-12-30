import { RefreshCw, Search } from 'lucide-react'
import { useMemo, useState } from 'react'
import { useAuditLogs, useOperations } from '../api/queries'
import type { AuditLogItem, OperationPendingAction, OperationSchedule, OperationTask } from '../api/types'
import { ErrorBanner } from '../components/ErrorBanner'
import { PageHeader } from '../components/PageHeader'
import { DataTable, type Column } from '../components/data-table'
import { Badge, StatusDot } from '../components/ui/badge'
import { Button } from '../components/ui/button'
import { Card, CardBody } from '../components/ui/card'
import { Input } from '../components/ui/input'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '../components/ui/tabs'
import { cn, formatTime } from '../lib/utils'

const userCell = (id: string) => <span className="font-mono text-xs">{id}</span>

function timeCell(ms: number) {
  return <span className="tnum text-xs text-foreground-2">{formatTime(ms)}</span>
}

const SCHEDULE_COLUMNS: Column<OperationSchedule>[] = [
  { key: 'name', title: '任务', render: (s) => <span className="font-medium text-foreground">{s.name || s.schedule_id}</span> },
  { key: 'bot', title: 'Bot', render: (s) => s.bot_name || <span className="font-mono text-xs">{s.bot_id}</span> },
  { key: 'user', title: '用户', render: (s) => userCell(s.user_id) },
  {
    key: 'when',
    title: '计划',
    render: (s) =>
      s.interval_minutes > 0 ? `每 ${s.interval_minutes} 分钟` : s.cron_expr ? <span className="font-mono text-xs">{s.cron_expr}</span> : s.once_at_ms ? '单次' : '-',
  },
  { key: 'next', title: '下次执行', width: 150, render: (s) => timeCell(s.next_run_ms) },
  { key: 'last', title: '上次结果', width: 130, render: (s) => <LastStatus status={s.last_status} at={s.last_run_ms} /> },
  {
    key: 'enabled',
    title: '状态',
    width: 90,
    render: (s) => (s.enabled ? <StatusDot tone="success">启用</StatusDot> : <StatusDot tone="neutral">停用</StatusDot>),
  },
]

function LastStatus({ status, at }: { status: string; at: number }) {
  if (!status || status === 'never') return <span className="text-xs text-muted">未执行</span>
  const tone = status === 'ok' || status === 'success' ? 'success' : status === 'running' ? 'warning' : status === 'error' || status === 'failed' ? 'danger' : 'neutral'
  return (
    <span className="flex items-center gap-2">
      <StatusDot tone={tone}>{status}</StatusDot>
      {at > 0 && <span className="text-xs text-muted">{formatTime(at)}</span>}
    </span>
  )
}

const TASK_COLUMNS: Column<OperationTask>[] = [
  { key: 'title', title: '任务', render: (t) => <span className="font-medium text-foreground">{t.title || t.handle}</span> },
  { key: 'kind', title: '类型', width: 110, render: (t) => <Badge>{t.kind}</Badge> },
  { key: 'bot', title: 'Bot', render: (t) => t.bot_name || <span className="font-mono text-xs">{t.session_id}</span> },
  { key: 'user', title: '用户', render: (t) => userCell(t.user_id) },
  {
    key: 'status',
    title: '状态',
    width: 110,
    render: (t) => <StatusDot tone={t.status === 'running' ? 'warning' : t.status === 'done' || t.status === 'completed' ? 'success' : 'neutral'}>{t.status}</StatusDot>,
  },
  { key: 'started', title: '开始', width: 150, render: (t) => timeCell(t.started_at_ms) },
  { key: 'ended', title: '结束', width: 150, render: (t) => timeCell(t.ended_at_ms) },
]

const PENDING_COLUMNS: Column<OperationPendingAction>[] = [
  { key: 'kind', title: '类型', width: 110, render: (a) => <Badge tone="warning">{a.kind}</Badge> },
  { key: 'tool', title: '工具 / 原因', render: (a) => <span className="font-medium text-foreground">{a.tool_name || a.reason || a.action_id}</span> },
  { key: 'bot', title: 'Bot', render: (a) => a.bot_name || <span className="font-mono text-xs">{a.session_id}</span> },
  { key: 'user', title: '用户', render: (a) => userCell(a.user_id) },
  { key: 'created', title: '创建时间', width: 150, render: (a) => timeCell(a.created_at_ms) },
]

function AuditTable() {
  const { data, isPending, error, refetch, isFetching } = useAuditLogs()
  const [action, setAction] = useState('')
  const [actor, setActor] = useState('')
  const [target, setTarget] = useState('')

  const logs = useMemo(() => {
    let rows = data?.logs ?? []
    const a = action.trim().toLowerCase()
    const u = actor.trim().toLowerCase()
    const t = target.trim().toLowerCase()
    if (a) rows = rows.filter((l) => l.action.toLowerCase().includes(a))
    if (u) rows = rows.filter((l) => l.actor_user_id.toLowerCase().includes(u))
    if (t) rows = rows.filter((l) => `${l.target_type} ${l.target_id}`.toLowerCase().includes(t))
    return rows
  }, [data, action, actor, target])

  const columns: Column<AuditLogItem>[] = [
    { key: 'time', title: '时间', width: 150, render: (l) => timeCell(l.created_at_ms) },
    { key: 'actor', title: '操作人', render: (l) => userCell(l.actor_user_id) },
    { key: 'action', title: '动作', render: (l) => <Badge tone="admin">{l.action}</Badge> },
    { key: 'target', title: '对象', render: (l) => (
      <span className="text-xs">
        <span className="text-muted">{l.target_type}</span> <span className="font-mono text-foreground-2">{l.target_id}</span>
      </span>
    ) },
    { key: 'detail', title: '详情', render: (l) => <Detail detail={l.detail} /> },
  ]

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center gap-2">
        <FilterInput placeholder="按动作筛选，如 user.update" value={action} onChange={setAction} />
        <FilterInput placeholder="按操作人筛选" value={actor} onChange={setActor} />
        <FilterInput placeholder="按对象筛选" value={target} onChange={setTarget} />
        <span className="ml-auto text-xs text-muted">{isFetching ? '刷新中…' : `共 ${logs.length} 条`}</span>
      </div>
      {error && <ErrorBanner message={error instanceof Error ? error.message : '未知错误'} onRetry={() => void refetch()} />}
      <DataTable columns={columns} rows={logs} rowKey={(l) => l.id} bordered={false} loading={isPending} emptyTitle="暂无审计记录" />
    </div>
  )
}

function FilterInput({ placeholder, value, onChange }: { placeholder: string; value: string; onChange: (v: string) => void }) {
  return (
    <div className="relative">
      <Search className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted" />
      <Input className="h-9 w-56 pl-9" placeholder={placeholder} value={value} onChange={(e) => onChange(e.target.value)} />
    </div>
  )
}

/** 详情列：有内容的字段逐个显示为“键: 值”小标签。 */
function Detail({ detail }: { detail: Record<string, unknown> }) {
  const entries = Object.entries(detail ?? {}).filter(([, v]) => v !== null && v !== undefined && v !== '' && typeof v !== 'object')
  if (entries.length === 0) {
    const complex = Object.entries(detail ?? {}).filter(([, v]) => typeof v === 'object')
    return complex.length ? (
      <details className="text-xs text-muted">
        <summary className="cursor-pointer">{complex.map(([k]) => k).join(', ')}</summary>
        <pre className="mt-1 max-w-xl overflow-auto rounded bg-surface-2 p-2 font-mono text-[11px] text-foreground-2">{JSON.stringify(detail, null, 2)}</pre>
      </details>
    ) : (
      <span className="text-xs text-muted">-</span>
    )
  }
  return (
    <div className="flex flex-wrap gap-1">
      {entries.map(([k, v]) => (
        <span key={k} className="rounded bg-surface-2 px-1.5 py-0.5 font-mono text-[11px] text-foreground-2">
          <span className="text-muted">{k}=</span>
          {String(v)}
        </span>
      ))}
    </div>
  )
}

export function OperationsPage() {
  const { data, isPending, error, refetch, isFetching } = useOperations()

  return (
    <div>
      <PageHeader
        title="运维与审计"
        description="定时任务、后台任务、待处理队列与操作审计"
        actions={
          <Button onClick={() => void refetch()} disabled={isFetching}>
            <RefreshCw className={cn(isFetching && 'animate-spin')} />
            刷新
          </Button>
        }
      />

      {error && <ErrorBanner message={error instanceof Error ? error.message : '未知错误'} onRetry={() => void refetch()} />}

      <Tabs defaultValue="schedules">
        <TabsList>
          <TabsTrigger value="schedules">定时任务{data && <span className="tnum text-xs text-muted">{data.schedules.length}</span>}</TabsTrigger>
          <TabsTrigger value="tasks">后台任务{data && <span className="tnum text-xs text-muted">{data.tasks.length}</span>}</TabsTrigger>
          <TabsTrigger value="pending">待处理队列{data && <span className="tnum text-xs text-muted">{data.pending_actions.length}</span>}</TabsTrigger>
          <TabsTrigger value="audit">审计日志</TabsTrigger>
        </TabsList>

        <TabsContent value="schedules" className="mt-4">
          <Card>
            <CardBody>
              <DataTable columns={SCHEDULE_COLUMNS} rows={data?.schedules ?? []} rowKey={(s) => s.schedule_id} bordered={false} loading={isPending} emptyTitle="没有定时任务" />
            </CardBody>
          </Card>
        </TabsContent>
        <TabsContent value="tasks" className="mt-4">
          <Card>
            <CardBody>
              <DataTable columns={TASK_COLUMNS} rows={data?.tasks ?? []} rowKey={(t) => t.handle} bordered={false} loading={isPending} emptyTitle="没有后台任务" />
            </CardBody>
          </Card>
        </TabsContent>
        <TabsContent value="pending" className="mt-4">
          <Card>
            <CardBody>
              <DataTable columns={PENDING_COLUMNS} rows={data?.pending_actions ?? []} rowKey={(a) => a.action_id} bordered={false} loading={isPending} emptyTitle="队列为空" />
            </CardBody>
          </Card>
        </TabsContent>
        <TabsContent value="audit" className="mt-4">
          <Card>
            <CardBody>
              <AuditTable />
            </CardBody>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  )
}
