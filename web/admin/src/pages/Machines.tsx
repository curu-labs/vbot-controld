import { Laptop, MoreHorizontal, Power, RefreshCw, Search, Server } from 'lucide-react'
import { useMemo, useState } from 'react'
import { controlMachine, useAdminMutation, useMachines } from '../api/queries'
import type { MachineItem, RunnerSummary } from '../api/types'
import { ErrorBanner } from '../components/ErrorBanner'
import { PageHeader } from '../components/PageHeader'
import { DataTable, type Column } from '../components/data-table'
import { StatusDot } from '../components/ui/badge'
import { Button } from '../components/ui/button'
import { Card, CardBody, CardHeading, CardHeader } from '../components/ui/card'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from '../components/ui/dropdown-menu'
import { Input } from '../components/ui/input'
import { cn, formatTime } from '../lib/utils'
import { KV } from '../components/KV'

const MACHINE_STATUS: Record<string, { label: string; tone: 'success' | 'warning' | 'danger' | 'neutral' }> = {
  running: { label: '运行中', tone: 'success' },
  ready: { label: '就绪', tone: 'success' },
  starting: { label: '启动中', tone: 'warning' },
  stopping: { label: '休眠中', tone: 'warning' },
  stopped: { label: '已休眠', tone: 'neutral' },
  failed: { label: '异常', tone: 'danger' },
}

function machineBadge(m: MachineItem) {
  const st = MACHINE_STATUS[m.status] ?? { label: m.status || '未知', tone: 'neutral' as const }
  return <StatusDot tone={st.tone}>{st.label}</StatusDot>
}

const isAwake = (m: MachineItem) => m.status === 'running' || m.status === 'ready'

export function MachinesPage() {
  const { data, isPending, error, refetch, isFetching } = useMachines()
  const [keyword, setKeyword] = useState('')

  const control = useAdminMutation(
    ({ id, action }: { id: string; action: 'start' | 'stop' }) => controlMachine(id, action),
    { success: ({ action }) => (action === 'start' ? '已发出唤醒指令' : '已休眠云电脑') },
  )

  const machines = useMemo(() => {
    const all = data?.machines ?? []
    const kw = keyword.trim().toLowerCase()
    if (!kw) return all
    return all.filter((m) => [m.sandbox_id, m.owner_user_id, m.workspace_dir].some((v) => v.toLowerCase().includes(kw)))
  }, [data, keyword])

  const columns: Column<MachineItem>[] = [
    {
      key: 'sandbox',
      title: '沙箱 ID',
      render: (m) => (
        <div className="min-w-0">
          <div className="truncate font-mono text-xs text-foreground" title={m.sandbox_id}>
            {m.sandbox_id}
          </div>
          <div className="mt-0.5 flex items-center gap-1.5 text-xs text-muted">
            {m.persistent && <span className="rounded bg-surface-2 px-1 py-0.5 text-[10px] text-foreground-2">常驻</span>}
            {m.image && (
              <span className="truncate" title={m.image}>
                {m.image}
              </span>
            )}
            {m.image_outdated && <span className="text-warning">镜像待更新</span>}
          </div>
        </div>
      ),
    },
    {
      key: 'owner',
      title: '所属用户',
      render: (m) => <span className="font-mono text-xs">{m.owner_user_id}</span>,
    },
    {
      key: 'status',
      title: '状态',
      width: 120,
      render: machineBadge,
    },
    {
      key: 'last_active',
      title: '最近活跃',
      width: 150,
      render: (m) => <span className="tnum text-xs text-foreground-2">{formatTime(m.last_active_ms)}</span>,
    },
    {
      key: 'expires',
      title: '到期',
      width: 150,
      render: (m) => <span className="tnum text-xs text-foreground-2">{formatTime(m.expires_at_ms)}</span>,
    },
    {
      key: 'actions',
      title: '',
      width: 56,
      align: 'right',
      render: (m) => (
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button variant="ghost" size="icon-sm" aria-label="机器操作">
              <MoreHorizontal />
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end" className="w-36">
            <DropdownMenuItem disabled={isAwake(m) || control.isPending} onSelect={() => control.mutate({ id: m.sandbox_id, action: 'start' })}>
              <Power />
              唤醒
            </DropdownMenuItem>
            <DropdownMenuItem disabled={!isAwake(m) || control.isPending} onSelect={() => control.mutate({ id: m.sandbox_id, action: 'stop' })}>
              <Power />
              休眠
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      ),
    },
  ]

  const runnerColumns: Column<RunnerSummary>[] = [
    {
      key: 'id',
      title: 'Runner ID',
      render: (r) => (
        <div className="min-w-0">
          <div className="truncate font-mono text-xs" title={r.runner_id}>
            {r.runner_id}
          </div>
          <div className="truncate text-xs text-muted" title={r.workspace_root}>
            {r.hostname}
            {r.hostname && r.workspace_root ? ' · ' : ''}
            {r.workspace_root}
          </div>
        </div>
      ),
    },
    {
      key: 'owner',
      title: '所属用户',
      render: (r) => <span className="font-mono text-xs">{r.owner_user_id}</span>,
    },
    {
      key: 'mode',
      title: '类型',
      width: 110,
      render: (r) => (
        <span className="inline-flex items-center gap-1.5 text-xs text-foreground-2">
          {r.mode === 'cloud_vm' ? <Server className="size-3.5 text-muted" /> : <Laptop className="size-3.5 text-muted" />}
          {r.mode === 'cloud_vm' ? '云电脑' : '桌面端'}
        </span>
      ),
    },
    {
      key: 'env',
      title: '主机 / 系统',
      render: (r) => (
        <span className="text-xs text-foreground-2">
          {[r.os, r.arch].filter(Boolean).join(' / ') || '-'}
        </span>
      ),
    },
    {
      key: 'version',
      title: '版本',
      width: 120,
      render: (r) => <span className="font-mono text-xs">{r.runner_version || '-'}</span>,
    },
    {
      key: 'seen',
      title: '最近在线',
      width: 150,
      render: (r) => <span className="tnum text-xs text-foreground-2">{formatTime(r.last_seen_ms)}</span>,
    },
  ]

  return (
    <div>
      <PageHeader
        title="云电脑与 Runner"
        description="沙箱驱动与当前在线执行节点"
        actions={
          <Button onClick={() => void refetch()} disabled={isFetching}>
            <RefreshCw className={cn(isFetching && 'animate-spin')} />
            刷新
          </Button>
        }
      />

      {error && <ErrorBanner message={error instanceof Error ? error.message : '未知错误'} onRetry={() => void refetch()} />}

      <div className="mb-6 grid grid-cols-2 gap-4 lg:grid-cols-4">
        <KV label="沙箱驱动">{data?.driver || '未启用'}</KV>
        <KV label="目标镜像">
          <span className="truncate font-mono text-xs" title={data?.desired_image}>
            {data?.desired_image || '-'}
          </span>
        </KV>
        <KV label="云电脑数量">
          <span className="tnum">{machines.length}</span>
        </KV>
        <KV label="在线 Runner">
          <span className="tnum">{data?.runners.length ?? 0}</span>
        </KV>
      </div>

      <Card>
        <CardHeader>
          <CardHeading title="云电脑" />
          <div className="relative">
            <Search className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted" />
            <Input className="h-9 w-64 pl-9" placeholder="搜索沙箱 ID 或用户" value={keyword} onChange={(e) => setKeyword(e.target.value)} />
          </div>
        </CardHeader>
        <CardBody>
          <DataTable
            columns={columns}
            rows={machines}
            rowKey={(m) => m.sandbox_id}
            loading={isPending}
            emptyTitle={data?.driver ? '当前没有云电脑' : '未启用沙箱驱动'}
            emptyDescription={data?.driver ? undefined : '启动 controld 时需配置 VBOT_SANDBOX_DRIVER'}
          />
        </CardBody>
      </Card>

      <Card className="mt-6">
        <CardHeading title="在线 Runner" description="已连接到当前 controld 的执行节点，只读" />
        <CardBody>
          <DataTable columns={runnerColumns} rows={data?.runners ?? []} rowKey={(r) => r.runner_id} loading={isPending} emptyTitle="暂无在线 Runner" />
        </CardBody>
      </Card>
    </div>
  )
}
