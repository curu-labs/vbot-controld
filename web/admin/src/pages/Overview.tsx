import { Activity, Bot, Clock, RefreshCw, Server, Users } from 'lucide-react'
import { useSystemStatus } from '../api/queries'
import { ErrorBanner } from '../components/ErrorBanner'
import { PageHeader } from '../components/PageHeader'
import { RuntimeGrid } from '../components/RuntimeGrid'
import { StatCard } from '../components/StatCard'
import { KV } from '../components/KV'
import { Button } from '../components/ui/button'
import { Card, CardBody, CardHeading } from '../components/ui/card'
import { Skeleton } from '../components/ui/skeleton'
import { cn, formatNumber, formatUptime } from '../lib/utils'

export function OverviewPage() {
  const { data, isPending, error, refetch, isFetching } = useSystemStatus()
  const m = data?.metrics
  const rt = data?.runtime
  const topUsers = data?.top_users ?? []
  const maxTokens = Math.max(1, ...topUsers.map((u) => u.tokens_7d))

  return (
    <div>
      <PageHeader
        title="系统概览"
        description="平台运行状况、用量与资源配置一览"
        actions={
          <>
            {rt && (
              <span className="hidden items-center gap-1.5 rounded-full border border-border bg-surface px-3 py-1 text-xs text-muted sm:inline-flex">
                <Clock className="size-3.5" />
                运行 {formatUptime(rt.uptime_sec)}
              </span>
            )}
            <Button onClick={() => void refetch()} disabled={isFetching}>
              <RefreshCw className={cn(isFetching && 'animate-spin')} />
              刷新
            </Button>
          </>
        }
      />

      {error && <ErrorBanner message={error instanceof Error ? error.message : '未知错误'} onRetry={() => void refetch()} />}

      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <StatCard
          label="用户"
          value={formatNumber(m?.total_users)}
          icon={Users}
          loading={isPending}
          hint={
            <>
              管理员 <span className="tnum text-foreground">{formatNumber(m?.admin_users)}</span>
              {m?.disabled_users ? (
                <>
                  {' '}
                  · 已禁用 <span className="tnum text-danger">{formatNumber(m.disabled_users)}</span>
                </>
              ) : null}
            </>
          }
        />
        <StatCard
          label="Bot"
          value={formatNumber(m?.total_bots)}
          icon={Bot}
          loading={isPending}
          hint={
            <>
              活跃会话 <span className="tnum text-foreground">{formatNumber(m?.active_sessions)}</span> / 共{' '}
              {formatNumber(m?.total_sessions)}
            </>
          }
        />
        <StatCard
          label="在线 Runner"
          value={formatNumber(m?.online_runners)}
          icon={Server}
          loading={isPending}
          hint={
            <>
              云电脑 <span className="tnum text-foreground">{formatNumber(m?.online_cloud_vms)}</span> · 桌面端{' '}
              <span className="tnum text-foreground">{formatNumber(m?.online_desktops)}</span>
            </>
          }
        />
        <StatCard
          label="待处理动作"
          value={formatNumber(m?.pending_actions)}
          icon={Activity}
          loading={isPending}
          hint={
            <>
              运行中任务 <span className="tnum text-foreground">{formatNumber(m?.running_tasks)}</span> · 定时任务{' '}
              {formatNumber(m?.enabled_schedules)}
            </>
          }
        />
      </div>

      <div className="mt-4 grid gap-4 lg:grid-cols-5">
        <Card className="lg:col-span-3">
          <CardHeading title="Token 用量" />
          <CardBody>
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-3 sm:gap-6">
              <Usage label="今日消耗" value={m?.today_tokens} loading={isPending} accent />
              <Usage label="近 7 天消耗" value={m?.tokens_7d} loading={isPending} />
              <Usage label="今日轮次" value={m?.today_turns} loading={isPending} />
            </div>
          </CardBody>
        </Card>

        <Card className="lg:col-span-2">
          <CardHeading title="近 7 天 Token 排行" />
          <CardBody className="pt-2">
            {isPending ? (
              <div className="flex flex-col gap-3">
                {Array.from({ length: 4 }).map((_, i) => (
                  <Skeleton key={i} className="h-5 w-full" />
                ))}
              </div>
            ) : topUsers.length === 0 ? (
              <p className="py-6 text-center text-sm text-muted">近 7 天暂无用量</p>
            ) : (
              <ol className="flex flex-col">
                {topUsers.slice(0, 8).map((u, i) => (
                  <li key={u.user_id} className="flex items-center gap-3 border-b border-border py-2.5 last:border-0">
                    <span className="tnum w-4 text-center text-xs text-muted">{i + 1}</span>
                    <span className="min-w-0 flex-1 truncate font-mono text-xs text-foreground" title={u.user_id}>
                      {u.user_id}
                    </span>
                    <div className="h-1 w-16 overflow-hidden rounded-full bg-surface-3 sm:hidden">
                      <div className="h-full rounded-full bg-primary/60" style={{ width: `${(u.tokens_7d / maxTokens) * 100}%` }} />
                    </div>
                    <span className="tnum text-sm text-foreground">{formatNumber(u.tokens_7d)}</span>
                  </li>
                ))}
              </ol>
            )}
          </CardBody>
        </Card>
      </div>

      <Card className="mt-4">
        <CardHeading title="运行时配置" description="来自 controld 启动参数，只读" />
        <CardBody>
          <RuntimeGrid runtime={rt} loading={isPending}>
            <KV label="会话总数">
              <span className="tnum">{formatNumber(m?.total_sessions)}</span>
            </KV>
          </RuntimeGrid>
        </CardBody>
      </Card>
    </div>
  )
}

function Usage({ label, value, loading, accent }: { label: string; value?: number; loading?: boolean; accent?: boolean }) {
  return (
    <div>
      <div className="text-xs text-muted">{label}</div>
      <div className={cn('tnum mt-1.5 text-[26px] font-semibold leading-none tracking-tight', accent ? 'text-primary' : 'text-foreground')}>
        {loading ? <Skeleton className="h-7 w-20" /> : formatNumber(value)}
      </div>
    </div>
  )
}
