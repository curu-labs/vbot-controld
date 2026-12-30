import { Cloud, Cpu, Database, Shield } from 'lucide-react'
import type { ReactNode } from 'react'
import type { RuntimeInfo } from '../api/types'
import { formatTime, formatUptime } from '../lib/utils'
import { KV, Flag } from './KV'
import { Skeleton } from './ui/skeleton'

/** controld 启动参数（只读）的网格展示；children 会作为额外的格子追加在末尾。 */
export function RuntimeGrid({ runtime: rt, loading, children }: { runtime: RuntimeInfo | undefined; loading: boolean; children?: ReactNode }) {
  if (loading) {
    return (
      <div className="grid grid-cols-2 gap-x-6 gap-y-5 md:grid-cols-3 lg:grid-cols-5">
        {Array.from({ length: 10 }).map((_, i) => (
          <Skeleton key={i} className="h-10" />
        ))}
      </div>
    )
  }
  return (
    <div className="grid grid-cols-2 gap-x-6 gap-y-5 md:grid-cols-3 lg:grid-cols-5">
      <KV label="启动时间">
        {formatTime(rt?.started_at_ms)}
        <span className="block text-xs text-muted">已运行 {formatUptime(rt?.uptime_sec)}</span>
      </KV>
      <KV label="数据库">
        <span className="inline-flex items-center gap-1.5">
          <Database className="size-3.5 text-muted" />
          {rt?.db_driver || '-'}
        </span>
        <span className="block text-xs text-muted">
          Redis <Flag on={Boolean(rt?.redis_enabled)} />
        </span>
      </KV>
      <KV label="云电脑">
        <span className="inline-flex items-center gap-1.5">
          <Cloud className="size-3.5 text-muted" />
          {rt?.sandbox_driver || '未启用'}
        </span>
        <span className="block text-xs text-muted">
          空闲回收 {rt?.sandbox_idle_ttl_sec ?? 0}s · 每人上限 {rt?.max_sandboxes_per_user ?? 0}
        </span>
      </KV>
      <KV label="模型服务">
        <span className="inline-flex items-center gap-1.5">
          <Cpu className="size-3.5 text-muted" />
          {rt?.provider_kind || '-'}
        </span>
        <span className="block truncate text-xs text-muted" title={rt?.llm_base_url}>
          默认 {rt?.default_model || '-'}
        </span>
      </KV>
      <KV label="登录方式">
        <span className="inline-flex items-center gap-1.5">
          <Shield className="size-3.5 text-muted" />
          {rt?.oidc_enabled ? rt.oidc_provider_name || 'SSO' : '仅账号密码'}
        </span>
        <span className="block text-xs text-muted">
          Web 搜索 <Flag on={Boolean(rt?.websearch_enabled)} />
        </span>
      </KV>
      <KV label="模型 Base URL">
        <span className="font-mono text-xs" title={rt?.llm_base_url}>
          {rt?.llm_base_url || '-'}
        </span>
        <span className="block text-xs text-muted">
          压缩 {rt?.compact_model || '-'} · 记忆 {rt?.memory_model || '-'}
        </span>
      </KV>
      <KV label="可选模型">
        <span className="tnum">{rt?.catalog_models?.length ?? 0}</span>
        <span className="block truncate text-xs text-muted" title={rt?.catalog_models?.join(', ')}>
          {rt?.catalog_models?.join(', ') || '-'}
        </span>
      </KV>
      <KV label="私有 MCP">
        <Flag on={Boolean(rt?.allow_private_mcp)} onText="允许" offText="禁止" />
      </KV>
      <KV label="网页托管">
        <Flag on={Boolean(rt?.web_hosted)} onText="启用" offText="未启用" />
      </KV>
      <KV label="开发 SSO">
        <Flag on={Boolean(rt?.dev_sso)} onText="开启" offText="关闭" />
      </KV>
      {children}
    </div>
  )
}
