import type { LucideIcon } from 'lucide-react'
import type { ReactNode } from 'react'
import { cn } from '../lib/utils'
import { Skeleton } from './ui/skeleton'

/** 指标卡：标签 + 大数字 + 可选的补充说明。 */
export function StatCard({
  label,
  value,
  icon: Icon,
  hint,
  loading,
  className,
}: {
  label: string
  value: ReactNode
  icon?: LucideIcon
  hint?: ReactNode
  loading?: boolean
  className?: string
}) {
  return (
    <div className={cn('rounded-card border border-border bg-surface p-5 shadow-card', className)}>
      <div className="flex items-center justify-between">
        <span className="text-xs font-medium text-muted">{label}</span>
        {Icon && <Icon className="size-4 text-muted/70" />}
      </div>
      <div className="tnum mt-2 text-[28px] font-semibold leading-none tracking-tight text-foreground">
        {loading ? <Skeleton className="h-7 w-16" /> : value}
      </div>
      {hint && <div className="mt-2 text-xs text-muted">{hint}</div>}
    </div>
  )
}
