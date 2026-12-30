import { CircleCheck } from 'lucide-react'
import type { ReactNode } from 'react'
import { cn } from '../lib/utils'

/** 只读的“标签 + 值”信息格，用于运行时配置这类展示区。 */
export function KV({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex min-w-0 flex-col gap-1">
      <span className="text-xs text-muted">{label}</span>
      <span className="break-all text-sm text-foreground">{children}</span>
    </div>
  )
}

/** 开 / 关状态标记：开启为成功色，关闭为次要文字色。 */
export function Flag({ on, onText = '开启', offText = '关闭' }: { on: boolean; onText?: string; offText?: string }) {
  return (
    <span className={cn('inline-flex items-center gap-1.5', on ? 'text-success' : 'text-muted')}>
      <CircleCheck className="size-3.5" />
      {on ? onText : offText}
    </span>
  )
}
