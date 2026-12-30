import type { ReactNode } from 'react'

/** 页面标题区：左侧标题 + 说明，右侧操作按钮。 */
export function PageHeader({
  title,
  description,
  actions,
  className,
}: {
  title: ReactNode
  description?: ReactNode
  actions?: ReactNode
  className?: string
}) {
  return (
    <div className={`mb-6 flex flex-wrap items-end justify-between gap-4 ${className ?? ''}`}>
      <div>
        <h2 className="serif-title text-2xl text-foreground">{title}</h2>
        {description && <p className="mt-1 text-sm text-muted">{description}</p>}
      </div>
      {actions && <div className="flex items-center gap-2">{actions}</div>}
    </div>
  )
}
