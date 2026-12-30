import type { ReactNode } from 'react'
import { cn } from '../lib/utils'
import { Skeleton } from './ui/skeleton'
import { TBody, TD, TH, THead, TR } from './ui/table'

export interface Column<T> {
  key: string
  title: ReactNode
  /** 列宽，支持数字(px)或任意 CSS 宽度字符串 */
  width?: number | string
  align?: 'left' | 'right' | 'center'
  className?: string
  render: (row: T) => ReactNode
}

/**
 * 轻量表格：统一表头/行样式，内置加载骨架与空态。
 * 数据量由后端一次返回（后台列表都不分页或简单分页），不做虚拟滚动。
 */
export function DataTable<T>({
  columns,
  rows,
  rowKey,
  loading = false,
  emptyTitle = '暂无数据',
  emptyDescription,
  bordered = true,
  className,
}: {
  columns: Column<T>[]
  rows: T[]
  rowKey: (row: T) => string
  loading?: boolean
  emptyTitle?: string
  emptyDescription?: string
  /** 放在 Card 里时关掉自带边框，避免双线 */
  bordered?: boolean
  className?: string
}) {
  const skeletonRows = Math.min(Math.max(rows.length, 3), 6)

  return (
    <div className={cn('overflow-hidden', bordered && 'rounded-lg border border-border', className)}>
      <div className="overflow-x-auto">
        <table className="w-full border-collapse text-sm">
          <THead>
            <tr>
              {columns.map((col) => (
                <TH
                  key={col.key}
                  style={{ width: col.width }}
                  className={cn(col.align === 'right' && 'text-right', col.align === 'center' && 'text-center', col.className)}
                >
                  {col.title}
                </TH>
              ))}
            </tr>
          </THead>
          <TBody>
            {loading
              ? Array.from({ length: skeletonRows }).map((_, i) => (
                  <TR key={`s-${i}`} className="hover:bg-transparent">
                    {columns.map((col) => (
                      <TD key={col.key} className={cn(col.align === 'right' && 'text-right')}>
                        <Skeleton className="h-4 w-3/4" />
                      </TD>
                    ))}
                  </TR>
                ))
              : rows.map((row) => (
                  <TR key={rowKey(row)}>
                    {columns.map((col) => (
                      <TD
                        key={col.key}
                        className={cn(col.align === 'right' && 'text-right', col.align === 'center' && 'text-center', col.className)}
                      >
                        {col.render(row)}
                      </TD>
                    ))}
                  </TR>
                ))}
          </TBody>
        </table>
      </div>
      {!loading && rows.length === 0 && (
        <div className="flex flex-col items-center gap-1 border-t border-border px-6 py-12 text-center">
          <p className="text-sm font-medium text-foreground">{emptyTitle}</p>
          {emptyDescription && <p className="text-xs text-muted">{emptyDescription}</p>}
        </div>
      )}
    </div>
  )
}
