import { CircleAlert, RotateCw } from 'lucide-react'

/** 页面内的加载失败提示：说明原因并提供重试。 */
export function ErrorBanner({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div className="mb-4 flex items-center gap-3 rounded-lg border border-danger/30 bg-danger-soft px-4 py-2.5 text-sm text-danger">
      <CircleAlert className="size-4 shrink-0" />
      <span className="flex-1">加载失败：{message}</span>
      {onRetry && (
        <button
          onClick={onRetry}
          className="inline-flex cursor-pointer items-center gap-1 rounded-md px-2 py-1 text-xs font-medium transition-colors hover:bg-danger/10"
        >
          <RotateCw className="size-3.5" />
          重试
        </button>
      )}
    </div>
  )
}
