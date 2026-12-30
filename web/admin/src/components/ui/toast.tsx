import { CheckCircle2, Info, TriangleAlert, X } from 'lucide-react'
import { useSyncExternalStore } from 'react'
import { createPortal } from 'react-dom'
import { cn } from '../../lib/utils'

type ToastVariant = 'success' | 'error' | 'info'
interface ToastItem {
  id: number
  title: string
  variant: ToastVariant
}

const TOAST_TTL_MS = 4000
let items: ToastItem[] = []
let seq = 0
const listeners = new Set<() => void>()

function emit() {
  listeners.forEach((l) => l())
}

export function toast(title: string, variant: ToastVariant = 'success') {
  const id = ++seq
  items = [...items.slice(-3), { id, title, variant }]
  emit()
  window.setTimeout(() => dismiss(id), TOAST_TTL_MS)
}

export function dismiss(id: number) {
  items = items.filter((t) => t.id !== id)
  emit()
}

const ICONS: Record<ToastVariant, typeof CheckCircle2> = { success: CheckCircle2, error: TriangleAlert, info: Info }

export function Toaster() {
  const toasts = useSyncExternalStore(
    (cb) => {
      listeners.add(cb)
      return () => listeners.delete(cb)
    },
    () => items,
  )
  return createPortal(
    <div className="pointer-events-none fixed bottom-5 right-5 z-[100] flex w-[340px] max-w-[calc(100vw-2rem)] flex-col gap-2">
      {toasts.map((t) => {
        const Icon = ICONS[t.variant]
        return (
          <div
            key={t.id}
            role="status"
            className={cn(
              'pointer-events-auto flex animate-rise-in items-start gap-2.5 rounded-lg border border-border bg-surface px-3.5 py-3 text-sm shadow-pop',
              t.variant === 'error' && 'border-danger/40',
            )}
          >
            <Icon
              className={cn(
                'mt-0.5 size-4 shrink-0',
                t.variant === 'success' && 'text-success',
                t.variant === 'error' && 'text-danger',
                t.variant === 'info' && 'text-info',
              )}
            />
            <p className="flex-1 leading-snug text-foreground">{t.title}</p>
            <button
              onClick={() => dismiss(t.id)}
              className="rounded p-0.5 text-muted transition-colors hover:bg-surface-2 hover:text-foreground"
            >
              <X className="size-3.5" />
            </button>
          </div>
        )
      })}
    </div>,
    document.body,
  )
}
