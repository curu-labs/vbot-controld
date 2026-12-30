import type { ReactNode } from 'react'
import { Input } from './ui/input'
import { Label } from './ui/label'

/** 表单字段：标签 + 可选提示 + 控件。 */
export function Field({
  label,
  hint,
  htmlFor,
  children,
  className,
}: {
  label: string
  hint?: ReactNode
  htmlFor?: string
  children: ReactNode
  className?: string
}) {
  return (
    <div className={`flex flex-col gap-1.5 ${className ?? ''}`}>
      <div className="flex items-center justify-between">
        <Label htmlFor={htmlFor}>{label}</Label>
        {hint && <span className="text-xs text-muted">{hint}</span>}
      </div>
      {children}
    </div>
  )
}

/** 数字输入框：统一用 parseInt，非法输入回传 0 方便校验。 */
export function NumberInput({
  value,
  onChange,
  min,
  max,
  ...rest
}: Omit<React.InputHTMLAttributes<HTMLInputElement>, 'value' | 'onChange' | 'min' | 'max'> & {
  value: number
  onChange: (n: number) => void
  min?: number
  max?: number
}) {
  return (
    <Input
      type="number"
      inputMode="numeric"
      min={min}
      max={max}
      value={Number.isNaN(value) ? '' : value}
      onChange={(e) => onChange(parseInt(e.target.value, 10))}
      {...rest}
    />
  )
}
