import { LogIn, ShieldCheck, TriangleAlert, UserRound, KeyRound } from 'lucide-react'
import { useEffect, useState, type FormEvent } from 'react'
import { Navigate } from 'react-router-dom'
import { getAuthConfig } from '../api/queries'
import type { AuthConfig } from '../api/types'
import { useAuth } from '../components/auth'
import { Button } from '../components/ui/button'
import { Input } from '../components/ui/input'
import { Label } from '../components/ui/label'
import { cn } from '../lib/utils'

export function LoginPage() {
  const { status, login } = useAuth()
  const [authConfig, setAuthConfig] = useState<AuthConfig | null>(null)
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [submitting, setSubmitting] = useState(false)

  // 读取认证配置只为决定是否显示 SSO 按钮，失败不影响账号密码登录
  useEffect(() => {
    getAuthConfig()
      .then(setAuthConfig)
      .catch(() => {})
  }, [])

  if (status === 'authenticated') return <Navigate to="/" replace />
  if (status === 'forbidden') return <Navigate to="/forbidden" replace />

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    if (!username.trim() || !password) {
      setError('请输入账号和密码')
      return
    }
    setError(null)
    setSubmitting(true)
    const err = await login(username.trim(), password)
    setSubmitting(false)
    if (err) setError(err)
  }

  const localLoginEnabled = authConfig?.local_login_enabled ?? true
  const ssoEnabled = Boolean(authConfig?.sso_enabled)

  return (
    <div className="relative grid min-h-screen place-items-center overflow-hidden bg-background px-4">
      {/* 背景装饰：两团很淡的暖色光晕 */}
      <div
        aria-hidden
        className="pointer-events-none absolute -left-32 -top-32 size-[480px] rounded-full opacity-60 blur-3xl"
        style={{ background: 'radial-gradient(closest-side, var(--primary-soft), transparent)' }}
      />
      <div
        aria-hidden
        className="pointer-events-none absolute -bottom-40 -right-24 size-[520px] rounded-full opacity-50 blur-3xl"
        style={{ background: 'radial-gradient(closest-side, var(--surface-3), transparent)' }}
      />

      <div className="relative w-full max-w-[400px]">
        <div className="mb-8 flex flex-col items-center text-center">
          <div className="mb-4 grid size-12 place-items-center rounded-xl bg-primary font-serif text-2xl font-semibold text-primary-foreground shadow-sm">
            V
          </div>
          <h1 className="serif-title text-[28px] text-foreground">VBot 管理后台</h1>
          <p className="mt-1.5 text-sm text-muted">用户、机器与平台配置统一管理</p>
        </div>

        <div className="rounded-2xl border border-border bg-surface p-7 shadow-pop">
          {localLoginEnabled ? (
            <form onSubmit={submit} className="flex flex-col gap-4">
              {error && (
                <div className="flex items-start gap-2 rounded-md border border-danger/30 bg-danger-soft px-3 py-2 text-[13px] text-danger">
                  <TriangleAlert className="mt-0.5 size-4 shrink-0" />
                  <span>{error}</span>
                </div>
              )}
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="login-username">账号</Label>
                <div className="relative">
                  <UserRound className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted" />
                  <Input
                    id="login-username"
                    className="h-10 pl-9"
                    placeholder="登录账号"
                    autoComplete="username"
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    autoFocus
                  />
                </div>
              </div>
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="login-password">密码</Label>
                <div className="relative">
                  <KeyRound className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted" />
                  <Input
                    id="login-password"
                    type="password"
                    className="h-10 pl-9"
                    placeholder="密码"
                    autoComplete="current-password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                  />
                </div>
              </div>
              <Button type="submit" variant="primary" size="lg" className="mt-1 w-full" disabled={submitting}>
                {submitting ? (
                  <>
                    <span className="size-4 animate-spin rounded-full border-2 border-current border-t-transparent" />
                    登录中…
                  </>
                ) : (
                  <>
                    <LogIn />
                    登录
                  </>
                )}
              </Button>
            </form>
          ) : (
            <p className="py-4 text-center text-sm text-muted">本环境未开启账号密码登录，请使用企业 SSO。</p>
          )}

          {ssoEnabled && (
            <>
              {localLoginEnabled && (
                <div className="my-5 flex items-center gap-3 text-xs text-muted">
                  <span className="h-px flex-1 bg-border" />
                  或
                  <span className="h-px flex-1 bg-border" />
                </div>
              )}
              <Button asChild variant={localLoginEnabled ? 'secondary' : 'primary'} size="lg" className="w-full">
                <a href="/auth/login?origin=/admin">使用 {authConfig?.provider_name || '企业 SSO'} 登录</a>
              </Button>
            </>
          )}
        </div>

        <p className={cn('mt-6 flex items-center justify-center gap-1.5 text-xs text-muted', localLoginEnabled && 'opacity-80')}>
          <ShieldCheck className="size-3.5" />
          仅平台管理员可访问
        </p>
      </div>
    </div>
  )
}
