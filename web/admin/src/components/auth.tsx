import { useQuery, useQueryClient } from '@tanstack/react-query'
import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react'
import { ApiError, clearSession, getToken, setSession, UNAUTHORIZED_EVENT } from '../api/client'
import { getMe, login as loginRequest } from '../api/queries'
import type { Me } from '../api/types'

export type AuthStatus = 'checking' | 'anonymous' | 'forbidden' | 'authenticated' | 'error'

interface AuthContextValue {
  status: AuthStatus
  user: Me | null
  /** 当前登录账号名；me 尚未返回时退回登录时记下的名字 */
  displayName: string
  login: (username: string, password: string) => Promise<string | null>
  logout: () => void
  retry: () => void
}

const AuthContext = createContext<AuthContextValue | null>(null)

export function AuthProvider({ children }: { children: ReactNode }) {
  const queryClient = useQueryClient()
  const [hasSession, setHasSession] = useState(() => Boolean(getToken()))

  // 令牌失效时（任何请求返回 401）回到未登录态
  useEffect(() => {
    const onUnauthorized = () => {
      setHasSession(false)
      void queryClient.cancelQueries({ queryKey: ['me'] })
      queryClient.removeQueries({ queryKey: ['me'] })
    }
    window.addEventListener(UNAUTHORIZED_EVENT, onUnauthorized)
    return () => window.removeEventListener(UNAUTHORIZED_EVENT, onUnauthorized)
  }, [queryClient])

  const me = useQuery({
    queryKey: ['me'],
    queryFn: getMe,
    enabled: hasSession,
    retry: false,
    staleTime: Infinity,
    refetchOnWindowFocus: false,
  })

  const status: AuthStatus = useMemo(() => {
    if (!hasSession) return 'anonymous'
    if (me.isPending) return 'checking'
    if (me.isError) return me.error instanceof ApiError && me.error.status === 401 ? 'anonymous' : 'error'
    return me.data.is_admin ? 'authenticated' : 'forbidden'
  }, [hasSession, me])

  const login = useCallback(
    async (username: string, password: string): Promise<string | null> => {
      try {
        const res = await loginRequest(username, password)
        if (!res.is_admin) return '该账号没有管理员权限'
        setSession(res.token, res.username)
        setHasSession(true)
        return null
      } catch (err) {
        return err instanceof Error ? err.message : '登录失败'
      }
    },
    [],
  )

  const logout = useCallback(() => {
    clearSession()
    queryClient.clear()
    window.location.reload()
  }, [queryClient])

  const retry = useCallback(() => void me.refetch(), [me])

  const value = useMemo<AuthContextValue>(
    () => ({
      status,
      user: me.data ?? null,
      displayName: me.data?.username || me.data?.name || (hasSession ? sessionStorage.getItem('vbot.admin.user') ?? '' : ''),
      login,
      logout,
      retry,
    }),
    [status, me.data, hasSession, login, logout, retry],
  )

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext)
  if (!ctx) throw new Error('useAuth must be used within AuthProvider')
  return ctx
}
