/**
 * 登录态与统一请求入口。
 * 令牌存 sessionStorage：关掉标签页即失效，后台只开一个标签页时体验最接近“会话”。
 */
const TOKEN_KEY = 'vbot.admin.token'
const USER_KEY = 'vbot.admin.user'

/** 令牌失效（401）时广播此事件，鉴权层收到后回到登录页。 */
export const UNAUTHORIZED_EVENT = 'vbot:unauthorized'

export class ApiError extends Error {
  constructor(
    public readonly status: number,
    message: string,
  ) {
    super(message)
  }
}

export function getToken(): string {
  return sessionStorage.getItem(TOKEN_KEY) ?? ''
}

export function getLoginUsername(): string {
  return sessionStorage.getItem(USER_KEY) ?? ''
}

export function setSession(token: string, username: string): void {
  sessionStorage.setItem(TOKEN_KEY, token)
  sessionStorage.setItem(USER_KEY, username)
}

export function clearSession(): void {
  sessionStorage.removeItem(TOKEN_KEY)
  sessionStorage.removeItem(USER_KEY)
}

/**
 * SSO 登录回跳：controld 把令牌放在 URL 的 # 后面（#vcoder_jwt=...&vcoder_user=...）。
 * 启动时读一次存进 sessionStorage，再把地址栏里的这段清掉，避免复制链接时泄露令牌。
 */
export function consumeSsoFragment(): void {
  const hash = window.location.hash
  if (!hash.includes('vcoder_jwt=')) return
  const params = new URLSearchParams(hash.slice(1))
  const jwt = params.get('vcoder_jwt')
  if (jwt) setSession(jwt, params.get('vcoder_name') || params.get('vcoder_user') || '')
  window.history.replaceState(null, '', window.location.pathname + window.location.search)
}

/** 统一请求入口：自动带 Bearer 令牌，401 时清空本地登录态并广播。 */
export async function api<T>(path: string, init?: RequestInit): Promise<T> {
  const headers = new Headers(init?.headers)
  const token = getToken()
  if (token) headers.set('Authorization', `Bearer ${token}`)
  if (init?.body) headers.set('Content-Type', 'application/json')

  const res = await fetch(path, { ...init, headers })
  if (!res.ok) {
    if (res.status === 401) {
      clearSession()
      window.dispatchEvent(new Event(UNAUTHORIZED_EVENT))
    }
    let message = `${res.status} ${res.statusText}`
    try {
      const body = await res.json()
      if (body?.message) message = body.message
      else if (typeof body?.error === 'string') message = body.error
    } catch {
      // 非 JSON 响应，保留默认提示
    }
    throw new ApiError(res.status, message)
  }
  const text = await res.text()
  return (text ? JSON.parse(text) : undefined) as T
}
