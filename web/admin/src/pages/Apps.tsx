import { MoreHorizontal, Pencil, Plus, Power, RefreshCw, Search, Trash2, XCircle } from 'lucide-react'
import { useMemo, useState, type FormEvent } from 'react'
import { deleteMCPCatalogApp, saveMCPCatalogApp, toggleMCPCatalogApp, useAdminMutation, useMCPCatalog } from '../api/queries'
import type { CatalogApp, SaveCatalogAppInput } from '../api/types'
import { ErrorBanner } from '../components/ErrorBanner'
import { Field } from '../components/Field'
import { PageHeader } from '../components/PageHeader'
import { DataTable, type Column } from '../components/data-table'
import { Badge, StatusDot } from '../components/ui/badge'
import { Button } from '../components/ui/button'
import { Card, CardBody } from '../components/ui/card'
import { ConfirmDialog, Dialog, DialogClose, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '../components/ui/dialog'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger } from '../components/ui/dropdown-menu'
import { Input, Textarea } from '../components/ui/input'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '../components/ui/select'
import { Switch } from '../components/ui/switch'
import { cn } from '../lib/utils'

const APP_KINDS = [
  { value: 'mcp_http', label: 'MCP (HTTP / SSE)' },
  { value: 'http_api', label: 'HTTP API (REST / 令牌)' },
]

function normalizeAppKind(kind?: string): 'mcp_http' | 'http_api' {
  return kind === 'http_api' || kind === 'coder' ? 'http_api' : 'mcp_http'
}
const AUTH_TYPES = [
  { value: 'none', label: '无鉴权' },
  { value: 'token', label: '令牌' },
  { value: 'oauth', label: 'OAuth' },
]
const APP_SCOPES = [
  { value: 'user', label: '员工各自连接' },
  { value: 'platform', label: '平台共享（管理员配一次全员可用）' },
]

/** 编辑器草稿：headers 存为 JSON 文本，保存时再解析。 */
interface AppDraft {
  isNew: boolean
  app_id: string
  slug: string
  title: string
  description: string
  kind: string
  auth_type: CatalogApp['auth_type']
  scope: 'user' | 'platform'
  oauth_mode: 'auto' | 'manual'
  endpoint_url: string
  service_url: string
  probe_path: string
  headers_text: string
  token_header: string
  token_prefix: string
  token_hint: string
  token_create_url: string
  platform_secret: string
  has_platform_secret: boolean
  platform_secret_mask: string
  provides_text: string
  always_confirm_text: string
  oauth_authorize_url: string
  oauth_token_url: string
  oauth_token_body: string
  oauth_scopes: string
  oauth_client_id: string
  oauth_client_secret: string
  has_client_secret: boolean
  enabled: boolean
}

function draftFrom(app?: CatalogApp): AppDraft {
  if (!app) {
    return {
      isNew: true,
      app_id: '',
      slug: '',
      title: '',
      description: '',
      kind: 'mcp_http',
      auth_type: 'token',
      scope: 'user',
      oauth_mode: 'auto',
      endpoint_url: '',
      service_url: '',
      probe_path: '',
      headers_text: '{}',
      token_header: 'Authorization',
      token_prefix: 'Bearer ',
      token_hint: '',
      token_create_url: '',
      platform_secret: '',
      has_platform_secret: false,
      platform_secret_mask: '',
      provides_text: '',
      always_confirm_text: '',
      oauth_authorize_url: '',
      oauth_token_url: '',
      oauth_token_body: 'form',
      oauth_scopes: '',
      oauth_client_id: '',
      oauth_client_secret: '',
      has_client_secret: false,
      enabled: true,
    }
  }
  const normalizedKind = normalizeAppKind(app.kind)
  return {
    isNew: false,
    app_id: app.app_id,
    slug: app.slug,
    title: app.title,
    description: app.description,
    kind: normalizedKind,
    auth_type: app.auth_type === 'none' || app.auth_type === 'oauth' ? app.auth_type : 'token',
    scope: app.scope === 'platform' ? 'platform' : 'user',
    oauth_mode:
      normalizedKind === 'mcp_http' && !app.oauth_authorize_url && !app.oauth_token_url && !app.oauth_authorize_path && !app.oauth_token_path
        ? 'auto'
        : 'manual',
    endpoint_url: app.endpoint_url,
    service_url: app.service_url || '',
    probe_path: app.probe_path || '',
    headers_text: JSON.stringify(app.headers ?? {}, null, 2),
    token_header: app.token_header || 'Authorization',
    token_prefix: app.token_prefix ?? 'Bearer ',
    token_hint: app.token_hint,
    token_create_url: app.token_create_url || '',
    platform_secret: '',
    has_platform_secret: Boolean(app.has_platform_secret),
    platform_secret_mask: app.platform_secret_mask || '',
    provides_text: (app.provides ?? []).join(', '),
    always_confirm_text: (app.always_confirm ?? []).join(', '),
    oauth_authorize_url: app.oauth_authorize_url,
    oauth_token_url: app.oauth_token_url,
    oauth_token_body: app.oauth_token_body === 'json' ? 'json' : 'form',
    oauth_scopes: app.oauth_scopes,
    oauth_client_id: app.oauth_client_id,
    oauth_client_secret: '',
    has_client_secret: Boolean(app.has_client_secret),
    enabled: app.enabled,
  }
}

function AppEditor({
  draft,
  onChange,
  onSubmit,
  onClose,
  submitting,
}: {
  draft: AppDraft
  onChange: (d: AppDraft) => void
  onSubmit: (input: SaveCatalogAppInput) => void
  onClose: () => void
  submitting: boolean
}) {
  const set = (patch: Partial<AppDraft>) => onChange({ ...draft, ...patch })
  const callbackUrl = `${window.location.origin}/auth/mcp/oauth/callback`
  const probePathTrimmed = draft.probe_path.trim()
  const probePathError =
    draft.kind === 'http_api' && probePathTrimmed && (!probePathTrimmed.startsWith('/') || /\s/.test(probePathTrimmed))
      ? '探活路径必须是以 / 开头的相对路径，且不能包含空白字符'
      : null
  const valid = Boolean(draft.slug.trim()) && Boolean(draft.endpoint_url.trim()) && !probePathError
  const [headersError, setHeadersError] = useState<string | null>(null)

  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (!valid) return
    let headers: Record<string, string> = {}
    if (draft.headers_text.trim()) {
      try {
        const obj: unknown = JSON.parse(draft.headers_text)
        if (typeof obj !== 'object' || obj === null || Array.isArray(obj)) throw new Error('not an object')
        headers = Object.fromEntries(Object.entries(obj as Record<string, unknown>).map(([k, v]) => [k, String(v ?? '')]))
      } catch {
        setHeadersError('固定请求头必须是合法的 JSON 对象，例如 {"X-Custom": "value"}')
        return
      }
    }
    setHeadersError(null)
    const isAutoOAuth = draft.auth_type === 'oauth' && draft.kind === 'mcp_http' && draft.oauth_mode === 'auto'
    const splitCSV = (raw: string) =>
      raw
        .split(/[,，\n]/)
        .map((s) => s.trim())
        .filter(Boolean)
    onSubmit({
      ...(draft.app_id ? { app_id: draft.app_id } : {}),
      slug: draft.slug.trim(),
      title: draft.title.trim() || draft.slug.trim(),
      description: draft.description.trim(),
      kind: draft.kind,
      auth_type: draft.auth_type,
      scope: draft.kind === 'mcp_http' ? draft.scope : 'user',
      endpoint_url: draft.endpoint_url.trim(),
      service_url: draft.service_url.trim(),
      ...(draft.kind === 'http_api' && probePathTrimmed ? { probe_path: probePathTrimmed } : {}),
      headers,
      token_header: draft.token_header.trim() || 'Authorization',
      token_prefix: draft.token_prefix,
      token_hint: draft.token_hint.trim(),
      token_create_url: draft.token_create_url.trim(),
      provides: splitCSV(draft.provides_text),
      always_confirm: splitCSV(draft.always_confirm_text),
      oauth_authorize_url: isAutoOAuth ? '' : draft.oauth_authorize_url.trim(),
      oauth_token_url: isAutoOAuth ? '' : draft.oauth_token_url.trim(),
      oauth_token_body: draft.oauth_token_body,
      oauth_scopes: draft.oauth_scopes.trim(),
      oauth_client_id: draft.oauth_client_id.trim(),
      ...(draft.oauth_client_secret.trim() ? { oauth_client_secret: draft.oauth_client_secret.trim() } : {}),
      ...(draft.scope === 'platform' && draft.platform_secret.trim() ? { platform_secret: draft.platform_secret.trim() } : {}),
      enabled: draft.enabled,
    })
  }

  return (
    <Dialog open onOpenChange={(o) => !o && !submitting && onClose()}>
      <DialogContent className="max-h-[90vh] max-w-2xl overflow-y-auto">
        <DialogHeader>
          <DialogTitle>{draft.isNew ? '发布新应用' : `编辑 ${draft.title}`}</DialogTitle>
          <DialogDescription>登记到应用目录后，用户可在自己的应用列表中连接。</DialogDescription>
        </DialogHeader>
        <form onSubmit={submit} className="mt-5 flex flex-col gap-5">
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <Field label="标识 (slug)" htmlFor="app-slug" hint="小写字母、数字、连字符">
              <Input id="app-slug" className="font-mono" placeholder="my-mcp-server" value={draft.slug} onChange={(e) => set({ slug: e.target.value })} autoFocus />
            </Field>
            <Field label="显示名称" htmlFor="app-title">
              <Input id="app-title" placeholder="留空则用 slug" value={draft.title} onChange={(e) => set({ title: e.target.value })} />
            </Field>
            <Field label="服务协议" htmlFor="app-kind">
              <Select value={draft.kind} onValueChange={(v) => set({ kind: v })}>
                <SelectTrigger id="app-kind">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {APP_KINDS.map((k) => (
                    <SelectItem key={k.value} value={k.value}>
                      {k.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </Field>
            <Field label="鉴权方式" htmlFor="app-auth">
              <Select value={draft.auth_type} onValueChange={(v) => set({ auth_type: v as CatalogApp['auth_type'] })}>
                <SelectTrigger id="app-auth">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {AUTH_TYPES.map((a) => (
                    <SelectItem key={a.value} value={a.value}>
                      {a.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </Field>
            {draft.kind === 'mcp_http' && (
              <Field label="共享范围" htmlFor="app-scope" className="sm:col-span-2" hint="平台共享模式下，管理员配好服务地址和凭据后全员免配置可用（适合搜索、公共知识库等）">
                <Select value={draft.scope} onValueChange={(v) => set({ scope: v as 'user' | 'platform' })}>
                  <SelectTrigger id="app-scope">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {APP_SCOPES.map((s) => (
                      <SelectItem key={s.value} value={s.value}>
                        {s.label}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </Field>
            )}
          </div>
          <Field
            label="服务地址"
            htmlFor="app-endpoint"
            hint={draft.auth_type === 'oauth' ? undefined : draft.kind === 'http_api' ? 'HTTP API 服务根地址（如 https://coder.example.com）' : 'MCP 服务 URL'}
          >
            <Input
              id="app-endpoint"
              className="font-mono"
              placeholder={draft.kind === 'http_api' ? 'https://api.example.com' : 'https://mcp.example.com/mcp'}
              value={draft.endpoint_url}
              onChange={(e) => set({ endpoint_url: e.target.value })}
            />
          </Field>
          {draft.kind === 'mcp_http' && (
            <Field label="上游基础地址（可选）" htmlFor="app-service-url" hint="当 MCP 服务与主站/Git API 域名不同时填写（如 GitHub 为 https://api.github.com，侧车 gitea-mcp-server 填 Gitea 实例根地址）">
              <Input id="app-service-url" className="font-mono" placeholder="https://git.corp.internal" value={draft.service_url} onChange={(e) => set({ service_url: e.target.value })} />
            </Field>
          )}
          {draft.kind === 'http_api' && (
            <Field
              label="探活路径 (probe_path)"
              htmlFor="app-probe-path"
              hint={probePathError ?? '以 / 开头的相对路径，用于连接时校验服务地址与令牌连通性（如 /api/v2/users/me）'}
              className={probePathError ? '[&_span]:text-danger' : undefined}
            >
              <Input
                id="app-probe-path"
                className={cn('font-mono', probePathError && 'border-danger')}
                placeholder="/api/v2/users/me"
                value={draft.probe_path}
                onChange={(e) => set({ probe_path: e.target.value })}
              />
            </Field>
          )}
          <Field label="说明" htmlFor="app-desc">
            <Textarea id="app-desc" rows={2} value={draft.description} onChange={(e) => set({ description: e.target.value })} />
          </Field>
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <Field label="能力标签 (provides)" htmlFor="app-provides" hint="可选；逗号分隔（如 workspace_host, code_host, web_search）">
              <Input
                id="app-provides"
                className="font-mono"
                placeholder="workspace_host, code_host"
                value={draft.provides_text}
                onChange={(e) => set({ provides_text: e.target.value })}
              />
            </Field>
            <Field label="强制确认工具 (always_confirm)" htmlFor="app-always-confirm" hint="可选；逗号分隔，每次调用必须人工审批的工具名">
              <Input
                id="app-always-confirm"
                className="font-mono"
                placeholder="delete_repo, force_push"
                value={draft.always_confirm_text}
                onChange={(e) => set({ always_confirm_text: e.target.value })}
              />
            </Field>
          </div>

          {draft.auth_type === 'token' && (
            <div className="rounded-lg border border-border p-4">
              <div className="mb-3 text-sm font-medium text-foreground">令牌配置</div>
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <Field label="请求头名称" htmlFor="app-token-header">
                  <Input id="app-token-header" className="font-mono" value={draft.token_header} onChange={(e) => set({ token_header: e.target.value })} />
                </Field>
                <Field label="前缀" htmlFor="app-token-prefix" hint="拼在令牌前">
                  <Input id="app-token-prefix" className="font-mono" value={draft.token_prefix} onChange={(e) => set({ token_prefix: e.target.value })} />
                </Field>
                <Field label="获取令牌的说明" htmlFor="app-token-hint" className="sm:col-span-2">
                  <Input id="app-token-hint" placeholder="在服务后台 Settings → API 中生成" value={draft.token_hint} onChange={(e) => set({ token_hint: e.target.value })} />
                </Field>
                <Field label="令牌生成直达链接" htmlFor="app-token-create-url" hint="可选；员工端显示一键跳转按钮" className="sm:col-span-2">
                  <Input id="app-token-create-url" className="font-mono" placeholder="https://github.com/settings/tokens/new?scopes=repo" value={draft.token_create_url} onChange={(e) => set({ token_create_url: e.target.value })} />
                </Field>
                {draft.scope === 'platform' && (
                  <Field
                    label="平台共享令牌 / API Key"
                    htmlFor="app-platform-secret"
                    hint={draft.has_platform_secret ? `已加密保存（${draft.platform_secret_mask || '已配置'}），留空则不修改` : '使用 AES-256-GCM 加密存库，全员 AI 同事共用，保存即生效无需重启'}
                    className="sm:col-span-2"
                  >
                    <Input id="app-platform-secret" type="password" autoComplete="new-password" placeholder="填入平台共享 API Key" value={draft.platform_secret} onChange={(e) => set({ platform_secret: e.target.value })} />
                  </Field>
                )}
                <Field label="OAuth Client ID（可选）" htmlFor="app-token-oauth-id" hint="设备码登录用；保存即生效，无需重启服务" className="sm:col-span-2">
                  <Input id="app-token-oauth-id" className="font-mono" placeholder="Ov23li..." value={draft.oauth_client_id} onChange={(e) => set({ oauth_client_id: e.target.value })} />
                </Field>
              </div>
            </div>
          )}

          {draft.auth_type === 'oauth' && (
            <div className="rounded-lg border border-border p-4">
              <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                <div className="text-sm font-medium text-foreground">OAuth 配置</div>
                {draft.kind === 'mcp_http' && (
                  <div className="flex items-center gap-1 rounded-md border border-border p-0.5 text-xs">
                    <button
                      type="button"
                      className={cn('rounded px-2.5 py-1 transition-colors', draft.oauth_mode === 'auto' ? 'bg-primary text-white' : 'text-muted hover:text-foreground')}
                      onClick={() => set({ oauth_mode: 'auto' })}
                    >
                      自动发现（MCP）
                    </button>
                    <button
                      type="button"
                      className={cn('rounded px-2.5 py-1 transition-colors', draft.oauth_mode === 'manual' ? 'bg-primary text-white' : 'text-muted hover:text-foreground')}
                      onClick={() => set({ oauth_mode: 'manual' })}
                    >
                      手动端点
                    </button>
                  </div>
                )}
              </div>
              {draft.kind === 'mcp_http' && draft.oauth_mode === 'auto' ? (
                <div className="space-y-3">
                  <p className="text-xs leading-relaxed text-muted">
                    不填静态授权地址时，服务端将按 MCP Authorization 规范（RFC 9728 / RFC 8414 / PKCE / RFC 7591 DCR）自动发现并动态注册客户端，员工零配置一键授权。
                  </p>
                  <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                    <Field label="预注册 Client ID（可选）" htmlFor="app-oauth-auto-id" hint="留空走动态注册；非 DCR 服务或 GitHub 设备码可填">
                      <Input id="app-oauth-auto-id" className="font-mono" placeholder="留空自动动态注册" value={draft.oauth_client_id} onChange={(e) => set({ oauth_client_id: e.target.value })} />
                    </Field>
                    <Field label="预注册 Client Secret（可选）" htmlFor="app-oauth-auto-secret" hint={draft.has_client_secret ? '已配置，留空则不修改' : '公开 PKCE 客户端可留空'}>
                      <Input id="app-oauth-auto-secret" type="password" autoComplete="new-password" value={draft.oauth_client_secret} onChange={(e) => set({ oauth_client_secret: e.target.value })} />
                    </Field>
                  </div>
                  <div>
                    <div className="text-[13px] font-medium text-foreground">回调地址</div>
                    <div className="mt-1.5 flex items-center justify-between gap-3 rounded-md bg-surface-2 px-3 py-2">
                      <code className="truncate font-mono text-xs text-foreground-2">{callbackUrl}</code>
                      <Button type="button" variant="ghost" size="sm" onClick={() => void navigator.clipboard?.writeText(callbackUrl)}>
                        复制
                      </Button>
                    </div>
                  </div>
                </div>
              ) : (
                <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                  <Field label="授权地址" htmlFor="app-oauth-auth" hint={draft.kind === 'mcp_http' ? '留空全部端点则切换为自动发现' : 'Gitea 等自建服务留空可按服务地址自动推导'}>
                    <Input id="app-oauth-auth" className="font-mono" value={draft.oauth_authorize_url} onChange={(e) => set({ oauth_authorize_url: e.target.value })} />
                  </Field>
                  <Field label="令牌地址" htmlFor="app-oauth-token" hint={draft.kind === 'mcp_http' ? '留空全部端点则切换为自动发现' : 'Gitea 等自建服务留空可按服务地址自动推导'}>
                    <Input id="app-oauth-token" className="font-mono" value={draft.oauth_token_url} onChange={(e) => set({ oauth_token_url: e.target.value })} />
                  </Field>
                  <Field label="Client ID" htmlFor="app-oauth-id">
                    <Input id="app-oauth-id" className="font-mono" value={draft.oauth_client_id} onChange={(e) => set({ oauth_client_id: e.target.value })} />
                  </Field>
                  <Field label="Client Secret" htmlFor="app-oauth-secret" hint={draft.has_client_secret ? '已配置，留空则不修改' : undefined}>
                    <Input id="app-oauth-secret" type="password" autoComplete="new-password" value={draft.oauth_client_secret} onChange={(e) => set({ oauth_client_secret: e.target.value })} />
                  </Field>
                  <Field label="Scopes" htmlFor="app-oauth-scopes" hint="空格分隔">
                    <Input id="app-oauth-scopes" className="font-mono" value={draft.oauth_scopes} onChange={(e) => set({ oauth_scopes: e.target.value })} />
                  </Field>
                  <Field label="令牌交换格式" htmlFor="app-oauth-body">
                    <Select value={draft.oauth_token_body} onValueChange={(v) => set({ oauth_token_body: v })}>
                      <SelectTrigger id="app-oauth-body">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="form">表单 (form)</SelectItem>
                        <SelectItem value="json">JSON</SelectItem>
                      </SelectContent>
                    </Select>
                  </Field>
                  <div className="sm:col-span-2">
                    <div className="text-[13px] font-medium text-foreground">回调地址</div>
                    <div className="mt-1.5 flex items-center justify-between gap-3 rounded-md bg-surface-2 px-3 py-2">
                      <code className="truncate font-mono text-xs text-foreground-2">{callbackUrl}</code>
                      <Button type="button" variant="ghost" size="sm" onClick={() => void navigator.clipboard?.writeText(callbackUrl)}>
                        复制
                      </Button>
                    </div>
                  </div>
                </div>
              )}
            </div>
          )}

          <Field label="固定请求头 (JSON)" htmlFor="app-headers" hint={headersError ?? '例如 {"X-Custom": "value"}'} className={headersError ? '[&_span]:text-danger' : undefined}>
            <Textarea
              id="app-headers"
              rows={3}
              className={cn('font-mono text-xs', headersError && 'border-danger')}
              value={draft.headers_text}
              onChange={(e) => set({ headers_text: e.target.value })}
            />
          </Field>

          <div className="flex items-center justify-between rounded-lg border border-border px-4 py-3">
            <div>
              <div className="text-sm text-foreground">上架</div>
              <div className="text-xs text-muted">下架后用户无法新建连接，已有连接不受影响</div>
            </div>
            <Switch checked={draft.enabled} onCheckedChange={(v) => set({ enabled: v })} />
          </div>

          <DialogFooter>
            <DialogClose asChild>
              <Button type="button" variant="ghost">
                取消
              </Button>
            </DialogClose>
            <Button type="submit" variant="primary" disabled={submitting || !valid}>
              {submitting && <span className="size-3.5 animate-spin rounded-full border-2 border-current border-t-transparent" />}
              {draft.isNew ? '发布' : '保存'}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

export function AppsPage() {
  const { data, isPending, error, refetch, isFetching } = useMCPCatalog()
  const [keyword, setKeyword] = useState('')
  const [draft, setDraft] = useState<AppDraft | null>(null)
  const [deleteTarget, setDeleteTarget] = useState<CatalogApp | null>(null)

  const save = useAdminMutation(saveMCPCatalogApp, {
    success: (input) => (input.app_id ? '应用已更新' : '应用已发布'),
  })
  const toggle = useAdminMutation(({ id, enabled }: { id: string; enabled: boolean }) => toggleMCPCatalogApp(id, enabled), {
    success: ({ enabled }) => (enabled ? '已上架' : '已下架'),
  })
  const remove = useAdminMutation(deleteMCPCatalogApp, { success: '应用已删除' })

  const apps = useMemo(() => {
    const all = data?.apps ?? []
    const kw = keyword.trim().toLowerCase()
    if (!kw) return all
    return all.filter((a) =>
      [a.slug, a.title, a.description, a.kind, normalizeAppKind(a.kind), ...(a.provides ?? [])].some((v) =>
        v.toLowerCase().includes(kw),
      ),
    )
  }, [data, keyword])

  const submitDraft = (input: SaveCatalogAppInput) => save.mutate(input, { onSuccess: () => setDraft(null) })

  const columns: Column<CatalogApp>[] = [
    {
      key: 'app',
      title: '应用',
      render: (a) => (
        <div className="flex min-w-0 items-center gap-3">
          <span className="grid size-8 shrink-0 place-items-center rounded-lg bg-primary-soft text-sm font-semibold text-primary">
            {(a.title || a.slug).slice(0, 1).toUpperCase()}
          </span>
          <div className="min-w-0">
            <div className="flex items-center gap-1.5">
              <span className="truncate font-medium text-foreground">{a.title || a.slug}</span>
              <Badge>{normalizeAppKind(a.kind) === 'http_api' ? 'HTTP API (http_api)' : 'mcp_http'}</Badge>
              {a.scope === 'platform' && <Badge tone="success">平台共享</Badge>}
              {a.source === 'hub' && <Badge tone="info">Hub</Badge>}
            </div>
            <div className="truncate text-xs text-muted" title={a.endpoint_url}>
              <span className="font-mono">{a.slug}</span> · {a.description || a.endpoint_url}
            </div>
          </div>
        </div>
      ),
    },
    { key: 'auth', title: '鉴权', width: 90, render: (a) => <Badge>{AUTH_TYPES.find((t) => t.value === a.auth_type)?.label ?? a.auth_type}</Badge> },
    { key: 'conn', title: '连接数', width: 100, align: 'right', render: (a) => <span className="tnum">{a.connection_count}</span> },
    { key: 'enabled', title: '状态', width: 100, render: (a) => (a.enabled ? <StatusDot tone="success">已上架</StatusDot> : <StatusDot tone="neutral">已下架</StatusDot>) },
    {
      key: 'actions',
      title: '',
      width: 56,
      align: 'right',
      render: (a) => (
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button variant="ghost" size="icon-sm" aria-label="更多操作">
              <MoreHorizontal />
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end" className="w-40">
            <DropdownMenuItem onSelect={() => setDraft(draftFrom(a))}>
              <Pencil />
              编辑
            </DropdownMenuItem>
            <DropdownMenuItem onSelect={() => toggle.mutate({ id: a.app_id, enabled: !a.enabled })}>
              {a.enabled ? <XCircle /> : <Power />}
              {a.enabled ? '下架' : '上架'}
            </DropdownMenuItem>
            <DropdownMenuSeparator />
            <DropdownMenuItem destructive onSelect={() => setDeleteTarget(a)}>
              <Trash2 />
              删除
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      ),
    },
  ]

  return (
    <div>
      <PageHeader
        title="应用目录"
        description={`共 ${data?.apps.length ?? 0} 个应用，用户可在自己的应用列表中连接`}
        actions={
          <>
            <div className="relative">
              <Search className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted" />
              <Input className="h-9 w-56 pl-9" placeholder="搜索应用" value={keyword} onChange={(e) => setKeyword(e.target.value)} />
            </div>
            <Button onClick={() => void refetch()} disabled={isFetching}>
              <RefreshCw className={cn(isFetching && 'animate-spin')} />
              刷新
            </Button>
            <Button variant="primary" onClick={() => setDraft(draftFrom())}>
              <Plus />
              发布新应用
            </Button>
          </>
        }
      />

      {error && <ErrorBanner message={error instanceof Error ? error.message : '未知错误'} onRetry={() => void refetch()} />}

      <Card>
        <CardBody>
          <DataTable columns={columns} rows={apps} rowKey={(a) => a.app_id} bordered={false} loading={isPending} emptyTitle={keyword ? '没有匹配的应用' : '目录为空'} />
        </CardBody>
      </Card>

      {draft && (
        <AppEditor draft={draft} onChange={setDraft} onClose={() => setDraft(null)} submitting={save.isPending} onSubmit={submitDraft} />
      )}

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onOpenChange={(o) => !o && setDeleteTarget(null)}
        title={`删除应用 ${deleteTarget?.title ?? ''}？`}
        description="已建立的连接会失效，用户需要重新选择应用。"
        confirmText="删除"
        destructive
        loading={remove.isPending}
        onConfirm={() => {
          if (deleteTarget) remove.mutate(deleteTarget.app_id, { onSuccess: () => setDeleteTarget(null) })
        }}
      />
    </div>
  )
}
