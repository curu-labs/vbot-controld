import { MoreHorizontal, Pencil, Plus, Power, Star, Trash2, XCircle } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { deleteRemoteTaskEngine, saveRemoteTaskEngine, toggleRemoteTaskEngine, useAdminMutation, useRemoteTaskEngines } from '../api/queries'
import type { RemoteTaskEngine, SaveRemoteTaskEngineInput } from '../api/types'
import { cn, formatTime } from '../lib/utils'
import { ErrorBanner } from './ErrorBanner'
import { Field } from './Field'
import { DataTable, type Column } from './data-table'
import { Badge, StatusDot } from './ui/badge'
import { Button } from './ui/button'
import { Card, CardBody, CardHeading } from './ui/card'
import { ConfirmDialog, Dialog, DialogClose, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from './ui/dialog'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger } from './ui/dropdown-menu'
import { Input } from './ui/input'
import { Switch } from './ui/switch'

const SLUG_RE = /^[a-z0-9]+([_-][a-z0-9]+)*$/
const DEFAULTS = {
  service_token_header: 'X-Service-Token',
  workspaces_path: '/v1/workspaces',
  webhook_sig_header: 'X-VBot-Signature',
  workspace_capability: 'workspace_host',
  code_host_capability: 'code_host',
}

const ADV_FIELDS: [keyof typeof DEFAULTS, string, string][] = [
  ['service_token_header', '服务令牌请求头', `默认 ${DEFAULTS.service_token_header}`],
  ['workspaces_path', '工作区列表路径', `默认 ${DEFAULTS.workspaces_path}`],
  ['webhook_sig_header', 'Webhook 签名请求头', `默认 ${DEFAULTS.webhook_sig_header}`],
  ['workspace_capability', '工作区宿主能力', `匹配 provides，默认 ${DEFAULTS.workspace_capability}`],
  ['code_host_capability', '代码托管能力', `匹配 provides，默认 ${DEFAULTS.code_host_capability}`],
]

const isHttpUrl = (raw: string, strictWebhook = false) => {
  try {
    const u = new URL(raw)
    if ((u.protocol !== 'http:' && u.protocol !== 'https:') || !u.hostname) return false
    return strictWebhook ? !u.username && !u.password && !u.search && !u.hash : Boolean(u.host)
  } catch {
    return false
  }
}

const EMPTY_DRAFT = {
  isNew: true,
  engine_id: '',
  slug: '',
  title: '',
  base_url: '',
  ...DEFAULTS,
  service_token: '',
  has_service_token: false,
  service_token_mask: '',
  clear_service_token: false,
  webhook_url: '',
  webhook_secret: '',
  has_webhook_secret: false,
  webhook_secret_mask: '',
  enabled: true,
  is_default: false,
}
type EngineDraft = typeof EMPTY_DRAFT

const draftFrom = (e?: RemoteTaskEngine): EngineDraft =>
  e
    ? {
        ...EMPTY_DRAFT,
        isNew: false,
        engine_id: e.engine_id,
        slug: e.slug,
        title: e.title,
        base_url: e.base_url,
        service_token_header: e.service_token_header || DEFAULTS.service_token_header,
        has_service_token: Boolean(e.has_service_token),
        service_token_mask: e.service_token_mask || '',
        workspaces_path: e.workspaces_path || DEFAULTS.workspaces_path,
        webhook_url: e.webhook_url || '',
        has_webhook_secret: Boolean(e.has_webhook_secret),
        webhook_secret_mask: e.webhook_secret_mask || '',
        webhook_sig_header: e.webhook_sig_header || DEFAULTS.webhook_sig_header,
        workspace_capability: e.workspace_capability || DEFAULTS.workspace_capability,
        code_host_capability: e.code_host_capability || DEFAULTS.code_host_capability,
        enabled: e.enabled,
        is_default: e.is_default,
      }
    : { ...EMPTY_DRAFT }

function RemoteTaskEngineEditor({
  draft,
  onChange,
  onSubmit,
  onClose,
  submitting,
}: {
  draft: EngineDraft
  onChange: (d: EngineDraft) => void
  onSubmit: (input: SaveRemoteTaskEngineInput) => void
  onClose: () => void
  submitting: boolean
}) {
  const set = (patch: Partial<EngineDraft>) => onChange({ ...draft, ...patch })
  const slug = draft.slug.trim().toLowerCase()
  const baseUrl = draft.base_url.trim()
  const svcToken = draft.service_token.trim()
  const webhookUrl = draft.webhook_url.trim()
  const webhookSecret = draft.webhook_secret.trim()

  const slugErr = slug && !SLUG_RE.test(slug) ? '仅支持小写字母、数字、连字符或下划线' : null
  const baseErr = baseUrl && !isHttpUrl(baseUrl) ? '必须是合法的 http:// 或 https:// 地址' : null
  const whUrlErr =
    webhookUrl && !isHttpUrl(webhookUrl, true)
      ? '必须是绝对 http/https 地址，且不含查询参数或凭据'
      : !webhookUrl && webhookSecret
        ? '填写 Webhook 签名密钥时必须同时配置回调地址'
        : null
  const hasWhSec = Boolean(webhookSecret) || (Boolean(webhookUrl) && draft.has_webhook_secret)
  const whSecErr =
    webhookSecret && new TextEncoder().encode(webhookSecret).length < 32
      ? 'Webhook 签名密钥长度不能少于 32 字节'
      : webhookSecret && svcToken && webhookSecret === svcToken
        ? 'Webhook 签名密钥不能与服务令牌相同'
        : webhookUrl && !hasWhSec
          ? '配置 Webhook 地址时必须同时提供至少 32 字节的签名密钥'
          : null

  const hasCustomAdv = (Object.keys(DEFAULTS) as (keyof typeof DEFAULTS)[]).some((k) => (draft[k].trim() || DEFAULTS[k]) !== DEFAULTS[k])
  const valid = Boolean(slug && baseUrl) && !slugErr && !baseErr && !whUrlErr && !whSecErr

  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (!valid) return
    const input: SaveRemoteTaskEngineInput = {
      ...(draft.engine_id ? { engine_id: draft.engine_id } : {}),
      slug,
      title: draft.title.trim() || slug,
      base_url: baseUrl,
      service_token_header: draft.service_token_header.trim() || DEFAULTS.service_token_header,
      workspaces_path: draft.workspaces_path.trim() || DEFAULTS.workspaces_path,
      webhook_url: webhookUrl,
      webhook_sig_header: draft.webhook_sig_header.trim() || DEFAULTS.webhook_sig_header,
      workspace_capability: draft.workspace_capability.trim() || DEFAULTS.workspace_capability,
      code_host_capability: draft.code_host_capability.trim() || DEFAULTS.code_host_capability,
      enabled: draft.enabled,
      is_default: draft.is_default,
    }
    if (draft.clear_service_token) input.service_token = ''
    else if (svcToken) input.service_token = svcToken
    if (!webhookUrl && draft.has_webhook_secret) input.webhook_secret = ''
    else if (webhookSecret) input.webhook_secret = webhookSecret
    onSubmit(input)
  }

  return (
    <Dialog open onOpenChange={(o) => !o && !submitting && onClose()}>
      <DialogContent className="max-h-[90vh] max-w-2xl overflow-y-auto">
        <DialogHeader>
          <DialogTitle>{draft.isNew ? '添加远程任务引擎' : `编辑引擎 ${draft.title || draft.slug}`}</DialogTitle>
          <DialogDescription>登记后立即热生效，无需重启 controld；令牌与签名密钥均经 AES-256-GCM 加密存库。</DialogDescription>
        </DialogHeader>
        <form onSubmit={submit} className="mt-5 flex flex-col gap-4">
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <Field label="引擎标识 (slug)" htmlFor="eng-slug" hint={slugErr ?? (draft.isNew ? '小写字母、数字、连字符或下划线' : '创建后不可更改')} className={slugErr ? '[&_span]:text-danger' : undefined}>
              <Input id="eng-slug" className={cn('font-mono', slugErr && 'border-danger')} placeholder="remote-dev" value={draft.slug} disabled={!draft.isNew} onChange={(e) => set({ slug: e.target.value })} autoFocus={draft.isNew} />
            </Field>
            <Field label="显示名称" htmlFor="eng-title" hint="留空则使用 slug">
              <Input id="eng-title" placeholder="云端开发任务引擎" value={draft.title} onChange={(e) => set({ title: e.target.value })} autoFocus={!draft.isNew} />
            </Field>
            <Field label="服务地址 (base_url)" htmlFor="eng-base-url" hint={baseErr ?? '远程任务引擎的 http/https 根地址'} className={cn('sm:col-span-2', baseErr && '[&_span]:text-danger')}>
              <Input id="eng-base-url" className={cn('font-mono', baseErr && 'border-danger')} placeholder="https://remote-tasks.corp.internal" value={draft.base_url} onChange={(e) => set({ base_url: e.target.value })} />
            </Field>
            <Field label="服务令牌 (service_token)" htmlFor="eng-token-secret" hint={draft.clear_service_token ? '保存时将清除已配置的服务令牌' : draft.has_service_token ? `已加密保存（${draft.service_token_mask || '已配置'}），留空不修改` : '可选；controld 调用引擎 API 时携带'} className="sm:col-span-2">
              <Input id="eng-token-secret" type="password" autoComplete="new-password" className="font-mono" disabled={draft.clear_service_token} placeholder={draft.has_service_token ? '留空保留当前令牌' : '输入服务令牌'} value={draft.service_token} onChange={(e) => set({ service_token: e.target.value })} />
            </Field>
            {!draft.isNew && draft.has_service_token && (
              <div className="flex items-center gap-3 sm:col-span-2">
                <Switch id="eng-clear-token" checked={draft.clear_service_token} onCheckedChange={(v) => set({ clear_service_token: v, service_token: v ? '' : draft.service_token })} />
                <label htmlFor="eng-clear-token" className="text-xs text-foreground">清除已保存的服务令牌</label>
              </div>
            )}
            <Field label="Webhook 回调地址 (webhook_url)" htmlFor="eng-webhook-url" hint={whUrlErr ?? '可选；绝对 http/https 地址，与密钥成对配置或留空'} className={whUrlErr ? '[&_span]:text-danger' : undefined}>
              <Input id="eng-webhook-url" className={cn('font-mono', whUrlErr && 'border-danger')} placeholder={`https://controld.example.com/webhooks/remote-task/${slug || 'engine'}`} value={draft.webhook_url} onChange={(e) => set({ webhook_url: e.target.value })} />
            </Field>
            <Field label="Webhook 签名密钥 (webhook_secret)" htmlFor="eng-webhook-secret" hint={whSecErr ?? (!webhookUrl && draft.has_webhook_secret ? '地址已留空，保存时将清除密钥' : draft.has_webhook_secret ? `已加密保存（${draft.webhook_secret_mask || '已配置'}），留空不修改` : '至少 32 字节且不可与服务令牌相同')} className={whSecErr ? '[&_span]:text-danger' : undefined}>
              <Input id="eng-webhook-secret" type="password" autoComplete="new-password" className={cn('font-mono', whSecErr && 'border-danger')} placeholder={draft.has_webhook_secret ? '留空保留当前密钥' : '输入至少 32 字节签名密钥'} value={draft.webhook_secret} onChange={(e) => set({ webhook_secret: e.target.value })} />
            </Field>
          </div>

          <details className="rounded-lg border border-border px-4 py-3">
            <summary className="cursor-pointer select-none text-sm font-medium text-foreground">
              高级协议参数（可选）<span className="ml-2 text-xs font-normal text-muted">{hasCustomAdv ? '已自定义' : '使用默认值'}</span>
            </summary>
            <div className="mt-4 grid grid-cols-1 gap-4 sm:grid-cols-2">
              {ADV_FIELDS.map(([key, label, hint], idx) => (
                <Field key={key} label={label} htmlFor={`eng-${key}`} hint={hint} className={idx === ADV_FIELDS.length - 1 ? 'sm:col-span-2' : undefined}>
                  <Input id={`eng-${key}`} className="font-mono" placeholder={DEFAULTS[key]} value={draft[key]} onChange={(e) => set({ [key]: e.target.value })} />
                </Field>
              ))}
            </div>
          </details>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="flex items-center justify-between rounded-lg border border-border px-4 py-3">
              <div>
                <div className="text-sm text-foreground">设为默认引擎</div>
                <div className="text-xs text-muted">未指定引擎时默认路由至此</div>
              </div>
              <Switch checked={draft.is_default} onCheckedChange={(v) => set({ is_default: v })} />
            </div>
            <div className="flex items-center justify-between rounded-lg border border-border px-4 py-3">
              <div>
                <div className="text-sm text-foreground">启用引擎</div>
                <div className="text-xs text-muted">停用后无法派发新任务</div>
              </div>
              <Switch checked={draft.enabled} onCheckedChange={(v) => set({ enabled: v })} />
            </div>
          </div>

          <DialogFooter>
            <DialogClose asChild><Button type="button" variant="ghost">取消</Button></DialogClose>
            <Button type="submit" variant="primary" disabled={submitting || !valid}>
              {submitting && <span className="size-3.5 animate-spin rounded-full border-2 border-current border-t-transparent" />}
              {draft.isNew ? '添加' : '保存'}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

export function RemoteTaskEnginesCard() {
  const { data, isPending, error, refetch } = useRemoteTaskEngines()
  const [draft, setDraft] = useState<EngineDraft | null>(null)
  const [deleteTarget, setDeleteTarget] = useState<RemoteTaskEngine | null>(null)

  const save = useAdminMutation(saveRemoteTaskEngine, { success: '远程任务引擎已保存并立即生效' })
  const toggle = useAdminMutation(({ id, enabled }: { id: string; enabled: boolean }) => toggleRemoteTaskEngine(id, enabled), {
    success: ({ enabled }) => (enabled ? '远程任务引擎已启用' : '远程任务引擎已停用'),
  })
  const remove = useAdminMutation(deleteRemoteTaskEngine, { success: '远程任务引擎已删除' })

  const setAsDefault = (e: RemoteTaskEngine) =>
    save.mutate({
      engine_id: e.engine_id,
      slug: e.slug,
      title: e.title,
      base_url: e.base_url,
      service_token_header: e.service_token_header,
      workspaces_path: e.workspaces_path,
      webhook_url: e.webhook_url || '',
      webhook_sig_header: e.webhook_sig_header,
      workspace_capability: e.workspace_capability,
      code_host_capability: e.code_host_capability,
      enabled: e.enabled,
      is_default: true,
    })

  const columns: Column<RemoteTaskEngine>[] = [
    {
      key: 'engine',
      title: '引擎',
      render: (e) => (
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="font-medium text-foreground">{e.title || e.slug}</span>
            <Badge className="font-mono">{e.slug}</Badge>
            {e.is_default && <Badge tone="admin">默认</Badge>}
          </div>
          <div className="mt-0.5 truncate font-mono text-xs text-muted" title={e.base_url}>{e.base_url} · {e.workspaces_path}</div>
        </div>
      ),
    },
    {
      key: 'credentials',
      title: '鉴权与回调',
      render: (e) => (
        <div className="min-w-0 text-xs">
          <div className="truncate font-mono text-foreground-2">{e.has_service_token ? `${e.service_token_header}: ${e.service_token_mask || '已配置'}` : '未设服务令牌'}</div>
          <div className="mt-0.5 truncate text-[11px] text-muted" title={e.webhook_url}>
            {e.webhook_url ? `Webhook: ${e.has_webhook_secret ? e.webhook_secret_mask || '已签名' : '未设密钥'}` : '未配置 Webhook'}
          </div>
        </div>
      ),
    },
    {
      key: 'capabilities',
      title: '能力映射',
      width: 190,
      render: (e) => (
        <div className="flex flex-wrap gap-1">
          <Badge tone="info" className="font-mono">{e.workspace_capability}</Badge>
          <Badge className="font-mono">{e.code_host_capability}</Badge>
        </div>
      ),
    },
    {
      key: 'enabled',
      title: '状态',
      width: 96,
      render: (e) => (e.enabled ? <StatusDot tone="success">已启用</StatusDot> : <StatusDot tone="neutral">已停用</StatusDot>),
    },
    { key: 'updated', title: '更新时间', width: 145, render: (e) => <span className="tnum text-xs text-muted">{formatTime(e.updated_at_ms)}</span> },
    {
      key: 'actions',
      title: '',
      width: 56,
      align: 'right',
      render: (e) => (
        <DropdownMenu>
          <DropdownMenuTrigger asChild><Button variant="ghost" size="icon-sm" aria-label="更多操作"><MoreHorizontal /></Button></DropdownMenuTrigger>
          <DropdownMenuContent align="end" className="w-40">
            <DropdownMenuItem onSelect={() => setDraft(draftFrom(e))}><Pencil />编辑</DropdownMenuItem>
            {!e.is_default && <DropdownMenuItem onSelect={() => setAsDefault(e)}><Star />设为默认</DropdownMenuItem>}
            <DropdownMenuItem onSelect={() => toggle.mutate({ id: e.engine_id, enabled: !e.enabled })}>{e.enabled ? <XCircle /> : <Power />}{e.enabled ? '停用' : '启用'}</DropdownMenuItem>
            <DropdownMenuSeparator />
            <DropdownMenuItem destructive onSelect={() => setDeleteTarget(e)}><Trash2 />删除</DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      ),
    },
  ]

  return (
    <Card>
      <CardHeading
        title="远程任务引擎（Remote Task SPI）"
        description="注册远程工作区唤醒与异步任务执行引擎，免重启实时热生效。"
        actions={<Button variant="primary" size="sm" onClick={() => setDraft(draftFrom())}><Plus />添加引擎</Button>}
      />
      <CardBody>
        {error && <ErrorBanner message={error instanceof Error ? error.message : '未知错误'} onRetry={() => void refetch()} />}
        <DataTable columns={columns} rows={data?.engines ?? []} rowKey={(e) => e.engine_id} bordered={false} loading={isPending} emptyTitle="暂未注册远程任务引擎" emptyDescription="点击右上角“添加引擎”接入远程任务执行后端。" />
      </CardBody>
      {draft && <RemoteTaskEngineEditor draft={draft} onChange={setDraft} onClose={() => setDraft(null)} submitting={save.isPending} onSubmit={(input) => save.mutate(input, { onSuccess: () => setDraft(null) })} />}
      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onOpenChange={(o) => !o && setDeleteTarget(null)}
        title={`删除远程任务引擎 ${deleteTarget?.title || deleteTarget?.slug || ''}？`}
        description="删除后新任务将无法再路由到此引擎；正在运行的远端任务不会自动取消。"
        confirmText="删除"
        destructive
        loading={remove.isPending}
        onConfirm={() => { if (deleteTarget) remove.mutate(deleteTarget.engine_id, { onSuccess: () => setDeleteTarget(null) }) }}
      />
    </Card>
  )
}
