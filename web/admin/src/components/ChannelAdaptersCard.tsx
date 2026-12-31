import { MoreHorizontal, Pencil, Plus, Power, Trash2, XCircle } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import {
  deleteChannelAdapter,
  saveChannelAdapter,
  toggleChannelAdapter,
  useAdminMutation,
  useChannelAdapters,
} from '../api/queries'
import type { ChannelAdapter, SaveChannelAdapterInput } from '../api/types'
import { ErrorBanner } from './ErrorBanner'
import { Field } from './Field'
import { DataTable, type Column } from './data-table'
import { Badge, StatusDot } from './ui/badge'
import { Button } from './ui/button'
import { Card, CardBody, CardHeading } from './ui/card'
import {
  ConfirmDialog,
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from './ui/dialog'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from './ui/dropdown-menu'
import { Input, Textarea } from './ui/input'
import { Switch } from './ui/switch'
import { cn, formatTime } from '../lib/utils'

const CHANNEL_SLUG_RE = /^[a-z0-9]+([_-][a-z0-9]+)*$/

function isHttpUrl(raw: string): boolean {
  try {
    const u = new URL(raw)
    return (u.protocol === 'http:' || u.protocol === 'https:') && Boolean(u.host)
  } catch {
    return false
  }
}

function splitCSV(raw: string): string[] {
  return raw
    .split(/[,，\n]/)
    .map((s) => s.trim())
    .filter(Boolean)
}

interface ChannelDraft {
  isNew: boolean
  channel_id: string
  title: string
  description: string
  endpoint_url: string
  auth_secret: string
  has_secret: boolean
  secret_mask: string
  capabilities_text: string
  enabled: boolean
}

function draftFrom(adapter?: ChannelAdapter): ChannelDraft {
  if (!adapter) {
    return {
      isNew: true,
      channel_id: '',
      title: '',
      description: '',
      endpoint_url: '',
      auth_secret: '',
      has_secret: false,
      secret_mask: '',
      capabilities_text: '',
      enabled: true,
    }
  }
  return {
    isNew: false,
    channel_id: adapter.channel_id,
    title: adapter.title,
    description: adapter.description || '',
    endpoint_url: adapter.endpoint_url,
    auth_secret: '',
    has_secret: Boolean(adapter.has_secret),
    secret_mask: adapter.secret_mask || '',
    capabilities_text: (adapter.capabilities ?? []).join(', '),
    enabled: adapter.enabled,
  }
}

function ChannelAdapterEditor({
  draft,
  onChange,
  onSubmit,
  onClose,
  submitting,
}: {
  draft: ChannelDraft
  onChange: (d: ChannelDraft) => void
  onSubmit: (input: SaveChannelAdapterInput) => void
  onClose: () => void
  submitting: boolean
}) {
  const set = (patch: Partial<ChannelDraft>) => onChange({ ...draft, ...patch })
  const channelId = draft.channel_id.trim().toLowerCase()
  const endpoint = draft.endpoint_url.trim()
  const secret = draft.auth_secret.trim()

  const slugError = channelId && !CHANNEL_SLUG_RE.test(channelId) ? '仅支持小写字母、数字、连字符或下划线（如 feishu）' : null
  const endpointError = endpoint && !isHttpUrl(endpoint) ? '必须是合法的 http:// 或 https:// 地址' : null
  const secretError =
    secret && secret.length < 16
      ? '共享签名密钥长度不能少于 16 位'
      : draft.isNew && !secret
        ? null
        : !draft.has_secret && !secret
          ? '必须配置至少 16 位的共享签名密钥'
          : null

  const valid =
    Boolean(channelId) &&
    !slugError &&
    Boolean(endpoint) &&
    !endpointError &&
    !secretError &&
    (draft.has_secret || secret.length >= 16)

  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (!valid) return
    onSubmit({
      channel_id: channelId,
      title: draft.title.trim() || channelId,
      description: draft.description.trim(),
      endpoint_url: endpoint,
      ...(secret ? { auth_secret: secret } : {}),
      capabilities: splitCSV(draft.capabilities_text),
      enabled: draft.enabled,
    })
  }

  return (
    <Dialog open onOpenChange={(o) => !o && !submitting && onClose()}>
      <DialogContent className="max-h-[90vh] max-w-xl overflow-y-auto">
        <DialogHeader>
          <DialogTitle>{draft.isNew ? '添加消息通道适配器' : `编辑通道 ${draft.title || draft.channel_id}`}</DialogTitle>
          <DialogDescription>保存后立即热生效，无需重启 controld；凭据使用 AES-256-GCM 加密存库。</DialogDescription>
        </DialogHeader>
        <form onSubmit={submit} className="mt-5 flex flex-col gap-4">
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <Field
              label="通道标识 (channel_id)"
              htmlFor="ch-id"
              hint={slugError ?? (draft.isNew ? '小写字母、数字、连字符或下划线' : '通道唯一标识，创建后不可更改')}
              className={slugError ? '[&_span]:text-danger' : undefined}
            >
              <Input
                id="ch-id"
                className={cn('font-mono', slugError && 'border-danger')}
                placeholder="feishu"
                value={draft.channel_id}
                disabled={!draft.isNew}
                onChange={(e) => set({ channel_id: e.target.value })}
                autoFocus={draft.isNew}
              />
            </Field>
            <Field label="显示名称" htmlFor="ch-title" hint="留空则使用通道标识">
              <Input
                id="ch-title"
                placeholder="飞书 / 企业微信 / Slack"
                value={draft.title}
                onChange={(e) => set({ title: e.target.value })}
                autoFocus={!draft.isNew}
              />
            </Field>
          </div>

          <Field
            label="适配器服务地址 (endpoint_url)"
            htmlFor="ch-endpoint"
            hint={endpointError ?? '外部适配器 HTTP 地址，如 http://vbot-channel-feishu:8796'}
            className={endpointError ? '[&_span]:text-danger' : undefined}
          >
            <Input
              id="ch-endpoint"
              className={cn('font-mono', endpointError && 'border-danger')}
              placeholder="http://vbot-channel-feishu:8796"
              value={draft.endpoint_url}
              onChange={(e) => set({ endpoint_url: e.target.value })}
            />
          </Field>

          <Field
            label="共享签名密钥 (auth_secret)"
            htmlFor="ch-secret"
            hint={
              secretError ??
              (draft.has_secret
                ? `已加密保存（${draft.secret_mask || '已配置'}），留空则不修改`
                : '至少 16 位随机密钥，用于与适配器双向 HMAC-SHA256 签名校验')
            }
            className={secretError ? '[&_span]:text-danger' : undefined}
          >
            <Input
              id="ch-secret"
              type="password"
              autoComplete="new-password"
              className={cn('font-mono', secretError && 'border-danger')}
              placeholder={draft.has_secret ? '留空保留当前密钥' : '输入至少 16 位共享密钥'}
              value={draft.auth_secret}
              onChange={(e) => set({ auth_secret: e.target.value })}
            />
          </Field>

          <Field label="说明" htmlFor="ch-desc">
            <Textarea
              id="ch-desc"
              rows={2}
              placeholder="可选；展示给用户的通道简介"
              value={draft.description}
              onChange={(e) => set({ description: e.target.value })}
            />
          </Field>

          <Field label="能力标签 (capabilities)" htmlFor="ch-caps" hint="可选；逗号分隔（如 inbound, outbound, onboarding, cards）">
            <Input
              id="ch-caps"
              className="font-mono"
              placeholder="inbound, outbound, onboarding, cards"
              value={draft.capabilities_text}
              onChange={(e) => set({ capabilities_text: e.target.value })}
            />
          </Field>

          <div className="flex items-center justify-between rounded-lg border border-border px-4 py-3">
            <div>
              <div className="text-sm text-foreground">启用通道适配器</div>
              <div className="text-xs text-muted">停用后立即暂停该通道的入站校验与出站推送，已有用户绑定保留</div>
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
              {draft.isNew ? '添加' : '保存'}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

export function ChannelAdaptersCard() {
  const { data, isPending, error, refetch } = useChannelAdapters()
  const [draft, setDraft] = useState<ChannelDraft | null>(null)
  const [deleteTarget, setDeleteTarget] = useState<ChannelAdapter | null>(null)

  const save = useAdminMutation(saveChannelAdapter, {
    success: () => '消息通道适配器已保存并立即生效',
  })
  const toggle = useAdminMutation(
    ({ id, enabled }: { id: string; enabled: boolean }) => toggleChannelAdapter(id, enabled),
    {
      success: ({ enabled }) => (enabled ? '通道适配器已启用' : '通道适配器已停用'),
    },
  )
  const remove = useAdminMutation(deleteChannelAdapter, { success: '消息通道适配器已删除' })

  const channels = data?.channels ?? []

  const columns: Column<ChannelAdapter>[] = [
    {
      key: 'channel',
      title: '通道',
      render: (c) => (
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="font-medium text-foreground">{c.title || c.channel_id}</span>
            <Badge className="font-mono">{c.channel_id}</Badge>
            {(c.capabilities ?? []).slice(0, 4).map((cap) => (
              <Badge key={cap} tone="info">
                {cap}
              </Badge>
            ))}
          </div>
          {c.description && <div className="mt-0.5 truncate text-xs text-muted">{c.description}</div>}
        </div>
      ),
    },
    {
      key: 'endpoint',
      title: '适配器地址',
      render: (c) => (
        <span className="block max-w-[260px] truncate font-mono text-xs text-foreground-2" title={c.endpoint_url}>
          {c.endpoint_url}
        </span>
      ),
    },
    {
      key: 'secret',
      title: '签名密钥',
      width: 150,
      render: (c) =>
        c.has_secret ? (
          <span className="font-mono text-xs text-foreground-2">{c.secret_mask || '已加密保存'}</span>
        ) : (
          <Badge tone="warning">未配置</Badge>
        ),
    },
    {
      key: 'enabled',
      title: '状态',
      width: 96,
      render: (c) => (c.enabled ? <StatusDot tone="success">已启用</StatusDot> : <StatusDot tone="neutral">已停用</StatusDot>),
    },
    {
      key: 'updated',
      title: '更新时间',
      width: 145,
      render: (c) => <span className="tnum text-xs text-muted">{formatTime(c.updated_at_ms)}</span>,
    },
    {
      key: 'actions',
      title: '',
      width: 56,
      align: 'right',
      render: (c) => (
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button variant="ghost" size="icon-sm" aria-label="更多操作">
              <MoreHorizontal />
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end" className="w-40">
            <DropdownMenuItem onSelect={() => setDraft(draftFrom(c))}>
              <Pencil />
              编辑
            </DropdownMenuItem>
            <DropdownMenuItem onSelect={() => toggle.mutate({ id: c.channel_id, enabled: !c.enabled })}>
              {c.enabled ? <XCircle /> : <Power />}
              {c.enabled ? '停用' : '启用'}
            </DropdownMenuItem>
            <DropdownMenuSeparator />
            <DropdownMenuItem destructive onSelect={() => setDeleteTarget(c)}>
              <Trash2 />
              删除
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      ),
    },
  ]

  return (
    <Card>
      <CardHeading
        title="消息通道适配器（Channel Gateway）"
        description="注册飞书、企业微信、Slack 等外部消息通道适配器，免重启实时热生效。"
        actions={
          <Button variant="primary" size="sm" onClick={() => setDraft(draftFrom())}>
            <Plus />
            添加通道
          </Button>
        }
      />
      <CardBody>
        {error && <ErrorBanner message={error instanceof Error ? error.message : '未知错误'} onRetry={() => void refetch()} />}
        <DataTable
          columns={columns}
          rows={channels}
          rowKey={(c) => c.channel_id}
          bordered={false}
          loading={isPending}
          emptyTitle="暂未注册消息通道适配器"
          emptyDescription="点击右上角“添加通道”注册外部 IM 适配器，用户即可在桌面端绑定该消息通道。"
        />
      </CardBody>

      {draft && (
        <ChannelAdapterEditor
          draft={draft}
          onChange={setDraft}
          onClose={() => setDraft(null)}
          submitting={save.isPending}
          onSubmit={(input) => save.mutate(input, { onSuccess: () => setDraft(null) })}
        />
      )}

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onOpenChange={(o) => !o && setDeleteTarget(null)}
        title={`删除消息通道 ${deleteTarget?.title || deleteTarget?.channel_id || ''}？`}
        description="删除后该通道将立即停止接收和推送消息，但不会清除用户已有绑定记录。"
        confirmText="删除"
        destructive
        loading={remove.isPending}
        onConfirm={() => {
          if (deleteTarget) remove.mutate(deleteTarget.channel_id, { onSuccess: () => setDeleteTarget(null) })
        }}
      />
    </Card>
  )
}
