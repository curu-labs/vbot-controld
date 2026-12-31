import { useQueryClient } from '@tanstack/react-query'
import { Download, RefreshCw, Save } from 'lucide-react'
import { useEffect, useState, type FormEvent } from 'react'
import {
  saveHubSettings,
  saveSettings,
  syncHub,
  useAdminMutation,
  useHubSettings,
  useHubStatus,
  useSettings,
} from '../api/queries'
import type { HubSettingsView, SaveSettingsInput } from '../api/types'
import { ChannelAdaptersCard } from '../components/ChannelAdaptersCard'
import { ErrorBanner } from '../components/ErrorBanner'
import { Field, NumberInput } from '../components/Field'
import { PageHeader } from '../components/PageHeader'
import { RemoteTaskEnginesCard } from '../components/RemoteTaskEnginesCard'
import { RuntimeGrid } from '../components/RuntimeGrid'
import { KV } from '../components/KV'
import { Badge, StatusDot } from '../components/ui/badge'
import { Button } from '../components/ui/button'
import { Card, CardBody, CardHeading, CardHeader } from '../components/ui/card'
import { ConfirmDialog } from '../components/ui/dialog'
import { Input } from '../components/ui/input'
import { Switch } from '../components/ui/switch'
import { cn, formatTime } from '../lib/utils'

const TPM_MIN = 1000
const TURNS_RANGE: [number, number] = [1, 100]
const POLL_RANGE: [number, number] = [60, 86400]

function isQuotasValid(q: SaveSettingsInput) {
  return (
    q.max_tpm_global >= TPM_MIN &&
    q.max_tpm_per_user >= TPM_MIN &&
    q.max_turns_per_user >= TURNS_RANGE[0] &&
    q.max_turns_per_user <= TURNS_RANGE[1]
  )
}

function QuotasCard() {
  const { data, isPending, error, refetch } = useSettings()
  const [draft, setDraft] = useState<SaveSettingsInput | null>(null)

  // 首次拿到数据或重新拉取后，用服务端值覆盖草稿
  useEffect(() => {
    if (data?.quotas) setDraft(data.quotas)
  }, [data])

  const save = useAdminMutation(saveSettings, { success: '配置已保存并立即生效' })
  const dirty = Boolean(draft && data && JSON.stringify(draft) !== JSON.stringify(data.quotas))

  if (error) return <ErrorBanner message={error instanceof Error ? error.message : '未知错误'} onRetry={() => void refetch()} />

  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (draft && isQuotasValid(draft)) save.mutate(draft)
  }

  return (
    <Card>
      <CardHeading title="限流与配额" description="保存后立即对新请求生效，无需重启。" />
      <CardBody>
        {isPending || !draft ? (
          <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
            {[0, 1, 2].map((i) => (
              <div key={i} className="h-[76px] animate-pulse rounded-md bg-surface-2" />
            ))}
          </div>
        ) : (
          <form onSubmit={submit} className="flex flex-col gap-5">
            <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
              <Field label="全局 TPM" hint="每分钟 Token 上限">
                <NumberInput
                  value={draft.max_tpm_global}
                  min={TPM_MIN}
                  onChange={(n) => setDraft({ ...draft, max_tpm_global: n })}
                  aria-invalid={draft.max_tpm_global < TPM_MIN}
                />
              </Field>
              <Field label="单用户 TPM" hint="每分钟 Token 上限">
                <NumberInput
                  value={draft.max_tpm_per_user}
                  min={TPM_MIN}
                  onChange={(n) => setDraft({ ...draft, max_tpm_per_user: n })}
                  aria-invalid={draft.max_tpm_per_user < TPM_MIN}
                />
              </Field>
              <Field label="单用户并发轮次" hint={`${TURNS_RANGE[0]} – ${TURNS_RANGE[1]}`}>
                <NumberInput
                  value={draft.max_turns_per_user}
                  min={TURNS_RANGE[0]}
                  max={TURNS_RANGE[1]}
                  onChange={(n) => setDraft({ ...draft, max_turns_per_user: n })}
                  aria-invalid={draft.max_turns_per_user < TURNS_RANGE[0] || draft.max_turns_per_user > TURNS_RANGE[1]}
                />
              </Field>
            </div>
            <div className="flex items-center justify-between rounded-lg border border-border px-4 py-3">
              <div>
                <div className="text-sm text-foreground">允许私有 MCP 地址</div>
                <div className="text-xs text-muted">关闭后用户无法连接内网 / 本机的 MCP 服务</div>
              </div>
              <Switch checked={draft.allow_private_mcp} onCheckedChange={(v) => setDraft({ ...draft, allow_private_mcp: v })} />
            </div>
            <div className="flex flex-wrap items-center justify-between gap-3">
              <span className="text-xs text-muted">
                上次修改 {data?.quotas.updated_by || '-'} · {formatTime(data?.quotas.updated_at_ms)}
              </span>
              <Button type="submit" variant="primary" disabled={save.isPending || !dirty || !isQuotasValid(draft)}>
                {save.isPending ? (
                  <span className="size-3.5 animate-spin rounded-full border-2 border-current border-t-transparent" />
                ) : (
                  <Save />
                )}
                保存并立即生效
              </Button>
            </div>
          </form>
        )}
      </CardBody>
    </Card>
  )
}

function HubCard() {
  const statusQ = useHubStatus()
  const settingsQ = useHubSettings()
  const [draft, setDraft] = useState<HubSettingsView & { token: string; clear_token: boolean } | null>(null)
  const [confirmRepo, setConfirmRepo] = useState(false)

  useEffect(() => {
    if (settingsQ.data) setDraft({ ...settingsQ.data, token: '', clear_token: false })
  }, [settingsQ.data])

  const sync = useAdminMutation(() => syncHub(), { success: 'Hub 同步完成' })
  const save = useAdminMutation(saveHubSettings, { success: 'Hub 设置已保存' })

  const loadError = statusQ.error ?? settingsQ.error
  if (loadError) {
    return (
      <ErrorBanner
        message={loadError instanceof Error ? loadError.message : '未知错误'}
        onRetry={() => {
          void statusQ.refetch()
          void settingsQ.refetch()
        }}
      />
    )
  }

  const st = statusQ.data
  const doSave = () => {
    if (!draft) return
    save.mutate(
      { repo: draft.repo.trim(), ref: draft.ref.trim(), poll_interval_sec: draft.poll_interval_sec, token: draft.token || undefined, clear_token: draft.clear_token || undefined },
      {
        onSuccess: () => {
          setConfirmRepo(false)
          void statusQ.refetch()
        },
      },
    )
  }
  const pollValid = draft?.poll_interval_sec === 0 || ((draft?.poll_interval_sec ?? 0) >= POLL_RANGE[0] && (draft?.poll_interval_sec ?? 0) <= POLL_RANGE[1])

  return (
    <Card>
      <CardHeader>
        <CardHeading title="Hub 同步" description="从 vbot-hub 仓库拉取同事模板、公共技能与应用目录。" />
        <div className="flex items-center gap-2">
          {st && (
            <StatusDot tone={st.configured ? (st.last_error || st.last_check_error ? 'danger' : 'success') : 'neutral'}>
              {st.configured ? (st.last_error || st.last_check_error ? '同步异常' : '已配置') : '未配置'}
            </StatusDot>
          )}
          <Button size="sm" disabled={sync.isPending || !st?.configured} onClick={() => sync.mutate(undefined)}>
            {sync.isPending ? <span className="size-3.5 animate-spin rounded-full border-2 border-current border-t-transparent" /> : <Download />}
            立即同步
          </Button>
        </div>
      </CardHeader>
      <CardBody className="flex flex-col gap-6">
        {st && (
          <div className="grid grid-cols-2 gap-x-6 gap-y-4 rounded-lg bg-surface-2/60 p-4 md:grid-cols-4">
            <KV label="线上版本">
              <span className="font-mono text-xs">
                {st.synced_repo || '-'}@{st.synced_ref || '-'}
              </span>
              <span className="block truncate font-mono text-[11px] text-muted" title={st.synced_commit}>
                {st.synced_commit ? st.synced_commit.slice(0, 10) : '-'}
              </span>
            </KV>
            <KV label="上次同步">
              {formatTime(st.synced_at_ms || st.last_synced_at_ms)}
              <span className="block text-xs text-muted">
                模板 {st.templates_updated} · 技能 {st.skills_updated} · 应用 {st.apps_updated}
              </span>
            </KV>
            <KV label="最近检查">
              {formatTime(st.last_check_at_ms)}
              <span className={cn('block text-xs', st.last_check_error ? 'text-danger' : 'text-muted')}>
                {st.last_check_error || (st.configured ? '正常' : '未配置仓库')}
              </span>
            </KV>
            <KV label="令牌">
              {settingsQ.data?.token_configured ? '已配置' : '未配置'}
              <span className="block text-xs text-muted">{st.token_expires_at ? `到期 ${st.token_expires_at}` : '自动拉取'}</span>
            </KV>
          </div>
        )}

        {draft && (
          <form
            onSubmit={(e) => {
              e.preventDefault()
              if (settingsQ.data?.repo && settingsQ.data.repo !== draft.repo.trim()) setConfirmRepo(true)
              else doSave()
            }}
            className="flex flex-col gap-4"
          >
            <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
              <Field label="仓库" hint="owner/name，留空停用">
                <Input className="font-mono" placeholder="curu-labs/vbot-hub" value={draft.repo} onChange={(e) => setDraft({ ...draft, repo: e.target.value })} />
              </Field>
              <Field label="分支 / 版本" hint="留空为 main">
                <Input className="font-mono" value={draft.ref} onChange={(e) => setDraft({ ...draft, ref: e.target.value })} />
              </Field>
              <Field label="自动轮询（秒）" hint="0 为仅手动">
                <NumberInput value={draft.poll_interval_sec} min={0} max={POLL_RANGE[1]} onChange={(n) => setDraft({ ...draft, poll_interval_sec: n })} aria-invalid={!pollValid} />
              </Field>
            </div>
            <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
              <Field label="访问令牌" hint={settingsQ.data?.token_configured ? '已配置，留空则不修改' : '私有仓库需要'}>
                <Input type="password" autoComplete="new-password" placeholder="ghp_…" value={draft.token} onChange={(e) => setDraft({ ...draft, token: e.target.value })} />
              </Field>
              <div className="flex items-end justify-between gap-4 pb-1">
                <div className="flex items-center gap-3">
                  <Switch
                    id="hub-clear-token"
                    checked={draft.clear_token}
                    disabled={!settingsQ.data?.token_configured}
                    onCheckedChange={(v) => setDraft({ ...draft, clear_token: v, token: v ? '' : draft.token })}
                  />
                  <label htmlFor="hub-clear-token" className="text-sm text-foreground">
                    清除已配置的令牌
                  </label>
                </div>
                <Button type="submit" variant="primary" disabled={save.isPending || !pollValid}>
                  {save.isPending && <span className="size-3.5 animate-spin rounded-full border-2 border-current border-t-transparent" />}
                  保存
                </Button>
              </div>
            </div>
          </form>
        )}
      </CardBody>

      <ConfirmDialog
        open={confirmRepo}
        onOpenChange={setConfirmRepo}
        title="更换 Hub 仓库？"
        description={`仓库将从 ${settingsQ.data?.repo} 改为 ${draft?.repo.trim()}，保存后请立即同步一次以拉取新仓库内容。`}
        confirmText="确认更换"
        loading={save.isPending}
        onConfirm={doSave}
      />
    </Card>
  )
}

export function SettingsPage() {
  const queryClient = useQueryClient()
  const { data, isPending, error, refetch, isFetching } = useSettings()

  const refreshAll = () => {
    void queryClient.invalidateQueries({ queryKey: ['admin'] })
  }

  return (
    <div>
      <PageHeader
        title="平台配置与配额"
        description="限流策略、消息通道、远程任务引擎、Hub 同步与 controld 运行参数"
        actions={
          <Button onClick={refreshAll} disabled={isFetching}>
            <RefreshCw className={cn(isFetching && 'animate-spin')} />
            刷新
          </Button>
        }
      />

      <div className="flex flex-col gap-6">
        {error && <ErrorBanner message={error instanceof Error ? error.message : '未知错误'} onRetry={() => void refetch()} />}
        <QuotasCard />
        <ChannelAdaptersCard />
        <RemoteTaskEnginesCard />
        <HubCard />

        <Card>
          <CardHeading
            title="启动参数"
            description="来自 controld 启动参数与环境变量，只读；修改需重启服务。"
            actions={<Badge>只读</Badge>}
          />
          <CardBody>
            <RuntimeGrid runtime={data?.runtime} loading={isPending} />
          </CardBody>
        </Card>
      </div>
    </div>
  )
}
