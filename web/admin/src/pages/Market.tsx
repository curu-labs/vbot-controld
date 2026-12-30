import { Bot as BotIcon, MoreHorizontal, Pencil, Plus, Power, RefreshCw, Trash2, Upload, X } from 'lucide-react'
import { useRef, useState, type FormEvent } from 'react'
import { deleteMarketTemplate, importMarketBatch, saveMarketTemplate, toggleMarketTemplate, useAdminMutation, useMarket } from '../api/queries'
import type { BotSpecPackage, BotSpecSkill, MarketTemplate } from '../api/types'
import { ErrorBanner } from '../components/ErrorBanner'
import { Field } from '../components/Field'
import { PageHeader } from '../components/PageHeader'
import { StatusDot } from '../components/ui/badge'
import { Button } from '../components/ui/button'
import { Card } from '../components/ui/card'
import { ConfirmDialog, Dialog, DialogClose, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '../components/ui/dialog'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger } from '../components/ui/dropdown-menu'
import { Input, Textarea } from '../components/ui/input'
import { Switch } from '../components/ui/switch'
import { cn, formatTime } from '../lib/utils'

/** 模板编辑器草稿：多行文本字段保存时再拆成数组。 */
interface TemplateDraft {
  isNew: boolean
  template_id: string
  name: string
  avatar: string
  role: string
  tagline: string
  instructions: string
  getting_started: string
  tools_text: string
  require_rules_text: string
  skills: BotSpecSkill[]
  memories: string[]
  default_primary: boolean
  enabled: boolean
  /** 编辑时保留原包里不由本编辑器维护的部分 */
  base: Pick<BotSpecPackage, 'allow_rules' | 'routines' | 'plugins'> | null
}

function draftFrom(tpl?: MarketTemplate): TemplateDraft {
  const pkg = tpl?.package
  return {
    isNew: !tpl,
    template_id: tpl?.template_id ?? '',
    name: pkg?.name ?? '',
    avatar: pkg?.avatar ?? '',
    role: pkg?.role ?? '',
    tagline: tpl?.tagline ?? '',
    instructions: pkg?.instructions ?? '',
    getting_started: pkg?.getting_started ?? '',
    tools_text: (pkg?.tools_allowlist ?? []).join(', '),
    require_rules_text: (pkg?.require_rules ?? []).join('\n'),
    skills: (pkg?.skills ?? []).map((s) => ({ ...s })),
    memories: [...(pkg?.memories ?? [])],
    default_primary: Boolean(pkg?.default_primary),
    enabled: tpl?.enabled ?? true,
    base: pkg ? { allow_rules: pkg.allow_rules, routines: pkg.routines, plugins: pkg.plugins } : null,
  }
}

function toPackage(d: TemplateDraft): BotSpecPackage {
  const skills = d.skills.map((s) => ({ name: s.name.trim(), description: s.description.trim(), body: s.body.trim() })).filter((s) => s.name && s.body)
  const tools = d.tools_text.split(',').map((s) => s.trim()).filter(Boolean)
  const rules = d.require_rules_text.split('\n').map((s) => s.trim()).filter(Boolean)
  const name = d.name.trim()
  return {
    format: 'vcoderbot.grok/1',
    name,
    avatar: d.avatar.trim() || '🤖',
    role: d.role.trim() || 'general',
    ...(d.default_primary ? { default_primary: true } : {}),
    description: d.tagline.trim() || name,
    instructions: d.instructions.trim(),
    ...(d.getting_started.trim() ? { getting_started: d.getting_started.trim() } : {}),
    ...(tools.length ? { tools_allowlist: tools } : {}),
    ...(rules.length ? { require_rules: rules } : {}),
    ...(d.base?.allow_rules?.length ? { allow_rules: d.base.allow_rules } : {}),
    skills,
    routines: d.base?.routines ?? [],
    plugins: d.base?.plugins ?? [],
    memories: d.memories.map((m) => m.trim()).filter(Boolean),
  }
}

function ListEditor({ label, items, onChange, placeholder, mono }: { label: string; items: string[]; onChange: (v: string[]) => void; placeholder: string; mono?: boolean }) {
  return (
    <div className="flex flex-col gap-1.5">
      <div className="flex items-center justify-between">
        <span className="text-[13px] font-medium text-foreground">{label}</span>
        <Button type="button" variant="ghost" size="sm" onClick={() => onChange([...items, ''])}>
          <Plus />
          添加
        </Button>
      </div>
      <div className="flex flex-col gap-2">
        {items.map((m, i) => (
          <div key={i} className="flex items-center gap-2">
            <Input
              className={cn('h-8', mono && 'font-mono text-xs')}
              value={m}
              placeholder={placeholder}
              onChange={(e) => onChange(items.map((v, j) => (j === i ? e.target.value : v)))}
            />
            <Button type="button" variant="ghost" size="icon-sm" aria-label="移除" onClick={() => onChange(items.filter((_, j) => j !== i))}>
              <X />
            </Button>
          </div>
        ))}
        {items.length === 0 && <span className="text-xs text-muted">暂无</span>}
      </div>
    </div>
  )
}

function SkillEditor({ skills, onChange }: { skills: BotSpecSkill[]; onChange: (v: BotSpecSkill[]) => void; }) {
  return (
    <div className="flex flex-col gap-2">
      <div className="flex items-center justify-between">
        <span className="text-[13px] font-medium text-foreground">内置技能</span>
        <Button type="button" variant="ghost" size="sm" onClick={() => onChange([...skills, { name: '', description: '', body: '' }])}>
          <Plus />
          添加技能
        </Button>
      </div>
      {skills.length === 0 && <span className="text-xs text-muted">暂无，用户可自行挂载公共技能</span>}
      {skills.map((s, i) => (
        <div key={i} className="rounded-lg border border-border p-3">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Input
              className="h-8 font-mono text-xs"
              placeholder="技能名，如 code-review"
              value={s.name}
              onChange={(e) => onChange(skills.map((v, j) => (j === i ? { ...v, name: e.target.value } : v)))}
            />
            <div className="flex items-center gap-2">
              <Input
                className="h-8"
                placeholder="触发说明"
                value={s.description}
                onChange={(e) => onChange(skills.map((v, j) => (j === i ? { ...v, description: e.target.value } : v)))}
              />
              <Button type="button" variant="ghost" size="icon-sm" aria-label="移除" onClick={() => onChange(skills.filter((_, j) => j !== i))}>
                <X />
              </Button>
            </div>
          </div>
          <Textarea
            className="mt-2 font-mono text-xs"
            rows={4}
            placeholder="技能正文（Markdown）"
            value={s.body}
            onChange={(e) => onChange(skills.map((v, j) => (j === i ? { ...v, body: e.target.value } : v)))}
          />
        </div>
      ))}
    </div>
  )
}

function TemplateEditor({
  draft,
  onChange,
  onSubmit,
  onClose,
  submitting,
}: {
  draft: TemplateDraft
  onChange: (d: TemplateDraft) => void
  onSubmit: (pkg: BotSpecPackage) => void
  onClose: () => void
  submitting: boolean
}) {
  const set = (patch: Partial<TemplateDraft>) => onChange({ ...draft, ...patch })
  const valid = Boolean(draft.name.trim()) && Boolean(draft.instructions.trim())

  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (valid) onSubmit(toPackage(draft))
  }

  return (
    <Dialog open onOpenChange={(o) => !o && !submitting && onClose()}>
      <DialogContent className="max-h-[90vh] max-w-3xl overflow-y-auto">
        <DialogHeader>
          <DialogTitle>{draft.isNew ? '新建上架 Bot' : `编辑 ${draft.name || draft.template_id}`}</DialogTitle>
          <DialogDescription>上架后所有用户都可以用这个岗位模板创建 Bot。</DialogDescription>
        </DialogHeader>
        <form onSubmit={submit} className="mt-5 flex flex-col gap-5">
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-[80px_1fr_1fr]">
            <Field label="头像" htmlFor="tpl-avatar" hint="emoji">
              <Input id="tpl-avatar" className="text-center text-lg" value={draft.avatar} onChange={(e) => set({ avatar: e.target.value })} />
            </Field>
            <Field label="名称" htmlFor="tpl-name">
              <Input id="tpl-name" placeholder="如 研发助手" value={draft.name} onChange={(e) => set({ name: e.target.value })} autoFocus />
            </Field>
            <Field label="角色 ID" htmlFor="tpl-role" hint="英文标识">
              <Input id="tpl-role" className="font-mono" value={draft.role} onChange={(e) => set({ role: e.target.value })} />
            </Field>
          </div>
          <Field label="一句话介绍" htmlFor="tpl-tagline">
            <Input id="tpl-tagline" value={draft.tagline} onChange={(e) => set({ tagline: e.target.value })} />
          </Field>
          <Field label="岗位设定 (Instructions)" htmlFor="tpl-instructions" hint="系统提示词">
            <Textarea id="tpl-instructions" rows={6} value={draft.instructions} onChange={(e) => set({ instructions: e.target.value })} />
          </Field>
          <Field label="引导语" htmlFor="tpl-getting-started" hint="用户打开 Bot 时看到的第一段话">
            <Textarea id="tpl-getting-started" rows={2} value={draft.getting_started} onChange={(e) => set({ getting_started: e.target.value })} />
          </Field>
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <Field label="允许的工具" htmlFor="tpl-tools" hint="逗号分隔，留空不限制">
              <Input id="tpl-tools" className="font-mono text-xs" placeholder="Read, Edit, Bash" value={draft.tools_text} onChange={(e) => set({ tools_text: e.target.value })} />
            </Field>
            <Field label="需要审批的命令" htmlFor="tpl-rules" hint="正则，每行一条">
              <Textarea id="tpl-rules" rows={2} className="font-mono text-xs" value={draft.require_rules_text} onChange={(e) => set({ require_rules_text: e.target.value })} />
            </Field>
          </div>
          <SkillEditor skills={draft.skills} onChange={(skills) => set({ skills })} />
          <ListEditor label="预置记忆" items={draft.memories} onChange={(memories) => set({ memories })} placeholder="一条记忆，如：团队代码规范见 docs/CONVENTIONS.md" />

          <div className="flex flex-wrap gap-6 rounded-lg border border-border px-4 py-3">
            <label className="flex items-center gap-3 text-sm text-foreground">
              <Switch checked={draft.default_primary} onCheckedChange={(v) => set({ default_primary: v })} />
              默认主助手
            </label>
            <label className="flex items-center gap-3 text-sm text-foreground">
              <Switch checked={draft.enabled} onCheckedChange={(v) => set({ enabled: v })} />
              立即上架
            </label>
          </div>

          <DialogFooter>
            <DialogClose asChild>
              <Button type="button" variant="ghost">
                取消
              </Button>
            </DialogClose>
            <Button type="submit" variant="primary" disabled={submitting || !valid}>
              {submitting && <span className="size-3.5 animate-spin rounded-full border-2 border-current border-t-transparent" />}
              {draft.isNew ? '上架' : '保存'}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

function ImportReport({ report }: { report: { imported: number; failed: { file: string; error: string }[] } }) {
  return (
    <div className="mb-4 rounded-lg border border-border bg-surface px-4 py-3 text-sm">
      <div className="font-medium text-foreground">批量上架完成：成功 {report.imported} 个</div>
      {report.failed.length > 0 && (
        <ul className="mt-2 flex flex-col gap-1 text-xs text-danger">
          {report.failed.map((f) => (
            <li key={f.file}>
              <span className="font-mono">{f.file}</span>：{f.error}
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}

export function MarketPage() {
  const { data, isPending, error, refetch, isFetching } = useMarket()
  const templates = data?.templates ?? []
  const [draft, setDraft] = useState<TemplateDraft | null>(null)
  const [deleteTarget, setDeleteTarget] = useState<MarketTemplate | null>(null)
  const [report, setReport] = useState<{ imported: number; failed: { file: string; error: string }[] } | null>(null)
  const fileInput = useRef<HTMLInputElement>(null)

  const save = useAdminMutation(saveMarketTemplate, { success: (b) => (b.template_id ? '模板已更新' : '模板已上架') })
  const toggle = useAdminMutation(({ id, enabled }: { id: string; enabled: boolean }) => toggleMarketTemplate(id, enabled), {
    success: ({ enabled }) => (enabled ? '已上架' : '已下架'),
  })
  const remove = useAdminMutation(deleteMarketTemplate, { success: '模板已删除' })
  const batch = useAdminMutation(importMarketBatch)

  const pickFiles = async (files: FileList | null) => {
    const list = Array.from(files ?? []).filter((f) => /\.json$/i.test(f.name) && !f.name.startsWith('.'))
    if (list.length === 0) return
    const payload = await Promise.all(list.map(async (f) => ({ file: f.name, raw_json: await f.text() })))
    batch.mutate(payload, {
      onSuccess: (res) => {
        const failed = (res.results ?? []).filter((r) => !r.ok).map((r) => ({ file: r.file, error: r.error || '导入失败' }))
        setReport({ imported: res.imported, failed })
      },
    })
  }

  return (
    <div>
      <PageHeader
        title="同事模板"
        description={`共 ${templates.length} 个岗位模板，用户据此一键创建 Bot`}
        actions={
          <>
            <input ref={fileInput} type="file" accept=".json" multiple hidden onChange={(e) => void pickFiles(e.target.files)} />
            <Button variant="secondary" disabled={batch.isPending} onClick={() => fileInput.current?.click()}>
              {batch.isPending ? <span className="size-3.5 animate-spin rounded-full border-2 border-current border-t-transparent" /> : <Upload />}
              批量导入
            </Button>
            <Button onClick={() => void refetch()} disabled={isFetching}>
              <RefreshCw className={cn(isFetching && 'animate-spin')} />
              刷新
            </Button>
            <Button variant="primary" onClick={() => setDraft(draftFrom())}>
              <Plus />
              新建 Bot
            </Button>
          </>
        }
      />

      {error && <ErrorBanner message={error instanceof Error ? error.message : '未知错误'} onRetry={() => void refetch()} />}
      {report && <ImportReport report={report} />}

      {isPending ? (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
          {Array.from({ length: 6 }).map((_, i) => (
            <div key={i} className="h-44 animate-pulse rounded-card bg-surface-2" />
          ))}
        </div>
      ) : templates.length === 0 ? (
        <Card className="flex flex-col items-center gap-1 px-6 py-16 text-center">
          <BotIcon className="mb-2 size-8 text-muted/50" />
          <p className="text-sm font-medium text-foreground">还没有岗位模板</p>
          <p className="text-xs text-muted">新建一个，或从 vbot-hub 批量导入 JSON 文件</p>
        </Card>
      ) : (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
          {templates.map((t) => (
            <Card key={t.template_id} className="flex flex-col p-5">
              <div className="flex items-start gap-3">
                <span className="grid size-10 shrink-0 place-items-center rounded-xl bg-surface-2 text-xl">{t.package?.avatar || '🤖'}</span>
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-2">
                    <h3 className="truncate font-medium text-foreground">{t.name}</h3>
                    <StatusDot tone={t.enabled ? 'success' : 'neutral'}>{t.enabled ? '已上架' : '已下架'}</StatusDot>
                  </div>
                  <div className="mt-0.5 flex items-center gap-1.5 text-xs text-muted">
                    <span className="font-mono">{t.package?.role}</span>
                    {t.source === 'hub' && <span className="rounded bg-surface-2 px-1 py-0.5 text-[10px]">Hub</span>}
                    {t.package?.default_primary && <span className="rounded bg-primary-soft px-1 py-0.5 text-[10px] text-primary">默认主助手</span>}
                  </div>
                </div>
                <DropdownMenu>
                  <DropdownMenuTrigger asChild>
                    <Button variant="ghost" size="icon-sm" aria-label="模板操作">
                      <MoreHorizontal />
                    </Button>
                  </DropdownMenuTrigger>
                  <DropdownMenuContent align="end" className="w-40">
                    <DropdownMenuItem onSelect={() => setDraft(draftFrom(t))}>
                      <Pencil />
                      编辑
                    </DropdownMenuItem>
                    <DropdownMenuItem onSelect={() => toggle.mutate({ id: t.template_id, enabled: !t.enabled })}>
                      <Power />
                      {t.enabled ? '下架' : '上架'}
                    </DropdownMenuItem>
                    <DropdownMenuSeparator />
                    <DropdownMenuItem destructive onSelect={() => setDeleteTarget(t)}>
                      <Trash2 />
                      删除
                    </DropdownMenuItem>
                  </DropdownMenuContent>
                </DropdownMenu>
              </div>
              <p className="mt-3 line-clamp-2 text-sm text-foreground-2">{t.tagline || t.package?.description}</p>
              <div className="mt-auto flex items-center gap-3 pt-4 text-xs text-muted">
                <span>
                  技能 <span className="tnum text-foreground-2">{t.package?.skills?.length ?? 0}</span>
                </span>
                <span>
                  记忆 <span className="tnum text-foreground-2">{t.package?.memories?.length ?? 0}</span>
                </span>
                <span className="ml-auto">{formatTime(t.updated_at_ms)}</span>
              </div>
            </Card>
          ))}
        </div>
      )}

      {draft && (
        <TemplateEditor
          draft={draft}
          onChange={setDraft}
          onClose={() => setDraft(null)}
          submitting={save.isPending}
          onSubmit={(pkg) => save.mutate({ template_id: draft.template_id.trim(), tagline: draft.tagline.trim() || pkg.name, enabled: draft.enabled, package: pkg }, { onSuccess: () => setDraft(null) })}
        />
      )}

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onOpenChange={(o) => !o && setDeleteTarget(null)}
        title={`删除模板 ${deleteTarget?.name ?? ''}？`}
        description="已用它创建的 Bot 不受影响，但用户将无法再从模板创建。"
        confirmText="删除"
        destructive
        loading={remove.isPending}
        onConfirm={() => {
          if (deleteTarget) remove.mutate(deleteTarget.template_id, { onSuccess: () => setDeleteTarget(null) })
        }}
      />
    </div>
  )
}
