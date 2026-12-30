import { FileText, MoreHorizontal, Pencil, Plus, Power, RefreshCw, Search, Trash2, Upload } from 'lucide-react'
import { useMemo, useRef, useState, type FormEvent } from 'react'
import { deleteSkill, saveSkill, toggleSkill, useAdminMutation, useSkills } from '../api/queries'
import type { Skill } from '../api/types'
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
import { Switch } from '../components/ui/switch'
import { cn, formatTime } from '../lib/utils'

interface SkillDraft {
  isNew: boolean
  skill_id: string
  name: string
  description: string
  body: string
  enabled: boolean
}

const draftFrom = (s?: Skill): SkillDraft => ({
  isNew: !s,
  skill_id: s?.skill_id ?? '',
  name: s?.name ?? '',
  description: s?.description ?? '',
  body: s?.body ?? '',
  enabled: s?.enabled ?? true,
})

/**
 * 解析上传的 .md：带 YAML frontmatter 的整篇交给后端解析；否则用文件名做技能名、首个标题做描述。
 * 与 App 端管理后台的规则保持一致。
 */
export function parseSkillMarkdown(filename: string, rawText: string): { text?: string; name?: string; description?: string; body?: string } {
  const trimmed = rawText.replace(/^\ufeff/, '')
  if (/^\s*---\r?\n/.test(trimmed)) return { text: trimmed }
  const slug =
    filename
      .replace(/\.(md|markdown)$/i, '')
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-+|-+$/g, '') || 'custom-skill'
  const firstLine =
    trimmed
      .split(/\r?\n/)
      .map((l) => l.replace(/^#+\s*/, '').trim())
      .find(Boolean) || slug
  return { name: slug, description: firstLine.slice(0, 160), body: trimmed.trim() }
}

function SkillEditor({
  draft,
  onChange,
  onSubmit,
  onClose,
  submitting,
}: {
  draft: SkillDraft
  onChange: (d: SkillDraft) => void
  onSubmit: (d: SkillDraft) => void
  onClose: () => void
  submitting: boolean
}) {
  const set = (patch: Partial<SkillDraft>) => onChange({ ...draft, ...patch })
  const valid = /^[a-z0-9][a-z0-9-]{0,63}$/.test(draft.name.trim()) && Boolean(draft.description.trim()) && Boolean(draft.body.trim())
  const fileInput = useRef<HTMLInputElement>(null)

  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (valid) onSubmit(draft)
  }

  const loadFile = async (files: FileList | null) => {
    const f = files?.[0]
    if (!f) return
    const parsed = parseSkillMarkdown(f.name, await f.text())
    set({ body: parsed.body ?? draft.body, name: draft.name || parsed.name || draft.name, description: draft.description || parsed.description || draft.description })
  }

  return (
    <Dialog open onOpenChange={(o) => !o && !submitting && onClose()}>
      <DialogContent className="max-h-[90vh] max-w-2xl overflow-y-auto">
        <DialogHeader>
          <DialogTitle>{draft.isNew ? '新建公共技能' : `编辑 ${draft.name}`}</DialogTitle>
          <DialogDescription>技能是一段 Markdown 说明，告诉 Bot 什么时候、怎样使用某种能力。</DialogDescription>
        </DialogHeader>
        <form onSubmit={submit} className="mt-5 flex flex-col gap-4">
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <Field label="技能名" htmlFor="skill-name" hint="小写字母、数字、连字符">
              <Input id="skill-name" className="font-mono" placeholder="code-review" value={draft.name} onChange={(e) => set({ name: e.target.value })} autoFocus />
            </Field>
            <Field label="启用" htmlFor="skill-enabled">
              <div className="flex h-9 items-center">
                <Switch id="skill-enabled" checked={draft.enabled} onCheckedChange={(v) => set({ enabled: v })} />
              </div>
            </Field>
          </div>
          <Field label="触发说明" htmlFor="skill-desc" hint="用户问什么时该用它">
            <Input id="skill-desc" value={draft.description} onChange={(e) => set({ description: e.target.value })} />
          </Field>
          <Field label="正文 (Markdown)" htmlFor="skill-body" hint="不超过 32KB">
            <Textarea id="skill-body" rows={12} className="font-mono text-xs" value={draft.body} onChange={(e) => set({ body: e.target.value })} />
          </Field>
          <input ref={fileInput} type="file" accept=".md,.markdown" hidden onChange={(e) => void loadFile(e.target.files)} />
          <Button type="button" variant="ghost" size="sm" className="self-start" onClick={() => fileInput.current?.click()}>
            <Upload />
            从本地 .md 载入
          </Button>
          <DialogFooter>
            <DialogClose asChild>
              <Button type="button" variant="ghost">
                取消
              </Button>
            </DialogClose>
            <Button type="submit" variant="primary" disabled={submitting || !valid}>
              {submitting && <span className="size-3.5 animate-spin rounded-full border-2 border-current border-t-transparent" />}
              {draft.isNew ? '上线' : '保存'}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

export function SkillsPage() {
  const { data, isPending, error, refetch, isFetching } = useSkills()
  const skills = data?.skills ?? []
  const [keyword, setKeyword] = useState('')
  const [draft, setDraft] = useState<SkillDraft | null>(null)
  const [deleteTarget, setDeleteTarget] = useState<Skill | null>(null)
  const [batchBusy, setBatchBusy] = useState(false)
  const [batchReport, setBatchReport] = useState<{ ok: number; failed: { file: string; error: string }[] } | null>(null)
  const fileInput = useRef<HTMLInputElement>(null)

  const save = useAdminMutation(saveSkill, { success: (b) => (b.skill_id ? '技能已更新' : '技能已上线') })
  const toggle = useAdminMutation(({ id, enabled }: { id: string; enabled: boolean }) => toggleSkill(id, enabled), {
    success: ({ enabled }) => (enabled ? '已上线' : '已下线'),
  })
  const remove = useAdminMutation(deleteSkill, { success: '技能已删除' })

  const filtered = useMemo(() => {
    const kw = keyword.trim().toLowerCase()
    if (!kw) return skills
    return skills.filter((s) => [s.name, s.description, s.skill_id].some((v) => v.toLowerCase().includes(kw)))
  }, [skills, keyword])

  const uploadMany = async (files: FileList | null) => {
    const list = Array.from(files ?? []).filter((f) => /\.(md|markdown)$/i.test(f.name) && !f.name.startsWith('.'))
    if (list.length === 0) return
    setBatchBusy(true)
    let ok = 0
    const failed: { file: string; error: string }[] = []
    for (const f of list) {
      try {
        await saveSkill({ ...parseSkillMarkdown(f.name, await f.text()), enabled: true })
        ok += 1
      } catch (e) {
        failed.push({ file: f.name, error: e instanceof Error ? e.message : '导入失败' })
      }
    }
    setBatchBusy(false)
    setBatchReport({ ok, failed })
    void refetch()
  }

  const columns: Column<Skill>[] = [
    {
      key: 'name',
      title: '技能',
      render: (s) => (
        <div className="flex min-w-0 items-center gap-3">
          <span className="grid size-8 shrink-0 place-items-center rounded-lg bg-surface-2 text-muted">
            <FileText className="size-4" />
          </span>
          <div className="min-w-0">
            <div className="flex items-center gap-1.5">
              <span className="truncate font-mono text-xs font-medium text-foreground">{s.name}</span>
              {s.source === 'hub' && <Badge tone="info">Hub</Badge>}
            </div>
            <div className="truncate text-xs text-muted" title={s.description}>
              {s.description}
            </div>
          </div>
        </div>
      ),
    },
    { key: 'used', title: '被引用', width: 90, align: 'right', render: (s) => <span className="tnum">{s.used_by_count ?? 0}</span> },
    { key: 'updated', title: '更新时间', width: 150, render: (s) => <span className="tnum text-xs text-foreground-2">{formatTime(s.updated_at_ms)}</span> },
    {
      key: 'enabled',
      title: '状态',
      width: 100,
      render: (s) => (s.enabled ? <StatusDot tone="success">已上线</StatusDot> : <StatusDot tone="neutral">已下线</StatusDot>),
    },
    {
      key: 'actions',
      title: '',
      width: 56,
      align: 'right',
      render: (s) => (
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button variant="ghost" size="icon-sm" aria-label="技能操作">
              <MoreHorizontal />
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end" className="w-40">
            <DropdownMenuItem onSelect={() => setDraft(draftFrom(s))}>
              <Pencil />
              编辑
            </DropdownMenuItem>
            <DropdownMenuItem onSelect={() => toggle.mutate({ id: s.skill_id, enabled: !s.enabled })}>
              <Power />
              {s.enabled ? '下线' : '上线'}
            </DropdownMenuItem>
            <DropdownMenuSeparator />
            <DropdownMenuItem destructive onSelect={() => setDeleteTarget(s)}>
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
        title="公共技能"
        description={`共 ${skills.length} 个技能，所有 Bot 均可挂载`}
        actions={
          <>
            <input ref={fileInput} type="file" accept=".md,.markdown" multiple hidden onChange={(e) => void uploadMany(e.target.files)} />
            <Button variant="secondary" disabled={batchBusy} onClick={() => fileInput.current?.click()}>
              {batchBusy ? <span className="size-3.5 animate-spin rounded-full border-2 border-current border-t-transparent" /> : <Upload />}
              批量上传 .md
            </Button>
            <Button onClick={() => void refetch()} disabled={isFetching}>
              <RefreshCw className={cn(isFetching && 'animate-spin')} />
              刷新
            </Button>
            <Button variant="primary" onClick={() => setDraft(draftFrom())}>
              <Plus />
              新建技能
            </Button>
          </>
        }
      />

      {error && <ErrorBanner message={error instanceof Error ? error.message : '未知错误'} onRetry={() => void refetch()} />}

      {batchReport && (
        <div className="mb-4 rounded-lg border border-border bg-surface px-4 py-3 text-sm">
          <div className="font-medium text-foreground">批量上传完成：成功 {batchReport.ok} 个</div>
          {batchReport.failed.length > 0 && (
            <ul className="mt-2 flex flex-col gap-1 text-xs text-danger">
              {batchReport.failed.map((f) => (
                <li key={f.file}>
                  <span className="font-mono">{f.file}</span>：{f.error}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}

      <div className="relative mb-4">
        <Search className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted" />
        <Input className="h-9 w-64 pl-9" placeholder="搜索技能" value={keyword} onChange={(e) => setKeyword(e.target.value)} />
      </div>

      <Card>
        <CardBody>
          <DataTable
            columns={columns}
            rows={filtered}
            rowKey={(s) => s.skill_id}
            loading={isPending}
            emptyTitle={keyword ? '没有匹配的技能' : '还没有公共技能'}
            emptyDescription={keyword ? undefined : '新建一个，或批量上传 SKILL.md 文件'}
          />
        </CardBody>
      </Card>

      {draft && (
        <SkillEditor
          draft={draft}
          onChange={setDraft}
          onClose={() => setDraft(null)}
          submitting={save.isPending}
          onSubmit={(d) => save.mutate({ ...(d.skill_id ? { skill_id: d.skill_id } : {}), name: d.name.trim(), description: d.description.trim(), body: d.body, enabled: d.enabled }, { onSuccess: () => setDraft(null) })}
        />
      )}

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onOpenChange={(o) => !o && setDeleteTarget(null)}
        title={`删除技能 ${deleteTarget?.name ?? ''}？`}
        description="正在引用它的 Bot 将失去这项能力。"
        confirmText="删除"
        destructive
        loading={remove.isPending}
        onConfirm={() => {
          if (deleteTarget) remove.mutate(deleteTarget.skill_id, { onSuccess: () => setDeleteTarget(null) })
        }}
      />
    </div>
  )
}
