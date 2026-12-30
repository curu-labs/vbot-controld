import { KeyRound, MoreHorizontal, Plus, Power, RefreshCw, Search, ShieldOff, Trash2, UserX } from 'lucide-react'
import { useMemo, useState, type FormEvent } from 'react'
import {
  controlMachine,
  createAdminUser,
  deleteAdminUser,
  revokeUserSessions,
  updateAdminUser,
  useAdminMutation,
  useOverview,
} from '../api/queries'
import type { UserRow } from '../api/types'
import { ErrorBanner } from '../components/ErrorBanner'
import { PageHeader } from '../components/PageHeader'
import { DataTable, type Column } from '../components/data-table'
import { Badge, StatusDot } from '../components/ui/badge'
import { Button } from '../components/ui/button'
import { Dialog, DialogClose, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle, ConfirmDialog } from '../components/ui/dialog'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger } from '../components/ui/dropdown-menu'
import { Input } from '../components/ui/input'
import { Field } from '../components/Field'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '../components/ui/select'
import { Switch } from '../components/ui/switch'
import { cn, formatTime } from '../lib/utils'

const PASSWORD_MIN = 8
const isPasswordValid = (pw: string) => pw.length >= PASSWORD_MIN

export function UsersPage() {
  const { data, isPending, error, refetch, isFetching } = useOverview()
  const selfId = data?.self_user_id ?? ''
  const [keyword, setKeyword] = useState('')

  const create = useAdminMutation(createAdminUser, { success: '用户已创建' })
  const update = useAdminMutation(
    ({ id, body }: { id: string; body: Parameters<typeof updateAdminUser>[1] }) => updateAdminUser(id, body),
    {
      success: ({ body }) =>
        body.password ? '密码已重置' : body.is_admin !== undefined ? '角色已更新' : body.disabled ? '账号已禁用' : '账号已启用',
    },
  )
  const revoke = useAdminMutation(revokeUserSessions, { success: '已强制下线' })
  const remove = useAdminMutation(deleteAdminUser, { success: '用户已删除' })
  const machine = useAdminMutation(
    ({ id, uid, action }: { id: string; uid: string; action: 'start' | 'stop' }) => controlMachine(id, action, uid),
    { success: ({ action }) => (action === 'start' ? '已发出唤醒指令' : '已休眠云电脑') },
  )

  const [createOpen, setCreateOpen] = useState(false)
  const [resetTarget, setResetTarget] = useState<UserRow | null>(null)
  const [revokeTarget, setRevokeTarget] = useState<UserRow | null>(null)
  const [deleteTarget, setDeleteTarget] = useState<UserRow | null>(null)
  const [deleteConfirmText, setDeleteConfirmText] = useState('')

  const users = useMemo(() => {
    const all = data?.users ?? []
    const kw = keyword.trim().toLowerCase()
    if (!kw) return all
    return all.filter((u) => [u.username, u.user_id, u.display_name, u.email].some((v) => v.toLowerCase().includes(kw)))
  }, [data, keyword])

  const columns: Column<UserRow>[] = [
    {
      key: 'user',
      title: '用户',
      render: (u) => (
        <div className="flex min-w-0 items-center gap-3">
          <span className="grid size-8 shrink-0 place-items-center rounded-full bg-surface-2 text-xs font-semibold text-foreground-2">
            {(u.username || u.user_id || '?').slice(0, 1).toUpperCase()}
          </span>
          <div className="min-w-0">
            <div className="flex items-center gap-1.5">
              <span className="truncate font-medium text-foreground">{u.username || u.user_id}</span>
              {u.user_id === selfId && <Badge>我</Badge>}
            </div>
            <div className="truncate text-xs text-muted">
              {u.display_name || u.email || <span className="font-mono">{u.user_id}</span>}
            </div>
          </div>
        </div>
      ),
    },
    {
      key: 'role',
      title: '角色',
      width: 130,
      render: (u) =>
        u.user_id === selfId ? (
          <Badge tone="admin">管理员</Badge>
        ) : (
          <Select
            value={u.is_admin ? 'admin' : 'member'}
            onValueChange={(v) => update.mutate({ id: u.user_id, body: { is_admin: v === 'admin' } })}
          >
            <SelectTrigger className="h-8 w-[112px] text-xs" aria-label="角色">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="member">普通用户</SelectItem>
              <SelectItem value="admin">管理员</SelectItem>
            </SelectContent>
          </Select>
        ),
    },
    {
      key: 'status',
      title: '状态',
      width: 100,
      render: (u) =>
        u.disabled ? <StatusDot tone="danger">已禁用</StatusDot> : <StatusDot tone="success">正常</StatusDot>,
    },
    {
      key: 'usage',
      title: 'Bot / 会话',
      width: 110,
      align: 'right',
      render: (u) => (
        <span className="tnum text-foreground-2">
          {u.bot_count} / {u.session_count}
        </span>
      ),
    },
    {
      key: 'machine',
      title: '云电脑',
      width: 110,
      render: (u) =>
        u.machine_status && u.machine_status !== 'absent' ? (
          <span className="inline-flex items-center gap-1.5 text-xs text-foreground-2">
            <span
              className={cn('size-1.5 rounded-full', u.machine_status === 'running' || u.machine_status === 'online' ? 'bg-success' : 'bg-warning')}
            />
            <span className="font-mono">{u.machine_status}</span>
          </span>
        ) : (
          <span className="text-xs text-muted">未分配</span>
        ),
    },
    {
      key: 'last_login',
      title: '最近登录',
      width: 150,
      render: (u) => <span className="tnum text-xs text-foreground-2">{formatTime(u.last_login_at_ms)}</span>,
    },
    {
      key: 'actions',
      title: '',
      width: 56,
      align: 'right',
      render: (u) => (
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button variant="ghost" size="icon-sm" aria-label="更多操作">
              <MoreHorizontal />
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end" className="w-40">
            <DropdownMenuItem onSelect={() => setResetTarget(u)}>
              <KeyRound />
              重置密码
            </DropdownMenuItem>
            <DropdownMenuItem
              onSelect={() => update.mutate({ id: u.user_id, body: { disabled: !u.disabled } })}
              disabled={u.user_id === selfId}
            >
              <ShieldOff />
              {u.disabled ? '启用账号' : '禁用账号'}
            </DropdownMenuItem>
            <DropdownMenuItem onSelect={() => setRevokeTarget(u)}>
              <UserX />
              强制下线
            </DropdownMenuItem>
            {u.machine_id && u.machine_status && u.machine_status !== 'absent' && (
              <>
                <DropdownMenuSeparator />
                <DropdownMenuItem
                  disabled={machine.isPending}
                  onSelect={() => machine.mutate({ id: u.machine_id, uid: u.user_id, action: u.machine_status === 'running' ? 'stop' : 'start' })}
                >
                  <Power />
                  {u.machine_status === 'running' ? '休眠云电脑' : '唤醒云电脑'}
                </DropdownMenuItem>
              </>
            )}
            {u.user_id !== selfId && (
              <>
                <DropdownMenuSeparator />
                <DropdownMenuItem destructive disabled={!u.disabled} onSelect={() => setDeleteTarget(u)}>
                  <Trash2 />
                  删除用户
                </DropdownMenuItem>
              </>
            )}
          </DropdownMenuContent>
        </DropdownMenu>
      ),
    },
  ]

  return (
    <div>
      <PageHeader
        title="用户管理"
        description={`共 ${data?.users.length ?? 0} 个账号`}
        actions={
          <>
            <div className="relative">
              <Search className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted" />
              <Input
                className="h-9 w-56 pl-9"
                placeholder="搜索账号、姓名或 ID"
                value={keyword}
                onChange={(e) => setKeyword(e.target.value)}
              />
            </div>
            <Button onClick={() => void refetch()} disabled={isFetching}>
              <RefreshCw className={cn(isFetching && 'animate-spin')} />
              刷新
            </Button>
            <Button variant="primary" onClick={() => setCreateOpen(true)}>
              <Plus />
              新建用户
            </Button>
          </>
        }
      />

      {error && <ErrorBanner message={error instanceof Error ? error.message : '未知错误'} onRetry={() => void refetch()} />}

      <DataTable
        columns={columns}
        rows={users}
        rowKey={(u) => u.user_id}
        loading={isPending}
        emptyTitle={keyword ? '没有匹配的用户' : '还没有用户'}
        emptyDescription={keyword ? '换个关键词试试' : undefined}
      />

      <CreateUserDialog open={createOpen} onOpenChange={setCreateOpen} submitting={create.isPending} onSubmit={(v) => create.mutate(v, { onSuccess: () => setCreateOpen(false) })} />
      <ResetPasswordDialog
        target={resetTarget}
        onClose={() => setResetTarget(null)}
        submitting={update.isPending}
        onSubmit={(password) => {
          if (!resetTarget) return
          update.mutate({ id: resetTarget.user_id, body: { password } }, { onSuccess: () => setResetTarget(null) })
        }}
      />

      <ConfirmDialog
        open={Boolean(revokeTarget)}
        onOpenChange={(o) => !o && setRevokeTarget(null)}
        title={`强制下线 ${revokeTarget?.username ?? ''} 的所有会话？`}
        description="该用户需要重新登录，进行中的会话会被中断。"
        confirmText="下线"
        loading={revoke.isPending}
        onConfirm={() => {
          if (revokeTarget) revoke.mutate(revokeTarget.user_id, { onSuccess: () => setRevokeTarget(null) })
        }}
      />

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onOpenChange={(o) => {
          if (!o) {
            setDeleteTarget(null)
            setDeleteConfirmText('')
          }
        }}
        title={`删除用户 ${deleteTarget?.username ?? ''}？`}
        description="该操作不可恢复，用户关联的数据将无法通过后台找回。请输入账号名确认。"
        confirmText="删除"
        destructive
        loading={remove.isPending}
        confirmDisabled={deleteConfirmText !== (deleteTarget?.username ?? '')}
        onConfirm={() => {
          if (!deleteTarget) return
          remove.mutate(deleteTarget.user_id, {
            onSuccess: () => {
              setDeleteTarget(null)
              setDeleteConfirmText('')
            },
          })
        }}
      >
        <Input
          className="mt-4"
          placeholder={deleteTarget?.username}
          value={deleteConfirmText}
          onChange={(e) => setDeleteConfirmText(e.target.value)}
          autoComplete="off"
        />
      </ConfirmDialog>
    </div>
  )
}

function CreateUserDialog({
  open,
  onOpenChange,
  onSubmit,
  submitting,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  onSubmit: (v: { username: string; password: string; is_admin: boolean }) => void
  submitting: boolean
}) {
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [isAdmin, setIsAdmin] = useState(false)
  const valid = Boolean(username.trim()) && isPasswordValid(password)

  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (!valid) return
    onSubmit({ username: username.trim(), password, is_admin: isAdmin })
  }

  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        if (submitting) return
        onOpenChange(o)
        if (!o) {
          setUsername('')
          setPassword('')
          setIsAdmin(false)
        }
      }}
    >
      <DialogContent>
        <DialogHeader>
          <DialogTitle>新建用户</DialogTitle>
          <DialogDescription>创建本地账号密码登录的用户。</DialogDescription>
        </DialogHeader>
        <form onSubmit={submit} className="mt-5 flex flex-col gap-4">
          <Field label="账号" htmlFor="new-username">
            <Input id="new-username" placeholder="登录账号" autoComplete="off" value={username} onChange={(e) => setUsername(e.target.value)} autoFocus />
          </Field>
          <Field label="初始密码" htmlFor="new-password" hint={`至少 ${PASSWORD_MIN} 位`}>
            <Input id="new-password" type="password" autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} />
          </Field>
          <div className="flex items-center justify-between rounded-lg border border-border px-3 py-2.5">
            <div>
              <div className="text-sm text-foreground">管理员权限</div>
              <div className="text-xs text-muted">可访问管理后台并管理其他用户</div>
            </div>
            <Switch checked={isAdmin} onCheckedChange={setIsAdmin} />
          </div>
          <DialogFooter>
            <DialogClose asChild>
              <Button type="button" variant="ghost">
                取消
              </Button>
            </DialogClose>
            <Button type="submit" variant="primary" disabled={submitting || !valid}>
              {submitting && <span className="size-3.5 animate-spin rounded-full border-2 border-current border-t-transparent" />}
              创建
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

function ResetPasswordDialog({
  target,
  onClose,
  onSubmit,
  submitting,
}: {
  target: UserRow | null
  onClose: () => void
  onSubmit: (password: string) => void
  submitting: boolean
}) {
  const [password, setPassword] = useState('')
  const valid = isPasswordValid(password)

  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (valid) onSubmit(password)
  }

  return (
    <Dialog
      open={Boolean(target)}
      onOpenChange={(o) => {
        if (submitting) return
        if (!o) {
          setPassword('')
          onClose()
        }
      }}
    >
      <DialogContent className="max-w-sm">
        <DialogHeader>
          <DialogTitle>重置 {target?.username ?? ''} 的密码</DialogTitle>
          <DialogDescription>重置后该用户需用新密码登录。</DialogDescription>
        </DialogHeader>
        <form onSubmit={submit} className="mt-5 flex flex-col gap-4">
          <Field label="新密码" htmlFor="reset-password" hint={`至少 ${PASSWORD_MIN} 位`}>
            <Input
              id="reset-password"
              type="password"
              autoComplete="new-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              autoFocus
            />
          </Field>
          <DialogFooter>
            <Button type="button" variant="ghost" onClick={onClose}>
              取消
            </Button>
            <Button type="submit" variant="primary" disabled={submitting || !valid}>
              {submitting && <span className="size-3.5 animate-spin rounded-full border-2 border-current border-t-transparent" />}
              重置
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
