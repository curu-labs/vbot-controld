import { LogOut, Menu, Moon, Sun, SunMoon } from 'lucide-react'
import { useState, type ReactNode } from 'react'
import { NavLink, useLocation } from 'react-router-dom'
import { useAuth } from '../auth'
import { Badge } from '../ui/badge'
import { Button } from '../ui/button'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuLabel, DropdownMenuSeparator, DropdownMenuTrigger } from '../ui/dropdown-menu'
import { useTheme } from '../../hooks/useTheme'
import { Tooltip, TooltipContent, TooltipTrigger } from '../ui/tooltip'
import { cn } from '../../lib/utils'
import { NAV, pageTitle, type NavItem } from './nav'

function Brand() {
  return (
    <div className="flex items-center gap-2.5 px-5">
      <div className="grid size-8 shrink-0 place-items-center rounded-lg bg-primary font-serif text-lg font-semibold text-primary-foreground">
        V
      </div>
      <div className="leading-tight">
        <div className="serif-title text-[15px]">VBot 控制台</div>
        <div className="text-[11px] text-muted">管理后台</div>
      </div>
    </div>
  )
}

function SidebarNav({ onNavigate }: { onNavigate?: () => void }) {
  return (
    <nav className="flex flex-col gap-5 px-3">
      {NAV.map((group) => (
        <div key={group.label}>
          <div className="px-2 pb-1.5 text-[11px] font-medium uppercase tracking-wider text-muted">{group.label}</div>
          <ul className="flex flex-col gap-0.5">
            {group.items.map((item) => (
              <SidebarLink key={item.to} item={item} onNavigate={onNavigate} />
            ))}
          </ul>
        </div>
      ))}
    </nav>
  )
}

function SidebarLink({ item, onNavigate }: { item: NavItem; onNavigate?: () => void }) {
  const { label, icon: Icon, to } = item
  return (
    <li>
      <NavLink
        to={to}
        end={to === '/'}
        onClick={onNavigate}
        className={({ isActive }) =>
          cn(
            'flex items-center gap-2.5 rounded-md px-2.5 py-2 text-sm transition-colors',
            isActive
              ? 'bg-surface font-medium text-foreground shadow-[inset_0_0_0_1px_var(--border)] [&_svg]:text-primary'
              : 'text-foreground-2 hover:bg-surface-2 hover:text-foreground [&_svg]:text-muted',
          )
        }
      >
        <Icon className="size-4" />
        {label}
      </NavLink>
    </li>
  )
}

function ThemeToggle() {
  const { pref, setPref } = useTheme()
  const Icon = pref === 'dark' ? Moon : pref === 'light' ? Sun : SunMoon
  const next = pref === 'light' ? 'dark' : pref === 'dark' ? 'system' : 'light'
  const label = pref === 'dark' ? '切换为跟随系统' : pref === 'light' ? '切换为深色' : '切换为浅色'
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <Button variant="ghost" size="icon-sm" aria-label={label} onClick={() => setPref(next)}>
          <Icon />
        </Button>
      </TooltipTrigger>
      <TooltipContent>{label}</TooltipContent>
    </Tooltip>
  )
}

function UserMenu() {
  const { displayName, user, logout } = useAuth()
  const initial = (displayName || user?.user_id || '?').slice(0, 1).toUpperCase()
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <button className="flex cursor-pointer items-center gap-2 rounded-full py-1 pl-1 pr-2.5 outline-none transition-colors hover:bg-surface-2 focus-visible:ring-2 focus-visible:ring-ring/60">
          <span className="grid size-7 place-items-center rounded-full bg-primary-soft text-xs font-semibold text-primary">
            {initial}
          </span>
          <span className="hidden text-sm font-medium text-foreground sm:inline">{displayName || user?.user_id}</span>
        </button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-52">
        <DropdownMenuLabel>
          <div className="truncate text-foreground">{displayName || user?.user_id}</div>
          <div className="mt-0.5 flex items-center gap-1.5">
            <Badge tone="admin">管理员</Badge>
            <span className="truncate font-mono text-[11px] font-normal">{user?.user_id}</span>
          </div>
        </DropdownMenuLabel>
        <DropdownMenuSeparator />
        <DropdownMenuItem onSelect={logout}>
          <LogOut />
          退出登录
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  )
}

export function AppShell({ children }: { children: ReactNode }) {
  const [mobileOpen, setMobileOpen] = useState(false)
  const location = useLocation()
  const closeMobile = () => setMobileOpen(false)

  return (
    <div className="flex min-h-screen">
      {/* 小屏时侧栏变为抽屉 */}
      {mobileOpen && <div className="fixed inset-0 z-30 bg-overlay lg:hidden" onClick={closeMobile} />}
      <aside
        className={cn(
          'fixed inset-y-0 left-0 z-40 flex w-60 shrink-0 flex-col border-r border-border bg-sidebar transition-transform duration-200 lg:static lg:translate-x-0',
          mobileOpen ? 'translate-x-0' : '-translate-x-full',
        )}
      >
        <div className="flex h-14 items-center border-b border-border">
          <Brand />
        </div>
        <div className="flex-1 overflow-y-auto py-4">
          <SidebarNav onNavigate={closeMobile} />
        </div>
        <div className="border-t border-border px-5 py-3 text-[11px] text-muted">controld · 管理后台</div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-20 flex h-14 items-center gap-3 border-b border-border bg-background/85 px-4 backdrop-blur lg:px-10">
          <Button variant="ghost" size="icon-sm" className="lg:hidden" aria-label="打开菜单" onClick={() => setMobileOpen(true)}>
            <Menu />
          </Button>
          <h1 className="serif-title text-base">{pageTitle(location.pathname)}</h1>
          <div className="ml-auto flex items-center gap-1">
            <ThemeToggle />
            <UserMenu />
          </div>
        </header>
        <main className="mx-auto w-full max-w-[1200px] flex-1 px-4 py-8 lg:px-10">{children}</main>
      </div>
    </div>
  )
}
