import { BrowserRouter, Navigate, Outlet, Route, Routes } from 'react-router-dom'
import { useAuth } from './components/auth'
import { AppShell } from './components/layout/AppShell'
import { Spinner } from './components/ui/skeleton'
import { AppsPage } from './pages/Apps'
import { LoginPage } from './pages/Login'
import { MachinesPage } from './pages/Machines'
import { MarketPage } from './pages/Market'
import { OperationsPage } from './pages/Operations'
import { SettingsPage } from './pages/Settings'
import { SkillsPage } from './pages/Skills'
import { OverviewPage } from './pages/Overview'
import { UsersPage } from './pages/Users'

/** 生产构建挂在 /admin/ 下，本地开发在根路径；路由 basename 与 Vite base 保持一致。 */
const basename = import.meta.env.BASE_URL.replace(/\/$/, '')

function FullScreen({ children }: { children: React.ReactNode }) {
  return <div className="grid min-h-screen place-items-center bg-background text-muted">{children}</div>
}

/** 守卫：未登录去登录页，非管理员去提示页，校验中显示加载。 */
function RequireAdmin() {
  const { status, retry } = useAuth()
  if (status === 'anonymous') return <Navigate to="/login" replace />
  if (status === 'forbidden') return <Navigate to="/forbidden" replace />
  if (status === 'checking') {
    return (
      <FullScreen>
        <div className="flex items-center gap-3 text-sm">
          <Spinner />
          正在校验登录态…
        </div>
      </FullScreen>
    )
  }
  if (status === 'error') {
    return (
      <FullScreen>
        <div className="flex flex-col items-center gap-3 text-sm">
          <span>读取账号信息失败</span>
          <button className="cursor-pointer text-primary hover:underline" onClick={retry}>
            重试
          </button>
        </div>
      </FullScreen>
    )
  }
  return (
    <AppShell>
      <Outlet />
    </AppShell>
  )
}

function ForbiddenPage() {
  const { logout } = useAuth()
  return (
    <FullScreen>
      <div className="flex flex-col items-center gap-4 px-6 text-center">
        <div className="grid size-12 place-items-center rounded-xl bg-warning-soft font-serif text-2xl text-warning">!</div>
        <div>
          <h2 className="serif-title text-xl text-foreground">没有管理员权限</h2>
          <p className="mt-1 text-sm text-muted">当前账号可以登录，但不能访问管理后台。</p>
        </div>
        <button className="cursor-pointer text-sm text-primary hover:underline" onClick={logout}>
          退出登录
        </button>
      </div>
    </FullScreen>
  )
}

export function Root() {
  return (
    <BrowserRouter basename={basename}>
      <Routes>
        <Route path="/login" element={<LoginPage />} />
        <Route path="/forbidden" element={<ForbiddenPage />} />
        <Route element={<RequireAdmin />}>
          <Route path="/" element={<OverviewPage />} />
          <Route path="/users" element={<UsersPage />} />
          <Route path="/machines" element={<MachinesPage />} />
          <Route path="/settings" element={<SettingsPage />} />
          <Route path="/operations" element={<OperationsPage />} />
          <Route path="/apps" element={<AppsPage />} />
          <Route path="/market" element={<MarketPage />} />
          <Route path="/skills" element={<SkillsPage />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Route>
      </Routes>
    </BrowserRouter>
  )
}
