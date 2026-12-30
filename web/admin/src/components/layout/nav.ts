import { Blocks, Bot, LayoutDashboard, ScrollText, Server, SlidersHorizontal, Sparkles, Users, type LucideIcon } from 'lucide-react'

export interface NavItem {
  label: string
  to: string
  icon: LucideIcon
}

export interface NavGroup {
  label: string
  items: NavItem[]
}

export const NAV: NavGroup[] = [
  {
    label: '平台运维',
    items: [
      { label: '系统概览', to: '/', icon: LayoutDashboard },
      { label: '云电脑与 Runner', to: '/machines', icon: Server, },
      { label: '平台配置与配额', to: '/settings', icon: SlidersHorizontal, },
      { label: '运维与审计', to: '/operations', icon: ScrollText, },
    ],
  },
  {
    label: '资源与用户',
    items: [
      { label: '用户管理', to: '/users', icon: Users },
      { label: '应用目录', to: '/apps', icon: Blocks, },
      { label: '同事模板', to: '/market', icon: Bot, },
      { label: '公共技能', to: '/skills', icon: Sparkles, },
    ],
  },
]

/** 顶栏标题按路径取值。 */
export function pageTitle(pathname: string): string {
  for (const g of NAV) {
    for (const it of g.items) if (it.to === pathname) return it.label
  }
  return 'VBot 管理后台'
}
