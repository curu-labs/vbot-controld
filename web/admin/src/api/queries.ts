import { useMutation, useQuery, useQueryClient, type QueryKey } from '@tanstack/react-query'
import { toast } from '../components/ui/toast'
import { api } from './client'
import type {
  AuditLogItem,
  AuthConfig,
  BotSpecPackage,
  CatalogApp,
  ChannelAdapter,
  CreateUserBody,
  HubSettingsView,
  HubSyncStatus,
  MachinesResponse,
  MarketImportResult,
  MarketTemplate,
  LoginResponse,
  Me,
  OperationsResponse,
  OverviewResponse,
  RemoteTaskEngine,
  SaveCatalogAppInput,
  SaveChannelAdapterInput,
  SaveHubSettingsInput,
  SaveRemoteTaskEngineInput,
  SaveSettingsInput,
  SettingsResponse,
  Skill,
  SaveSkillInput,
  SystemStatus,
  UpdateUserBody,
  UserRow,
} from './types'

// ---- 接口定义（与 App 端管理后台共用同一套 /api/v1/admin/*）----

export const getAuthConfig = () => api<AuthConfig>('/auth/config')

export const login = (username: string, password: string) =>
  api<LoginResponse>('/auth/local/login', {
    method: 'POST',
    body: JSON.stringify({ username, password }),
  })

export const getMe = () => api<Me>('/api/v1/auth/me')

export const getSystemStatus = () => api<SystemStatus>('/api/v1/admin/system/status')

export const getOverview = () => api<OverviewResponse>('/api/v1/admin/overview')

export const createAdminUser = (body: CreateUserBody) =>
  api<UserRow>('/api/v1/admin/users', { method: 'POST', body: JSON.stringify(body) })

const userPath = (userId: string) => `/api/v1/admin/users/${encodeURIComponent(userId)}`

export const updateAdminUser = (userId: string, body: UpdateUserBody) =>
  api(userPath(userId), { method: 'PATCH', body: JSON.stringify(body) })

export const deleteAdminUser = (userId: string) => api(userPath(userId), { method: 'DELETE' })

export const revokeUserSessions = (userId: string) => api(`${userPath(userId)}/revoke-sessions`, { method: 'POST' })

export const getMachines = () => api<MachinesResponse>('/api/v1/admin/machines')

/** 唤醒 / 休眠某台云电脑；带上 user_id 时后端会按用户定位其机器。 */
export const controlMachine = (machineId: string, action: 'start' | 'stop', userId?: string) =>
  api(`/api/v1/admin/machines/${encodeURIComponent(machineId)}/control`, {
    method: 'POST',
    body: JSON.stringify({ user_id: userId, action }),
  })

export const getSettings = () => api<SettingsResponse>('/api/v1/admin/settings')

export const saveSettings = (body: SaveSettingsInput) =>
  api<SettingsResponse>('/api/v1/admin/settings', { method: 'PUT', body: JSON.stringify(body) })

export const getHubStatus = () => api<HubSyncStatus>('/api/v1/admin/hub')

export const syncHub = () => api<HubSyncStatus>('/api/v1/admin/hub/sync', { method: 'POST' })

export const getHubSettings = () => api<HubSettingsView>('/api/v1/admin/hub/settings')

export const saveHubSettings = (body: SaveHubSettingsInput) =>
  api<HubSettingsView>('/api/v1/admin/hub/settings', { method: 'PUT', body: JSON.stringify(body) })

export const getOperations = () => api<OperationsResponse>('/api/v1/admin/operations')

export const getAuditLogs = (limit = 200) => api<{ logs: AuditLogItem[] }>(`/api/v1/admin/audit-logs?limit=${limit}`)

const adminPath = (path: string) => `/api/v1/admin${path}`
const withId = (path: string, id: string) => `${adminPath(path)}/${encodeURIComponent(id)}`
const toggled = (id: string, path: string, enabled: boolean) =>
  api(withId(path, id) + '/toggle', { method: 'POST', body: JSON.stringify({ enabled }) })

export const listMCPCatalog = () => api<{ apps: CatalogApp[] }>(adminPath('/mcp-catalog'))

export const saveMCPCatalogApp = (body: SaveCatalogAppInput) =>
  api<CatalogApp>(adminPath('/mcp-catalog'), { method: 'PUT', body: JSON.stringify(body) })

export const toggleMCPCatalogApp = (id: string, enabled: boolean) => toggled(id, '/mcp-catalog', enabled)

export const deleteMCPCatalogApp = (id: string) => api(withId('/mcp-catalog', id), { method: 'DELETE' })

export const listMarket = () => api<{ templates: MarketTemplate[] }>(adminPath('/market'))

export const saveMarketTemplate = (body: { template_id: string; tagline: string; enabled: boolean; package: BotSpecPackage }) =>
  api<MarketTemplate>(adminPath('/market'), { method: 'PUT', body: JSON.stringify(body) })

export const toggleMarketTemplate = (id: string, enabled: boolean) => toggled(id, '/market', enabled)

export const importMarketBatch = (files: { file: string; raw_json: string }[]) =>
  api<MarketImportResult>(adminPath('/market/import-batch'), { method: 'POST', body: JSON.stringify({ files }) })

export const deleteMarketTemplate = (id: string) => api(withId('/market', id), { method: 'DELETE' })

export const listSkills = () => api<{ skills: Skill[] }>(adminPath('/skills'))

export const saveSkill = (body: SaveSkillInput) => api<Skill>(adminPath('/skills'), { method: 'PUT', body: JSON.stringify(body) })

export const toggleSkill = (id: string, enabled: boolean) => toggled(id, '/skills', enabled)

export const deleteSkill = (id: string) => api(withId('/skills', id), { method: 'DELETE' })

export const listChannelAdapters = () => api<{ channels: ChannelAdapter[] }>(adminPath('/channels'))

export const saveChannelAdapter = (body: SaveChannelAdapterInput) =>
  api<ChannelAdapter>(adminPath('/channels'), { method: 'PUT', body: JSON.stringify(body) })

export const toggleChannelAdapter = (channelId: string, enabled: boolean) => toggled(channelId, '/channels', enabled)

export const deleteChannelAdapter = (channelId: string) => api(withId('/channels', channelId), { method: 'DELETE' })

export const listRemoteTaskEngines = () => api<{ engines: RemoteTaskEngine[] }>(adminPath('/remote-task-engines'))

export const saveRemoteTaskEngine = (body: SaveRemoteTaskEngineInput) =>
  api<RemoteTaskEngine>(adminPath('/remote-task-engines'), { method: 'PUT', body: JSON.stringify(body) })

export const toggleRemoteTaskEngine = (engineId: string, enabled: boolean) =>
  toggled(engineId, '/remote-task-engines', enabled)

export const deleteRemoteTaskEngine = (engineId: string) =>
  api(withId('/remote-task-engines', engineId), { method: 'DELETE' })

// ---- 查询 hooks ----

/** 所有管理接口的查询都挂在 ['admin'] 前缀下，任一写操作成功后统一失效重拉。 */
const ADMIN_KEY: QueryKey = ['admin']

export const useSystemStatus = () =>
  useQuery({ queryKey: [...ADMIN_KEY, 'system-status'], queryFn: getSystemStatus, refetchInterval: 60_000 })

export const useOverview = () => useQuery({ queryKey: [...ADMIN_KEY, 'overview'], queryFn: getOverview })

export const useMachines = () =>
  useQuery({ queryKey: [...ADMIN_KEY, 'machines'], queryFn: getMachines, refetchInterval: 30_000 })

export const useSettings = () => useQuery({ queryKey: [...ADMIN_KEY, 'settings'], queryFn: getSettings })

export const useHubStatus = () => useQuery({ queryKey: [...ADMIN_KEY, 'hub'], queryFn: getHubStatus })

export const useHubSettings = () => useQuery({ queryKey: [...ADMIN_KEY, 'hub-settings'], queryFn: getHubSettings })

export const useOperations = () =>
  useQuery({ queryKey: [...ADMIN_KEY, 'operations'], queryFn: getOperations, refetchInterval: 30_000 })

export const useAuditLogs = () => useQuery({ queryKey: [...ADMIN_KEY, 'audit-logs'], queryFn: () => getAuditLogs() })

export const useMCPCatalog = () => useQuery({ queryKey: [...ADMIN_KEY, 'mcp-catalog'], queryFn: listMCPCatalog })

export const useMarket = () => useQuery({ queryKey: [...ADMIN_KEY, 'market'], queryFn: listMarket })

export const useSkills = () => useQuery({ queryKey: [...ADMIN_KEY, 'skills'], queryFn: listSkills })

export const useChannelAdapters = () =>
  useQuery({ queryKey: [...ADMIN_KEY, 'channels'], queryFn: listChannelAdapters })

export const useRemoteTaskEngines = () =>
  useQuery({ queryKey: [...ADMIN_KEY, 'remote-task-engines'], queryFn: listRemoteTaskEngines })

/**
 * 写操作通用封装：成功提示 + 刷新管理数据；失败提示后端返回的信息。
 * 页面只需提供“调什么”和“成功提示什么”。
 */
export function useAdminMutation<TVars, TRes>(
  mutationFn: (vars: TVars) => Promise<TRes>,
  { success, error }: { success?: string | ((vars: TVars) => string); error?: string } = {},
) {
  const queryClient = useQueryClient()
  return useMutation<TRes, Error, TVars>({
    mutationFn,
    onSuccess: (_data, vars) => {
      if (success) toast(typeof success === 'function' ? success(vars) : success)
      void queryClient.invalidateQueries({ queryKey: ADMIN_KEY })
    },
    onError: (err) => {
      toast(error ?? (err instanceof Error ? err.message : '操作失败'), 'error')
    },
  })
}
