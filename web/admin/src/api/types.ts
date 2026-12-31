/** 与 controld `control/service/admin_settings.go`、`handler_admin_console.go` 的 JSON 字段一一对应。 */

export interface AuthConfig {
  sso_enabled: boolean
  local_login_enabled: boolean
  provider_name: string
}

export interface LoginResponse {
  token: string
  refresh_token: string
  expires_at: number
  user_id: string
  username: string
  is_admin: boolean
}

/** GET /api/v1/auth/me */
export interface Me {
  user_id: string
  username: string
  name: string
  email: string
  is_admin: boolean
  has_local_password: boolean
  auth_source?: string
}

export interface SystemMetrics {
  total_users: number
  disabled_users: number
  admin_users: number
  total_bots: number
  total_sessions: number
  active_sessions: number
  online_runners: number
  online_cloud_vms: number
  online_desktops: number
  pending_actions: number
  running_tasks: number
  enabled_schedules: number
  today_tokens: number
  tokens_7d: number
  today_turns: number
}

export interface TopUser {
  user_id: string
  today_tokens: number
  tokens_7d: number
  turns_7d: number
  bot_count: number
}

export interface RuntimeInfo {
  started_at_ms: number
  uptime_sec: number
  db_driver: string
  redis_enabled: boolean
  sandbox_driver: string
  sandbox_idle_ttl_sec: number
  max_sandboxes_per_user: number
  provider_kind: string
  llm_base_url: string
  default_model: string
  compact_model: string
  memory_model: string
  catalog_models: string[]
  oidc_enabled: boolean
  oidc_provider_name: string
  dev_sso: boolean
  websearch_enabled: boolean
  allow_private_mcp: boolean
  web_hosted: boolean
}

export interface QuotasInfo {
  max_tpm_global: number
  max_tpm_per_user: number
  max_turns_per_user: number
  allow_private_mcp: boolean
  updated_by: string
  updated_at_ms: number
}

/** GET /api/v1/admin/system/status */
export interface SystemStatus {
  runtime: RuntimeInfo
  quotas: QuotasInfo
  metrics: SystemMetrics
  top_users: TopUser[]
}

export interface UserRow {
  user_id: string
  username: string
  display_name: string
  email: string
  auth_source: string
  bot_count: number
  session_count: number
  disabled: boolean
  is_admin: boolean
  has_byok: boolean
  has_local_password: boolean
  default_model: string
  last_login_at_ms: number
  updated_at_ms: number
  /** 该用户的云电脑；machine_status 为 absent 表示尚未分配。 */
  machine_id: string
  machine_status: string
}

/** GET /api/v1/admin/overview */
export interface OverviewResponse {
  self_user_id: string
  users: UserRow[]
}

export interface CreateUserBody {
  username: string
  password: string
  is_admin: boolean
}

export interface UpdateUserBody {
  disabled?: boolean
  is_admin?: boolean
  password?: string
}

// ---- 云电脑与 Runner（GET /api/v1/admin/machines）----

export interface MachineItem {
  sandbox_id: string
  owner_user_id: string
  driver: string
  image: string
  image_outdated: boolean
  status: string
  persistent: boolean
  workspace_dir: string
  created_at_ms: number
  last_active_ms: number
  expires_at_ms: number
  online: boolean
}

export interface RunnerSummary {
  runner_id: string
  owner_user_id: string
  mode: string
  hostname: string
  os: string
  arch: string
  workspace_root: string
  sandboxed: boolean
  runner_version: string
  last_seen_ms: number
}

export interface MachinesResponse {
  driver: string
  desired_image: string
  machines: MachineItem[]
  runners: RunnerSummary[]
}

// ---- 平台配置 ----

export interface SettingsResponse {
  quotas: QuotasInfo
  runtime: RuntimeInfo
}

export interface SaveSettingsInput {
  max_tpm_global: number
  max_tpm_per_user: number
  max_turns_per_user: number
  allow_private_mcp: boolean
}

export interface HubSettingsView {
  repo: string
  ref: string
  poll_interval_sec: number
  token_configured: boolean
}

export interface SaveHubSettingsInput {
  repo: string
  ref: string
  poll_interval_sec: number
  /** 非空表示更换令牌，空表示不变 */
  token?: string
  clear_token?: boolean
}

export interface HubSyncStatus {
  configured: boolean
  repo: string
  ref: string
  commit: string
  last_synced_at_ms: number
  templates_updated: number
  skills_updated: number
  apps_updated: number
  templates_removed: number
  skills_removed: number
  apps_removed: number
  last_error: string
  synced_repo: string
  synced_ref: string
  synced_commit: string
  synced_at_ms: number
  last_check_at_ms: number
  last_check_error: string
  token_expires_at: string
}

// ---- 运维与审计（GET /api/v1/admin/operations, /audit-logs）----

export interface OperationSchedule {
  schedule_id: string
  bot_id: string
  bot_name: string
  user_id: string
  name: string
  cron_expr: string
  interval_minutes: number
  once_at_ms: number
  enabled: boolean
  next_run_ms: number
  last_run_ms: number
  last_status: string
}

export interface OperationTask {
  handle: string
  session_id: string
  bot_name: string
  user_id: string
  kind: string
  title: string
  status: string
  started_at_ms: number
  ended_at_ms: number
}

export interface OperationPendingAction {
  action_id: string
  session_id: string
  bot_name: string
  user_id: string
  kind: string
  tool_name: string
  reason: string
  created_at_ms: number
}

export interface OperationsResponse {
  schedules: OperationSchedule[]
  tasks: OperationTask[]
  pending_actions: OperationPendingAction[]
}

export interface AuditLogItem {
  id: string
  actor_user_id: string
  action: string
  target_type: string
  target_id: string
  detail: Record<string, unknown>
  created_at_ms: number
}

// ---- 应用目录 / 同事模板 / 公共技能 ----

export interface DeviceFlowConfig {
  device_code_url: string
  token_url: string
  scope?: string
}

export interface CatalogApp {
  app_id: string
  slug: string
  title: string
  icon: string
  description: string
  kind: string
  auth_type: 'none' | 'token' | 'oauth'
  scope?: 'user' | 'platform'
  endpoint_url: string
  service_url?: string
  probe_path?: string
  provides?: string[]
  always_confirm?: string[]
  device_flow?: DeviceFlowConfig
  token_header: string
  token_prefix: string
  headers: Record<string, string>
  token_hint: string
  token_create_url?: string
  oauth_authorize_url: string
  oauth_token_url: string
  oauth_authorize_path?: string
  oauth_token_path?: string
  oauth_token_body: string
  oauth_scopes: string
  oauth_client_id: string
  has_client_secret: boolean
  has_platform_secret?: boolean
  platform_secret_mask?: string
  source: string
  enabled: boolean
  connection_count: number
  updated_at_ms: number
}

export interface SaveCatalogAppInput {
  app_id?: string
  slug: string
  title: string
  description: string
  kind: string
  auth_type: CatalogApp['auth_type']
  scope?: 'user' | 'platform'
  endpoint_url: string
  service_url?: string
  probe_path?: string
  provides?: string[]
  always_confirm?: string[]
  device_flow?: DeviceFlowConfig
  token_header?: string
  token_prefix?: string
  headers?: Record<string, string>
  token_hint?: string
  token_create_url?: string
  oauth_authorize_url?: string
  oauth_token_url?: string
  oauth_authorize_path?: string
  oauth_token_path?: string
  oauth_token_body?: string
  oauth_scopes?: string
  oauth_client_id?: string
  oauth_client_secret?: string
  platform_secret?: string
  enabled?: boolean
}

export interface BotSpecSkill {
  name: string
  description: string
  body: string
}

export interface BotSpecRoutine {
  name: string
  cron_expr?: string
  interval_minutes?: number
  prompt: string
}

export interface BotSpecPackage {
  format: string
  name: string
  avatar: string
  role: string
  default_primary?: boolean
  description: string
  instructions: string
  getting_started?: string
  tools_allowlist?: string[]
  require_rules?: string[]
  allow_rules?: string[]
  skills: BotSpecSkill[]
  routines: BotSpecRoutine[]
  plugins: unknown[]
  memories: string[]
}

export interface MarketTemplate {
  template_id: string
  name: string
  avatar: string
  role: string
  tagline: string
  source: string
  enabled: boolean
  created_by: string
  updated_at_ms: number
  package: BotSpecPackage
}

export interface MarketImportResult {
  imported: number
  results: { file: string; ok: boolean; template_id?: string; name?: string; error?: string }[]
}

export interface Skill {
  skill_id: string
  scope: string
  name: string
  description: string
  body: string
  enabled: boolean
  source: string
  used_by_count: number
  updated_at_ms: number
}

export interface SaveSkillInput {
  skill_id?: string
  /** 传入 text 时这三项可省略，后端从 frontmatter 解析 */
  name?: string
  description?: string
  body?: string
  /** 完整 SKILL.md（含 frontmatter）；有值时后端优先解析它 */
  text?: string
  enabled?: boolean
}

// ---- 消息通道适配器（/api/v1/admin/channels）----

export interface ChannelAdapter {
  channel_id: string
  title: string
  description?: string
  endpoint_url: string
  has_secret: boolean
  secret_mask?: string
  capabilities?: string[]
  enabled: boolean
  updated_at_ms: number
}

export interface SaveChannelAdapterInput {
  channel_id: string
  title: string
  description?: string
  endpoint_url: string
  /** 省略表示更新时保留已有密钥；新建时必填（至少 16 位） */
  auth_secret?: string
  capabilities?: string[]
  enabled?: boolean
}

// ---- 远程任务引擎（/api/v1/admin/remote-task-engines）----

export interface RemoteTaskEngine {
  engine_id: string
  slug: string
  title: string
  base_url: string
  service_token_header: string
  has_service_token: boolean
  service_token_mask?: string
  workspaces_path: string
  webhook_url?: string
  has_webhook_secret: boolean
  webhook_secret_mask?: string
  webhook_sig_header: string
  workspace_capability: string
  code_host_capability: string
  enabled: boolean
  is_default: boolean
  updated_at_ms: number
}

export interface SaveRemoteTaskEngineInput {
  engine_id?: string
  slug: string
  title: string
  base_url: string
  service_token_header?: string
  /** 省略保留原值，传空串清除 */
  service_token?: string
  workspaces_path?: string
  webhook_url?: string
  /** 省略保留原值，传空串清除；非空时至少 32 字节且与 webhook_url 成对出现 */
  webhook_secret?: string
  webhook_sig_header?: string
  workspace_capability?: string
  code_host_capability?: string
  enabled?: boolean
  is_default?: boolean
}
