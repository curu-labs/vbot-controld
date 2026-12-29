# 企业身份与账号模块数据库重构设计方案

- **状态**：已评审（待实施）
- **范围**：企业身份与账号分组（现 6 张表 → 重构后 5 张表）及其直接读写层、认证流程
- **前提**：当前服务尚未上线，无需考虑存量数据字段迁移；数据库需继续兼容 PostgreSQL 与 SQLite 双引擎（`control/db/dialector.go`）

---

## 一、现状问题审计

以下结论均来自当前代码实现（`control/db/entity_identity.go`、`control/identity/local/{store,users,sessions}.go`、`control/identity/sso/{oidc,oidc_jwks}.go`）：

| 编号 | 问题 | 代码依据 | 风险与影响 |
|---|---|---|---|
| 1 | **`users` 与 `local_accounts` 没用 `user_id` 关联，隐式拿 `username` 当 `user_id`** | `local_accounts` 主键为 `username_lower`，没有 `user_id` 列（`entity_identity.go:70-76`）；登录、改密、管理员设密、后台查询全靠代码硬拼 `LOWER(user_id) = username_lower`（`store.go:190, 249, 265, 272, 317, 444`） | 20+ 张业务表写入的 `user_id` 被迫与用户名强绑定。上线后一旦遇到用户改名、或 SSO 与本地账号撞名，数据层无法平滑调整 |
| 2 | **SSO 首次登录存在静默账号接管风险** | `ResolveOrProvisionExternalUser` 首次见到 `(provider, subject)` 时，直接按 `preferred`（工号/用户名）去查 `users`，只要名字对上就自动把外部身份绑定到已有本地用户（`users.go:193-207`） | 外部企业统一登录服务（IdP）里的用户名若与平台已有本地管理员同名，未经任何核验就会直接接管该管理员账号 |
| 3 | **外部身份主键不符合 OIDC 规范** | `user_identities` 主键为 `(provider, subject)`（`entity_identity.go:22-23`），`provider` 当前拼的是 `"oidc:" + strings.ToLower(IssuerURL)`（或 `AuthEndpoint`，`oidc_jwks.go:212-220`），而非 `id_token` 实际签发的规范化 `iss` | OIDC 规范（Core §5.7）要求用“签发方地址 `issuer` + 外部用户唯一编号 `subject`”来识别用户；当前做法既带了自定义 `"oidc:"` 前缀，又在配置切换（如内网/公网发现地址变更或补齐 `IssuerURL`）时与实际 `iss` 脱节 |
| 4 | **`oidc_consumed_states` 为历史残留死表，且缺失 OIDC `nonce` 校验** | 连接数据库时，`issueAuthState` 写 `oidc_auth_states`，回调时用一条 `UPDATE ... WHERE consumed_at_ms = 0` 保证同一个 `state` 只能用一次（`oidc.go:435-516`），正常路径完全不会读写 `oidc_consumed_states`；同时 `BeginAuthFlowForRequest` 未向登录服务发送一次性随机数 `nonce`，回调也未校验 | 平白多维护一张无索引的死表；且回调拿到的身份令牌（`id_token`）无法确认是否对应本次登录请求，存在被拿旧令牌重复登录的风险 |
| 5 | **`users` 缺少唯一约束、存在冗余字段 `auth_source`，且后台列表靠四表拼接兜底** | `username` 无唯一约束，`email` 无大小写统一后的唯一约束（`entity_identity.go:6-8`）；`auth_source`（`local`/`sso`/`hybrid`）需要在多处代码里手动同步（`users.go:203-207, 304, 336`）；`ListUsersAdmin` 用 `users / bots / agent_sessions / local_accounts` 四张表 `UNION ALL` 拼出用户列表（`store.go:432-440`） | ① 可能出现重名/重邮箱用户；② `auth_source` 极易和实际凭据对不上（比如管理员删/加了本地密码却漏改 `auth_source`，导致显示为 `local` 实际是 `hybrid`）；③ 后台还要从业务表反推“有哪些用户”，说明 `users` 表本身并不全，掩盖了“业务表有数据但 `users` 表没记录”的脏数据 |
| 6 | **无数据库外键约束、会话可无限续期、每次登录顺带全表删过期数据、密码加密强度偏低** | 全组无外键（`entity_identity.go:21-46`）；`RotateRefreshToken` 每次刷新都顺延 30 天且无最长上限（`sessions.go:149, 185`）；`CreateSession` / `issueAuthState` 每次登录都在请求内执行全表条件 `DELETE`（`sessions.go:86`、`oidc.go:442`）；本地密码用 PBKDF2-SHA256 120,000 次（`store.go:27`，低于 OWASP 2023 建议的 600,000 次或 Argon2id） | ① 删用户时若某处漏删，会在 `local_accounts` / `user_identities` / `auth_sessions` 留下指向不存在用户的残留数据；② 高并发登录时每次都全表删过期数据，会拖慢登录接口并引发数据库锁等待；③ 只要定期刷新，一次登录可永久不过期 |
| 7 | **`department` 为无业务消费的无约束字符串列，且跨表/JWT 重复存储** | `users.department`、`user_identities.department`（`entity_identity.go:9, 27`）与 JWT `dept` claim（`auth/auth.go:29`）三处同步维护，全库仅用于 `/auth/me` 与 `/admin/users` 展示，无任何权限、路由、配额或统计逻辑读取 | 既增加冗余同步与 JWT 体积，又把本该独立建模的企业组织架构简化成了无约束字符串（无法校验拼写一致、无法表达部门层级与一人多岗、改名或转岗时数据失真） |

---

## 二、目标 Schema 设计（6 张表 → 5 张表）

### 2.1 表关系总览

```text
                       ┌──────────────────────┐
                       │        users         │
                       │  user_id (PK,UUIDv7) │
                       └──────────┬───────────┘
                                  │
          ┌───────────────────────┼───────────────────────┐
          │ 1 : 0..1              │ 1 : N                 │ 1 : N
          │ ON DELETE CASCADE     │ ON DELETE CASCADE     │ ON DELETE CASCADE
          ▼                       ▼                       ▼
┌──────────────────┐   ┌────────────────────┐   ┌───────────────────┐
│  user_passwords  │   │  user_identities   │   │   auth_sessions   │
│  user_id (PK,FK) │   │ (issuer, subject)  │   │  session_id (PK)  │
└──────────────────┘   │  user_id (FK)      │   │  user_id (FK)     │
                       └────────────────────┘   └───────────────────┘

                       ┌──────────────────────┐
                       │   oidc_auth_states   │  (独立临时票据表，合并删除 oidc_consumed_states)
                       │    state_id (PK)     │
                       └──────────────────────┘
```

- **移除表**：`local_accounts`（由 `user_passwords` 替代）、`oidc_consumed_states`（合并进 `oidc_auth_states`）。
- **外键约束说明**：图中 `ON DELETE CASCADE` 表示三张子表（密码、SSO 绑定、登录会话）里的 `user_id` 必须在 `users` 表真实存在；删除用户时，数据库会自动级联清理这三张表对应的记录，不会留下无效残留数据。
- **字段类型约定**：延续全库 PostgreSQL + SQLite 双引擎兼容风格（`text`、`int`、`int64` 毫秒时间戳 `*_at_ms`）；带条件的部分唯一索引由 `control/db/migrate.go` 中的 `postMigrateHooks` 创建。

---

### 2.2 逐表结构定义

#### 1. `users`（用户主表，所有合法用户的唯一登记处）

| 字段 | 类型 | 约束 | 说明 |
|---|---|---|---|
| `user_id` | text | PRIMARY KEY | 不可变内部标识，应用层生成 **UUIDv7**（`github.com/google/uuid` `uuid.NewV7()`，时间有序、全局唯一、可直接对外暴露） |
| `username` | text | NOT NULL, DEFAULT '' | 展示/登录用户名（原始大小写） |
| `username_lower` | text | NOT NULL, DEFAULT '' | 规范化小写用户名，用于不区分大小写登录与查重 |
| `display_name` | text | NOT NULL, DEFAULT '' | 显示名 |
| `email` | text | NOT NULL, DEFAULT '' | 邮箱（原始大小写） |
| `email_lower` | text | NOT NULL, DEFAULT '' | 规范化小写邮箱 |
| `is_admin` | int | NOT NULL, DEFAULT 0 | 是否管理员（`0`/`1`，保持与现有 API 兼容） |
| `disabled` | int | NOT NULL, DEFAULT 0 | 是否禁用（`0`/`1`，保持与现有 API 兼容） |
| `created_at_ms` | int64 | NOT NULL | 创建时间（毫秒） |
| `updated_at_ms` | int64 | NOT NULL | 更新时间（毫秒） |
| `last_login_at_ms` | int64 | NOT NULL, DEFAULT 0 | 最近登录时间（毫秒） |

- **索引**：
  - `idx_users_updated(updated_at_ms DESC)`
  - 部分唯一索引：`idx_users_username_lower(username_lower) UNIQUE WHERE username_lower <> ''`（只对非空值要求唯一：允许多个未设用户名的账号共存，但只要填了用户名就不能重复）
  - 部分唯一索引：`idx_users_email_lower(email_lower) UNIQUE WHERE email_lower <> ''`（同上，允许未填邮箱的账号共存，填了邮箱就不能重复）
- **移除字段**：
  - `auth_source`：一个用户是否支持本地密码或 SSO，直接看 `user_passwords` / `user_identities` 有没有对应记录即可算出，不在 `users` 里重复存一份，避免漏更新导致两处对不上。
  - `department`：全链路无任何业务逻辑依赖，一并彻底删除（含 `user_identities.department`、JWT `dept` claim、`--oidc-dept-claim` / `VBOT_OIDC_DEPT_CLAIM`、`/api/v1/auth/me`、`/api/v1/admin/users`、`api/openapi.yaml`）。

---

#### 2. `user_passwords`（替代 `local_accounts`，本地密码凭据）

| 字段 | 类型 | 约束 | 说明 |
|---|---|---|---|
| `user_id` | text | PRIMARY KEY, FK → `users(user_id)` ON DELETE CASCADE | 与 `users` 严格 1:0..1 绑定 |
| `password_hash` | text | NOT NULL | `Argon2id` 自描述密码串（含算法名、参数、盐值、密文，格式 `$argon2id$v=19$m=...,t=...,p=...$<salt>$<hash>`） |
| `created_at_ms` | int64 | NOT NULL | 首次设置密码时间 |
| `updated_at_ms` | int64 | NOT NULL | 最近修改/重置密码时间 |

- **说明**：用户名只存在 `users(username, username_lower)`。本地登录改为先按 `users.username_lower` 查出用户，再拿 `user_id` 去 `user_passwords` 校验密码，不再两张表各存一份用户名。

---

#### 3. `user_identities`（外部企业 IdP 身份绑定）

| 字段 | 类型 | 约束 | 说明 |
|---|---|---|---|
| `issuer` | text | PRIMARY KEY (1) | OIDC `iss`（去除尾部 `/` 规范化）；无 `id_token` 的纯 OAuth2 IdP 回退为配置的 `IssuerURL` 或 `AuthEndpoint` origin |
| `subject` | text | PRIMARY KEY (2) | IdP 侧不可变 `sub`（或配置的 `UserClaim`） |
| `user_id` | text | NOT NULL, FK → `users(user_id)` ON DELETE CASCADE | 绑定的平台不可变 `user_id` |
| `provider_name` | text | NOT NULL, DEFAULT '' | 仅用于后台展示的 IdP 名称（不参与主键） |
| `external_username` | text | NOT NULL, DEFAULT '' | IdP 侧用户名快照 |
| `email` | text | NOT NULL, DEFAULT '' | IdP 侧邮箱快照 |
| `last_login_at_ms` | int64 | NOT NULL, DEFAULT 0 | 通过该外部身份最近登录时间 |
| `created_at_ms` | int64 | NOT NULL | 绑定时间 |
| `updated_at_ms` | int64 | NOT NULL | 最近同步时间 |

- **索引**：`idx_user_identities_user(user_id)`

---

#### 4. `auth_sessions`（可吊销服务端登录会话）

| 字段 | 类型 | 约束 | 说明 |
|---|---|---|---|
| `session_id` | text | PRIMARY KEY | 会话 ID（`sid_<hex>`），写入 JWT `sid` claim |
| `user_id` | text | NOT NULL, FK → `users(user_id)` ON DELETE CASCADE | 所属用户 |
| `auth_method` | text | NOT NULL, DEFAULT '' | `local` / `sso` / `token_exchange` |
| `refresh_hash` | text | NOT NULL | 当前有效 refresh token 的 SHA-256 hex |
| `user_agent` | text | NOT NULL, DEFAULT '' | 客户端 UA（截断 256 字符） |
| `ip_address` | text | NOT NULL, DEFAULT '' | 创建/最近刷新时的客户端 IP |
| `created_at_ms` | int64 | NOT NULL | 会话创建时间 |
| `last_used_at_ms` | int64 | NOT NULL | 最近刷新/使用时间 |
| `expires_at_ms` | int64 | NOT NULL | 闲置过期时间（默认 30 天，每次刷新 token 往后顺延 30 天，但不得超过下方最长上限） |
| `absolute_expires_at_ms` | int64 | NOT NULL | 最长有效上限（默认从首次登录起 90 天，到期后必须重新输入账号密码或走 SSO 登录） |
| `revoked_at_ms` | int64 | NOT NULL, DEFAULT 0 | 吊销时间（`0` 表示有效） |
| `revoked_reason` | text | NOT NULL, DEFAULT '' | 吊销原因：`logout` / `logout_all` / `admin_revoke` / `user_disabled` / `password_changed` |

- **索引**：
  - `idx_auth_sessions_refresh_hash(refresh_hash) UNIQUE`
  - `idx_auth_sessions_user(user_id, revoked_at_ms)`
  - `idx_auth_sessions_exp(expires_at_ms)`

---

#### 5. `oidc_auth_states`（一次性 OIDC 授权态票据，合并删除 `oidc_consumed_states`）

| 字段 | 类型 | 约束 | 说明 |
|---|---|---|---|
| `state_id` | text | PRIMARY KEY | 短随机票据 `st_<base64url>`（35 字符，兼容企业 IAM 对 `state` 长度的严格限制） |
| `nonce` | text | NOT NULL | 一次性随机数：跳去登录服务时带上，回调校验身份令牌（`id_token`）里的 `nonce` 是否一致，防止被拿旧令牌重放登录 |
| `code_verifier` | text | NOT NULL, DEFAULT '' | 防授权码被截获冒用的校验密钥（PKCE S256） |
| `return_origin` | text | NOT NULL, DEFAULT '' | 校验通过后的回跳 origin |
| `redirect_uri` | text | NOT NULL, DEFAULT '' | 本次授权使用的回调地址 |
| `created_at_ms` | int64 | NOT NULL | 签发时间 |
| `expires_at_ms` | int64 | NOT NULL | 过期时间（签发后 10 分钟） |
| `consumed_at_ms` | int64 | NOT NULL, DEFAULT 0 | 消费时间戳（`0` 表示未使用；回调时用 `UPDATE ... WHERE consumed_at_ms = 0` 保证并发下只能成功消费一次） |

- **索引**：`idx_oidc_auth_states_exp(expires_at_ms)`

---

## 三、关键机制与行为变更

### 3.1 不可变 `UUIDv7` 与本地账号全链路
- **创建本地账号**（`CreateLocalAccount`）：
  1. 校验 `username` 格式与密码长度。
  2. 在单个事务内：向 `users` 插入新行（`user_id = uuid.NewV7().String()`、`username`、`username_lower`），并向 `user_passwords` 插入 `(user_id, argon2id_hash)`。利用 `idx_users_username_lower` 唯一约束保证并发安全。
  3. 返回的 `LocalAccount` 包含 `user_id` 字段，管理后台创建用户审计日志的目标 ID 同步记录为 `user_id`。
- **内置初始管理员**（`EnsureInitialAdmin`，替代原环境变量引导）：
  - 移除 `ADMIN_USERNAME` / `ADMIN_PASSWORD`（`VBOT_ADMIN_USERNAME` / `VBOT_ADMIN_PASSWORD`）环境变量与 `-admin-username` / `-admin-password` CLI 参数，避免每次重启覆盖管理员已修改的密码。
  - 在 `cmd/controld/main.go` 服务启动时调用 `EnsureInitialAdmin(ctx)`（不放进通用 `Migrate()`，避免污染单元测试内存库）：仅当 `users` 表中尚无任何管理员（`WHERE is_admin = 1` 不存在）时，在事务内写入内置固定账号 `admin` / `vbot123456`（`is_admin = 1`，Argon2id 哈希）；若库中已存在管理员则跳过，后续重启不再覆盖密码。多 Pod 并发启动依靠 `idx_users_username_lower` 唯一约束保证幂等。
- **本地登录**（`AuthenticateLocalAccount`）：
  - 先按 `users.username_lower = LOWER(username)` 查出 `users` 行，再按 `user_id` 查 `user_passwords` 校验密码并检查 `disabled == 0`。
  - 签发的 JWT / `auth.Principal` 中 `UserID` 为不可变 `users.user_id`（UUIDv7），`Username` 为 `users.username`。
- **改密、管理员重置与状态控制**（`ChangeLocalPassword` / `SetLocalPasswordAdmin` / `SetUserAdminControl`）：
  - 统一按 `user_id` 直接操作 `users` / `user_passwords`（无需再用 `LOWER(user_id)` 猜用户名）。
  - `SetLocalPasswordAdmin` 与 `SetUserAdminControl` 均先校验目标 `user_id` 在 `users` 表是否存在，不存在直接返回 `ErrLocalUserNotFound`（不再静默 `INSERT` 脏用户记录）；用户存在时 `SetLocalPasswordAdmin` 支持 upsert `user_passwords`（允许给已有 SSO 用户补设本地密码）。
  - 用户自主改密成功后，吊销该用户**全部会话**（`revoked_reason = 'password_changed'`），强制重新登录；管理员重置密码时同样吊销目标用户全部会话（`revoked_reason = 'password_changed'`）。

### 3.2 OIDC 外部身份绑定与 `nonce` 校验
- **取消静默合并**：
  - `ResolveOrProvisionExternalUser` 仅按 `(issuer, subject)` 查 `user_identities`。
  - 命中：更新 `users` 资料快照与 `last_login_at_ms`、`user_identities` 快照与 `last_login_at_ms`；若 `users.disabled != 0` 拒绝登录。若 IdP 传回的 `username_lower` 或 `email_lower` 与库中其他 `users` 行冲突（例如首次登录因与本地账号撞名已加后缀去重，二次登录 IdP 仍传回原用户名），不覆盖对应字段并记录告警日志，避免阻断登录。
  - 未命中：在事务内生成新 `user_id = uuid.NewV7().String()` 创建独立 `users` 行并写入 `user_identities`。
  - **新建时的用户名/邮箱冲突处理**：新建 SSO 用户时，若其 `username_lower` 或 `email_lower` 与库中已有 `users` 行冲突，不静默合并；`username` 自动加短后缀去重（或允许 `username_lower` 留空由展示名兜底），`email_lower` 冲突时不覆盖原用户的邮箱占用并记录告警日志，避免阻断合法新员工登录。
- **`nonce` 端到端校验**：
  - `BeginAuthFlowForRequest` 生成独立随机 `nonce`，持久化到 `oidc_auth_states.nonce`，并在重定向 URL 中附带 `q.Set("nonce", nonce)`。
  - 回调消费 `state_id` 后，若 IdP 返回了 `id_token`，在 `verifyIDTokenClaims` 中校验 `claims["nonce"] == st.Nonce`（仅授权码回调路径校验；`token_exchange` 外部直传 `id_token` 路径不校验 `nonce`）。
- **无 DB 降级路径**：
  - 保留 `OIDCProvider` 未挂载 DB 时的无状态 `v1.` AES-GCM 票据 + 进程内 `consumed map`（满足单测和无库轻量运行），但挂载 DB 后**只使用 `oidc_auth_states`**，不再存在 `oidc_consumed_states` 表。
  - 挂载 DB 时不再回退到 `v1.` 票据：`oidc_auth_states` 写入失败直接返回登录错误，不签发 `v1.` 票据。

### 3.3 密码哈希升级（Argon2id）
- 使用 `go.mod` 中已有的 `golang.org/x/crypto/argon2`（无新增外部依赖）。相比当前迭代次数偏低的 PBKDF2，Argon2id 是目前业界推荐的抗暴力破解算法，更抗显卡离线破解。
- 推荐参数（OWASP 推荐档位，兼顾容器内存）：`memory = 64 MiB (65536 KiB)`、`iterations = 3`、`parallelism = 2`、`saltLen = 16`、`keyLen = 32`。
- 存储格式采用业界通用的自描述串（PHC 格式）：`$argon2id$v=19$m=65536,t=3,p=2$<base64_salt>$<base64_key>`。算法参数直接写在密文串里，校验时按串内参数计算并使用固定耗时比对（`subtle.ConstantTimeCompare`，防止通过响应时间差反推密码）；未来想调高安全参数时，老密码仍可正常登录，新改密自动切到新参数。

### 3.4 会话最长有效期与后台清理
- `CreateSession` 写入 `expires_at_ms = now + 30 天`（闲置过期）、`absolute_expires_at_ms = now + 90 天`（最长上限）及客户端 `ip_address`（HTTP 层取 `c.ClientIP()`）。
- `RotateRefreshToken` 与 `IsSessionActive` 均校验会话未吊销且 `expires_at_ms` / `absolute_expires_at_ms` 均未过期；刷新时更新 `ip_address`，并将 `expires_at_ms` 顺延为 `min(now + 30 天, absolute_expires_at_ms)`。
- 所有吊销方法（`RevokeSession` / `RevokeSessionByRefreshToken` / `RevokeUserSessions`）统一记录 `revoked_reason`（`logout` / `logout_all` / `admin_revoke` / `user_disabled` / `password_changed`）。
- 移除 `CreateSession` 和 `issueAuthState` 在每次登录请求内执行的整表条件 `DELETE`，改为在 `ControlPlane` 新增独立的低频后台清理协程 `StartAuthCleanup(ctx, time.Hour)`（在 `cmd/controld/main.go` 与 `StartHubSync` / `StartScheduler` 并列启动，不依赖 `cp.Agent != nil`），每小时分批删除过期的 `oidc_auth_states` 与过期 `auth_sessions`，避免登录高峰拖慢接口。

### 3.5 双引擎外键约束
- **Schema 声明**：在父表 GORM 模型 `UserRecord` 上通过 `has-many` 关联字段声明 `gorm:"foreignKey:UserID;references:UserID;constraint:OnDelete:CASCADE;"`（对应 `UserPasswordRecord`、`UserIdentityRecord`、`AuthSessionRecord`），由 `AutoMigrate` 在 PostgreSQL 与 SQLite 上统一在子表侧建出 `ON DELETE CASCADE` 外键约束（`users` 作为根表须排在子表之前迁移，当前 `schemaModels` 顺序已满足）。
- **连接层开启**：PostgreSQL 默认强制检查外键；SQLite 默认关闭外键检查。在 `control/db/dialector.go` 的 `openSQLiteSQLDB` 中，对所有 SQLite DSN（文件库与 `:memory:`）统一通过 DSN 参数 `_pragma=foreign_keys(1)` 开启。该参数由 modernc 驱动对连接池中每条新连接生效，不依赖单次执行 `PRAGMA`。`:memory:` 带查询串的可用性待实施时验证。

### 3.6 `ListUsersAdmin` 收口
- 去掉 `users UNION ALL bots UNION ALL agent_sessions UNION ALL local_accounts` 的四表拼装查询（`store.go:432-440`）。
- `bot_count`、`session_count` 两个计数字段保持不变，仍按 `user_id` 对 `bots`、`agent_sessions` 做计数子查询，接口返回字段不变。
- 改为以 `users` 为主表 `LEFT JOIN user_passwords`、`LEFT JOIN user_llm_configs`，并通过 `EXISTS (SELECT 1 FROM user_identities ui WHERE ui.user_id = u.user_id)` 派生 `has_sso` / 兼容原 `auth_source` 返回字段（若前端仍展示登录来源，可在查询结果中按 `has_local_password` + `has_sso` 动态计算出 `"local"` / `"sso"` / `"hybrid"`，无需在表里冗余存储）。

---

## 四、设计取舍（明确不做的项与清理依据）

为避免过度设计及无收益摩擦，以下四项经评估后明确取舍：

1. **不做双 ID（内部自增整数 `BIGINT` 主键 + 对外 `UUID`）**
   - **UUIDv7 已解决老版随机 UUID 的写入性能问题**：老版随机 UUID（v4）每次插入都随机落盘，容易拖慢数据库写入；UUIDv7（RFC 9562）前 48 位是毫秒时间戳，新用户按时间顺序追加在末尾，写入性能好，同时后 74 位是随机数，可直接对外暴露，不泄露用户总量与增长趋势。
   - **避免全库两套 ID 互相转换的维护成本**：其余 44 张表当前均以 `user_id text` 引用用户。采用单 UUIDv7 可让 50 张表、JWT、日志、审计、前后端接口全链路共用同一个标识，无需在鉴权层维护 `uuid <-> 内部整数 ID` 转换，杜绝混用 bug；在企业用户量级下，其与整数主键的存储体积差距可忽略。
2. **保留 `is_admin` / `disabled` 字段，不改为 `role` / `status` 枚举**
   - 当前产品只有“管理员/普通用户”和“启用/禁用”两种二元状态，没有第 3 种角色或状态需求；保留原字段可避免前端、OpenAPI 契约与既有测试的无谓联动改造。
3. **不做 Refresh Token 重用检测（记录旧 token + 并发宽限窗口）**
   - 重用检测的核心逻辑是“旧 `refresh_token` 被再次提交就判定被窃，立即吊销整个登录会话”。但浏览器多标签页同时唤醒或弱网重试时，前端极易把同一个旧 token 并发发出两次，必须引入秒级宽限窗口并反复调参，否则频繁误踢正常用户下线。
   - 对于企业内部应用，现有的“每次刷新立即作废旧 `refresh_token` 换成新值 + 服务端可随时主动踢人 + 90 天最长强制重登”，已在安全性与用户体验之间取得合理平衡。
4. **全链路彻底删除 `department`，不在 `users` 中保留部门字符串列**
   - **现状无业务消费**：全库鉴权、路由、配额、计费、Agent 运行时均未读取该字段，仅在 `/auth/me` 与后台列表原样展示。
   - **用单个无约束字符串列存部门是典型的建模反模式**：
     - 数据库不校验取值一致性，同一部门出现 `"研发一部"` / `"研发1部"` / `"R&D-1"` 等不同写法时，按部门分组统计直接分裂。
     - 企业组织架构是独立域，具备树形上下级、一人多岗、部门更名/拆分/合并等特性，单列字符串无法表达，部门改名时还要全表按字符串扫表更新。
   - **不能用于未来的成本分摊 / 用量汇总**：员工转岗后，如果直接 `JOIN users.department` 统计历史 Token 用量，会把转岗前旧月份的消耗全部错误算到新部门头上。真要做部门成本分摊，正确做法是在账单/流水侧记录**发生时刻的成本中心快照**，或由外部数仓拿本系统的 `(user_id, usage)` 关联企业 HR/IAM 组织主数据。

---

## 五、影响范围与评审关注点

### 5.1 受影响模块
- **Schema 与连接层**：`control/db/entity_identity.go`、`control/db/migrate.go`、`control/db/dialector.go`
- **身份与会话存储层**：`control/identity/local/{store,users,sessions}.go`
- **OIDC 登录与配置层**：`control/identity/sso/{oidc,oidc_jwks}.go`、`control/service/{control_plane,ops}.go`、`cmd/controld/main.go`、`.env.example`、`README.md`、`docs/DEVELOPMENT.md`
- **JWT 与 HTTP 接口层**：`auth/auth.go`、`control/http/{auth_http,rest_v1,handler_local_auth_grok,handler_llm_admin}.go`、`api/openapi.yaml`
- **测试套件**：`control/identity/local/*_test.go`、`control/identity/sso/*_test.go`、`control/http/{enterprise_identity,local_auth_grok,admin_panel,control_plane}_test.go`、`control/db/migrate_test.go`、`control/db/dbtest/migrations_test.go`

### 5.2 评审需重点确认的契约变化（含前端影响）
1. **本地账号 `user_id` 变化与接口字段补齐（需前端确认）**：
   - `POST /auth/local/login`、`POST /api/v1/admin/users` 返回的 `user_id` 将变为 UUIDv7 字符串（不再等于 `username`）；`POST /api/v1/admin/users` 响应体补齐 `user_id` 字段，`/api/v1/auth/me` 与 `/auth/refresh` 响应体补齐 `username` 字段。
   - 前端界面展示登录名应统一读 `username` / `display_name`，不要直接把 `user_id` 当用户名展示；管理后台调用用户操作接口（如 `/api/v1/admin/users/:userID`）时路径参数统一传 `user_id`。
2. **内置初始管理员与自主改密行为变化**：
   - 移除 `ADMIN_USERNAME` / `ADMIN_PASSWORD` 环境变量与 `-admin-username` / `-admin-password` 参数；首次启动库中无管理员时自动写入内置账号 `admin` / `vbot123456`，后续重启不覆盖。
   - 用户自主改密成功后服务端会吊销该用户全部会话，前端改密成功后需引导用户重新登录。
3. **全链路移除 `department`（需前端确认）**：
   - 移除 `users.department`、`user_identities.department`、JWT `dept` 字段、`/api/v1/auth/me` 与 `/api/v1/admin/users` 响应里的 `department` 字段，以及 `--oidc-dept-claim` 启动参数与 `VBOT_OIDC_DEPT_CLAIM` 环境变量。前端若在个人资料或管理后台展示了部门列，需一并移除。
4. **不变的前端契约**：
   - `is_admin`、`disabled` 布尔字段保持不变，前端权限判断无需改动；`auth_source` 在后台用户列表接口中仍可按需动态计算返回（`"local"` / `"sso"` / `"hybrid"`），无需前端同步下线。
5. **外键生效对后端测试的影响**：
   - 开启 SQLite `PRAGMA foreign_keys = ON` 后，所有直接向 `user_passwords` / `user_identities` / `auth_sessions` 插数据的单元测试必须先创建对应的 `users` 记录。
6. **后续分组重构的范式**：
   - 本组表建立的规范（`UUIDv7` 不可变主键、子表显式外键 `ON DELETE CASCADE`、规范化小写列 + 部分唯一索引、能由关联表算出来的状态不在主表冗余存储）可作为后续其余 44 张表逐组重构的参考基线。
