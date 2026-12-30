# 管理后台 Web 化：controld 同容器提供 `/admin` 管理界面

> 状态：Feature complete（分支 `feat/admin-web-console`；2026-12-30 按新设计系统重写并补齐 App 管理后台全部页面，已部署 `syf-dev` 验证）
> 范围：管理员后台前端及其打包、部署方式。不改变 `/api/v1/admin/*` 接口契约，不影响桌面 App 现有功能。

---

## 1. 背景与目标

管理后台目前只在桌面 App 内，必须安装 App 才能管理。后端管理接口 `/api/v1/admin/*` 已完整存在，缺的只是一个浏览器入口。

**目标：管理员用浏览器即可管理；不新增部署单元，页面随 `controld` 同容器、同端口（8787）提供。**

---

## 2. 方案

采用“前端产物嵌入 Go 二进制”：前端构建为静态文件，通过 `go:embed` 打进 `controld` 二进制，与 `/api/v1/*` 同进程、同端口（8787）提供 `/admin` 页面。这是 Gitea / Grafana / New API 等项目的通用做法，部署上不新增任何单元。

---

## 3. 工作原理

类比：把图片直接“嵌”进 Word 文档，而不是用链接引用——文档拷到哪，图都在。

1. **前端构建**：Vite 把 React / TypeScript 翻译成浏览器能运行的静态文件（HTML / JS / CSS），输出到 `web/admin/dist/`。
2. **嵌入二进制**：`web/embed.go` 中 `//go:embed all:admin/dist` 让编译器在 `go build` 时把该目录原样打进可执行文件，网页随二进制分发。
3. **请求分发**：所有到 8787 的请求进入同一张路由表，按路径分流——`/admin/*` 返回内置网页（找不到则回退 `index.html`），`/api/v1/*` 返回 JSON。前端请求用相对路径，与页面同源，无需 CORS。

注意：`go build` 嵌入的是编译那一刻的 `dist`，必须**先 `npm run build` 再 `go build`**。

---

## 4. 实现要点

**前端 `web/admin`**：React 18 + TypeScript + Vite 5，`base: '/admin/'`。UI 不用 Ant Design，采用 **Tailwind CSS 4 + shadcn/ui 风格组件**（Radix UI 无样式原语 + 自写外观），图标 lucide-react，路由 react-router（每页独立 URL），请求状态 TanStack Query。视觉走"克制的高级感"路线：冷调灰白底 / 中性灰 / 深海军蓝 `#1f3b66` 强调色，标题衬线体（Source Serif 4）、正文 Inter、数字等宽（JetBrains Mono，仅打包 latin 子集），细边框小圆角无阴影；支持浅色 / 深色 / 跟随系统三档主题。设计令牌全部集中在 `src/index.css`（CSS 变量，`<html class="dark">` 切换，换配色只改这一处），基础组件在 `src/components/ui/*`，页面通用件 `PageHeader` / `StatCard` / `DataTable` / `CardHeading` / `ConfirmDialog` / `ErrorBanner` / `KV` / `RuntimeGrid`。页面与 App 端管理后台一一对应：登录（账号密码 + SSO）、系统概览、云电脑与 Runner（唤醒 / 休眠）、平台配置与配额（限流表单 / Hub 设置与同步 / 只读启动参数）、运维与审计（定时任务 / 后台任务 / 待处理队列 / 审计日志）、用户管理（新建 / 角色 / 禁用 / 重置密码 / 强制下线 / 唤醒休眠云电脑 / 删除）、应用目录（MCP 应用增删改 / 上下架 / 三种鉴权配置）、同事模板（卡片网格 / 编辑器 / 批量导入 JSON）、公共技能（增删改 / 上下线 / 批量上传 `.md`）。

**后端**：`web/embed.go` 嵌入产物；`control/http/web.go` 提供 `/admin` 静态服务与 SPA 回退（`assets/` 长缓存，`index.html` 不缓存）；`router.go` 注册路由并将 `/admin` 加入 OIDC 自定义回调保留列表。

**认证**：不改后端。登录调用已有 `POST /auth/local/login`（或 SSO `GET /auth/login?origin=/admin`，回跳时令牌在 URL fragment 中，前端启动即读取并清掉地址栏），token 存 `sessionStorage`，每次请求携带 `Authorization: Bearer`；启动时用 `GET /api/v1/auth/me` 校验令牌与管理员身份，非管理员账号前端直接拦截，401 统一回到登录页，后端 `RequireAdminJSON` 仍是最终防线。

**构建与部署**：Dockerfile 多阶段——`node` 阶段 `npm ci && npm run build`，产物拷入 `go` 构建阶段，最终镜像仍为 alpine + 单二进制。K8s 现有 Deployment 无需修改，Ingress 放行 `/admin` 路径即可。

---

## 5. 已完成与验证

| 项 | 状态 |
|---|---|
| `go:embed` + `/admin` 静态服务 + SPA 回退 + 单元测试 | 完成 |
| Dockerfile 多阶段构建 | 完成，待 CI 首次构建 |
| 全部 9 个页面（含 App 端管理后台全部功能） | 完成 |
| `syf-dev` 部署验证 | 通过：`/admin` 及全部子路由 200、登录与管理接口调用正常 |
| 产物体积 | JS 168KB gzip（Ant Design 原型为 333KB），字体 3 个 woff2 共 ~140KB |

---

## 6. 前端代码归属：可选方案

`go:embed` 只要求 `go build` 时 `web/admin/dist` 存在，不关心文件来自哪个仓库，因此前端代码可以放在别处，只要构建前把产物送进 `controld`。三个选项：

1. **放 controld（现状）**：源码在本仓库 `web/admin`，直接构建。最简单，但无法复用 `vbot-app` 里已有的管理后台组件和接口层，只能拷贝。
2. **放 vbot-app，CI 产物交付**：在 `vbot-app` 新增 `apps/admin-web`，直接复用其组件和接口层；由 vbot-app 的 CI 发布 `dist` 压缩包，controld 构建时按版本号下载。两个仓库解耦，版本清晰，代价是需要新增一条发布流水线。
3. **放 vbot-app，子模块引用**：代码位置同上，controld 以 Git 子模块引用整个 `vbot-app`，在 Dockerfile 内构建。不需要新建流水线，但构建时要拉取整个桌面 App 源码，版本锁定依赖 vbot-app 的 commit（子模块无法只引用其中的子目录）。

建议：现阶段保持方案 1；完整迁移 App 管理后台时迁入 `vbot-app`，先以方案 3 接入，待具备发布 `dist` 的 CI 后切换为方案 2，切换只涉及 Dockerfile 的 `web-builder` 阶段。

---

## 7. 后续规划与风险

- **SSO 回调加固**：当前以 URL fragment 携带令牌，建议改为后端换取令牌或 httpOnly Cookie。
- **体积优化**：当前单包约 1MB（gzip 333KB），后续按页面懒加载。
- **发布耦合**：前端改动需重新构建 `controld` 镜像；若前端需高频独立发版，再评估方案 C。
- **构建依赖网络**：镜像构建新增 Node 依赖安装，内网需保证 npm 镜像可达或预缓存。

---

## 8. 本地开发

```bash
# 前端热更新，/api 与 /auth 代理到本机 controld
cd web/admin && npm install && npm run dev

# 构建并嵌入二进制（顺序不能颠倒）
cd web/admin && npm run build
CGO_ENABLED=0 go build -o bin/controld ./cmd/controld
# 访问 http://127.0.0.1:8787/admin
```
