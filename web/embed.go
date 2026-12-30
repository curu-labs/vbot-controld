// Package web 嵌入管理后台前端的构建产物，由 controld 在 /admin 路径下对外提供。
package web

import "embed"

// admin/dist 由 web/admin 的 `npm run build` 生成，Dockerfile 的 web-builder 阶段负责。
// 使用 all: 前缀，保证仓库里只有 .gitkeep 占位文件时也能编译通过。
//
//go:embed all:admin/dist
var adminAssets embed.FS

// AdminAssets 返回内嵌的管理后台静态资源。
func AdminAssets() embed.FS {
	return adminAssets
}
