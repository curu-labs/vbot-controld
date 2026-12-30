package controlhttp

import (
	"io/fs"
	"net/http"
	"strings"

	"github.com/curu-labs/vbot-controld/web"
	"github.com/gin-gonic/gin"
)

// adminWebFS 是管理后台静态资源的根目录，对应 web/admin/dist。
var adminWebFS = func() fs.FS {
	sub, err := fs.Sub(web.AdminAssets(), "admin/dist")
	if err != nil {
		panic("embed admin web assets: " + err.Error())
	}
	return sub
}()

// serveAdminWeb 在 /admin 下提供管理后台静态资源。未命中的路径回退到
// index.html，保证前端路由在浏览器刷新时不会 404；带 hash 的构建产物长缓存。
func serveAdminWeb(fsys fs.FS) gin.HandlerFunc {
	return func(c *gin.Context) {
		name := strings.TrimPrefix(c.Param("filepath"), "/")
		if name == "" || strings.HasSuffix(name, "/") {
			name = "index.html"
		}
		if name != "index.html" {
			if f, err := fsys.Open(name); err == nil {
				_ = f.Close()
				if strings.HasPrefix(name, "assets/") {
					c.Header("Cache-Control", "public, max-age=31536000, immutable")
				}
				http.ServeFileFS(c.Writer, c.Request, fsys, name)
				return
			}
		}
		c.Header("Cache-Control", "no-cache")
		http.ServeFileFS(c.Writer, c.Request, fsys, "index.html")
	}
}
