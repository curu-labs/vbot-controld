import { mkdirSync, writeFileSync } from 'node:fs'
import { resolve } from 'node:path'
import tailwindcss from '@tailwindcss/vite'
import { defineConfig, type Plugin } from 'vite'
import react from '@vitejs/plugin-react'

// 生产构建的静态资源挂在 controld 的 /admin/ 路径下，与 /api/v1 同源；
// 本地开发时用 Vite 根路径，通过 proxy 直连 controld。
// proxy 会把 Origin 改写成 controld 自己的地址，绕过后端的同源校验（生产同源，无此问题）。
const proxy = {
  target: 'http://127.0.0.1:8787',
  changeOrigin: true,
  headers: { Origin: 'http://127.0.0.1:8787' },
}

// dist/* 已加入 .gitignore，唯独保留 dist/.gitkeep 以满足 go:embed；
// emptyOutDir 会清掉 .gitkeep，因此在构建结束时重新写回。
function preserveDistGitkeep(): Plugin {
  let outDir = 'dist'
  return {
    name: 'preserve-dist-gitkeep',
    configResolved(config) {
      outDir = resolve(config.root, config.build.outDir)
    },
    closeBundle() {
      mkdirSync(outDir, { recursive: true })
      writeFileSync(resolve(outDir, '.gitkeep'), '')
    },
  }
}

export default defineConfig(({ command }) => ({
  base: command === 'build' ? '/admin/' : '/',
  plugins: [react(), tailwindcss(), preserveDistGitkeep()],
  build: {
    outDir: 'dist',
    emptyOutDir: true,
  },
  server: {
    proxy: {
      '/api': proxy,
      '/auth': proxy,
    },
  },
}))
