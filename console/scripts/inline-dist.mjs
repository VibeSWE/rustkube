import { readFileSync, writeFileSync, rmSync, existsSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { gzipSync, brotliCompressSync, constants } from 'node:zlib'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const DIST = join(ROOT, 'dist')
const INDEX = join(DIST, 'index.html')

let html = readFileSync(INDEX, 'utf8')
const inlinedFiles = new Set()

const resolveAsset = (href) => {
  const clean = href.replace(/^\/console\//, '').replace(/^\//, '').replace(/^\.\//, '')
  return resolve(DIST, clean)
}

html = html.replace(
  /<link\s+[^>]*rel=["']stylesheet["'][^>]*href=["']([^"']+)["'][^>]*\/?>/gi,
  (match, href) => {
    const filePath = resolveAsset(href)
    if (!existsSync(filePath)) return match
    inlinedFiles.add(filePath)
    const css = readFileSync(filePath, 'utf8').replaceAll('</style', '<\\/style')
    return `<style>${css}</style>`
  },
)

html = html.replace(
  /<script\s+[^>]*type=["']module["'][^>]*src=["']([^"']+)["'][^>]*><\/script>/gi,
  (match, src) => {
    const filePath = resolveAsset(src)
    if (!existsSync(filePath)) return match
    inlinedFiles.add(filePath)
    const js = readFileSync(filePath, 'utf8').replaceAll('</script', '<\\/script')
    return `<script type="module">${js}</script>`
  },
)

// Remove any leftover modulepreload links pointing to inlined assets
html = html.replace(/<link\s+[^>]*rel=["']modulepreload["'][^>]*\/?>/gi, '')

writeFileSync(INDEX, html, 'utf8')

// Remove assets/ directory so dist/ contains only the single self-contained index.html
const assetsDir = join(DIST, 'assets')
if (existsSync(assetsDir)) {
  rmSync(assetsDir, { recursive: true, force: true })
}

// Verify self-containment: no external script/link src/href
const extScript = /<script\s+[^>]*src=/i.test(html)
const extLink = /<link\s+[^>]*rel=["'](?:stylesheet|modulepreload|preload)["']/i.test(html)
if (extScript || extLink) {
  console.error('ERROR: dist/index.html still references external script or stylesheet assets!')
  process.exit(1)
}

const buf = Buffer.from(html, 'utf8')
const gz = gzipSync(buf, { level: 9 })
const br = brotliCompressSync(buf, {
  params: { [constants.BROTLI_PARAM_QUALITY]: 11 },
})
console.log(
  `dist/index.html self-contained: raw ${(buf.length / 1024).toFixed(2)} KiB | gzip ${(gz.length / 1024).toFixed(2)} KiB | brotli ${(br.length / 1024).toFixed(2)} KiB`,
)
