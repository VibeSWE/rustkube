// Exercise the deployable artifact in dist/ with the same URL prefix as GitHub Pages.
import { expect, test } from 'bun:test'
import { existsSync, readFileSync } from 'node:fs'
import { resolve } from 'node:path'

const site = new URL('https://vibeswe.github.io/rustkube/')
const dist = resolve(import.meta.dir, '../dist')
const pages = new Map()

function inspect(file) {
  const url = new URL(file.replace(/index\.html$/, ''), site)
  const page = { ids: new Set(), links: [], nav: [], headings: 0 }
  new HTMLRewriter()
    .on('[id]', { element(el) { page.ids.add(el.getAttribute('id')) } })
    .on('h1', { element() { page.headings++ } })
    .on('header a', { element(el) { page.nav.push(el.getAttribute('href')) } })
    .on('[href], [src]', {
      element(el) {
        const link = new URL(el.getAttribute('href') ?? el.getAttribute('src'), url)
        if (link.origin === site.origin) page.links.push(link)
      },
    })
    .transform(readFileSync(resolve(dist, file), 'utf8'))
  pages.set(url.pathname, page)
}

for (const file of new Bun.Glob('**/index.html').scanSync(dist)) inspect(file)
inspect('404.html')

test('the dashboard, benchmarks and all guides share project navigation', () => {
  const routes = ['', 'bench/', 'bench-fork/', 'docs/', 'docs/requirements/', 'docs/quickstart/', 'docs/operations/', 'docs/recovery/']
  for (const route of routes) {
    const path = site.pathname + route
    const page = pages.get(path)
    expect(page, path).toBeDefined()
    expect(page.headings, path).toBe(1)
    for (const item of ['', 'docs/', 'bench/', 'bench-fork/']) expect(page.nav, path).toContain(site.pathname + item)
  }
  const dashboard = pages.get(site.pathname)
  for (const id of ['subtitle', 'workflows', 'conformance', 'raft-evidence', 'error']) expect(dashboard.ids.has(id)).toBe(true)
  expect(dashboard.ids.has('refresh')).toBe(existsSync(resolve(dist, 'data.json')))
})

test('all internal links, section targets and assets resolve under /rustkube/', () => {
  for (const [source, page] of pages) {
    for (const { pathname, hash } of page.links) {
      const context = `${source} links to ${pathname}${hash}`
      expect(pathname, context).toStartWith(site.pathname)
      const path = decodeURIComponent(pathname.slice(site.pathname.length))
      const file = resolve(dist, path, pathname.endsWith('/') ? 'index.html' : '')
      expect(existsSync(file), context).toBe(true)
      if (hash) expect(pages.get(pathname)?.ids.has(decodeURIComponent(hash.slice(1))), context).toBe(true)
    }
  }
})

test('the build preserves the dashboard snapshot and benchmark files when supplied', () => {
  for (const file of ['data.json', 'bench/meta.json', 'bench-fork/meta.json']) {
    const source = resolve(dist, '../public', file)
    if (existsSync(source)) {
      expect(readFileSync(resolve(dist, file))).toEqual(readFileSync(source))
    }
  }
  for (const [dir, htmlFile] of [['bench', 'cargo-vs-forge-report.html'], ['bench-fork', 'forge-vs-fork-report.html']]) {
    const bench = readFileSync(resolve(dist, dir, 'index.html'), 'utf8')
    const metadata = resolve(dist, dir, 'meta.json')
    const report = existsSync(metadata) && JSON.parse(readFileSync(metadata, 'utf8'))
    if (report?.published) {
      expect(bench).toContain(`src="${htmlFile}"`)
      for (const file of report.files) expect(existsSync(resolve(dist, dir, file)), file).toBe(true)
    } else {
      expect(bench).toContain('Report not yet published')
      expect(bench).not.toContain('<iframe')
    }
  }
})

test('Pagefind searches guide content and returns working section links', async () => {
  const index = JSON.parse(readFileSync(resolve(dist, 'pagefind/pagefind-entry.json'), 'utf8'))
  const guides = [...pages.keys()].filter((path) => path.startsWith(site.pathname + 'docs/'))
  expect(index.languages.en.page_count).toBe(guides.length)

  const { createInstance } = await import('../dist/pagefind/pagefind.js')
  const originalFetch = globalThis.fetch
  const basePath = site.pathname + 'pagefind/'
  globalThis.fetch = async (path) => {
    const url = new URL(path, site)
    if (!url.pathname.startsWith(basePath)) throw new Error(`Unexpected index URL ${url}`)
    return new Response(Bun.file(resolve(dist, url.pathname.slice(site.pathname.length))))
  }
  const search = createInstance({ language: 'en', basePath, baseUrl: site.pathname })
  try {
    await search.init()
    for (const [query, section] of [
      ['Connection refused', 'operations/#connection-refused'],
      ['kubelet-port', 'requirements/#ports'],
      ['quorum', 'operations/#maintain-ha-quorum'],
    ]) {
      const { results } = await search.search(query)
      const hit = await results[0].data()
      expect(hit.sub_results.map((s) => s.url), query).toContain(site.pathname + 'docs/' + section)
    }
  } finally {
    globalThis.fetch = originalFetch
    await search.destroy()
  }
})
