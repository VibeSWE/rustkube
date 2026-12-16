import { useEffect, useState } from 'preact/hooks'

export type Route =
  | { page: 'overview' }
  | { page: 'workloads' }
  | { page: 'nodes' }
  | { page: 'networking' }
  | { page: 'storage' }
  | { page: 'config' }
  | { page: 'rbac' }
  | { page: 'events' }
  | { page: 'topology' }
  | { page: 'explore' }
  | { page: 'explore-list'; group: string; version: string; resource: string }

function detectBase(): string {
  const path = window.location.pathname
  if (path === '/console' || path.startsWith('/console/')) {
    return '/console'
  }
  return ''
}

export const BASE_PATH = detectBase()

export function routeHref(path: string): string {
  const clean = path.startsWith('/') ? path : `/${path}`
  if (!BASE_PATH) return clean
  return clean === '/' ? `${BASE_PATH}/` : `${BASE_PATH}${clean}`
}

export function parseRoute(pathname: string): Route {
  let rel = pathname
  if (BASE_PATH && (rel === BASE_PATH || rel.startsWith(`${BASE_PATH}/`))) {
    rel = rel.slice(BASE_PATH.length)
  }
  rel = rel.replace(/\/+$/, '') || '/'

  if (rel === '/' || rel === '/overview') return { page: 'overview' }
  if (rel === '/workloads') return { page: 'workloads' }
  if (rel === '/nodes') return { page: 'nodes' }
  if (rel === '/networking') return { page: 'networking' }
  if (rel === '/storage') return { page: 'storage' }
  if (rel === '/config') return { page: 'config' }
  if (rel === '/rbac') return { page: 'rbac' }
  if (rel === '/events') return { page: 'events' }
  if (rel === '/topology') return { page: 'topology' }
  if (rel === '/explore') return { page: 'explore' }

  const exploreMatch = rel.match(/^\/explore\/([^/]+)\/([^/]+)\/([^/]+)$/)
  if (exploreMatch) {
    const rawGroup = decodeURIComponent(exploreMatch[1] ?? '_core')
    const version = decodeURIComponent(exploreMatch[2] ?? 'v1')
    const resource = decodeURIComponent(exploreMatch[3] ?? '')
    return {
      page: 'explore-list',
      group: rawGroup === '_core' ? '' : rawGroup,
      version,
      resource,
    }
  }

  return { page: 'overview' }
}

const navListeners = new Set<() => void>()

export function navigate(path: string): void {
  const target = routeHref(path)
  if (window.location.pathname !== target) {
    window.history.pushState(null, '', target)
  }
  for (const fn of navListeners) fn()
}

export function useRoute(): Route {
  const [route, setRoute] = useState<Route>(() => parseRoute(window.location.pathname))

  useEffect(() => {
    const sync = () => setRoute(parseRoute(window.location.pathname))
    window.addEventListener('popstate', sync)
    navListeners.add(sync)
    return () => {
      window.removeEventListener('popstate', sync)
      navListeners.delete(sync)
    }
  }, [])

  return route
}

export function exploreResourcePath(group: string, version: string, resource: string): string {
  const g = group ? encodeURIComponent(group) : '_core'
  return `/explore/${g}/${encodeURIComponent(version)}/${encodeURIComponent(resource)}`
}
