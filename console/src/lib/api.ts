import { buildAuthHeaders, promptAuth } from './auth'
import type { DiscoveredResource, K8sList, K8sResource, K8sStatusBody } from './k8s-types'

export class K8sApiError extends Error {
  readonly status: number
  readonly reason: string
  readonly isForbidden: boolean
  readonly isUnauthorized: boolean
  readonly isNotFound: boolean
  readonly isGone: boolean

  constructor(status: number, message: string, reason = '') {
    super(message)
    this.name = 'K8sApiError'
    this.status = status
    this.reason = reason
    this.isUnauthorized = status === 401
    this.isForbidden = status === 403
    this.isNotFound = status === 404
    this.isGone = status === 410
  }
}

export interface ResourcePathSpec {
  group: string
  version: string
  resource: string
  namespaced?: boolean
  namespace?: string
  name?: string
  labelSelector?: string
  fieldSelector?: string
  limit?: number
}

export function buildResourceUrl(spec: ResourcePathSpec): string {
  const prefix = spec.group ? `/apis/${encodeURIComponent(spec.group)}/${encodeURIComponent(spec.version)}` : `/api/${encodeURIComponent(spec.version || 'v1')}`
  const nsPart =
    spec.namespaced !== false && spec.namespace && spec.namespace !== '_all'
      ? `/namespaces/${encodeURIComponent(spec.namespace)}`
      : ''
  const namePart = spec.name ? `/${encodeURIComponent(spec.name)}` : ''
  const params = new URLSearchParams()
  if (spec.labelSelector) params.set('labelSelector', spec.labelSelector)
  if (spec.fieldSelector) params.set('fieldSelector', spec.fieldSelector)
  if (spec.limit) params.set('limit', String(spec.limit))
  const qs = params.toString()
  return `${prefix}${nsPart}/${encodeURIComponent(spec.resource)}${namePart}${qs ? `?${qs}` : ''}`
}

async function parseError(res: Response): Promise<K8sApiError> {
  let msg = `${res.status} ${res.statusText || 'Request failed'}`
  let reason = ''
  try {
    const text = await res.text()
    if (text) {
      try {
        const body = JSON.parse(text) as K8sStatusBody
        if (body.message) msg = body.message
        if (body.reason) reason = body.reason
      } catch {
        msg = text.slice(0, 240)
      }
    }
  } catch {
    // ignore body read error
  }
  if (res.status === 401) {
    promptAuth(msg)
  }
  return new K8sApiError(res.status, msg, reason)
}

export async function k8sFetchJson<T>(url: string, signal?: AbortSignal): Promise<T> {
  const res = await fetch(url, {
    method: 'GET',
    headers: buildAuthHeaders('application/json'),
    credentials: 'same-origin',
    signal,
  })
  if (!res.ok) {
    throw await parseError(res)
  }
  return (await res.json()) as T
}

export async function fetchResourceList<T extends K8sResource = K8sResource>(
  spec: ResourcePathSpec,
  signal?: AbortSignal,
): Promise<K8sList<T>> {
  const url = buildResourceUrl(spec)
  const data = await k8sFetchJson<K8sList<T>>(url, signal)
  if (!Array.isArray(data.items)) {
    return { ...data, items: [] }
  }
  return data
}

export async function fetchPodLogs(
  namespace: string,
  podName: string,
  opts: { container?: string; tailLines?: number; timestamps?: boolean },
  signal?: AbortSignal,
): Promise<string> {
  const params = new URLSearchParams()
  if (opts.container) params.set('container', opts.container)
  if (opts.tailLines) params.set('tailLines', String(opts.tailLines))
  if (opts.timestamps) params.set('timestamps', 'true')
  const url = `/api/v1/namespaces/${encodeURIComponent(namespace)}/pods/${encodeURIComponent(podName)}/log?${params.toString()}`
  const res = await fetch(url, {
    method: 'GET',
    headers: buildAuthHeaders('text/plain, application/json'),
    credentials: 'same-origin',
    signal,
  })
  if (!res.ok) {
    throw await parseError(res)
  }
  return await res.text()
}

interface APIGroupList {
  groups?: Array<{
    name: string
    preferredVersion?: { groupVersion: string; version: string }
    versions?: Array<{ groupVersion: string; version: string }>
  }>
}

interface APIResourceList {
  groupVersion?: string
  resources?: Array<{
    name: string
    singularName?: string
    kind: string
    namespaced: boolean
    verbs?: string[]
    shortNames?: string[]
  }>
}

export async function discoverAllResources(signal?: AbortSignal): Promise<DiscoveredResource[]> {
  const targets: Array<{ group: string; version: string; groupVersion: string; url: string }> = [
    { group: '', version: 'v1', groupVersion: 'v1', url: '/api/v1' },
  ]

  try {
    const groupsRes = await k8sFetchJson<APIGroupList>('/apis', signal)
    for (const g of groupsRes.groups ?? []) {
      const pref = g.preferredVersion ?? g.versions?.[0]
      if (!pref) continue
      targets.push({
        group: g.name,
        version: pref.version,
        groupVersion: pref.groupVersion,
        url: `/apis/${encodeURIComponent(g.name)}/${encodeURIComponent(pref.version)}`,
      })
    }
  } catch (err) {
    if (err instanceof K8sApiError && (err.isUnauthorized || err.isForbidden)) {
      throw err
    }
  }

  const settled = await Promise.allSettled(
    targets.map(async (t) => {
      const list = await k8sFetchJson<APIResourceList>(t.url, signal)
      const out: DiscoveredResource[] = []
      for (const r of list.resources ?? []) {
        if (!r.name || r.name.includes('/')) continue
        const verbs = r.verbs ?? []
        if (verbs.length > 0 && !verbs.includes('list')) continue
        out.push({
          group: t.group,
          version: t.version,
          groupVersion: t.groupVersion,
          name: r.name,
          singularName: r.singularName ?? '',
          kind: r.kind,
          namespaced: Boolean(r.namespaced),
          verbs,
          shortNames: r.shortNames ?? [],
        })
      }
      return out
    }),
  )

  const resources: DiscoveredResource[] = []
  for (const r of settled) {
    if (r.status === 'fulfilled') {
      resources.push(...r.value)
    }
  }
  resources.sort((a, b) => {
    if (a.group !== b.group) return a.group.localeCompare(b.group)
    return a.name.localeCompare(b.name)
  })
  return resources
}

export interface WatchEvent<T = K8sResource> {
  type: 'ADDED' | 'MODIFIED' | 'DELETED' | 'BOOKMARK' | 'ERROR'
  object: T
}

export type WatchConnectionState = 'streaming' | 'polling' | 'reconnecting' | 'paused' | 'error'

export interface WatchStreamHandlers<T extends K8sResource> {
  onEvent: (ev: WatchEvent<T>) => void
  onGone: () => void
  onState: (state: WatchConnectionState) => void
  onFallbackPolling: () => void
}

export function startWatchStream<T extends K8sResource>(
  spec: ResourcePathSpec,
  initialResourceVersion: string | undefined,
  handlers: WatchStreamHandlers<T>,
): () => void {
  let stopped = false
  let controller: AbortController | null = null
  let reconnectTimer: number | null = null
  let rv = initialResourceVersion
  let consecutiveFailures = 0

  const clearTimer = () => {
    if (reconnectTimer !== null) {
      window.clearTimeout(reconnectTimer)
      reconnectTimer = null
    }
  }

  const abortCurrent = () => {
    if (controller) {
      controller.abort()
      controller = null
    }
  }

  const scheduleReconnect = () => {
    if (stopped || document.hidden) return
    consecutiveFailures += 1
    if (consecutiveFailures >= 3) {
      handlers.onState('polling')
      handlers.onFallbackPolling()
      return
    }
    const delay = Math.min(15_000, 1000 * 2 ** (consecutiveFailures - 1))
    handlers.onState('reconnecting')
    clearTimer()
    reconnectTimer = window.setTimeout(() => {
      void connect()
    }, delay)
  }

  const connect = async () => {
    if (stopped) return
    if (document.hidden) {
      handlers.onState('paused')
      return
    }

    abortCurrent()
    controller = new AbortController()

    const baseUrl = buildResourceUrl(spec)
    const sep = baseUrl.includes('?') ? '&' : '?'
    const params = new URLSearchParams({
      watch: 'true',
      allowWatchBookmarks: 'true',
    })
    if (rv) params.set('resourceVersion', rv)
    const url = `${baseUrl}${sep}${params.toString()}`

    try {
      const res = await fetch(url, {
        method: 'GET',
        headers: buildAuthHeaders('application/json'),
        credentials: 'same-origin',
        signal: controller.signal,
      })

      if (res.status === 410) {
        rv = undefined
        handlers.onGone()
        return
      }
      if (res.status === 401) {
        promptAuth('Session expired or unauthorized for watch stream.')
        handlers.onState('error')
        return
      }
      if (res.status === 403 || res.status === 404 || res.status === 405 || res.status === 501) {
        handlers.onState('polling')
        handlers.onFallbackPolling()
        return
      }
      if (!res.ok || !res.body) {
        scheduleReconnect()
        return
      }

      consecutiveFailures = 0
      handlers.onState('streaming')

      const reader = res.body.getReader()
      const decoder = new TextDecoder()
      let buffer = ''

      while (!stopped) {
        const { done, value } = await reader.read()
        if (done) break
        buffer += decoder.decode(value, { stream: true })
        let nl = buffer.indexOf('\n')
        while (nl !== -1) {
          const line = buffer.slice(0, nl).trim()
          buffer = buffer.slice(nl + 1)
          if (line) {
            try {
              const ev = JSON.parse(line) as WatchEvent<T>
              if (ev.type === 'ERROR') {
                const code = (ev.object as unknown as K8sStatusBody)?.code
                if (code === 410) {
                  rv = undefined
                  handlers.onGone()
                  return
                }
              } else {
                const nextRv = ev.object?.metadata?.resourceVersion
                if (nextRv) rv = nextRv
                if (ev.type !== 'BOOKMARK') {
                  handlers.onEvent(ev)
                }
              }
            } catch {
              // Ignore malformed partial chunk line
            }
          }
          nl = buffer.indexOf('\n')
        }
      }

      if (!stopped && !document.hidden) {
        // Server closed watch cleanly (e.g., timeoutSeconds); reconnect smoothly
        clearTimer()
        reconnectTimer = window.setTimeout(() => {
          void connect()
        }, 500)
      }
    } catch (err) {
      if (stopped || (err instanceof DOMException && err.name === 'AbortError')) return
      scheduleReconnect()
    }
  }

  const onVisibility = () => {
    if (stopped) return
    if (document.hidden) {
      clearTimer()
      abortCurrent()
      handlers.onState('paused')
    } else {
      consecutiveFailures = 0
      void connect()
    }
  }

  document.addEventListener('visibilitychange', onVisibility)
  void connect()

  return () => {
    stopped = true
    document.removeEventListener('visibilitychange', onVisibility)
    clearTimer()
    abortCurrent()
  }
}
