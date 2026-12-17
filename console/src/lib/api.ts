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

const KNOWN_KIND_SPEC: Record<string, { group: string; version: string; resource: string; namespaced: boolean }> = {
  Pod: { group: '', version: 'v1', resource: 'pods', namespaced: true },
  Service: { group: '', version: 'v1', resource: 'services', namespaced: true },
  Endpoints: { group: '', version: 'v1', resource: 'endpoints', namespaced: true },
  ConfigMap: { group: '', version: 'v1', resource: 'configmaps', namespaced: true },
  Secret: { group: '', version: 'v1', resource: 'secrets', namespaced: true },
  ServiceAccount: { group: '', version: 'v1', resource: 'serviceaccounts', namespaced: true },
  PersistentVolumeClaim: { group: '', version: 'v1', resource: 'persistentvolumeclaims', namespaced: true },
  PersistentVolume: { group: '', version: 'v1', resource: 'persistentvolumes', namespaced: false },
  Node: { group: '', version: 'v1', resource: 'nodes', namespaced: false },
  Namespace: { group: '', version: 'v1', resource: 'namespaces', namespaced: false },
  Event: { group: '', version: 'v1', resource: 'events', namespaced: true },
  ResourceQuota: { group: '', version: 'v1', resource: 'resourcequotas', namespaced: true },
  LimitRange: { group: '', version: 'v1', resource: 'limitranges', namespaced: true },
  Deployment: { group: 'apps', version: 'v1', resource: 'deployments', namespaced: true },
  StatefulSet: { group: 'apps', version: 'v1', resource: 'statefulsets', namespaced: true },
  DaemonSet: { group: 'apps', version: 'v1', resource: 'daemonsets', namespaced: true },
  ReplicaSet: { group: 'apps', version: 'v1', resource: 'replicasets', namespaced: true },
  Job: { group: 'batch', version: 'v1', resource: 'jobs', namespaced: true },
  CronJob: { group: 'batch', version: 'v1', resource: 'cronjobs', namespaced: true },
  Ingress: { group: 'networking.k8s.io', version: 'v1', resource: 'ingresses', namespaced: true },
  NetworkPolicy: { group: 'networking.k8s.io', version: 'v1', resource: 'networkpolicies', namespaced: true },
  EndpointSlice: { group: 'discovery.k8s.io', version: 'v1', resource: 'endpointslices', namespaced: true },
  StorageClass: { group: 'storage.k8s.io', version: 'v1', resource: 'storageclasses', namespaced: false },
  Role: { group: 'rbac.authorization.k8s.io', version: 'v1', resource: 'roles', namespaced: true },
  RoleBinding: { group: 'rbac.authorization.k8s.io', version: 'v1', resource: 'rolebindings', namespaced: true },
  ClusterRole: { group: 'rbac.authorization.k8s.io', version: 'v1', resource: 'clusterroles', namespaced: false },
  ClusterRoleBinding: { group: 'rbac.authorization.k8s.io', version: 'v1', resource: 'clusterrolebindings', namespaced: false },
  HorizontalPodAutoscaler: { group: 'autoscaling', version: 'v2', resource: 'horizontalpodautoscalers', namespaced: true },
  PodDisruptionBudget: { group: 'policy', version: 'v1', resource: 'poddisruptionbudgets', namespaced: true },
  CustomResourceDefinition: { group: 'apiextensions.k8s.io', version: 'v1', resource: 'customresourcedefinitions', namespaced: false },
}

function pluralizeKind(kind: string): string {
  const lower = kind.toLowerCase()
  if (lower.endsWith('s')) return lower
  if (lower.endsWith('y') && !/[aeiou]y$/.test(lower)) return `${lower.slice(0, -1)}ies`
  return `${lower}s`
}

export function resolveResourceSpec(
  resource: K8sResource,
  kindOverride?: string,
  includeName = true,
): ResourcePathSpec {
  const kind = kindOverride || resource.kind || ''
  const known = KNOWN_KIND_SPEC[kind]
  const apiVersion = resource.apiVersion ?? ''
  let group = known?.group ?? ''
  let version = known?.version ?? 'v1'

  if (apiVersion) {
    const slash = apiVersion.indexOf('/')
    if (slash !== -1) {
      group = apiVersion.slice(0, slash)
      version = apiVersion.slice(slash + 1)
    } else {
      group = ''
      version = apiVersion
    }
  }

  const namespaced = known ? known.namespaced : Boolean(resource.metadata?.namespace)
  return {
    group,
    version,
    resource: known?.resource ?? pluralizeKind(kind || 'resources'),
    namespaced,
    namespace: namespaced ? resource.metadata?.namespace || 'default' : undefined,
    name: includeName ? resource.metadata?.name : undefined,
  }
}

export async function createResource<T extends K8sResource = K8sResource>(
  body: T,
  specOverride?: ResourcePathSpec,
): Promise<T> {
  const spec = specOverride ?? resolveResourceSpec(body, body.kind, false)
  const url = buildResourceUrl({ ...spec, name: undefined })
  const res = await fetch(url, {
    method: 'POST',
    headers: {
      ...buildAuthHeaders('application/json'),
      'Content-Type': 'application/json',
    },
    credentials: 'same-origin',
    body: JSON.stringify(body),
  })
  if (!res.ok) {
    throw await parseError(res)
  }
  return (await res.json()) as T
}

export async function updateResource<T extends K8sResource = K8sResource>(
  body: T,
  kindOverride?: string,
): Promise<T> {
  const spec = resolveResourceSpec(body, kindOverride, true)
  const url = buildResourceUrl(spec)
  const res = await fetch(url, {
    method: 'PUT',
    headers: {
      ...buildAuthHeaders('application/json'),
      'Content-Type': 'application/json',
    },
    credentials: 'same-origin',
    body: JSON.stringify(body),
  })
  if (!res.ok) {
    throw await parseError(res)
  }
  return (await res.json()) as T
}

export async function patchResource<T extends K8sResource = K8sResource>(
  spec: ResourcePathSpec,
  patch: Record<string, unknown>,
  contentType: 'application/merge-patch+json' | 'application/strategic-merge-patch+json' = 'application/merge-patch+json',
): Promise<T> {
  const url = buildResourceUrl(spec)
  const res = await fetch(url, {
    method: 'PATCH',
    headers: {
      ...buildAuthHeaders('application/json'),
      'Content-Type': contentType,
    },
    credentials: 'same-origin',
    body: JSON.stringify(patch),
  })
  if (!res.ok) {
    throw await parseError(res)
  }
  return (await res.json()) as T
}

export async function deleteResource(spec: ResourcePathSpec): Promise<void> {
  const url = buildResourceUrl(spec)
  const res = await fetch(url, {
    method: 'DELETE',
    headers: buildAuthHeaders('application/json'),
    credentials: 'same-origin',
  })
  if (!res.ok) {
    throw await parseError(res)
  }
}

export async function scaleWorkload(
  kind: 'Deployment' | 'StatefulSet' | 'ReplicaSet',
  namespace: string,
  name: string,
  replicas: number,
): Promise<K8sResource> {
  const resource = kind === 'Deployment' ? 'deployments' : kind === 'StatefulSet' ? 'statefulsets' : 'replicasets'
  return patchResource(
    { group: 'apps', version: 'v1', resource, namespaced: true, namespace, name },
    { spec: { replicas: Math.max(0, Math.floor(replicas)) } },
  )
}

export async function restartWorkload(
  kind: 'Deployment' | 'StatefulSet' | 'DaemonSet',
  namespace: string,
  name: string,
): Promise<K8sResource> {
  const resource = kind === 'Deployment' ? 'deployments' : kind === 'StatefulSet' ? 'statefulsets' : 'daemonsets'
  return patchResource(
    { group: 'apps', version: 'v1', resource, namespaced: true, namespace, name },
    {
      spec: {
        template: {
          metadata: {
            annotations: {
              'kubectl.kubernetes.io/restartedAt': new Date().toISOString(),
            },
          },
        },
      },
    },
  )
}

export async function setNodeUnschedulable(name: string, unschedulable: boolean): Promise<K8sResource> {
  return patchResource(
    { group: '', version: 'v1', resource: 'nodes', namespaced: false, name },
    { spec: { unschedulable } },
  )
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
