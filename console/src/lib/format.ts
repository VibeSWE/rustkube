import type { K8sEvent, K8sResource, Node, Pod } from './k8s-types'

export type StatusTone = 'ok' | 'warn' | 'err' | 'info' | 'neutral' | 'accent'

export function formatAge(iso?: string): string {
  if (!iso) return '—'
  const ts = Date.parse(iso)
  if (Number.isNaN(ts)) return '—'
  const diffSec = Math.max(0, Math.floor((Date.now() - ts) / 1000))
  if (diffSec < 60) return `${diffSec}s`
  const min = Math.floor(diffSec / 60)
  if (min < 60) return `${min}m`
  const hr = Math.floor(min / 60)
  if (hr < 48) return `${hr}h`
  const days = Math.floor(hr / 24)
  if (days < 365) return `${days}d`
  return `${Math.floor(days / 365)}y`
}

export function parseCpuMillicores(raw?: string): number {
  if (!raw) return 0
  const s = raw.trim()
  if (s.endsWith('n')) return Number.parseFloat(s.slice(0, -1)) / 1_000_000
  if (s.endsWith('u')) return Number.parseFloat(s.slice(0, -1)) / 1_000
  if (s.endsWith('m')) return Number.parseFloat(s.slice(0, -1))
  const v = Number.parseFloat(s)
  return Number.isFinite(v) ? v * 1000 : 0
}

export function formatCpu(millicores: number): string {
  if (!Number.isFinite(millicores) || millicores <= 0) return '0m'
  if (millicores < 1000) return `${Math.round(millicores)}m`
  return `${(millicores / 1000).toFixed(millicores >= 10_000 ? 1 : 2)} cores`
}

const MEM_UNITS: Record<string, number> = {
  Ki: 1024,
  Mi: 1024 ** 2,
  Gi: 1024 ** 3,
  Ti: 1024 ** 4,
  Pi: 1024 ** 5,
  k: 1000,
  K: 1000,
  M: 1000 ** 2,
  G: 1000 ** 3,
  T: 1000 ** 4,
  P: 1000 ** 5,
}

export function parseBytes(raw?: string): number {
  if (!raw) return 0
  const m = raw.trim().match(/^(\d+(?:\.\d+)?)([a-zA-Z]*)$/)
  if (!m) return 0
  const val = Number.parseFloat(m[1] ?? '0')
  const unit = m[2] ?? ''
  if (!unit) return val
  const mult = MEM_UNITS[unit]
  return mult ? val * mult : val
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B'
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB']
  let v = bytes
  let idx = 0
  while (v >= 1024 && idx < units.length - 1) {
    v /= 1024
    idx += 1
  }
  return `${v >= 100 ? v.toFixed(0) : v >= 10 ? v.toFixed(1) : v.toFixed(2)} ${units[idx]}`
}

export function podStatusSummary(pod: Pod): {
  label: string
  tone: StatusTone
  readyCount: number
  totalCount: number
  restarts: number
} {
  const statuses = pod.status?.containerStatuses ?? []
  const totalCount = statuses.length || (pod.spec?.containers?.length ?? 0)
  const readyCount = statuses.filter((c) => c.ready).length
  const restarts = statuses.reduce((acc, c) => acc + (c.restartCount || 0), 0)

  for (const cs of statuses) {
    const waitReason = cs.state?.waiting?.reason
    if (waitReason && ['CrashLoopBackOff', 'ImagePullBackOff', 'ErrImagePull', 'CreateContainerConfigError'].includes(waitReason)) {
      return { label: waitReason, tone: 'err', readyCount, totalCount, restarts }
    }
    const termReason = cs.state?.terminated?.reason
    if (termReason && termReason !== 'Completed') {
      return { label: termReason, tone: 'err', readyCount, totalCount, restarts }
    }
  }

  const phase = pod.status?.phase ?? 'Unknown'
  if (phase === 'Running') {
    const tone: StatusTone = totalCount > 0 && readyCount < totalCount ? 'warn' : 'ok'
    return { label: phase, tone, readyCount, totalCount, restarts }
  }
  if (phase === 'Succeeded') return { label: 'Completed', tone: 'neutral', readyCount, totalCount, restarts }
  if (phase === 'Pending') return { label: phase, tone: 'warn', readyCount, totalCount, restarts }
  if (phase === 'Failed') return { label: phase, tone: 'err', readyCount, totalCount, restarts }
  return { label: phase, tone: 'neutral', readyCount, totalCount, restarts }
}

export function isNodeReady(node: Node): boolean {
  const cond = node.status?.conditions?.find((c) => c.type === 'Ready')
  return cond?.status === 'True'
}

export function nodeRoles(node: Node): string[] {
  const labels = node.metadata?.labels ?? {}
  const roles: string[] = []
  for (const key of Object.keys(labels)) {
    if (key.startsWith('node-role.kubernetes.io/')) {
      const role = key.slice('node-role.kubernetes.io/'.length)
      if (role) roles.push(role)
    }
  }
  return roles.length ? roles : ['worker']
}

export function matchesSelector(
  selector?: Record<string, string>,
  labels?: Record<string, string>,
): boolean {
  if (!selector) return false
  const entries = Object.entries(selector)
  if (entries.length === 0) return false
  if (!labels) return false
  return entries.every(([k, v]) => labels[k] === v)
}

export function eventTimestamp(ev: K8sEvent): number {
  const raw = ev.lastTimestamp || ev.eventTime || ev.firstTimestamp || ev.metadata?.creationTimestamp
  if (!raw) return 0
  const parsed = Date.parse(raw)
  return Number.isNaN(parsed) ? 0 : parsed
}

/**
 * Strictly redact Secret payloads before rendering in any view, YAML, or JSON tab.
 * Secret values must NEVER be displayed in the console UI.
 */
export function redactResource<T extends K8sResource>(resource: T): T {
  const isSecret =
    resource.kind === 'Secret' ||
    (typeof resource.type === 'string' && 'data' in resource && resource.kind === undefined && resource.type.includes('/'))
  if (!isSecret) return resource

  const clone: Record<string, unknown> = { ...resource }
  if (clone.data && typeof clone.data === 'object') {
    const masked: Record<string, string> = {}
    for (const k of Object.keys(clone.data as Record<string, unknown>)) {
      masked[k] = '<redacted>'
    }
    clone.data = masked
  }
  if (clone.stringData && typeof clone.stringData === 'object') {
    const masked: Record<string, string> = {}
    for (const k of Object.keys(clone.stringData as Record<string, unknown>)) {
      masked[k] = '<redacted>'
    }
    clone.stringData = masked
  }
  if (resource.metadata?.annotations) {
    const cleanAnn: Record<string, string> = {}
    for (const [k, v] of Object.entries(resource.metadata.annotations)) {
      cleanAnn[k] = k.includes('last-applied-configuration') ? '<redacted>' : v
    }
    clone.metadata = { ...resource.metadata, annotations: cleanAnn }
  }
  return clone as T
}

function yamlScalar(v: unknown): string {
  if (v === null || v === undefined) return 'null'
  if (typeof v === 'boolean' || typeof v === 'number') return String(v)
  const s = String(v)
  if (s === '') return '""'
  if (/[\n\r]/.test(s)) {
    return `|\n${s.split('\n').map((line) => `  ${line}`).join('\n')}`
  }
  if (/^[\w./:@-]+$/.test(s) && !['true', 'false', 'null', 'yes', 'no', 'on', 'off'].includes(s.toLowerCase())) {
    return s
  }
  return JSON.stringify(s)
}

export function toYaml(value: unknown, indent = 0): string {
  const pad = ' '.repeat(indent)
  if (value === null || value === undefined || typeof value !== 'object') {
    return yamlScalar(value)
  }
  if (Array.isArray(value)) {
    if (value.length === 0) return '[]'
    return value
      .map((item) => {
        if (item !== null && typeof item === 'object' && !Array.isArray(item)) {
          const entries = Object.entries(item as Record<string, unknown>).filter(([, v]) => v !== undefined)
          if (entries.length === 0) return `${pad}- {}`
          const [firstKey, firstVal] = entries[0]!
          const firstLine =
            firstVal !== null && typeof firstVal === 'object'
              ? `${pad}- ${firstKey}:\n${toYaml(firstVal, indent + 4)}`
              : `${pad}- ${firstKey}: ${yamlScalar(firstVal)}`
          const rest = entries
            .slice(1)
            .map(([k, v]) =>
              v !== null && typeof v === 'object'
                ? `${pad}  ${k}:\n${toYaml(v, indent + 4)}`
                : `${pad}  ${k}: ${yamlScalar(v)}`,
            )
          return [firstLine, ...rest].join('\n')
        }
        return `${pad}- ${yamlScalar(item)}`
      })
      .join('\n')
  }

  const entries = Object.entries(value as Record<string, unknown>).filter(([, v]) => v !== undefined)
  if (entries.length === 0) return '{}'
  return entries
    .map(([k, v]) => {
      const safeKey = /^[\w.-]+$/.test(k) ? k : JSON.stringify(k)
      if (v !== null && typeof v === 'object') {
        if (Array.isArray(v) && v.length === 0) return `${pad}${safeKey}: []`
        if (!Array.isArray(v) && Object.keys(v).length === 0) return `${pad}${safeKey}: {}`
        return `${pad}${safeKey}:\n${toYaml(v, indent + 2)}`
      }
      const rendered = yamlScalar(v)
      if (rendered.startsWith('|\n')) {
        const indented = rendered
          .split('\n')
          .map((line, i) => (i === 0 ? line : `${pad}${line}`))
          .join('\n')
        return `${pad}${safeKey}: ${indented}`
      }
      return `${pad}${safeKey}: ${rendered}`
    })
    .join('\n')
}
