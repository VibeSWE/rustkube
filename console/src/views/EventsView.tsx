import { useMemo, useState } from 'preact/hooks'
import type { DrawerTarget } from '../components/DetailDrawer'
import { IconRefresh } from '../components/Icons'
import { EmptyState, ErrorBanner, SectionCard, StatusBadge } from '../components/Primitives'
import { eventTimestamp, formatAge } from '../lib/format'
import type { K8sEvent } from '../lib/k8s-types'
import { useK8sList } from '../lib/query'
import { navigate } from '../lib/router'

function routeForKind(kind?: string): string | null {
  if (!kind) return null
  const k = kind.toLowerCase()
  if (['pod', 'deployment', 'replicaset', 'statefulset', 'daemonset', 'job', 'cronjob'].includes(k)) return '/workloads'
  if (k === 'node') return '/nodes'
  if (['service', 'ingress', 'endpoints', 'endpointslice', 'networkpolicy'].includes(k)) return '/networking'
  if (['persistentvolumeclaim', 'persistentvolume', 'storageclass'].includes(k)) return '/storage'
  if (['configmap', 'secret', 'serviceaccount'].includes(k)) return '/config'
  return null
}

const BUCKETS = 12
const BUCKET_MS = 5 * 60_000 // 5-minute buckets over last 60 minutes

export function EventsView({
  namespace,
  search,
  onInspect,
}: {
  namespace: string
  search: string
  onInspect: (target: DrawerTarget) => void
}) {
  const [typeFilter, setTypeFilter] = useState<'all' | 'Warning' | 'Normal'>('all')
  const [reasonFilter, setReasonFilter] = useState('')

  const eventsQ = useK8sList<K8sEvent>({ group: '', version: 'v1', resource: 'events', namespace })

  const sorted = useMemo(
    () => [...eventsQ.items].sort((a, b) => eventTimestamp(b) - eventTimestamp(a)),
    [eventsQ.items],
  )

  const warningCount = useMemo(() => sorted.filter((e) => e.type === 'Warning').length, [sorted])
  const normalCount = sorted.length - warningCount

  const topReasons = useMemo(() => {
    const counts = new Map<string, number>()
    for (const ev of sorted) {
      if (ev.reason) counts.set(ev.reason, (counts.get(ev.reason) ?? 0) + 1)
    }
    return Array.from(counts.entries())
      .sort((a, b) => b[1] - a[1])
      .slice(0, 6)
      .map(([r]) => r)
  }, [sorted])

  const histogram = useMemo(() => {
    const now = Date.now()
    const start = now - BUCKETS * BUCKET_MS
    const bins = Array.from({ length: BUCKETS }, (_, i) => ({
      idx: i,
      normal: 0,
      warning: 0,
      minsAgo: (BUCKETS - i) * 5,
    }))
    for (const ev of sorted) {
      const ts = eventTimestamp(ev)
      if (!ts || ts < start) continue
      const idx = Math.min(BUCKETS - 1, Math.max(0, Math.floor((ts - start) / BUCKET_MS)))
      const bin = bins[idx]
      if (!bin) continue
      const weight = Math.max(1, ev.count ?? 1)
      if (ev.type === 'Warning') bin.warning += weight
      else bin.normal += weight
    }
    const maxVal = Math.max(1, ...bins.map((b) => b.normal + b.warning))
    return { bins, maxVal }
  }, [sorted])

  const q = search.trim().toLowerCase()
  const filtered = useMemo(() => {
    return sorted.filter((ev) => {
      if (typeFilter !== 'all' && (ev.type || 'Normal') !== typeFilter) return false
      if (reasonFilter && ev.reason !== reasonFilter) return false
      if (!q) return true
      return (
        (ev.reason ?? '').toLowerCase().includes(q) ||
        (ev.message ?? '').toLowerCase().includes(q) ||
        (ev.involvedObject?.name ?? '').toLowerCase().includes(q) ||
        (ev.involvedObject?.kind ?? '').toLowerCase().includes(q) ||
        (ev.metadata.namespace ?? '').toLowerCase().includes(q)
      )
    })
  }, [sorted, typeFilter, reasonFilter, q])

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Cluster Events</h1>
          <p className="page-subtitle">Real-time event timeline, warning histogram, and object references</p>
        </div>
        <button type="button" className="btn btn-sm" onClick={() => void eventsQ.refetch()} disabled={eventsQ.isFetching}>
          <IconRefresh size={14} />
          <span>Refresh</span>
        </button>
      </div>

      <ErrorBanner error={eventsQ.error} onRetry={() => void eventsQ.refetch()} />

      <SectionCard
        title="Event Frequency (Last 60 min · 5m buckets)"
        actions={
          <div style={{ display: 'flex', gap: 12, fontSize: 'var(--text-xs)', color: 'var(--text-secondary)' }}>
            <span className="topo-legend-item">
              <span className="topo-swatch" style={{ background: 'var(--status-info-solid)' }} /> Normal ({normalCount})
            </span>
            <span className="topo-legend-item">
              <span className="topo-swatch" style={{ background: 'var(--status-warn-solid)' }} /> Warning ({warningCount})
            </span>
          </div>
        }
      >
        <div className="histogram-wrap">
          <svg
            viewBox="0 0 600 96"
            width="100%"
            height="96"
            role="img"
            aria-label="Event frequency histogram over the last 60 minutes"
            style={{ display: 'block' }}
          >
            {histogram.bins.map((b, i) => {
              const barW = 36
              const gap = 14
              const x = 8 + i * (barW + gap)
              const chartH = 70
              const normalH = (b.normal / histogram.maxVal) * chartH
              const warnH = (b.warning / histogram.maxVal) * chartH
              return (
                <g key={b.idx}>
                  <title>{`${b.minsAgo}m ago: ${b.normal} normal, ${b.warning} warning`}</title>
                  <rect x={x} y={6} width={barW} height={chartH} rx="3" fill="var(--bg-subtle)" />
                  {normalH > 0 && (
                    <rect
                      x={x}
                      y={6 + chartH - normalH}
                      width={barW}
                      height={normalH}
                      rx="2"
                      fill="var(--status-info-solid)"
                    />
                  )}
                  {warnH > 0 && (
                    <rect
                      x={x}
                      y={6 + chartH - normalH - warnH}
                      width={barW}
                      height={warnH}
                      rx="2"
                      fill="var(--status-warn-solid)"
                    />
                  )}
                  <text
                    x={x + barW / 2}
                    y={90}
                    text-anchor="middle"
                    font-size="10"
                    fill="var(--text-muted)"
                    style={{ fontVariantNumeric: 'tabular-nums' }}
                  >
                    -{b.minsAgo}m
                  </text>
                </g>
              )
            })}
          </svg>
        </div>
      </SectionCard>

      <SectionCard
        title="Event Stream"
        count={filtered.length}
        actions={
          <div className="filter-bar">
            <div className="segmented" role="group" aria-label="Event severity filter">
              <button type="button" aria-pressed={typeFilter === 'all'} onClick={() => setTypeFilter('all')}>
                All ({sorted.length})
              </button>
              <button type="button" aria-pressed={typeFilter === 'Warning'} onClick={() => setTypeFilter('Warning')}>
                Warning ({warningCount})
              </button>
              <button type="button" aria-pressed={typeFilter === 'Normal'} onClick={() => setTypeFilter('Normal')}>
                Normal ({normalCount})
              </button>
            </div>
            {topReasons.length > 0 && (
              <div className="chip-list">
                {reasonFilter && (
                  <button type="button" className="btn btn-sm btn-active" onClick={() => setReasonFilter('')}>
                    {reasonFilter} ×
                  </button>
                )}
                {!reasonFilter &&
                  topReasons.map((r) => (
                    <button key={r} type="button" className="btn btn-sm" onClick={() => setReasonFilter(r)}>
                      {r}
                    </button>
                  ))}
              </div>
            )}
          </div>
        }
      >
        {eventsQ.isLoading ? (
          <EmptyState title="Loading events..." />
        ) : filtered.length === 0 ? (
          <EmptyState title="No matching events" detail="No events match your active filters." />
        ) : (
          <div>
            {filtered.slice(0, 120).map((ev, idx) => {
              const inv = ev.involvedObject
              const targetRoute = routeForKind(inv?.kind)
              return (
                <div key={ev.metadata.uid || idx} className="event-row" data-type={ev.type || 'Normal'}>
                  <StatusBadge tone={ev.type === 'Warning' ? 'warn' : 'info'} label={ev.type || 'Normal'} />
                  <div style={{ minWidth: 0 }}>
                    <div className="event-head">
                      <button
                        type="button"
                        className="row-link"
                        style={{ fontFamily: 'var(--font-sans)' }}
                        onClick={() => onInspect({ resource: ev, kind: 'Event' })}
                      >
                        {ev.reason || 'Event'}
                      </button>
                      {inv?.name && (
                        targetRoute ? (
                          <button
                            type="button"
                            className="chip"
                            onClick={() => navigate(targetRoute)}
                            title={`Go to ${inv.kind} view`}
                          >
                            {inv.kind}/{inv.name}
                          </button>
                        ) : (
                          <span className="chip">
                            {inv.kind}/{inv.name}
                          </span>
                        )
                      )}
                      {ev.metadata.namespace && <span className="chip">{ev.metadata.namespace}</span>}
                      {ev.count && ev.count > 1 && <span className="chip">×{ev.count}</span>}
                    </div>
                    <div className="event-msg">{ev.message}</div>
                  </div>
                  <div className="event-time">
                    {formatAge(ev.lastTimestamp || ev.eventTime || ev.metadata.creationTimestamp)}
                  </div>
                </div>
              )
            })}
          </div>
        )}
      </SectionCard>
    </>
  )
}
