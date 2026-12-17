import type { ComponentChildren } from 'preact'
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'preact/hooks'
import type { DrawerTarget } from '../components/DetailDrawer'
import { IconArrowRight, IconClose, IconNetwork, IconNodes } from '../components/Icons'
import { EmptyState, ErrorBanner } from '../components/Primitives'
import type { StatusTone } from '../lib/format'
import type { DaemonSet, Deployment, Ingress, Node, Pod, Service, StatefulSet } from '../lib/k8s-types'
import { useK8sList } from '../lib/query'
import {
  buildTopologyModel,
  resolveActiveTrace,
  type ActiveTrace,
  type TopoIngress,
  type TopologyFocus,
  type TopologyModel,
  type TopologyStatusFilter,
  type TopologyViewMode,
  type TopoNamespace,
  type TopoNode,
  type TopoPod,
  type TopoService,
  type TopoWorkload,
} from '../lib/topology'

const INITIAL_PODS_SHOWN = 6
const INITIAL_SERVICES_SHOWN = 18

interface MeasuredCurve {
  key: string
  d: string
  x1: number
  y1: number
  x2: number
  y2: number
  tone: StatusTone
  active: boolean
  dimmed: boolean
}

function sameFocus(a: TopologyFocus | null, b: TopologyFocus | null): boolean {
  if (a === b) return true
  if (!a || !b || a.kind !== b.kind) return false
  if (a.kind === 'node' && b.kind === 'node') return a.name === b.name
  if ('id' in a && 'id' in b) return a.id === b.id
  return false
}

function edgeStrokeColor(tone: StatusTone, active: boolean): string {
  if (active) {
    if (tone === 'err') return 'var(--status-err-solid)'
    if (tone === 'warn') return 'var(--status-warn-solid)'
    if (tone === 'info') return 'var(--status-info-solid)'
    return 'var(--accent-solid)'
  }
  if (tone === 'err') return 'var(--status-err-border)'
  if (tone === 'warn') return 'var(--status-warn-border)'
  if (tone === 'info') return 'var(--status-info-border)'
  return 'var(--border-strong)'
}

function Chevron({ open }: { open: boolean }) {
  return (
    <svg
      width="14"
      height="14"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      stroke-width="2"
      stroke-linecap="round"
      stroke-linejoin="round"
      aria-hidden="true"
      className={`topo-chevron ${open ? 'is-open' : ''}`}
    >
      <path d="M9 6l6 6-6 6" />
    </svg>
  )
}

function InspectBtn({ label, onClick }: { label: string; onClick: () => void }) {
  return (
    <button
      type="button"
      className="topo-inspect-btn"
      title={label}
      aria-label={label}
      onClick={(e) => {
        e.stopPropagation()
        onClick()
      }}
    >
      <IconArrowRight size={12} />
    </button>
  )
}

interface FocusHandlers {
  trace: ActiveTrace | null
  pinnedFocus: TopologyFocus | null
  onHover: (focus: TopologyFocus | null) => void
  onTogglePin: (focus: TopologyFocus) => void
  onInspect: (target: DrawerTarget) => void
}

function ServiceCard({
  svc,
  showNamespace,
  handlers,
  registerRef,
}: {
  svc: TopoService
  showNamespace?: boolean
  handlers: FocusHandlers
  registerRef?: (el: HTMLElement | null) => void
}) {
  const { trace, pinnedFocus, onHover, onTogglePin, onInspect } = handlers
  const focus: TopologyFocus = { kind: 'service', id: svc.id }
  const isActive = Boolean(trace?.serviceIds.has(svc.id))
  const isPinned = sameFocus(pinnedFocus, focus)
  const isDimmed = Boolean(trace && !isActive)

  const endpointLabel = !svc.hasSelector
    ? svc.displayType === 'ExternalName'
      ? 'External'
      : 'No selector'
    : svc.totalPodCount === 0
      ? '0 pods'
      : svc.readyPodCount < svc.totalPodCount
        ? `${svc.readyPodCount}/${svc.totalPodCount} ready`
        : `${svc.totalPodCount} ${svc.totalPodCount === 1 ? 'pod' : 'pods'}`

  const metaParts: string[] = []
  if (showNamespace) metaParts.push(svc.namespace)
  if (svc.clusterIP !== 'None') metaParts.push(svc.clusterIP)
  if (svc.portsSummary) metaParts.push(svc.portsSummary)

  return (
    <div
      ref={registerRef}
      role="button"
      tabIndex={0}
      className={`topo-card topo-svc-card ${isActive ? 'is-active' : ''} ${isPinned ? 'is-pinned' : ''} ${isDimmed ? 'is-dimmed' : ''}`}
      data-tone={svc.unbacked ? 'warn' : svc.hasSelector ? 'accent' : 'neutral'}
      title={`Service ${svc.namespace}/${svc.name}${svc.selectorSummary ? ` · selector: ${svc.selectorSummary}` : ''}`}
      onMouseEnter={() => onHover(focus)}
      onMouseLeave={() => onHover(null)}
      onFocus={() => onHover(focus)}
      onBlur={() => onHover(null)}
      onClick={() => onTogglePin(focus)}
      onDblClick={() => onInspect({ resource: svc.svc, kind: 'Service' })}
      onKeyDown={(e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault()
          onTogglePin(focus)
        }
      }}
    >
      <div className="topo-card-top">
        <span className="topo-kind-pill" data-kind="service">
          {svc.displayType}
        </span>
        <span className="topo-stat-pill" data-tone={svc.tone}>
          {endpointLabel}
        </span>
        <InspectBtn
          label={`Inspect Service ${svc.namespace}/${svc.name}`}
          onClick={() => onInspect({ resource: svc.svc, kind: 'Service' })}
        />
      </div>
      <div className="topo-card-name mono">{svc.name}</div>
      {metaParts.length > 0 && <div className="topo-card-meta mono">{metaParts.join(' · ')}</div>}
    </div>
  )
}

function IngressCard({
  ing,
  handlers,
  registerRef,
}: {
  ing: TopoIngress
  handlers: FocusHandlers
  registerRef?: (el: HTMLElement | null) => void
}) {
  const { trace, pinnedFocus, onHover, onTogglePin, onInspect } = handlers
  const focus: TopologyFocus = { kind: 'ingress', id: ing.id }
  const isActive = Boolean(trace?.ingressIds.has(ing.id))
  const isPinned = sameFocus(pinnedFocus, focus)
  const isDimmed = Boolean(trace && !isActive)

  return (
    <div
      ref={registerRef}
      role="button"
      tabIndex={0}
      className={`topo-card topo-ing-card ${isActive ? 'is-active' : ''} ${isPinned ? 'is-pinned' : ''} ${isDimmed ? 'is-dimmed' : ''}`}
      data-tone={ing.missingServiceNames.length > 0 ? 'warn' : 'info'}
      title={`Ingress ${ing.namespace}/${ing.name} · hosts: ${ing.hostsSummary}`}
      onMouseEnter={() => onHover(focus)}
      onMouseLeave={() => onHover(null)}
      onFocus={() => onHover(focus)}
      onBlur={() => onHover(null)}
      onClick={() => onTogglePin(focus)}
      onDblClick={() => onInspect({ resource: ing.ingress, kind: 'Ingress' })}
      onKeyDown={(e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault()
          onTogglePin(focus)
        }
      }}
    >
      <div className="topo-card-top">
        <span className="topo-kind-pill" data-kind="ingress">
          Ingress
        </span>
        {ing.missingServiceNames.length > 0 && (
          <span className="topo-stat-pill" data-tone="warn">
            Missing svc
          </span>
        )}
        <InspectBtn
          label={`Inspect Ingress ${ing.namespace}/${ing.name}`}
          onClick={() => onInspect({ resource: ing.ingress, kind: 'Ingress' })}
        />
      </div>
      <div className="topo-card-name mono">{ing.name}</div>
      <div className="topo-card-meta mono">{ing.hostsSummary}</div>
    </div>
  )
}

function WorkloadCard({
  wl,
  handlers,
  onSelectNodeFilter,
  registerRef,
}: {
  wl: TopoWorkload
  handlers: FocusHandlers
  onSelectNodeFilter: (nodeName: string) => void
  registerRef?: (el: HTMLElement | null) => void
}) {
  const { trace, pinnedFocus, onHover, onTogglePin, onInspect } = handlers
  const [expanded, setExpanded] = useState(false)
  const focus: TopologyFocus = { kind: 'workload', id: wl.id }
  const isActive = Boolean(trace?.workloadIds.has(wl.id))
  const isPinned = sameFocus(pinnedFocus, focus)
  const isDimmed = Boolean(trace && !isActive)

  const shownPods = expanded ? wl.pods : wl.pods.slice(0, INITIAL_PODS_SHOWN)
  const hiddenCount = wl.pods.length - shownPods.length

  return (
    <div
      ref={registerRef}
      role="button"
      tabIndex={0}
      className={`topo-card topo-wl-card ${isActive ? 'is-active' : ''} ${isPinned ? 'is-pinned' : ''} ${isDimmed ? 'is-dimmed' : ''}`}
      data-tone={wl.tone}
      onMouseEnter={() => onHover(focus)}
      onMouseLeave={() => onHover(null)}
      onClick={() => onTogglePin(focus)}
      onDblClick={() => wl.resource && onInspect({ resource: wl.resource, kind: wl.resourceKind })}
      onKeyDown={(e) => {
        if (e.target === e.currentTarget && (e.key === 'Enter' || e.key === ' ')) {
          e.preventDefault()
          onTogglePin(focus)
        }
      }}
    >
      <div className="topo-card-top">
        <span className="topo-kind-pill" data-kind="workload">
          {wl.shortKind}
        </span>
        <span className="topo-stat-pill" data-tone={wl.tone}>
          {wl.statusText}
        </span>
        {wl.serviceIds.length === 0 && !wl.isCompletedOnly && (
          <span className="topo-internal-tag" title="Not matched by any Service selector">
            Internal
          </span>
        )}
        {wl.resource && (
          <InspectBtn
            label={`Inspect ${wl.resourceKind} ${wl.namespace}/${wl.name}`}
            onClick={() => wl.resource && onInspect({ resource: wl.resource, kind: wl.resourceKind })}
          />
        )}
      </div>

      <div className="topo-card-name mono" title={`${wl.kind} ${wl.namespace}/${wl.name}`}>
        {wl.name}
      </div>

      {wl.pods.length > 0 ? (
        <div className="topo-wl-pods">
          {shownPods.map((tp) => {
            const podFocus: TopologyFocus = { kind: 'pod', id: tp.id }
            const podActive = Boolean(trace?.podIds.has(tp.id))
            const podPinned = sameFocus(pinnedFocus, podFocus)
            const podDimmed = Boolean(trace && !podActive)
            return (
              <div
                key={tp.id}
                role="button"
                tabIndex={0}
                className={`topo-pod-chip ${podActive ? 'is-active' : ''} ${podPinned ? 'is-pinned' : ''} ${podDimmed ? 'is-dimmed' : ''}`}
                data-tone={tp.tone}
                title={`Pod ${tp.namespace}/${tp.name} · ${tp.statusLabel} (${tp.readyCount}/${tp.totalCount}) · Node ${tp.nodeName}${tp.restarts > 0 ? ` · ${tp.restarts} restarts` : ''}`}
                onMouseEnter={(e) => {
                  e.stopPropagation()
                  onHover(podFocus)
                }}
                onMouseLeave={(e) => {
                  e.stopPropagation()
                  onHover(null)
                }}
                onClick={(e) => {
                  e.stopPropagation()
                  onTogglePin(podFocus)
                }}
                onDblClick={(e) => {
                  e.stopPropagation()
                  onInspect({ resource: tp.pod, kind: 'Pod' })
                }}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault()
                    e.stopPropagation()
                    onTogglePin(podFocus)
                  }
                }}
              >
                <span className="topo-dot" data-tone={tp.tone} aria-hidden="true" />
                <span className="topo-pod-chip-name mono">{tp.shortName}</span>
                {tp.statusLabel !== 'Running' && (
                  <span className="topo-pod-state" data-tone={tp.tone}>
                    {tp.statusLabel}
                  </span>
                )}
                {tp.statusLabel === 'Running' && tp.totalCount > 0 && tp.readyCount < tp.totalCount && (
                  <span className="topo-pod-state" data-tone="warn">
                    {tp.readyCount}/{tp.totalCount}
                  </span>
                )}
                {tp.restarts > 0 && (
                  <span className={`topo-pod-restarts ${tp.restarts >= 3 ? 'is-err' : 'is-warn'}`}>
                    ↻{tp.restarts}
                  </span>
                )}
                <button
                  type="button"
                  className="topo-node-tag mono"
                  title={`Filter by node ${tp.nodeName}`}
                  onClick={(e) => {
                    e.stopPropagation()
                    onSelectNodeFilter(tp.nodeName)
                  }}
                >
                  {tp.nodeName}
                </button>
              </div>
            )
          })}
          {hiddenCount > 0 && (
            <button
              type="button"
              className="topo-more-btn"
              onClick={(e) => {
                e.stopPropagation()
                setExpanded(true)
              }}
            >
              +{hiddenCount} more {hiddenCount === 1 ? 'pod' : 'pods'}
            </button>
          )}
          {expanded && wl.pods.length > INITIAL_PODS_SHOWN && (
            <button
              type="button"
              className="topo-more-btn"
              onClick={(e) => {
                e.stopPropagation()
                setExpanded(false)
              }}
            >
              Show fewer
            </button>
          )}
        </div>
      ) : (
        <div className="topo-wl-empty">No pods currently scheduled</div>
      )}
    </div>
  )
}

function NamespaceFlowCard({
  ns,
  handlers,
  onSelectNodeFilter,
}: {
  ns: TopoNamespace
  handlers: FocusHandlers
  onSelectNodeFilter: (nodeName: string) => void
}) {
  const { trace } = handlers
  const [open, setOpen] = useState(true)
  const stageRef = useRef<HTMLDivElement>(null)
  const elRefs = useRef<Map<string, HTMLElement>>(new Map())
  const [curves, setCurves] = useState<MeasuredCurve[]>([])
  const [stageSize, setStageSize] = useState({ w: 0, h: 0 })

  const hasIngress = ns.ingresses.length > 0
  const hasServices = ns.services.length > 0
  const hasRoutingCols = hasServices || hasIngress

  const registerEl = useCallback(
    (key: string) => (el: HTMLElement | null) => {
      if (el) elRefs.current.set(key, el)
      else elRefs.current.delete(key)
    },
    [],
  )

  const recomputeCurves = useCallback(() => {
    const stage = stageRef.current
    if (!stage || !open || !hasRoutingCols) {
      setCurves([])
      return
    }
    const sr = stage.getBoundingClientRect()
    if (sr.width === 0 || sr.height === 0) return

    const next: MeasuredCurve[] = []

    const pushEdge = (
      key: string,
      fromKey: string,
      toKey: string,
      tone: StatusTone,
      active: boolean,
    ) => {
      const fromEl = elRefs.current.get(fromKey)
      const toEl = elRefs.current.get(toKey)
      if (!fromEl || !toEl) return
      const fr = fromEl.getBoundingClientRect()
      const tr = toEl.getBoundingClientRect()
      // Skip horizontal connectors if layout stacked vertically on narrow screens
      if (tr.left - fr.right < 12) return
      const x1 = fr.right - sr.left
      const y1 = fr.top + fr.height / 2 - sr.top
      const x2 = tr.left - sr.left
      const y2 = tr.top + tr.height / 2 - sr.top
      const dx = Math.max(20, (x2 - x1) * 0.5)
      next.push({
        key,
        d: `M ${x1.toFixed(1)} ${y1.toFixed(1)} C ${(x1 + dx).toFixed(1)} ${y1.toFixed(1)}, ${(x2 - dx).toFixed(1)} ${y2.toFixed(1)}, ${x2.toFixed(1)} ${y2.toFixed(1)}`,
        x1,
        y1,
        x2,
        y2,
        tone,
        active,
        dimmed: Boolean(trace && !active),
      })
    }

    for (const e of ns.ingressEdges) {
      const active = Boolean(trace && trace.ingressIds.has(e.ingressId) && trace.serviceIds.has(e.svcId))
      pushEdge(e.id, `ing:${e.ingressId}`, `svc:${e.svcId}`, 'info', active)
    }
    for (const e of ns.serviceEdges) {
      const active = Boolean(trace && trace.serviceIds.has(e.svcId) && trace.workloadIds.has(e.workloadId))
      pushEdge(e.id, `svc:${e.svcId}`, `wl:${e.workloadId}`, e.tone, active)
    }

    // Draw dimmed edges first, active edges on top
    next.sort((a, b) => Number(a.active) - Number(b.active))
    setStageSize({ w: sr.width, h: sr.height })
    setCurves(next)
  }, [open, hasRoutingCols, ns.ingressEdges, ns.serviceEdges, trace])

  useLayoutEffect(() => {
    recomputeCurves()
  }, [recomputeCurves, ns.ingresses.length, ns.services.length, ns.workloads.length, ns.podCount])

  useEffect(() => {
    const stage = stageRef.current
    if (!stage || !open || !hasRoutingCols || typeof ResizeObserver === 'undefined') return
    const ro = new ResizeObserver(() => recomputeCurves())
    ro.observe(stage)
    return () => ro.disconnect()
  }, [open, hasRoutingCols, recomputeCurves])

  const countsText = [
    ns.ingresses.length > 0 ? `${ns.ingresses.length} ${ns.ingresses.length === 1 ? 'ingress' : 'ingresses'}` : '',
    ns.services.length > 0 ? `${ns.services.length} ${ns.services.length === 1 ? 'service' : 'services'}` : 'no services',
    `${ns.workloads.length} ${ns.workloads.length === 1 ? 'workload' : 'workloads'}`,
    `${ns.podCount} ${ns.podCount === 1 ? 'pod' : 'pods'}`,
  ]
    .filter(Boolean)
    .join(' · ')

  const nsHasActive = Boolean(
    trace &&
      (ns.services.some((s) => trace.serviceIds.has(s.id)) ||
        ns.workloads.some((w) => trace.workloadIds.has(w.id)) ||
        ns.ingresses.some((i) => trace.ingressIds.has(i.id))),
  )

  return (
    <section className={`topo-ns-card ${trace && !nsHasActive ? 'is-dimmed' : ''}`}>
      <button
        type="button"
        className="topo-ns-header"
        aria-expanded={open}
        onClick={() => setOpen((v) => !v)}
      >
        <div className="topo-ns-title-group">
          <Chevron open={open} />
          <span className="topo-ns-pill mono">ns/{ns.name}</span>
          <span className="topo-ns-counts">{countsText}</span>
        </div>
        <div className="topo-ns-badges">
          {ns.unbackedServiceCount > 0 && (
            <span className="topo-stat-pill" data-tone="warn">
              {ns.unbackedServiceCount} unbacked {ns.unbackedServiceCount === 1 ? 'svc' : 'svcs'}
            </span>
          )}
          {ns.issueCount > 0 && (
            <span className="topo-stat-pill" data-tone="err">
              {ns.issueCount} {ns.issueCount === 1 ? 'issue' : 'issues'}
            </span>
          )}
          {ns.issueCount === 0 && ns.unbackedServiceCount === 0 && ns.runningPodCount > 0 && (
            <span className="topo-stat-pill" data-tone="ok">
              Healthy
            </span>
          )}
        </div>
      </button>

      {open && (
        <div className="topo-ns-body">
          {hasRoutingCols ? (
            <div
              ref={stageRef}
              className={`topo-flow-grid ${hasIngress ? 'has-ingress' : ''}`}
            >
              {hasIngress && (
                <div className="topo-col">
                  <div className="topo-col-label">Ingress</div>
                  <div className="topo-col-stack">
                    {ns.ingresses.map((ing) => (
                      <IngressCard
                        key={ing.id}
                        ing={ing}
                        handlers={handlers}
                        registerRef={registerEl(`ing:${ing.id}`)}
                      />
                    ))}
                  </div>
                </div>
              )}

              <div className="topo-col">
                <div className="topo-col-label">Services</div>
                <div className="topo-col-stack">
                  {ns.services.length > 0 ? (
                    ns.services.map((svc) => (
                      <ServiceCard
                        key={svc.id}
                        svc={svc}
                        handlers={handlers}
                        registerRef={registerEl(`svc:${svc.id}`)}
                      />
                    ))
                  ) : (
                    <div className="topo-col-empty">No matching services</div>
                  )}
                </div>
              </div>

              <div className="topo-col">
                <div className="topo-col-label">Workloads &amp; Pods</div>
                <div className="topo-col-stack">
                  {ns.workloads.length > 0 ? (
                    ns.workloads.map((wl) => (
                      <WorkloadCard
                        key={wl.id}
                        wl={wl}
                        handlers={handlers}
                        onSelectNodeFilter={onSelectNodeFilter}
                        registerRef={registerEl(`wl:${wl.id}`)}
                      />
                    ))
                  ) : (
                    <div className="topo-col-empty">No backing workloads or pods</div>
                  )}
                </div>
              </div>

              {stageSize.w > 0 && curves.length > 0 && (
                <svg
                  className="topo-edge-layer"
                  width={stageSize.w}
                  height={stageSize.h}
                  viewBox={`0 0 ${stageSize.w} ${stageSize.h}`}
                  aria-hidden="true"
                >
                  {curves.map((c) => {
                    const color = edgeStrokeColor(c.tone, c.active)
                    return (
                      <g key={c.key} opacity={c.dimmed ? 0.14 : c.active ? 1 : 0.72}>
                        <path
                          d={c.d}
                          fill="none"
                          stroke={color}
                          stroke-width={c.active ? 2.4 : 1.5}
                          stroke-linecap="round"
                        />
                        <circle cx={c.x1} cy={c.y1} r={c.active ? 3.2 : 2.2} fill={color} />
                        <path
                          d={`M ${(c.x2 - 5.5).toFixed(1)} ${(c.y2 - 3.6).toFixed(1)} L ${c.x2.toFixed(1)} ${c.y2.toFixed(1)} L ${(c.x2 - 5.5).toFixed(1)} ${(c.y2 + 3.6).toFixed(1)}`}
                          fill="none"
                          stroke={color}
                          stroke-width={c.active ? 2.2 : 1.5}
                          stroke-linecap="round"
                          stroke-linejoin="round"
                        />
                      </g>
                    )
                  })}
                </svg>
              )}
            </div>
          ) : (
            <div className="topo-wl-grid">
              {ns.workloads.map((wl) => (
                <WorkloadCard
                  key={wl.id}
                  wl={wl}
                  handlers={handlers}
                  onSelectNodeFilter={onSelectNodeFilter}
                />
              ))}
            </div>
          )}
        </div>
      )}
    </section>
  )
}

function NodePlacementPodRow({
  tp,
  handlers,
}: {
  tp: TopoPod
  handlers: FocusHandlers
}) {
  const { trace, pinnedFocus, onHover, onTogglePin, onInspect } = handlers
  const focus: TopologyFocus = { kind: 'pod', id: tp.id }
  const isActive = Boolean(trace?.podIds.has(tp.id))
  const isPinned = sameFocus(pinnedFocus, focus)
  const isDimmed = Boolean(trace && !isActive)

  return (
    <div
      role="button"
      tabIndex={0}
      className={`topo-pod-row ${isActive ? 'is-active' : ''} ${isPinned ? 'is-pinned' : ''} ${isDimmed ? 'is-dimmed' : ''}`}
      data-tone={tp.tone}
      title={`Pod ${tp.namespace}/${tp.name} · ${tp.statusLabel} (${tp.readyCount}/${tp.totalCount})${tp.serviceNames.length ? ` · Services: ${tp.serviceNames.join(', ')}` : ''}`}
      onMouseEnter={() => onHover(focus)}
      onMouseLeave={() => onHover(null)}
      onFocus={() => onHover(focus)}
      onBlur={() => onHover(null)}
      onClick={() => onTogglePin(focus)}
      onDblClick={() => onInspect({ resource: tp.pod, kind: 'Pod' })}
      onKeyDown={(e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault()
          onTogglePin(focus)
        }
      }}
    >
      <span className="topo-dot" data-tone={tp.tone} aria-hidden="true" />
      <span className="topo-pod-row-name mono">{tp.name}</span>
      <span className="topo-pod-row-meta">
        {tp.serviceNames.length > 0 && (
          <span
            className="topo-svc-ref mono"
            title={`Backed by Service: ${tp.serviceNames.join(', ')}`}
          >
            {tp.serviceNames.length === 1 ? tp.serviceNames[0] : `${tp.serviceNames.length} svcs`}
          </span>
        )}
        {tp.statusLabel !== 'Running' ? (
          <span className="topo-pod-state" data-tone={tp.tone}>
            {tp.statusLabel}
          </span>
        ) : tp.totalCount > 0 && tp.readyCount < tp.totalCount ? (
          <span className="topo-pod-state" data-tone="warn">
            {tp.readyCount}/{tp.totalCount}
          </span>
        ) : null}
        {tp.restarts > 0 && (
          <span className={`topo-pod-restarts ${tp.restarts >= 3 ? 'is-err' : 'is-warn'}`}>
            ↻{tp.restarts}
          </span>
        )}
      </span>
    </div>
  )
}

function NodePlacementView({
  model,
  showAllNamespaces,
  groupByNs,
  isolateMatches,
  nodeRefs,
  handlers,
}: {
  model: TopologyModel
  showAllNamespaces: boolean
  groupByNs: boolean
  isolateMatches: boolean
  nodeRefs: { current: Map<string, HTMLElement> }
  handlers: FocusHandlers
}) {
  const { trace, pinnedFocus, onHover, onTogglePin, onInspect } = handlers
  const [showAllServices, setShowAllServices] = useState(false)
  const isIsolating = Boolean(isolateMatches && pinnedFocus && trace)

  const filteredServices = isIsolating && trace
    ? model.services.filter((s) => trace.serviceIds.has(s.id))
    : model.services
  const visibleServices = showAllServices
    ? filteredServices
    : filteredServices.slice(0, INITIAL_SERVICES_SHOWN)
  const hiddenServices = filteredServices.length - visibleServices.length

  const visibleNodes = isIsolating && trace
    ? model.nodes.filter((n) => trace.nodeNames.has(n.name))
    : model.nodes

  const renderHealthBar = (n: TopoNode) => {
    const total = n.pods.length
    if (total === 0) return null
    return (
      <div className="topo-health-bar" aria-hidden="true">
        {n.counts.ok > 0 && <span style={{ width: `${(n.counts.ok / total) * 100}%` }} data-tone="ok" />}
        {n.counts.warn > 0 && <span style={{ width: `${(n.counts.warn / total) * 100}%` }} data-tone="warn" />}
        {n.counts.err > 0 && <span style={{ width: `${(n.counts.err / total) * 100}%` }} data-tone="err" />}
        {n.counts.neutral > 0 && <span style={{ width: `${(n.counts.neutral / total) * 100}%` }} data-tone="neutral" />}
      </div>
    )
  }

  return (
    <div className="topo-placement-stage">
      {filteredServices.length > 0 && (
        <section className="topo-services-band">
          <div className="topo-band-head">
            <span className="topo-col-label">
              Services ({filteredServices.length}) — hover or click to highlight matching pods across nodes
            </span>
          </div>
          <div className="topo-svc-strip">
            {visibleServices.map((svc) => (
              <ServiceCard
                key={svc.id}
                svc={svc}
                showNamespace={showAllNamespaces}
                handlers={handlers}
              />
            ))}
            {hiddenServices > 0 && (
              <button type="button" className="btn btn-sm" onClick={() => setShowAllServices(true)}>
                +{hiddenServices} more services
              </button>
            )}
            {showAllServices && filteredServices.length > INITIAL_SERVICES_SHOWN && (
              <button type="button" className="btn btn-sm" onClick={() => setShowAllServices(false)}>
                Show fewer
              </button>
            )}
          </div>
        </section>
      )}

      <section className="topo-nodes-band">
        <div className="topo-band-head">
          <span className="topo-col-label">Nodes ({visibleNodes.length})</span>
        </div>
        <div className="topo-nodes-grid">
          {visibleNodes.map((n) => {
            const nodeFocus: TopologyFocus = { kind: 'node', name: n.name }
            const isActive = Boolean(trace?.nodeNames.has(n.name))
            const isPinned = sameFocus(pinnedFocus, nodeFocus)
            const isDimmed = Boolean(trace && !isActive)
            const matchedPodCount = trace ? n.pods.filter((p) => trace.podIds.has(p.id)).length : 0
            const displayPods = isIsolating && trace ? n.pods.filter((p) => trace.podIds.has(p.id)) : n.pods
            const displayGroups = isIsolating && trace
              ? n.podsByNamespace
                  .map((g) => ({ namespace: g.namespace, pods: g.pods.filter((p) => trace.podIds.has(p.id)) }))
                  .filter((g) => g.pods.length > 0)
              : n.podsByNamespace

            return (
              <article
                key={n.name}
                ref={(el) => {
                  if (el) nodeRefs.current.set(n.name, el)
                  else nodeRefs.current.delete(n.name)
                }}
                className={`topo-node-card ${isActive ? 'is-active' : ''} ${isPinned ? 'is-pinned' : ''} ${isDimmed ? 'is-dimmed' : ''}`}
                data-ready={n.ready ? 'true' : 'false'}
              >
                <div
                  className="topo-node-head"
                  role="button"
                  tabIndex={0}
                  onMouseEnter={() => onHover(nodeFocus)}
                  onMouseLeave={() => onHover(null)}
                  onClick={() => onTogglePin(nodeFocus)}
                  onDblClick={() => n.node && onInspect({ resource: n.node, kind: 'Node' })}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault()
                      onTogglePin(nodeFocus)
                    }
                  }}
                >
                  <div className="topo-node-title-row">
                    <span className="topo-dot" data-tone={n.ready ? 'ok' : 'err'} aria-hidden="true" />
                    <span className="topo-node-name mono" title={n.name}>
                      {n.name}
                    </span>
                    {trace && trace.focus.kind !== 'node' && matchedPodCount > 0 && (
                      <span className="topo-match-pill">
                        {matchedPodCount} matched
                      </span>
                    )}
                    <span className="topo-node-count">
                      {n.pods.length} {n.pods.length === 1 ? 'pod' : 'pods'}
                    </span>
                    {n.node && (
                      <InspectBtn
                        label={`Inspect Node ${n.name}`}
                        onClick={() => n.node && onInspect({ resource: n.node, kind: 'Node' })}
                      />
                    )}
                  </div>
                  <div className="topo-node-sub">
                    {n.roles.map((r) => (
                      <span key={r} className="topo-role-chip">
                        {r}
                      </span>
                    ))}
                    {n.unschedulable && (
                      <span className="topo-stat-pill" data-tone="warn">
                        Cordoned
                      </span>
                    )}
                    {!n.ready && (
                      <span className="topo-stat-pill" data-tone="err">
                        {n.name === 'Unscheduled' ? 'Pending' : 'NotReady'}
                      </span>
                    )}
                    {n.internalIP && <span className="topo-node-ip mono">{n.internalIP}</span>}
                  </div>
                  {renderHealthBar(n)}
                </div>

                <div className="topo-node-body">
                  {displayPods.length === 0 ? (
                    <div className="topo-col-empty">No matching pods on this node</div>
                  ) : groupByNs ? (
                    displayGroups.map((group) => {
                      const groupActive = Boolean(trace && group.pods.some((p) => trace.podIds.has(p.id)))
                      const groupDimmed = Boolean(trace && !groupActive)
                      return (
                        <div
                          key={group.namespace}
                          className={`topo-node-ns ${groupActive ? 'is-active' : ''} ${groupDimmed ? 'is-dimmed' : ''}`}
                        >
                          <div className="topo-node-ns-label mono">ns/{group.namespace}</div>
                          <div className="topo-pod-list">
                            {group.pods.map((tp) => (
                              <NodePlacementPodRow key={tp.id} tp={tp} handlers={handlers} />
                            ))}
                          </div>
                        </div>
                      )
                    })
                  ) : (
                    <div className="topo-pod-list">
                      {displayPods.map((tp) => (
                        <NodePlacementPodRow key={tp.id} tp={tp} handlers={handlers} />
                      ))}
                    </div>
                  )}
                </div>
              </article>
            )
          })}
        </div>
      </section>
    </div>
  )
}

function SummaryTile({
  label,
  value,
  sub,
  tone,
  children,
}: {
  label: string
  value: string
  sub: string
  tone?: StatusTone
  children?: ComponentChildren
}) {
  return (
    <div className="topo-kpi" data-tone={tone}>
      <div className="topo-kpi-label">{label}</div>
      <div className="topo-kpi-value">{value}</div>
      <div className="topo-kpi-sub">{sub}</div>
      {children}
    </div>
  )
}

export function TopologyView({
  namespace,
  search = '',
  onInspect,
}: {
  namespace: string
  search?: string
  onInspect: (target: DrawerTarget) => void
}) {
  const [viewMode, setViewMode] = useState<TopologyViewMode>('flow')
  const [statusFilter, setStatusFilter] = useState<TopologyStatusFilter>('all')
  const [groupByNs, setGroupByNs] = useState(true)
  const [nodeFilter, setNodeFilter] = useState<string | null>(null)
  const [pinnedFocus, setPinnedFocus] = useState<TopologyFocus | null>(null)
  const [hoveredFocus, setHoveredFocus] = useState<TopologyFocus | null>(null)
  const [isolateMatches, setIsolateMatches] = useState(false)
  const nodeRefs = useRef<Map<string, HTMLElement>>(new Map())

  const nodesQ = useK8sList<Node>({ group: '', version: 'v1', resource: 'nodes', namespaced: false })
  const podsQ = useK8sList<Pod>({ group: '', version: 'v1', resource: 'pods', namespace })
  const svcQ = useK8sList<Service>({ group: '', version: 'v1', resource: 'services', namespace })

  // Optional enrichment queries (non-fatal if RBAC restricts access)
  const deploysQ = useK8sList<Deployment>({ group: 'apps', version: 'v1', resource: 'deployments', namespace }, { watch: false })
  const stsQ = useK8sList<StatefulSet>({ group: 'apps', version: 'v1', resource: 'statefulsets', namespace }, { watch: false })
  const dsQ = useK8sList<DaemonSet>({ group: 'apps', version: 'v1', resource: 'daemonsets', namespace }, { watch: false })
  const ingQ = useK8sList<Ingress>({ group: 'networking.k8s.io', version: 'v1', resource: 'ingresses', namespace }, { watch: false })

  // Clear stale focus when switching namespace (preserve pinned focus across viewMode switches)
  useEffect(() => {
    setPinnedFocus(null)
    setHoveredFocus(null)
    setIsolateMatches(false)
  }, [namespace])

  useEffect(() => {
    if (!pinnedFocus) setIsolateMatches(false)
  }, [pinnedFocus])

  // Escape clears pinned focus when no dialog is open
  useEffect(() => {
    if (!pinnedFocus && !nodeFilter) return
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return
      if (document.querySelector('dialog[open]')) return
      if (pinnedFocus) setPinnedFocus(null)
      else if (nodeFilter) setNodeFilter(null)
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [pinnedFocus, nodeFilter])

  const model = useMemo(
    () =>
      buildTopologyModel({
        nodes: nodesQ.items,
        pods: podsQ.items,
        services: svcQ.items,
        deployments: deploysQ.error ? [] : deploysQ.items,
        statefulSets: stsQ.error ? [] : stsQ.items,
        daemonSets: dsQ.error ? [] : dsQ.items,
        ingresses: ingQ.error ? [] : ingQ.items,
        search,
        statusFilter,
        nodeFilter,
      }),
    [
      nodesQ.items,
      podsQ.items,
      svcQ.items,
      deploysQ.items,
      deploysQ.error,
      stsQ.items,
      stsQ.error,
      dsQ.items,
      dsQ.error,
      ingQ.items,
      ingQ.error,
      search,
      statusFilter,
      nodeFilter,
    ],
  )

  const activeFocus = pinnedFocus ?? hoveredFocus
  const trace = useMemo(() => resolveActiveTrace(model, activeFocus), [model, activeFocus])

  const onTogglePin = useCallback((focus: TopologyFocus) => {
    setPinnedFocus((prev) => (sameFocus(prev, focus) ? null : focus))
  }, [])

  const onSelectNodeFilter = useCallback((name: string) => {
    setNodeFilter((prev) => (prev === name ? null : name))
  }, [])

  const scrollToNode = useCallback((name: string) => {
    const el = nodeRefs.current.get(name)
    if (el) el.scrollIntoView({ behavior: 'smooth', block: 'center' })
  }, [])

  const traceNodeHops = useMemo(() => {
    if (!trace || trace.focus.kind === 'node') return []
    const counts = new Map<string, number>()
    for (const pid of trace.podIds) {
      const tp = model.byId.pod.get(pid)
      if (!tp) continue
      counts.set(tp.nodeName, (counts.get(tp.nodeName) ?? 0) + 1)
    }
    return Array.from(counts.entries())
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([name, count]) => ({ name, count }))
  }, [trace, model.byId.pod])

  const handlers: FocusHandlers = useMemo(
    () => ({
      trace,
      pinnedFocus,
      onHover: setHoveredFocus,
      onTogglePin,
      onInspect,
    }),
    [trace, pinnedFocus, onTogglePin, onInspect],
  )

  const { summary } = model
  const totalIssues = summary.issuePods + summary.unbackedServices + (summary.totalNodes - summary.readyNodes)
  const isInitialLoading = nodesQ.isLoading && podsQ.isLoading
  const hasFilters = statusFilter !== 'all' || Boolean(nodeFilter) || Boolean(search.trim())
  const allNodeNames = useMemo(
    () => nodesQ.items.map((n) => n.metadata.name).sort((a, b) => a.localeCompare(b)),
    [nodesQ.items],
  )

  const retryAll = () => {
    void Promise.all([nodesQ.refetch(), podsQ.refetch(), svcQ.refetch()])
  }

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Cluster Topology</h1>
          <p className="page-subtitle">
            {viewMode === 'flow'
              ? `Traffic flow from Services to Workloads & Pods${namespace !== '_all' ? ` in ${namespace}` : ' grouped by namespace'}`
              : `Pod placement across cluster Nodes${namespace !== '_all' ? ` in ${namespace}` : ''} with live service-to-pod highlighting`}
          </p>
        </div>
        <div className="filter-bar">
          <div className="segmented" role="group" aria-label="Topology view mode">
            <button
              type="button"
              aria-pressed={viewMode === 'flow'}
              onClick={() => setViewMode('flow')}
            >
              <span className="topo-seg-label">
                <IconNetwork size={13} /> Traffic Flow
              </span>
            </button>
            <button
              type="button"
              aria-pressed={viewMode === 'nodes'}
              onClick={() => setViewMode('nodes')}
            >
              <span className="topo-seg-label">
                <IconNodes size={13} /> Node Placement
              </span>
            </button>
          </div>

          <div className="segmented" role="group" aria-label="Resource status filter">
            <button type="button" aria-pressed={statusFilter === 'all'} onClick={() => setStatusFilter('all')}>
              All
            </button>
            <button type="button" aria-pressed={statusFilter === 'active'} onClick={() => setStatusFilter('active')}>
              Active
            </button>
            <button type="button" aria-pressed={statusFilter === 'issues'} onClick={() => setStatusFilter('issues')}>
              Issues{totalIssues > 0 ? ` (${totalIssues})` : ''}
            </button>
          </div>

          {viewMode === 'nodes' && (
            <button
              type="button"
              className={`btn btn-sm ${groupByNs ? 'btn-active' : ''}`}
              aria-pressed={groupByNs}
              onClick={() => setGroupByNs((v) => !v)}
            >
              Namespace Zones: {groupByNs ? 'On' : 'Off'}
            </button>
          )}
        </div>
      </div>

      <ErrorBanner error={nodesQ.error || podsQ.error || svcQ.error} onRetry={retryAll} />

      <div className="topo-kpi-grid">
        <SummaryTile
          label="Nodes"
          value={`${summary.readyNodes} / ${summary.totalNodes}`}
          sub={summary.readyNodes === summary.totalNodes ? 'All nodes ready' : `${summary.totalNodes - summary.readyNodes} not ready`}
          tone={summary.totalNodes > 0 && summary.readyNodes < summary.totalNodes ? 'err' : 'ok'}
        />
        <SummaryTile
          label="Services"
          value={String(summary.totalServices)}
          sub={
            summary.unbackedServices > 0
              ? `${summary.backedServices} backed · ${summary.unbackedServices} no endpoints`
              : summary.selectorlessServices > 0
                ? `${summary.backedServices} backed · ${summary.selectorlessServices} no selector`
                : `${summary.backedServices} routing to pods`
          }
          tone={summary.unbackedServices > 0 ? 'warn' : undefined}
        />
        <SummaryTile
          label="Workloads"
          value={String(summary.totalWorkloads)}
          sub={
            summary.degradedWorkloads > 0
              ? `${summary.totalNamespaces} namespaces · ${summary.degradedWorkloads} degraded`
              : `Across ${summary.totalNamespaces} ${summary.totalNamespaces === 1 ? 'namespace' : 'namespaces'}`
          }
          tone={summary.degradedWorkloads > 0 ? 'warn' : undefined}
        />
        <SummaryTile
          label="Pods"
          value={String(summary.totalPods)}
          sub={[
            `${summary.runningPods} running`,
            summary.completedPods > 0 ? `${summary.completedPods} completed` : '',
            summary.issuePods > 0 ? `${summary.issuePods} with issues` : '',
            summary.unscheduledPods > 0 ? `${summary.unscheduledPods} unscheduled` : '',
          ]
            .filter(Boolean)
            .join(' · ')}
          tone={summary.issuePods > 0 ? 'err' : undefined}
        />
      </div>

      {/* Node filter pills in Traffic Flow view so users can slice routing by node */}
      {allNodeNames.length > 0 && (
        <div className="topo-node-filter-bar" aria-label="Filter topology by node">
          <span className="topo-filter-label">Node filter:</span>
          <button
            type="button"
            className={`topo-filter-chip ${nodeFilter === null ? 'is-active' : ''}`}
            aria-pressed={nodeFilter === null}
            onClick={() => setNodeFilter(null)}
          >
            All nodes
          </button>
          {allNodeNames.map((name) => (
            <button
              key={name}
              type="button"
              className={`topo-filter-chip mono ${nodeFilter === name ? 'is-active' : ''}`}
              aria-pressed={nodeFilter === name}
              onClick={() => onSelectNodeFilter(name)}
            >
              {name}
            </button>
          ))}
        </div>
      )}

      {/* Contextual trace / focus bar — never obscures cards with floating tooltips */}
      <div className={`topo-trace-bar ${trace ? 'is-active' : ''}`} data-tone={trace?.tone}>
        {trace ? (
          <>
            <div className="topo-trace-copy">
              <span className="topo-kind-pill" data-kind={trace.focus.kind}>
                {trace.kindLabel}
              </span>
              <span className="topo-trace-title mono">{trace.title}</span>
              <span className="topo-trace-detail">{trace.detail}</span>
              {viewMode === 'nodes' && traceNodeHops.length > 0 && (
                <div className="topo-trace-hops" aria-label="Matched nodes">
                  {traceNodeHops.slice(0, 6).map((hop) => (
                    <button
                      key={hop.name}
                      type="button"
                      className="topo-hop-chip mono"
                      title={`Jump to node ${hop.name}`}
                      onClick={() => scrollToNode(hop.name)}
                    >
                      <span>{hop.name}</span>
                      <span className="topo-hop-count">{hop.count}</span>
                    </button>
                  ))}
                  {traceNodeHops.length > 6 && (
                    <span className="topo-trace-detail">+{traceNodeHops.length - 6} more</span>
                  )}
                </div>
              )}
            </div>
            <div className="topo-trace-actions">
              {viewMode === 'nodes' && pinnedFocus && (
                <button
                  type="button"
                  className={`btn btn-sm ${isolateMatches ? 'btn-active' : ''}`}
                  aria-pressed={isolateMatches}
                  onClick={() => setIsolateMatches((v) => !v)}
                >
                  {isolateMatches ? 'Showing matched' : 'Only matched'}
                </button>
              )}
              {trace.inspectTarget && (
                <button
                  type="button"
                  className="btn btn-sm btn-primary"
                  onClick={() => trace.inspectTarget && onInspect(trace.inspectTarget)}
                >
                  Inspect {trace.inspectTarget.kind}
                </button>
              )}
              {pinnedFocus && (
                <button type="button" className="btn btn-sm" onClick={() => setPinnedFocus(null)}>
                  <IconClose size={12} /> Clear
                </button>
              )}
            </div>
          </>
        ) : (
          <div className="topo-trace-hint">
            Hover any service, workload, pod, or node to highlight its connections · Click to lock focus · Double-click or click{' '}
            <strong>→</strong> to open the inspector
          </div>
        )}
      </div>

      {isInitialLoading ? (
        <div className="card">
          <EmptyState title="Building cluster topology..." />
        </div>
      ) : viewMode === 'flow' ? (
        model.namespaces.length === 0 ? (
          <div className="card">
            <EmptyState
              title={hasFilters ? 'No resources match the active filters' : 'No topology resources found'}
              detail={
                hasFilters
                  ? 'Try clearing the status filter, node filter, or search query.'
                  : 'Deploy a workload or service to visualize routing.'
              }
              action={
                hasFilters ? (
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => {
                      setStatusFilter('all')
                      setNodeFilter(null)
                    }}
                  >
                    Reset topology filters
                  </button>
                ) : undefined
              }
            />
          </div>
        ) : (
          <div className="topo-ns-list">
            {model.namespaces.map((ns) => (
              <NamespaceFlowCard
                key={ns.name}
                ns={ns}
                handlers={handlers}
                onSelectNodeFilter={onSelectNodeFilter}
              />
            ))}
          </div>
        )
      ) : model.nodes.length === 0 ? (
        <div className="card">
          <EmptyState
            title={hasFilters ? 'No nodes or pods match the active filters' : 'No nodes found in cluster'}
            action={
              hasFilters ? (
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => {
                    setStatusFilter('all')
                    setNodeFilter(null)
                  }}
                >
                  Reset topology filters
                </button>
              ) : undefined
            }
          />
        </div>
      ) : (
        <NodePlacementView
          model={model}
          showAllNamespaces={namespace === '_all'}
          groupByNs={groupByNs}
          isolateMatches={isolateMatches}
          nodeRefs={nodeRefs}
          handlers={handlers}
        />
      )}

      <div className="topo-legend topo-legend-card">
        {summary.totalIngresses > 0 && (
          <span className="topo-legend-item">
            <span className="topo-swatch" style={{ background: 'var(--status-info-solid)' }} /> Ingress
          </span>
        )}
        <span className="topo-legend-item">
          <span className="topo-swatch" style={{ background: 'var(--accent-solid)' }} /> Service
        </span>
        <span className="topo-legend-item">
          <span className="topo-swatch" style={{ background: 'var(--status-ok-solid)' }} /> Running / Ready
        </span>
        <span className="topo-legend-item">
          <span className="topo-swatch" style={{ background: 'var(--status-warn-solid)' }} /> Pending / Degraded / 0 Endpoints
        </span>
        <span className="topo-legend-item">
          <span className="topo-swatch" style={{ background: 'var(--status-err-solid)' }} /> Failed / NotReady
        </span>
        <span className="topo-legend-item">
          <span className="topo-swatch" style={{ background: 'var(--status-neutral-solid)' }} /> Completed / No Selector
        </span>
      </div>
    </>
  )
}
