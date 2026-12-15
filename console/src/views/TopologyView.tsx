import { useMemo, useState } from 'preact/hooks'
import type { DrawerTarget } from '../components/DetailDrawer'
import { EmptyState, ErrorBanner, SectionCard } from '../components/Primitives'
import { isNodeReady, matchesSelector, podStatusSummary } from '../lib/format'
import type { Node, Pod, Service } from '../lib/k8s-types'
import { useK8sList } from '../lib/query'

const MAX_PODS_PER_NODE = 24
const MAX_SERVICES = 12

interface PositionedPod {
  pod: Pod
  cx: number
  cy: number
  x: number
  y: number
  w: number
  h: number
  tone: string
}

export function TopologyView({
  namespace,
  onInspect,
}: {
  namespace: string
  onInspect: (target: DrawerTarget) => void
}) {
  const [groupByNs, setGroupByNs] = useState(true)
  const [selectedServiceUid, setSelectedServiceUid] = useState<string | null>(null)

  const nodesQ = useK8sList<Node>({ group: '', version: 'v1', resource: 'nodes', namespaced: false })
  const podsQ = useK8sList<Pod>({ group: '', version: 'v1', resource: 'pods', namespace })
  const svcQ = useK8sList<Service>({ group: '', version: 'v1', resource: 'services', namespace })

  const layout = useMemo(() => {
    const svgW = 1040
    const padX = 20

    // 1. Services row at top
    const selectorServices = svcQ.items
      .filter((s) => s.spec?.selector && Object.keys(s.spec.selector).length > 0)
      .slice(0, MAX_SERVICES)

    const svcBoxW = 186
    const svcBoxH = 50
    const svcGap = 14
    const svcsPerRow = Math.max(1, Math.floor((svgW - padX * 2 + svcGap) / (svcBoxW + svcGap)))
    const svcRows = selectorServices.length ? Math.ceil(selectorServices.length / svcsPerRow) : 0
    const positionedServices = selectorServices.map((svc, idx) => {
      const col = idx % svcsPerRow
      const row = Math.floor(idx / svcsPerRow)
      const x = padX + col * (svcBoxW + svcGap)
      const y = 18 + row * (svcBoxH + 14)
      return {
        svc,
        id: svc.metadata.uid || `${svc.metadata.namespace}/${svc.metadata.name}`,
        x,
        y,
        w: svcBoxW,
        h: svcBoxH,
        bx: x + svcBoxW / 2,
        by: y + svcBoxH,
      }
    })

    const nodesStartY = svcRows > 0 ? 34 + svcRows * (svcBoxH + 14) + 34 : 24

    // 2. Group pods by node
    const nodeNames = nodesQ.items.map((n) => n.metadata.name)
    const podsByNode = new Map<string, Pod[]>()
    for (const name of nodeNames) podsByNode.set(name, [])
    for (const p of podsQ.items) {
      const nodeName = p.spec?.nodeName || 'Unscheduled'
      const list = podsByNode.get(nodeName)
      if (list) list.push(p)
      else podsByNode.set(nodeName, [p])
    }

    const nodeEntries = Array.from(podsByNode.entries())
    const cols = Math.min(Math.max(1, nodeEntries.length), 3)
    const nodeGap = 18
    const nodeW = (svgW - padX * 2 - nodeGap * (cols - 1)) / cols

    const positionedNodes: Array<{
      name: string
      node?: Node
      ready: boolean
      x: number
      y: number
      w: number
      h: number
      pods: PositionedPod[]
      overflow: number
      nsGroups: Array<{ ns: string; x: number; y: number; w: number; h: number }>
    }> = []

    const allPositionedPods: PositionedPod[] = []
    const colHeights = new Array<number>(cols).fill(nodesStartY)

    for (let i = 0; i < nodeEntries.length; i++) {
      const [nodeName, nodePods] = nodeEntries[i]!
      const col = i % cols
      const x = padX + col * (nodeW + nodeGap)
      const y = colHeights[col] ?? nodesStartY
      const nodeObj = nodesQ.items.find((n) => n.metadata.name === nodeName)
      const ready = nodeObj ? isNodeReady(nodeObj) : nodeName !== 'Unscheduled'

      const capped = nodePods.slice(0, MAX_PODS_PER_NODE)
      const overflow = Math.max(0, nodePods.length - capped.length)

      // Sort by namespace when grouping
      const sortedPods = groupByNs
        ? [...capped].sort((a, b) => (a.metadata.namespace ?? '').localeCompare(b.metadata.namespace ?? ''))
        : capped

      const podW = (nodeW - 28 - 8) / 2
      const podH = 30
      const podGap = 8
      let curY = y + 46
      const podsOut: PositionedPod[] = []
      const nsGroups: Array<{ ns: string; x: number; y: number; w: number; h: number }> = []

      if (groupByNs) {
        const byNs = new Map<string, Pod[]>()
        for (const p of sortedPods) {
          const ns = p.metadata.namespace ?? 'default'
          const arr = byNs.get(ns) ?? []
          arr.push(p)
          byNs.set(ns, arr)
        }
        for (const [ns, nsPods] of byNs.entries()) {
          const gStart = curY
          curY += 18
          nsPods.forEach((p, idx) => {
            const pc = idx % 2
            const pr = Math.floor(idx / 2)
            const px = x + 14 + pc * (podW + podGap)
            const py = curY + pr * (podH + 6)
            const st = podStatusSummary(p)
            const pos: PositionedPod = {
              pod: p,
              x: px,
              y: py,
              w: podW,
              h: podH,
              cx: px + podW / 2,
              cy: py,
              tone: st.tone,
            }
            podsOut.push(pos)
            allPositionedPods.push(pos)
          })
          const rows = Math.ceil(nsPods.length / 2)
          curY += rows * (podH + 6) + 8
          nsGroups.push({ ns, x: x + 8, y: gStart, w: nodeW - 16, h: curY - gStart - 2 })
        }
      } else {
        sortedPods.forEach((p, idx) => {
          const pc = idx % 2
          const pr = Math.floor(idx / 2)
          const px = x + 14 + pc * (podW + podGap)
          const py = curY + pr * (podH + 6)
          const st = podStatusSummary(p)
          const pos: PositionedPod = {
            pod: p,
            x: px,
            y: py,
            w: podW,
            h: podH,
            cx: px + podW / 2,
            cy: py,
            tone: st.tone,
          }
          podsOut.push(pos)
          allPositionedPods.push(pos)
        })
        const rows = Math.max(1, Math.ceil(sortedPods.length / 2))
        curY += rows * (podH + 6) + 8
      }

      if (overflow > 0) curY += 22
      const nodeH = Math.max(110, curY - y + 8)
      positionedNodes.push({
        name: nodeName,
        node: nodeObj,
        ready,
        x,
        y,
        w: nodeW,
        h: nodeH,
        pods: podsOut,
        overflow,
        nsGroups,
      })
      colHeights[col] = y + nodeH + 18
    }

    // 3. Service -> Pod connections (capped to avoid visual clutter)
    const links: Array<{
      key: string
      svcId: string
      x1: number
      y1: number
      x2: number
      y2: number
    }> = []

    for (const s of positionedServices) {
      let count = 0
      for (const pp of allPositionedPods) {
        if (
          pp.pod.metadata.namespace === s.svc.metadata.namespace &&
          matchesSelector(s.svc.spec?.selector, pp.pod.metadata.labels)
        ) {
          links.push({
            key: `${s.id}->${pp.pod.metadata.uid || pp.pod.metadata.name}`,
            svcId: s.id,
            x1: s.bx,
            y1: s.by,
            x2: pp.cx,
            y2: pp.cy,
          })
          count += 1
          if (count >= 12) break
        }
      }
    }

    const totalH = Math.max(240, ...colHeights, nodesStartY + 120) + 16
    return { svgW, totalH, positionedServices, positionedNodes, links }
  }, [nodesQ.items, podsQ.items, svcQ.items, groupByNs])

  const toneFill = (tone: string) => {
    if (tone === 'ok') return 'var(--status-ok-bg)'
    if (tone === 'warn') return 'var(--status-warn-bg)'
    if (tone === 'err') return 'var(--status-err-bg)'
    return 'var(--status-neutral-bg)'
  }

  const toneStroke = (tone: string) => {
    if (tone === 'ok') return 'var(--status-ok-solid)'
    if (tone === 'warn') return 'var(--status-warn-solid)'
    if (tone === 'err') return 'var(--status-err-solid)'
    return 'var(--status-neutral-solid)'
  }

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Cluster Topology</h1>
          <p className="page-subtitle">
            Visual map of Services, Nodes, and Pods — click any resource to inspect
          </p>
        </div>
        <div className="filter-bar">
          <button
            type="button"
            className={`btn btn-sm ${groupByNs ? 'btn-active' : ''}`}
            aria-pressed={groupByNs}
            onClick={() => setGroupByNs((v) => !v)}
          >
            Namespace Zones: {groupByNs ? 'On' : 'Off'}
          </button>
          {selectedServiceUid && (
            <button type="button" className="btn btn-sm" onClick={() => setSelectedServiceUid(null)}>
              Clear highlight
            </button>
          )}
        </div>
      </div>

      <ErrorBanner error={nodesQ.error || podsQ.error || svcQ.error} onRetry={() => void podsQ.refetch()} />

      <SectionCard
        title="Live Topology Map"
        count={podsQ.items.length}
        actions={
          <span style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>
            {nodesQ.items.length} nodes · {svcQ.items.length} services · {podsQ.items.length} pods
          </span>
        }
      >
        {nodesQ.isLoading && podsQ.isLoading ? (
          <EmptyState title="Building cluster topology..." />
        ) : layout.positionedNodes.length === 0 ? (
          <EmptyState title="No nodes or pods to map" />
        ) : (
          <>
            <div className="topo-canvas">
              <svg
                className="topo-svg"
                viewBox={`0 0 ${layout.svgW} ${layout.totalH}`}
                role="img"
                aria-label="Cluster topology map showing services connected to pods on nodes"
              >
                {/* Services */}
                {layout.positionedServices.map((s) => {
                  const active = selectedServiceUid === s.id
                  const metaLine = `${s.svc.spec?.type ?? 'ClusterIP'} · ${s.svc.spec?.clusterIP ?? 'None'}`
                  return (
                    <g
                      key={s.id}
                      style={{ cursor: 'pointer' }}
                      onClick={() => {
                        setSelectedServiceUid((prev) => (prev === s.id ? null : s.id))
                        onInspect({ resource: s.svc, kind: 'Service' })
                      }}
                    >
                      <title>{`Service ${s.svc.metadata.namespace}/${s.svc.metadata.name} (${s.svc.spec?.clusterIP ?? 'None'})`}</title>
                      <rect
                        x={s.x}
                        y={s.y}
                        width={s.w}
                        height={s.h}
                        rx="7"
                        fill={active ? 'var(--accent-soft)' : 'var(--bg-surface)'}
                        stroke={active ? 'var(--accent-solid)' : 'var(--accent-border)'}
                        stroke-width={active ? '2' : '1.3'}
                      />
                      <text x={s.x + 10} y={s.y + 20} font-size="11.5" font-weight="700" fill="var(--text-primary)" font-family="var(--font-mono)">
                        {s.svc.metadata.name.slice(0, 22)}
                      </text>
                      <text x={s.x + 10} y={s.y + 37} font-size="10" fill="var(--text-muted)" font-family="var(--font-mono)">
                        {metaLine.slice(0, 26)}
                      </text>
                    </g>
                  )
                })}

                {/* Nodes */}
                {layout.positionedNodes.map((n) => {
                  const totalNodePods = n.pods.length + n.overflow
                  return (
                    <g key={n.name}>
                      <rect
                        x={n.x}
                        y={n.y}
                        width={n.w}
                        height={n.h}
                        rx="10"
                        fill="var(--bg-surface)"
                        stroke={n.ready ? 'var(--border-strong)' : 'var(--status-err-solid)'}
                        stroke-width="1.4"
                      />
                      <circle
                        cx={n.x + 16}
                        cy={n.y + 22}
                        r="5"
                        fill={n.ready ? 'var(--status-ok-solid)' : 'var(--status-err-solid)'}
                      />
                      <text
                        x={n.x + 28}
                        y={n.y + 26}
                        font-size="12"
                        font-weight="700"
                        fill="var(--text-primary)"
                        font-family="var(--font-mono)"
                        style={{ cursor: n.node ? 'pointer' : 'default' }}
                        onClick={() => n.node && onInspect({ resource: n.node, kind: 'Node' })}
                      >
                        {n.name.slice(0, 26)}
                      </text>
                      <text
                        x={n.x + n.w - 14}
                        y={n.y + 26}
                        text-anchor="end"
                        font-size="11"
                        fill="var(--text-muted)"
                      >
                        {totalNodePods} {totalNodePods === 1 ? 'pod' : 'pods'}
                      </text>

                      {/* Namespace zone enclosures */}
                      {n.nsGroups.map((g) => (
                        <g key={g.ns}>
                          <rect
                            x={g.x}
                            y={g.y}
                            width={g.w}
                            height={g.h}
                            rx="6"
                            fill="var(--bg-canvas)"
                            stroke="var(--border-subtle)"
                            stroke-dasharray="3 3"
                          />
                          <text x={g.x + 8} y={g.y + 13} font-size="10" font-weight="600" fill="var(--text-muted)" font-family="var(--font-mono)">
                            ns/{g.ns}
                          </text>
                        </g>
                      ))}

                      {/* Pods */}
                      {n.pods.map((pp) => (
                        <g
                          key={pp.pod.metadata.uid || pp.pod.metadata.name}
                          style={{ cursor: 'pointer' }}
                          onClick={() => onInspect({ resource: pp.pod, kind: 'Pod' })}
                        >
                          <title>{`Pod ${pp.pod.metadata.namespace}/${pp.pod.metadata.name} (${pp.pod.status?.phase ?? 'Unknown'})`}</title>
                          <rect
                            x={pp.x}
                            y={pp.y}
                            width={pp.w}
                            height={pp.h}
                            rx="5"
                            fill={toneFill(pp.tone)}
                            stroke={toneStroke(pp.tone)}
                            stroke-width="1.2"
                          />
                          <text
                            x={pp.x + 8}
                            y={pp.y + 19}
                            font-size="10.5"
                            font-weight="600"
                            fill="var(--text-primary)"
                            font-family="var(--font-mono)"
                          >
                            {pp.pod.metadata.name.slice(0, 22)}
                          </text>
                        </g>
                      ))}

                      {n.overflow > 0 && (
                        <text x={n.x + 14} y={n.y + n.h - 10} font-size="11" fill="var(--text-muted)">
                          +{n.overflow} more pods on {n.name}
                        </text>
                      )}
                    </g>
                  )
                })}

                {/* Connection paths (rendered on top with pointer-events none so endpoints clearly land on target pods) */}
                {layout.links.map((l) => {
                  const highlighted = !selectedServiceUid || selectedServiceUid === l.svcId
                  const midY = (l.y1 + l.y2) / 2
                  return (
                    <g key={l.key} style={{ pointerEvents: 'none' }}>
                      <path
                        d={`M ${l.x1} ${l.y1} C ${l.x1} ${midY}, ${l.x2} ${midY}, ${l.x2} ${l.y2}`}
                        fill="none"
                        stroke={selectedServiceUid === l.svcId ? 'var(--accent-solid)' : 'var(--accent-border)'}
                        stroke-width={selectedServiceUid === l.svcId ? '2' : '1.4'}
                        stroke-dasharray="4 3"
                        opacity={highlighted ? '0.78' : '0.16'}
                      />
                      <circle
                        cx={l.x2}
                        cy={l.y2}
                        r="3"
                        fill={selectedServiceUid === l.svcId ? 'var(--accent-solid)' : 'var(--accent-border)'}
                        opacity={highlighted ? '0.9' : '0.16'}
                      />
                    </g>
                  )
                })}
              </svg>
            </div>

            <div className="topo-legend">
              <span className="topo-legend-item">
                <span className="topo-swatch" style={{ background: 'var(--accent-solid)' }} /> Service
              </span>
              <span className="topo-legend-item">
                <span className="topo-swatch" style={{ background: 'var(--status-ok-solid)' }} /> Running / Ready
              </span>
              <span className="topo-legend-item">
                <span className="topo-swatch" style={{ background: 'var(--status-warn-solid)' }} /> Pending / Degraded
              </span>
              <span className="topo-legend-item">
                <span className="topo-swatch" style={{ background: 'var(--status-err-solid)' }} /> Failed / NotReady
              </span>
              <span className="topo-legend-item">
                <span className="topo-swatch" style={{ background: 'var(--status-neutral-solid)' }} /> Completed / Unknown
              </span>
            </div>
          </>
        )}
      </SectionCard>
    </>
  )
}
