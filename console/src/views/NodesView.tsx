import { useMemo, useState } from 'preact/hooks'
import type { DrawerTarget } from '../components/DetailDrawer'
import { IconShieldOff } from '../components/Icons'
import { EmptyState, ErrorBanner, MetricGauge, StatusBadge } from '../components/Primitives'
import type { ToastTone } from '../components/Toast'
import { K8sApiError, setNodeUnschedulable } from '../lib/api'
import {
  formatAge,
  formatBytes,
  formatCpu,
  isNodeReady,
  nodeRoles,
  parseBytes,
  parseCpuMillicores,
} from '../lib/format'
import type { Node, NodeMetrics, Pod } from '../lib/k8s-types'
import { invalidateAllK8sQueries, useK8sList } from '../lib/query'

export function NodesView({
  search,
  onInspect,
  onNotify,
}: {
  search: string
  onInspect: (target: DrawerTarget) => void
  onNotify?: (tone: ToastTone, title: string, detail?: string) => void
}) {
  const [busyNode, setBusyNode] = useState<string | null>(null)

  const handleToggleCordon = async (node: Node) => {
    const nextUnsched = !Boolean(node.spec?.unschedulable)
    setBusyNode(node.metadata.name)
    try {
      await setNodeUnschedulable(node.metadata.name, nextUnsched)
      invalidateAllK8sQueries()
      onNotify?.(nextUnsched ? 'warn' : 'ok', `${nextUnsched ? 'Cordoned' : 'Uncordoned'} node ${node.metadata.name}`)
    } catch (err) {
      onNotify?.('err', 'Node update failed', err instanceof K8sApiError ? err.message : String(err))
    } finally {
      setBusyNode(null)
    }
  }
  const nodesQ = useK8sList<Node>({ group: '', version: 'v1', resource: 'nodes', namespaced: false })
  const podsQ = useK8sList<Pod>({ group: '', version: 'v1', resource: 'pods', namespace: '_all' })
  const metricsQ = useK8sList<NodeMetrics>(
    { group: 'metrics.k8s.io', version: 'v1beta1', resource: 'nodes', namespaced: false },
    { watch: false },
  )

  const metricsByNode = useMemo(() => {
    const map = new Map<string, NodeMetrics>()
    for (const m of metricsQ.items) {
      map.set(m.metadata.name, m)
    }
    return map
  }, [metricsQ.items])

  const podCountByNode = useMemo(() => {
    const map = new Map<string, number>()
    for (const p of podsQ.items) {
      const node = p.spec?.nodeName
      if (node) map.set(node, (map.get(node) ?? 0) + 1)
    }
    return map
  }, [podsQ.items])

  const q = search.trim().toLowerCase()
  const filteredNodes = useMemo(
    () =>
      nodesQ.items.filter(
        (n) =>
          !q ||
          n.metadata.name.toLowerCase().includes(q) ||
          nodeRoles(n).some((r) => r.toLowerCase().includes(q)) ||
          (n.status?.nodeInfo?.kubeletVersion ?? '').toLowerCase().includes(q),
      ),
    [nodesQ.items, q],
  )

  const readyCount = nodesQ.items.filter(isNodeReady).length
  const metricsUnavailable = Boolean(metricsQ.error) || (!metricsQ.isLoading && metricsQ.items.length === 0)

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Nodes</h1>
          <p className="page-subtitle">
            {readyCount} of {nodesQ.items.length} nodes ready · Allocatable capacity &amp; live node metrics
          </p>
        </div>
        {metricsUnavailable && (
          <StatusBadge tone="neutral" label="Node metrics unavailable" />
        )}
      </div>

      <ErrorBanner error={nodesQ.error} onRetry={() => void nodesQ.refetch()} />

      {nodesQ.isLoading ? (
        <div className="card">
          <EmptyState title="Loading nodes..." />
        </div>
      ) : filteredNodes.length === 0 ? (
        <div className="card">
          <EmptyState title="No nodes found" detail="No cluster nodes matched your current filter." />
        </div>
      ) : (
        <div className="grid-auto">
          {filteredNodes.map((node) => {
            const ready = isNodeReady(node)
            const roles = nodeRoles(node)
            const info = node.status?.nodeInfo
            const podCount = podCountByNode.get(node.metadata.name) ?? 0
            const maxPods = Number.parseInt(node.status?.allocatable?.pods ?? '110', 10) || 110
            const allocCpuM = parseCpuMillicores(node.status?.allocatable?.cpu || node.status?.capacity?.cpu)
            const allocMemB = parseBytes(node.status?.allocatable?.memory || node.status?.capacity?.memory)
            const metric = metricsByNode.get(node.metadata.name)
            const usedCpuM = metric?.usage?.cpu ? parseCpuMillicores(metric.usage.cpu) : null
            const usedMemB = metric?.usage?.memory ? parseBytes(metric.usage.memory) : null
            const taints = node.spec?.taints ?? []

            return (
              <article key={node.metadata.uid || node.metadata.name} className="card card-pad" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 8 }}>
                  <div style={{ minWidth: 0 }}>
                    <button
                      type="button"
                      className="row-link truncate"
                      style={{ fontSize: 'var(--text-base)' }}
                      onClick={() => onInspect({ resource: node, kind: 'Node' })}
                    >
                      {node.metadata.name}
                    </button>
                    <div className="chip-list" style={{ marginTop: 4 }}>
                      {roles.map((r) => (
                        <span key={r} className="chip">
                          {r}
                        </span>
                      ))}
                      {node.spec?.unschedulable && <StatusBadge tone="warn" label="Unschedulable" />}
                    </div>
                  </div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={busyNode === node.metadata.name}
                      onClick={() => void handleToggleCordon(node)}
                    >
                      <IconShieldOff size={12} />
                      <span>{node.spec?.unschedulable ? 'Uncordon' : 'Cordon'}</span>
                    </button>
                    <StatusBadge tone={ready ? 'ok' : 'err'} label={ready ? 'Ready' : 'NotReady'} />
                  </div>
                </div>

                <div className="kv-grid" style={{ gridTemplateColumns: 'repeat(2, minmax(0, 1fr))', gap: 8 }}>
                  <div className="kv-item">
                    <div className="kv-label">Kubelet</div>
                    <div className="kv-val mono">{info?.kubeletVersion ?? '—'}</div>
                  </div>
                  <div className="kv-item">
                    <div className="kv-label">OS / Arch</div>
                    <div className="kv-val mono">
                      {info?.operatingSystem ?? 'linux'}/{info?.architecture ?? 'amd64'}
                    </div>
                  </div>
                  <div className="kv-item">
                    <div className="kv-label">Pods</div>
                    <div className="kv-val num">
                      {podCount} / {maxPods}
                    </div>
                  </div>
                  <div className="kv-item">
                    <div className="kv-label">Age</div>
                    <div className="kv-val num">{formatAge(node.metadata.creationTimestamp)}</div>
                  </div>
                </div>

                <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                  {usedCpuM !== null && allocCpuM > 0 ? (
                    <MetricGauge
                      label="CPU"
                      valueText={`${formatCpu(usedCpuM)} / ${formatCpu(allocCpuM)} (${Math.round((usedCpuM / allocCpuM) * 100)}%)`}
                      percent={(usedCpuM / allocCpuM) * 100}
                    />
                  ) : (
                    <div className="gauge-head">
                      <span>Allocatable CPU</span>
                      <span className="mono">{allocCpuM > 0 ? formatCpu(allocCpuM) : '—'} · metrics unavailable</span>
                    </div>
                  )}

                  {usedMemB !== null && allocMemB > 0 ? (
                    <MetricGauge
                      label="Memory"
                      valueText={`${formatBytes(usedMemB)} / ${formatBytes(allocMemB)} (${Math.round((usedMemB / allocMemB) * 100)}%)`}
                      percent={(usedMemB / allocMemB) * 100}
                    />
                  ) : (
                    <div className="gauge-head">
                      <span>Allocatable Memory</span>
                      <span className="mono">{allocMemB > 0 ? formatBytes(allocMemB) : '—'} · metrics unavailable</span>
                    </div>
                  )}
                </div>

                {taints.length > 0 && (
                  <div>
                    <div className="kv-label" style={{ marginBottom: 4 }}>
                      Taints
                    </div>
                    <div className="chip-list">
                      {taints.map((t, i) => (
                        <span key={i} className="chip" title={`${t.key}=${t.value ?? ''}:${t.effect}`}>
                          {t.key}
                          {t.value ? `=${t.value}` : ''}:{t.effect}
                        </span>
                      ))}
                    </div>
                  </div>
                )}
              </article>
            )
          })}
        </div>
      )}
    </>
  )
}
