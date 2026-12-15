import { useMemo } from 'preact/hooks'
import type { DrawerTarget } from '../components/DetailDrawer'
import { DonutRing, EmptyState, ErrorBanner, MetricGauge, SectionCard, Sparkline, StatusBadge } from '../components/Primitives'
import { eventTimestamp, formatAge, isNodeReady, podStatusSummary } from '../lib/format'
import { useHistorySampler } from '../lib/history'
import type { Deployment, K8sEvent, Node, Pod } from '../lib/k8s-types'
import { useK8sList } from '../lib/query'
import { navigate } from '../lib/router'

export function OverviewView({
  namespace,
  onInspect,
}: {
  namespace: string
  onInspect: (target: DrawerTarget) => void
}) {
  const podsQ = useK8sList<Pod>({ group: '', version: 'v1', resource: 'pods', namespace })
  const nodesQ = useK8sList<Node>({ group: '', version: 'v1', resource: 'nodes', namespaced: false })
  const deploysQ = useK8sList<Deployment>({ group: 'apps', version: 'v1', resource: 'deployments', namespace })
  const eventsQ = useK8sList<K8sEvent>({ group: '', version: 'v1', resource: 'events', namespace })

  const stats = useMemo(() => {
    let runningPods = 0
    let restarts = 0
    for (const p of podsQ.items) {
      if (p.status?.phase === 'Running') runningPods += 1
      restarts += podStatusSummary(p).restarts
    }
    const readyNodes = nodesQ.items.filter(isNodeReady).length
    const availDeploys = deploysQ.items.filter((d) => {
      const desired = d.spec?.replicas ?? 1
      return desired === 0 || (d.status?.availableReplicas ?? 0) >= desired
    }).length
    const warnings = eventsQ.items.filter((e) => e.type === 'Warning').length
    return {
      pods: podsQ.items.length,
      runningPods,
      nodes: nodesQ.items.length,
      readyNodes,
      deploys: deploysQ.items.length,
      availDeploys,
      restarts,
      warnings,
    }
  }, [podsQ.items, nodesQ.items, deploysQ.items, eventsQ.items])

  const hasLoaded = !podsQ.isLoading || !nodesQ.isLoading
  const history = useHistorySampler(
    hasLoaded
      ? {
          pods: stats.pods,
          runningPods: stats.runningPods,
          nodes: stats.nodes,
          readyNodes: stats.readyNodes,
          restarts: stats.restarts,
          warnings: stats.warnings,
        }
      : null,
  )

  const recentEvents = useMemo(
    () => [...eventsQ.items].sort((a, b) => eventTimestamp(b) - eventTimestamp(a)).slice(0, 8),
    [eventsQ.items],
  )

  const primaryError = podsQ.error || nodesQ.error || deploysQ.error || eventsQ.error

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Cluster Overview</h1>
          <p className="page-subtitle">
            Real-time health telemetry{namespace !== '_all' ? ` in namespace ${namespace}` : ' across all namespaces'}
          </p>
        </div>
        <div className="page-actions">
          <button type="button" className="btn btn-sm" onClick={() => navigate('/topology')}>
            View Topology
          </button>
          <button type="button" className="btn btn-sm" onClick={() => navigate('/explore')}>
            Explore APIs
          </button>
        </div>
      </div>

      <ErrorBanner error={primaryError} onRetry={() => void Promise.all([podsQ.refetch(), nodesQ.refetch(), deploysQ.refetch(), eventsQ.refetch()])} />

      <div className="grid-3">
        <div className="card ring-card">
          <DonutRing
            value={stats.runningPods}
            total={stats.pods}
            tone={stats.pods > 0 && stats.runningPods === stats.pods ? 'ok' : stats.runningPods > 0 ? 'warn' : 'neutral'}
            label="Pods Running"
          />
          <div className="ring-meta">
            <span className="ring-title">Pods Running</span>
            <span className="ring-ratio">
              {stats.runningPods} / {stats.pods}
            </span>
            <span className="ring-sub">{stats.pods - stats.runningPods} non-running</span>
          </div>
        </div>

        <div className="card ring-card">
          <DonutRing
            value={stats.readyNodes}
            total={stats.nodes}
            tone={stats.nodes > 0 && stats.readyNodes === stats.nodes ? 'info' : 'warn'}
            label="Nodes Ready"
          />
          <div className="ring-meta">
            <span className="ring-title">Nodes Ready</span>
            <span className="ring-ratio">
              {stats.readyNodes} / {stats.nodes}
            </span>
            <span className="ring-sub">{stats.nodes - stats.readyNodes} not ready</span>
          </div>
        </div>

        <div className="card ring-card">
          <DonutRing
            value={stats.availDeploys}
            total={stats.deploys}
            tone={stats.deploys > 0 && stats.availDeploys === stats.deploys ? 'accent' : 'warn'}
            label="Deployments Available"
          />
          <div className="ring-meta">
            <span className="ring-title">Deployments Available</span>
            <span className="ring-ratio">
              {stats.availDeploys} / {stats.deploys}
            </span>
            <span className="ring-sub">{stats.deploys - stats.availDeploys} progressing</span>
          </div>
        </div>
      </div>

      <div className="grid-4">
        <button type="button" className="card kpi-card" onClick={() => navigate('/workloads')}>
          <div className="kpi-top">
            <span className="kpi-label">Total Pods</span>
            <Sparkline values={history.map((s) => s.pods)} tone="ok" label="Pod count trend (30m)" />
          </div>
          <div className="kpi-value">{stats.pods}</div>
          <div className="kpi-sub">{stats.runningPods} running · sampled 30s</div>
        </button>

        <button type="button" className="card kpi-card" onClick={() => navigate('/nodes')}>
          <div className="kpi-top">
            <span className="kpi-label">Cluster Nodes</span>
            <Sparkline values={history.map((s) => s.readyNodes)} tone="info" label="Ready nodes trend (30m)" />
          </div>
          <div className="kpi-value">{stats.nodes}</div>
          <div className="kpi-sub">{stats.readyNodes} ready</div>
        </button>

        <button type="button" className="card kpi-card" onClick={() => navigate('/workloads')}>
          <div className="kpi-top">
            <span className="kpi-label">Total Restarts</span>
            <Sparkline
              values={history.map((s) => s.restarts)}
              tone={stats.restarts > 5 ? 'err' : stats.restarts > 0 ? 'warn' : 'ok'}
              label="Container restarts trend (30m)"
            />
          </div>
          <div className={`kpi-value ${stats.restarts > 5 ? 'restart-err' : stats.restarts > 0 ? 'restart-warn' : ''}`}>
            {stats.restarts}
          </div>
          <div className="kpi-sub">Cumulative container restarts</div>
        </button>

        <button type="button" className="card kpi-card" onClick={() => navigate('/events')}>
          <div className="kpi-top">
            <span className="kpi-label">Warning Events</span>
            <Sparkline
              values={history.map((s) => s.warnings)}
              tone={stats.warnings > 0 ? 'warn' : 'ok'}
              label="Warning events trend (30m)"
            />
          </div>
          <div className={`kpi-value ${stats.warnings > 0 ? 'restart-warn' : ''}`}>{stats.warnings}</div>
          <div className="kpi-sub">{eventsQ.items.length} total recent events</div>
        </button>
      </div>

      <div className="grid-2">
        <SectionCard
          title="Deployment Rollouts"
          count={deploysQ.items.length}
          actions={
            <button type="button" className="btn btn-sm btn-ghost" onClick={() => navigate('/workloads')}>
              View all
            </button>
          }
        >
          {deploysQ.isLoading ? (
            <EmptyState title="Loading deployments..." />
          ) : deploysQ.items.length === 0 ? (
            <EmptyState title="No deployments found" detail="No Deployments are present in the selected scope." />
          ) : (
            <div className="card-pad" style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
              {deploysQ.items.slice(0, 8).map((d) => {
                const desired = d.spec?.replicas ?? 1
                const ready = d.status?.readyReplicas ?? 0
                const pct = desired > 0 ? (ready / desired) * 100 : 100
                const tone = desired === 0 || ready >= desired ? 'ok' : ready > 0 ? 'warn' : 'err'
                return (
                  <div key={d.metadata.uid || `${d.metadata.namespace}/${d.metadata.name}`}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 4, gap: 8 }}>
                      <button
                        type="button"
                        className="row-link truncate"
                        onClick={() => onInspect({ resource: d, kind: 'Deployment' })}
                      >
                        {d.metadata.name}
                      </button>
                      <span className="chip">{d.metadata.namespace}</span>
                    </div>
                    <MetricGauge
                      label={`Updated ${d.status?.updatedReplicas ?? 0}`}
                      valueText={`${ready} / ${desired} ready`}
                      percent={pct}
                      tone={tone}
                    />
                  </div>
                )
              })}
            </div>
          )}
        </SectionCard>

        <SectionCard
          title="Recent Events"
          count={eventsQ.items.length}
          actions={
            <button type="button" className="btn btn-sm btn-ghost" onClick={() => navigate('/events')}>
              View all
            </button>
          }
        >
          {eventsQ.isLoading ? (
            <EmptyState title="Loading events..." />
          ) : recentEvents.length === 0 ? (
            <EmptyState title="No recent events" detail="Cluster event stream is quiet." />
          ) : (
            <div>
              {recentEvents.map((ev, i) => (
                <div key={ev.metadata.uid || i} className="event-row" data-type={ev.type || 'Normal'}>
                  <StatusBadge tone={ev.type === 'Warning' ? 'warn' : 'info'} label={ev.type || 'Normal'} />
                  <div style={{ minWidth: 0 }}>
                    <div className="event-head">
                      <span className="event-reason">{ev.reason || 'Event'}</span>
                      {ev.involvedObject?.name && (
                        <span className="chip">
                          {ev.involvedObject.kind}/{ev.involvedObject.name}
                        </span>
                      )}
                      {ev.count && ev.count > 1 && <span className="chip">×{ev.count}</span>}
                    </div>
                    <div className="event-msg">{ev.message}</div>
                  </div>
                  <div className="event-time">
                    {formatAge(ev.lastTimestamp || ev.eventTime || ev.metadata.creationTimestamp)}
                  </div>
                </div>
              ))}
            </div>
          )}
        </SectionCard>
      </div>
    </>
  )
}
