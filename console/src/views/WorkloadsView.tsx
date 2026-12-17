import { useMemo, useState } from 'preact/hooks'
import type { DrawerTarget } from '../components/DetailDrawer'
import { IconMinus, IconPlus, IconRotate } from '../components/Icons'
import { EmptyState, ErrorBanner, MetricGauge, SectionCard, StatusBadge } from '../components/Primitives'
import type { ToastTone } from '../components/Toast'
import { K8sApiError, restartWorkload, scaleWorkload } from '../lib/api'
import { formatAge, podStatusSummary } from '../lib/format'
import type { CronJob, DaemonSet, Deployment, Job, Pod, StatefulSet } from '../lib/k8s-types'
import { invalidateAllK8sQueries, useK8sList } from '../lib/query'

const MAX_ROWS = 150

export function WorkloadsView({
  namespace,
  search,
  onInspect,
  onNotify,
}: {
  namespace: string
  search: string
  onInspect: (target: DrawerTarget) => void
  onNotify?: (tone: ToastTone, title: string, detail?: string) => void
}) {
  const [phaseFilter, setPhaseFilter] = useState<'all' | 'Running' | 'Pending' | 'Failed' | 'Succeeded'>('all')
  const [showAllPods, setShowAllPods] = useState(false)
  const [busyKey, setBusyKey] = useState<string | null>(null)

  const handleScaleDeploy = async (d: Deployment, delta: number) => {
    const key = `${d.metadata.namespace}/${d.metadata.name}`
    const next = Math.max(0, (d.spec?.replicas ?? 1) + delta)
    setBusyKey(key)
    try {
      await scaleWorkload('Deployment', d.metadata.namespace || 'default', d.metadata.name, next)
      invalidateAllK8sQueries()
      onNotify?.('ok', `Scaled ${d.metadata.name} to ${next} replica${next === 1 ? '' : 's'}`)
    } catch (err) {
      onNotify?.('err', `Scale failed`, err instanceof K8sApiError ? err.message : String(err))
    } finally {
      setBusyKey(null)
    }
  }

  const handleRestartDeploy = async (d: Deployment) => {
    const key = `${d.metadata.namespace}/${d.metadata.name}`
    setBusyKey(key)
    try {
      await restartWorkload('Deployment', d.metadata.namespace || 'default', d.metadata.name)
      invalidateAllK8sQueries()
      onNotify?.('ok', `Restarted Deployment/${d.metadata.name}`)
    } catch (err) {
      onNotify?.('err', 'Restart failed', err instanceof K8sApiError ? err.message : String(err))
    } finally {
      setBusyKey(null)
    }
  }

  const podsQ = useK8sList<Pod>({ group: '', version: 'v1', resource: 'pods', namespace })
  const deploysQ = useK8sList<Deployment>({ group: 'apps', version: 'v1', resource: 'deployments', namespace })
  const stsQ = useK8sList<StatefulSet>({ group: 'apps', version: 'v1', resource: 'statefulsets', namespace })
  const dsQ = useK8sList<DaemonSet>({ group: 'apps', version: 'v1', resource: 'daemonsets', namespace })
  const jobsQ = useK8sList<Job>({ group: 'batch', version: 'v1', resource: 'jobs', namespace })
  const cronQ = useK8sList<CronJob>({ group: 'batch', version: 'v1', resource: 'cronjobs', namespace })

  const q = search.trim().toLowerCase()

  const podCounts = useMemo(() => {
    const counts = { Running: 0, Pending: 0, Failed: 0, Succeeded: 0 }
    for (const p of podsQ.items) {
      const ph = p.status?.phase as keyof typeof counts
      if (ph in counts) counts[ph] += 1
    }
    return counts
  }, [podsQ.items])

  const filteredPods = useMemo(() => {
    return podsQ.items.filter((p) => {
      if (phaseFilter !== 'all' && p.status?.phase !== phaseFilter) return false
      if (!q) return true
      return (
        p.metadata.name.toLowerCase().includes(q) ||
        (p.metadata.namespace ?? '').toLowerCase().includes(q) ||
        (p.spec?.nodeName ?? '').toLowerCase().includes(q) ||
        (p.status?.podIP ?? '').toLowerCase().includes(q)
      )
    })
  }, [podsQ.items, phaseFilter, q])

  const visiblePods = showAllPods ? filteredPods : filteredPods.slice(0, MAX_ROWS)

  const matchName = (name: string, ns?: string) =>
    !q || name.toLowerCase().includes(q) || (ns ?? '').toLowerCase().includes(q)

  const filteredDeploys = useMemo(
    () => deploysQ.items.filter((d) => matchName(d.metadata.name, d.metadata.namespace)),
    [deploysQ.items, q],
  )
  const filteredSts = useMemo(
    () => stsQ.items.filter((s) => matchName(s.metadata.name, s.metadata.namespace)),
    [stsQ.items, q],
  )
  const filteredDs = useMemo(
    () => dsQ.items.filter((d) => matchName(d.metadata.name, d.metadata.namespace)),
    [dsQ.items, q],
  )
  const filteredJobs = useMemo(
    () => jobsQ.items.filter((j) => matchName(j.metadata.name, j.metadata.namespace)),
    [jobsQ.items, q],
  )
  const filteredCrons = useMemo(
    () => cronQ.items.filter((c) => matchName(c.metadata.name, c.metadata.namespace)),
    [cronQ.items, q],
  )

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Workloads</h1>
          <p className="page-subtitle">
            Pods, Deployments, StatefulSets, DaemonSets, Jobs, and CronJobs · Live scale &amp; rollout controls
          </p>
        </div>
        <div className="filter-bar">
          <StatusBadge tone="ok" label={`${podCounts.Running} Running`} />
          <StatusBadge tone="warn" label={`${podCounts.Pending} Pending`} />
          <StatusBadge tone="err" label={`${podCounts.Failed} Failed`} />
          <StatusBadge tone="neutral" label={`${podCounts.Succeeded} Completed`} />
        </div>
      </div>

      <ErrorBanner error={podsQ.error || deploysQ.error} onRetry={() => void podsQ.refetch()} />

      <SectionCard
        title="Pods"
        count={filteredPods.length}
        actions={
          <div className="segmented" role="group" aria-label="Filter pods by phase">
            {(['all', 'Running', 'Pending', 'Failed', 'Succeeded'] as const).map((ph) => (
              <button
                key={ph}
                type="button"
                aria-pressed={phaseFilter === ph}
                onClick={() => setPhaseFilter(ph)}
              >
                {ph === 'all' ? 'All' : ph === 'Succeeded' ? 'Completed' : ph}
              </button>
            ))}
          </div>
        }
      >
        {podsQ.isLoading ? (
          <EmptyState title="Loading pods..." />
        ) : filteredPods.length === 0 ? (
          <EmptyState title="No matching pods" detail="Try clearing the phase filter or search text." />
        ) : (
          <>
            <div className="table-scroll">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Name</th>
                    <th>Namespace</th>
                    <th>Status</th>
                    <th>Ready</th>
                    <th>Restarts</th>
                    <th>Node</th>
                    <th>Pod IP</th>
                    <th>Age</th>
                  </tr>
                </thead>
                <tbody>
                  {visiblePods.map((pod) => {
                    const st = podStatusSummary(pod)
                    return (
                      <tr
                        key={pod.metadata.uid || `${pod.metadata.namespace}/${pod.metadata.name}`}
                        className="clickable"
                        onClick={() => onInspect({ resource: pod, kind: 'Pod' })}
                      >
                        <td>
                          <button
                            type="button"
                            className="row-link"
                            onClick={(e) => {
                              e.stopPropagation()
                              onInspect({ resource: pod, kind: 'Pod' })
                            }}
                          >
                            {pod.metadata.name}
                          </button>
                        </td>
                        <td className="mono">{pod.metadata.namespace ?? 'default'}</td>
                        <td>
                          <StatusBadge tone={st.tone} label={st.label} />
                        </td>
                        <td className="num">
                          {st.readyCount}/{st.totalCount}
                        </td>
                        <td className={`num ${st.restarts >= 5 ? 'restart-err' : st.restarts > 0 ? 'restart-warn' : ''}`}>
                          {st.restarts}
                        </td>
                        <td className="mono">{pod.spec?.nodeName ?? '—'}</td>
                        <td className="mono num">{pod.status?.podIP ?? '—'}</td>
                        <td className="num">{formatAge(pod.metadata.creationTimestamp)}</td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
            {!showAllPods && filteredPods.length > MAX_ROWS && (
              <div style={{ padding: '10px 16px', borderTop: '1px solid var(--border-subtle)', textAlign: 'center' }}>
                <button type="button" className="btn btn-sm" onClick={() => setShowAllPods(true)}>
                  Show all {filteredPods.length} pods
                </button>
              </div>
            )}
          </>
        )}
      </SectionCard>

      <SectionCard title="Deployments" count={filteredDeploys.length}>
        {filteredDeploys.length === 0 ? (
          <EmptyState title="No deployments" />
        ) : (
          <div className="card-pad grid-auto">
            {filteredDeploys.map((d) => {
              const desired = d.spec?.replicas ?? 1
              const ready = d.status?.readyReplicas ?? 0
              const avail = d.status?.availableReplicas ?? 0
              const pct = desired > 0 ? (ready / desired) * 100 : 100
              const tone = desired === 0 || ready >= desired ? 'ok' : ready > 0 ? 'warn' : 'err'
              return (
                <div
                  key={d.metadata.uid || `${d.metadata.namespace}/${d.metadata.name}`}
                  className="card card-pad"
                  style={{ display: 'flex', flexDirection: 'column', gap: 10 }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 8 }}>
                    <div style={{ minWidth: 0 }}>
                      <button
                        type="button"
                        className="row-link truncate"
                        onClick={() => onInspect({ resource: d, kind: 'Deployment' })}
                      >
                        {d.metadata.name}
                      </button>
                      <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>
                        {d.metadata.namespace} · {formatAge(d.metadata.creationTimestamp)}
                      </div>
                    </div>
                    <StatusBadge tone={tone} label={ready >= desired ? 'Available' : 'Progressing'} />
                  </div>
                  <MetricGauge label={`Available ${avail}`} valueText={`${ready}/${desired} ready`} percent={pct} tone={tone} />
                  <div className="card-inline-actions">
                    <div className="scale-pill" role="group" aria-label={`Scale ${d.metadata.name}`}>
                      <button
                        type="button"
                        className="btn btn-icon btn-sm"
                        aria-label={`Scale ${d.metadata.name} down`}
                        disabled={busyKey === `${d.metadata.namespace}/${d.metadata.name}` || desired <= 0}
                        onClick={() => void handleScaleDeploy(d, -1)}
                      >
                        <IconMinus size={12} />
                      </button>
                      <span className="scale-count num">{desired}</span>
                      <button
                        type="button"
                        className="btn btn-icon btn-sm"
                        aria-label={`Scale ${d.metadata.name} up`}
                        disabled={busyKey === `${d.metadata.namespace}/${d.metadata.name}`}
                        onClick={() => void handleScaleDeploy(d, 1)}
                      >
                        <IconPlus size={12} />
                      </button>
                    </div>
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={busyKey === `${d.metadata.namespace}/${d.metadata.name}`}
                      onClick={() => void handleRestartDeploy(d)}
                    >
                      <IconRotate size={12} />
                      <span>Restart</span>
                    </button>
                  </div>
                </div>
              )
            })}
          </div>
        )}
      </SectionCard>

      <div className="grid-2">
        <SectionCard title="StatefulSets" count={filteredSts.length}>
          {filteredSts.length === 0 ? (
            <EmptyState title="No statefulsets" />
          ) : (
            <div className="table-scroll">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Name</th>
                    <th>Namespace</th>
                    <th>Ready</th>
                    <th>Age</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredSts.map((s) => {
                    const desired = s.spec?.replicas ?? 1
                    const ready = s.status?.readyReplicas ?? 0
                    return (
                      <tr
                        key={s.metadata.uid || s.metadata.name}
                        className="clickable"
                        onClick={() => onInspect({ resource: s, kind: 'StatefulSet' })}
                      >
                        <td>
                          <button type="button" className="row-link" onClick={(e) => { e.stopPropagation(); onInspect({ resource: s, kind: 'StatefulSet' }) }}>
                            {s.metadata.name}
                          </button>
                        </td>
                        <td className="mono">{s.metadata.namespace}</td>
                        <td className="num">
                          <StatusBadge tone={ready >= desired ? 'ok' : 'warn'} label={`${ready}/${desired}`} />
                        </td>
                        <td className="num">{formatAge(s.metadata.creationTimestamp)}</td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          )}
        </SectionCard>

        <SectionCard title="DaemonSets" count={filteredDs.length}>
          {filteredDs.length === 0 ? (
            <EmptyState title="No daemonsets" />
          ) : (
            <div className="table-scroll">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Name</th>
                    <th>Namespace</th>
                    <th>Ready / Desired</th>
                    <th>Age</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredDs.map((d) => {
                    const desired = d.status?.desiredNumberScheduled ?? 0
                    const ready = d.status?.numberReady ?? 0
                    return (
                      <tr
                        key={d.metadata.uid || d.metadata.name}
                        className="clickable"
                        onClick={() => onInspect({ resource: d, kind: 'DaemonSet' })}
                      >
                        <td>
                          <button type="button" className="row-link" onClick={(e) => { e.stopPropagation(); onInspect({ resource: d, kind: 'DaemonSet' }) }}>
                            {d.metadata.name}
                          </button>
                        </td>
                        <td className="mono">{d.metadata.namespace}</td>
                        <td className="num">
                          <StatusBadge tone={ready >= desired ? 'ok' : 'warn'} label={`${ready}/${desired}`} />
                        </td>
                        <td className="num">{formatAge(d.metadata.creationTimestamp)}</td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          )}
        </SectionCard>
      </div>

      <div className="grid-2">
        <SectionCard title="Jobs" count={filteredJobs.length}>
          {filteredJobs.length === 0 ? (
            <EmptyState title="No jobs" />
          ) : (
            <div className="table-scroll">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Name</th>
                    <th>Namespace</th>
                    <th>Completions</th>
                    <th>Status</th>
                    <th>Age</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredJobs.map((j) => {
                    const desired = j.spec?.completions ?? 1
                    const succeeded = j.status?.succeeded ?? 0
                    const failed = j.status?.failed ?? 0
                    const tone = succeeded >= desired ? 'ok' : failed > 0 ? 'err' : 'info'
                    const label = succeeded >= desired ? 'Complete' : failed > 0 ? 'Failed' : 'Active'
                    return (
                      <tr
                        key={j.metadata.uid || j.metadata.name}
                        className="clickable"
                        onClick={() => onInspect({ resource: j, kind: 'Job' })}
                      >
                        <td>
                          <button type="button" className="row-link" onClick={(e) => { e.stopPropagation(); onInspect({ resource: j, kind: 'Job' }) }}>
                            {j.metadata.name}
                          </button>
                        </td>
                        <td className="mono">{j.metadata.namespace}</td>
                        <td className="num">
                          {succeeded}/{desired}
                        </td>
                        <td>
                          <StatusBadge tone={tone} label={label} />
                        </td>
                        <td className="num">{formatAge(j.metadata.creationTimestamp)}</td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          )}
        </SectionCard>

        <SectionCard title="CronJobs" count={filteredCrons.length}>
          {filteredCrons.length === 0 ? (
            <EmptyState title="No cronjobs" />
          ) : (
            <div className="table-scroll">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Name</th>
                    <th>Namespace</th>
                    <th>Schedule</th>
                    <th>Active</th>
                    <th>Last Run</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredCrons.map((c) => (
                    <tr
                      key={c.metadata.uid || c.metadata.name}
                      className="clickable"
                      onClick={() => onInspect({ resource: c, kind: 'CronJob' })}
                    >
                      <td>
                        <button type="button" className="row-link" onClick={(e) => { e.stopPropagation(); onInspect({ resource: c, kind: 'CronJob' }) }}>
                          {c.metadata.name}
                        </button>
                      </td>
                      <td className="mono">{c.metadata.namespace}</td>
                      <td className="mono">{c.spec?.schedule ?? '—'}</td>
                      <td className="num">{c.status?.active?.length ?? 0}</td>
                      <td className="num">{formatAge(c.status?.lastScheduleTime)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </SectionCard>
      </div>
    </>
  )
}
