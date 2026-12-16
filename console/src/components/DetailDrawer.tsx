import { useEffect, useMemo, useRef, useState } from 'preact/hooks'
import { fetchPodLogs, K8sApiError } from '../lib/api'
import { eventTimestamp, formatAge, podStatusSummary, redactResource, toYaml } from '../lib/format'
import type { Condition, K8sEvent, K8sResource, Pod } from '../lib/k8s-types'
import { useK8sList, useQuery } from '../lib/query'
import { IconClose, IconCopy, IconLock, IconRefresh } from './Icons'
import { EmptyState, ErrorBanner, StatusBadge } from './Primitives'

export interface DrawerTarget {
  resource: K8sResource
  kind: string
  initialTab?: DrawerTab
}

export type DrawerTab = 'overview' | 'labels' | 'events' | 'manifest' | 'logs'

function logLineLevel(line: string): 'err' | 'warn' | 'info' | undefined {
  if (/\b(ERROR|FATAL|PANIC|ERR)\b/i.test(line)) return 'err'
  if (/\b(WARN|WARNING)\b/i.test(line)) return 'warn'
  if (/\b(INFO)\b/i.test(line)) return 'info'
  return undefined
}

export function DetailDrawer({
  target,
  onClose,
}: {
  target: DrawerTarget | null
  onClose: () => void
}) {
  const dialogRef = useRef<HTMLDialogElement>(null)
  const triggerRef = useRef<HTMLElement | null>(null)
  const tabRefs = useRef<Array<HTMLButtonElement | null>>([])

  const [tab, setTab] = useState<DrawerTab>('overview')
  const [manifestFmt, setManifestFmt] = useState<'yaml' | 'json'>('yaml')
  const [copied, setCopied] = useState(false)

  // Pod logs controls
  const [tailLines, setTailLines] = useState(200)
  const [container, setContainer] = useState('')

  const isPod = target?.kind === 'Pod'
  const isSecret = target?.kind === 'Secret'
  const res = target?.resource
  const safeRes = useMemo(() => (res ? redactResource({ ...res, kind: target?.kind || res.kind }) : null), [res, target?.kind])

  const tabs: Array<{ id: DrawerTab; label: string }> = useMemo(() => {
    const base: Array<{ id: DrawerTab; label: string }> = [
      { id: 'overview', label: 'Overview' },
      { id: 'labels', label: 'Labels & Annotations' },
      { id: 'events', label: 'Events' },
      { id: 'manifest', label: 'YAML / JSON' },
    ]
    if (isPod) base.push({ id: 'logs', label: 'Logs' })
    return base
  }, [isPod])

  useEffect(() => {
    const el = dialogRef.current
    if (!el) return
    if (target) {
      if (!el.open) {
        triggerRef.current = document.activeElement as HTMLElement | null
        el.showModal()
      }
      setTab(target.initialTab && (target.initialTab !== 'logs' || target.kind === 'Pod') ? target.initialTab : 'overview')
      setCopied(false)
      if (target.kind === 'Pod') {
        const pod = target.resource as Pod
        const firstContainer = pod.spec?.containers?.[0]?.name ?? ''
        setContainer(firstContainer)
      } else {
        setContainer('')
      }
    } else if (el.open) {
      el.close()
      triggerRef.current?.focus?.()
    }
  }, [target])

  const handleClose = () => {
    onClose()
  }

  // Events filtered to object
  const ns = res?.metadata?.namespace
  const eventsQuery = useK8sList<K8sEvent>(
    {
      group: '',
      version: 'v1',
      resource: 'events',
      namespaced: Boolean(ns),
      namespace: ns || '_all',
    },
    { enabled: Boolean(target) && tab === 'events', watch: false },
  )

  const objectEvents = useMemo(() => {
    if (!res) return []
    const uid = res.metadata.uid
    const name = res.metadata.name
    return eventsQuery.items
      .filter((ev) => {
        const inv = ev.involvedObject
        if (!inv) return false
        if (uid && inv.uid) return inv.uid === uid
        return inv.name === name && (!ns || inv.namespace === ns)
      })
      .sort((a, b) => eventTimestamp(b) - eventTimestamp(a))
  }, [eventsQuery.items, res, ns])

  // Pod logs query
  const logsQuery = useQuery<string>(
    ['pod-logs', ns ?? '', res?.metadata?.name ?? '', container, tailLines],
    (signal) =>
      fetchPodLogs(
        ns || 'default',
        res?.metadata?.name || '',
        { container: container || undefined, tailLines, timestamps: true },
        signal,
      ),
    { enabled: Boolean(target) && isPod && tab === 'logs', staleTime: 5_000 },
  )

  const manifestText = useMemo(() => {
    if (!safeRes) return ''
    return manifestFmt === 'yaml' ? toYaml(safeRes) : JSON.stringify(safeRes, null, 2)
  }, [safeRes, manifestFmt])

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(manifestText)
      setCopied(true)
      window.setTimeout(() => setCopied(false), 1800)
    } catch {
      // clipboard blocked
    }
  }

  const handleTabKeyDown = (e: KeyboardEvent, idx: number) => {
    let next = idx
    if (e.key === 'ArrowRight') next = (idx + 1) % tabs.length
    else if (e.key === 'ArrowLeft') next = (idx - 1 + tabs.length) % tabs.length
    else if (e.key === 'Home') next = 0
    else if (e.key === 'End') next = tabs.length - 1
    else return

    e.preventDefault()
    const targetTab = tabs[next]
    if (targetTab) {
      setTab(targetTab.id)
      tabRefs.current[next]?.focus()
    }
  }

  const pod = isPod ? (res as Pod) : null
  const podSummary = pod ? podStatusSummary(pod) : null
  const conditions = (res?.status?.conditions as Condition[] | undefined) ?? []
  const owners = res?.metadata?.ownerReferences ?? []
  const labels = Object.entries(res?.metadata?.labels ?? {})
  const annotations = Object.entries(safeRes?.metadata?.annotations ?? {})
  const secretKeys = isSecret ? Object.keys((res?.data as Record<string, unknown>) ?? {}) : []

  return (
    <dialog
      ref={dialogRef}
      className="drawer"
      aria-labelledby="drawer-title"
      onCancel={(e) => {
        e.preventDefault()
        handleClose()
      }}
      onClick={(e) => {
        if (e.target === dialogRef.current) handleClose()
      }}
    >
      {target && safeRes && (
        <>
          <div className="drawer-header">
            <div style={{ minWidth: 0 }}>
              <div className="drawer-kind">
                {target.kind}
                {res?.apiVersion ? ` · ${res.apiVersion}` : ''}
              </div>
              <h2 id="drawer-title" className="drawer-title">
                {res?.metadata.name}
              </h2>
              <div className="drawer-meta">
                {res?.metadata.namespace && (
                  <span className="chip">ns: {res.metadata.namespace}</span>
                )}
                <span>Age {formatAge(res?.metadata.creationTimestamp)}</span>
                {res?.metadata.uid && (
                  <span className="mono" title={res.metadata.uid}>
                    uid: {res.metadata.uid.slice(0, 8)}
                  </span>
                )}
                {podSummary && <StatusBadge tone={podSummary.tone} label={podSummary.label} />}
              </div>
            </div>
            <button
              type="button"
              className="btn btn-icon"
              aria-label="Close detail drawer"
              onClick={handleClose}
            >
              <IconClose size={16} />
            </button>
          </div>

          <div className="tabs-bar" role="tablist" aria-label="Resource details">
            {tabs.map((t, idx) => (
              <button
                key={t.id}
                ref={(el) => {
                  tabRefs.current[idx] = el
                }}
                type="button"
                role="tab"
                id={`drawer-tab-${t.id}`}
                aria-selected={tab === t.id}
                aria-controls={`drawer-panel-${t.id}`}
                tabIndex={tab === t.id ? 0 : -1}
                className="tab-btn"
                onClick={() => setTab(t.id)}
                onKeyDown={(e) => handleTabKeyDown(e, idx)}
              >
                {t.label}
              </button>
            ))}
          </div>

          <div
            className="drawer-body"
            role="tabpanel"
            id={`drawer-panel-${tab}`}
            aria-labelledby={`drawer-tab-${tab}`}
          >
            {tab === 'overview' && (
              <>
                {isSecret && (
                  <div className="banner" data-tone="info">
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                      <IconLock size={16} />
                      <span>
                        Secret values are strictly masked in RustKube Console. Only metadata and key names are shown.
                      </span>
                    </div>
                  </div>
                )}

                <div className="kv-grid">
                  <div className="kv-item">
                    <div className="kv-label">Name</div>
                    <div className="kv-val mono">{res?.metadata.name}</div>
                  </div>
                  <div className="kv-item">
                    <div className="kv-label">Namespace</div>
                    <div className="kv-val mono">{res?.metadata.namespace ?? 'Cluster-scoped'}</div>
                  </div>
                  <div className="kv-item">
                    <div className="kv-label">Created</div>
                    <div className="kv-val num">
                      {formatAge(res?.metadata.creationTimestamp)}
                      {res?.metadata.creationTimestamp ? ` (${res.metadata.creationTimestamp.slice(0, 19).replace('T', ' ')}Z)` : ''}
                    </div>
                  </div>
                  <div className="kv-item">
                    <div className="kv-label">Resource Version</div>
                    <div className="kv-val mono num">{res?.metadata.resourceVersion ?? '—'}</div>
                  </div>
                  {pod && (
                    <>
                      <div className="kv-item">
                        <div className="kv-label">Node</div>
                        <div className="kv-val mono">{pod.spec?.nodeName ?? 'Unscheduled'}</div>
                      </div>
                      <div className="kv-item">
                        <div className="kv-label">Pod IP</div>
                        <div className="kv-val mono num">{pod.status?.podIP ?? '—'}</div>
                      </div>
                      <div className="kv-item">
                        <div className="kv-label">QoS Class</div>
                        <div className="kv-val">{pod.status?.qosClass ?? '—'}</div>
                      </div>
                      <div className="kv-item">
                        <div className="kv-label">Service Account</div>
                        <div className="kv-val mono">{pod.spec?.serviceAccountName ?? 'default'}</div>
                      </div>
                    </>
                  )}
                  {isSecret && (
                    <div className="kv-item">
                      <div className="kv-label">Secret Type</div>
                      <div className="kv-val mono">{res?.type ?? 'Opaque'}</div>
                    </div>
                  )}
                </div>

                {isSecret && (
                  <section className="card">
                    <div className="card-header">
                      <h3 className="card-title">
                        Secret Keys <span className="card-count">{secretKeys.length}</span>
                      </h3>
                    </div>
                    {secretKeys.length === 0 ? (
                      <EmptyState title="No data keys" />
                    ) : (
                      <div className="table-scroll">
                        <table className="data-table">
                          <thead>
                            <tr>
                              <th>Key</th>
                              <th>Value</th>
                            </tr>
                          </thead>
                          <tbody>
                            {secretKeys.map((k) => (
                              <tr key={k}>
                                <td className="mono">{k}</td>
                                <td className="mono" style={{ color: 'var(--text-muted)' }}>
                                  •••••••• (masked)
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </section>
                )}

                {pod && (pod.status?.containerStatuses?.length || pod.spec?.containers?.length) ? (
                  <section className="card">
                    <div className="card-header">
                      <h3 className="card-title">Containers</h3>
                    </div>
                    <div className="table-scroll">
                      <table className="data-table">
                        <thead>
                          <tr>
                            <th>Name</th>
                            <th>State</th>
                            <th>Ready</th>
                            <th>Restarts</th>
                            <th>Image</th>
                          </tr>
                        </thead>
                        <tbody>
                          {(pod.spec?.containers ?? []).map((c) => {
                            const cs = pod.status?.containerStatuses?.find((s) => s.name === c.name)
                            const stateLabel = cs?.state?.running
                              ? 'Running'
                              : cs?.state?.waiting?.reason
                                ? cs.state.waiting.reason
                                : cs?.state?.terminated?.reason
                                  ? cs.state.terminated.reason
                                  : 'Pending'
                            const stateTone =
                              stateLabel === 'Running'
                                ? 'ok'
                                : stateLabel === 'Completed'
                                  ? 'neutral'
                                  : stateLabel === 'Pending'
                                    ? 'warn'
                                    : 'err'
                            return (
                              <tr key={c.name}>
                                <td className="mono" style={{ fontWeight: 600 }}>
                                  {c.name}
                                </td>
                                <td>
                                  <StatusBadge tone={stateTone} label={stateLabel} />
                                </td>
                                <td className="num">{cs?.ready ? 'Yes' : 'No'}</td>
                                <td className={`num ${(cs?.restartCount ?? 0) >= 5 ? 'restart-err' : (cs?.restartCount ?? 0) > 0 ? 'restart-warn' : ''}`}>
                                  {cs?.restartCount ?? 0}
                                </td>
                                <td className="mono" style={{ fontSize: 12, wordBreak: 'break-all' }}>
                                  {cs?.image || c.image}
                                </td>
                              </tr>
                            )
                          })}
                        </tbody>
                      </table>
                    </div>
                  </section>
                ) : null}

                {owners.length > 0 && (
                  <section className="card">
                    <div className="card-header">
                      <h3 className="card-title">Owner References</h3>
                    </div>
                    <div className="table-scroll">
                      <table className="data-table">
                        <thead>
                          <tr>
                            <th>Kind</th>
                            <th>Name</th>
                            <th>API Version</th>
                            <th>Controller</th>
                          </tr>
                        </thead>
                        <tbody>
                          {owners.map((o) => (
                            <tr key={o.uid || o.name}>
                              <td>{o.kind}</td>
                              <td className="mono">{o.name}</td>
                              <td className="mono">{o.apiVersion}</td>
                              <td>{o.controller ? 'Yes' : 'No'}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </section>
                )}

                {conditions.length > 0 && (
                  <section className="card">
                    <div className="card-header">
                      <h3 className="card-title">Conditions</h3>
                    </div>
                    <div className="table-scroll">
                      <table className="data-table">
                        <thead>
                          <tr>
                            <th>Type</th>
                            <th>Status</th>
                            <th>Reason</th>
                            <th>Updated</th>
                          </tr>
                        </thead>
                        <tbody>
                          {conditions.map((cond, i) => (
                            <tr key={`${cond.type}-${i}`}>
                              <td style={{ fontWeight: 600 }}>{cond.type}</td>
                              <td>
                                <StatusBadge
                                  tone={cond.status === 'True' ? 'ok' : cond.status === 'False' ? 'warn' : 'neutral'}
                                  label={cond.status}
                                />
                              </td>
                              <td style={{ fontSize: 'var(--text-xs)', color: 'var(--text-secondary)' }}>
                                {cond.reason || cond.message || '—'}
                              </td>
                              <td className="num" style={{ whiteSpace: 'nowrap' }}>
                                {formatAge(cond.lastTransitionTime || cond.lastHeartbeatTime || cond.lastUpdateTime)}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </section>
                )}
              </>
            )}

            {tab === 'labels' && (
              <>
                <section className="card">
                  <div className="card-header">
                    <h3 className="card-title">
                      Labels <span className="card-count">{labels.length}</span>
                    </h3>
                  </div>
                  {labels.length === 0 ? (
                    <EmptyState title="No labels" />
                  ) : (
                    <div className="table-scroll">
                      <table className="data-table">
                        <thead>
                          <tr>
                            <th>Key</th>
                            <th>Value</th>
                          </tr>
                        </thead>
                        <tbody>
                          {labels.map(([k, v]) => (
                            <tr key={k}>
                              <td className="mono">{k}</td>
                              <td className="mono">{v}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </section>

                <section className="card">
                  <div className="card-header">
                    <h3 className="card-title">
                      Annotations <span className="card-count">{annotations.length}</span>
                    </h3>
                  </div>
                  {annotations.length === 0 ? (
                    <EmptyState title="No annotations" />
                  ) : (
                    <div className="table-scroll">
                      <table className="data-table">
                        <thead>
                          <tr>
                            <th>Key</th>
                            <th>Value</th>
                          </tr>
                        </thead>
                        <tbody>
                          {annotations.map(([k, v]) => (
                            <tr key={k}>
                              <td className="mono" style={{ verticalAlign: 'top' }}>
                                {k}
                              </td>
                              <td className="mono" style={{ wordBreak: 'break-all' }}>
                                {v.length > 260 ? `${v.slice(0, 260)}…` : v}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </section>
              </>
            )}

            {tab === 'events' && (
              <>
                <ErrorBanner error={eventsQuery.error} onRetry={() => void eventsQuery.refetch()} />
                {eventsQuery.isLoading ? (
                  <EmptyState title="Loading events..." />
                ) : objectEvents.length === 0 ? (
                  <EmptyState title="No recent events" detail="No cluster events matched this object." />
                ) : (
                  <div className="card">
                    {objectEvents.map((ev, i) => (
                      <div key={ev.metadata.uid || i} className="event-row" data-type={ev.type || 'Normal'}>
                        <StatusBadge
                          tone={ev.type === 'Warning' ? 'warn' : 'info'}
                          label={ev.type || 'Normal'}
                        />
                        <div>
                          <div className="event-head">
                            <span className="event-reason">{ev.reason || 'Event'}</span>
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
              </>
            )}

            {tab === 'manifest' && (
              <>
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
                  <div className="segmented" role="group" aria-label="Manifest format">
                    <button
                      type="button"
                      aria-pressed={manifestFmt === 'yaml'}
                      onClick={() => setManifestFmt('yaml')}
                    >
                      YAML
                    </button>
                    <button
                      type="button"
                      aria-pressed={manifestFmt === 'json'}
                      onClick={() => setManifestFmt('json')}
                    >
                      JSON
                    </button>
                  </div>
                  <button type="button" className="btn btn-sm" onClick={() => void handleCopy()}>
                    <IconCopy size={14} />
                    <span>{copied ? 'Copied' : 'Copy'}</span>
                  </button>
                </div>
                {isSecret && (
                  <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>
                    Secret <code className="mono">data</code> fields are redacted prior to serialization.
                  </div>
                )}
                <pre className="code-block">{manifestText}</pre>
              </>
            )}

            {tab === 'logs' && isPod && (
              <>
                <div className="filter-bar">
                  {(pod?.spec?.containers?.length ?? 0) > 1 && (
                    <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 'var(--text-xs)' }}>
                      <span>Container</span>
                      <select
                        className="select"
                        value={container}
                        onChange={(e) => setContainer((e.target as HTMLSelectElement).value)}
                      >
                        {(pod?.spec?.containers ?? []).map((c) => (
                          <option key={c.name} value={c.name}>
                            {c.name}
                          </option>
                        ))}
                      </select>
                    </label>
                  )}
                  <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 'var(--text-xs)' }}>
                    <span>Tail</span>
                    <select
                      className="select"
                      value={String(tailLines)}
                      onChange={(e) => setTailLines(Number((e.target as HTMLSelectElement).value))}
                    >
                      <option value="50">50 lines</option>
                      <option value="200">200 lines</option>
                      <option value="500">500 lines</option>
                      <option value="1000">1000 lines</option>
                    </select>
                  </label>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => void logsQuery.refetch()}
                    disabled={logsQuery.isFetching}
                  >
                    <IconRefresh size={13} />
                    <span>{logsQuery.isFetching ? 'Loading...' : 'Refresh'}</span>
                  </button>
                </div>

                {logsQuery.error ? (
                  <div className="banner" data-tone={logsQuery.error instanceof K8sApiError && logsQuery.error.status === 400 ? 'warn' : 'err'}>
                    <div>
                      <strong>Unable to load pod logs</strong>
                      <div>{logsQuery.error.message}</div>
                    </div>
                  </div>
                ) : logsQuery.isPending ? (
                  <EmptyState title="Fetching container logs..." />
                ) : !logsQuery.data ? (
                  <EmptyState title="No log output" detail="Container has not emitted any log lines yet." />
                ) : (
                  <pre className="code-block" aria-label="Container logs">
                    {logsQuery.data.split('\n').map((line, i) => (
                      <span key={i} className="log-line" data-level={logLineLevel(line)}>
                        {line}
                      </span>
                    ))}
                  </pre>
                )}
              </>
            )}
          </div>
        </>
      )}
    </dialog>
  )
}
