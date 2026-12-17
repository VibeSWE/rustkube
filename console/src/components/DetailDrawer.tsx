import { HotkeysProvider, useAppHotkeys, useHotkey } from '@tanstack/preact-hotkeys'
import { useEffect, useMemo, useRef, useState } from 'preact/hooks'
import {
  deleteResource,
  fetchPodLogs,
  K8sApiError,
  resolveResourceSpec,
  restartWorkload,
  scaleWorkload,
  setNodeUnschedulable,
  updateResource,
} from '../lib/api'
import { eventTimestamp, formatAge, podStatusSummary, redactResource, toYaml } from '../lib/format'
import type { Condition, Deployment, K8sEvent, K8sResource, Node, Pod, StatefulSet } from '../lib/k8s-types'
import { invalidateAllK8sQueries, useK8sList, useQuery } from '../lib/query'
import {
  IconClose,
  IconCopy,
  IconEdit,
  IconLock,
  IconMinus,
  IconPlus,
  IconRefresh,
  IconRotate,
  IconSave,
  IconShieldOff,
  IconTrash,
} from './Icons'
import { Kbd } from './Kbd'
import { EmptyState, ErrorBanner, StatusBadge } from './Primitives'
import type { ToastTone } from './Toast'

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

function DrawerHotkeys({
  isPod,
  isSecret,
  isScalable,
  isRestartable,
  isNode,
  editing,
  onSelectTab,
  onToggleFormat,
  onStartEdit,
  onSaveEdit,
  onScaleDelta,
  onRestart,
  onToggleCordon,
  onPromptDelete,
  onClose,
}: {
  isPod: boolean
  isSecret: boolean
  isScalable: boolean
  isRestartable: boolean
  isNode: boolean
  editing: boolean
  onSelectTab: (tab: DrawerTab) => void
  onToggleFormat: () => void
  onStartEdit: () => void
  onSaveEdit: () => void
  onScaleDelta: (delta: number) => void
  onRestart: () => void
  onToggleCordon: () => void
  onPromptDelete: () => void
  onClose: () => void
}) {
  const hotkeys = useAppHotkeys()
  useHotkey(hotkeys['drawer.tab1'], () => onSelectTab('overview'))
  useHotkey(hotkeys['drawer.tab2'], () => onSelectTab('labels'))
  useHotkey(hotkeys['drawer.tab3'], () => onSelectTab('events'))
  useHotkey(hotkeys['drawer.tab4'], () => onSelectTab('manifest'))
  useHotkey(hotkeys['drawer.tab5'], () => onSelectTab('logs'), { enabled: isPod })
  useHotkey(hotkeys['drawer.format'], () => onToggleFormat(), { enabled: !editing })
  useHotkey(hotkeys['drawer.edit'], () => onStartEdit(), { enabled: !isSecret && !editing })
  useHotkey(hotkeys['drawer.save'], () => onSaveEdit(), { enabled: editing })
  useHotkey(hotkeys['drawer.scaleUp'], () => onScaleDelta(1), { enabled: isScalable && !editing })
  useHotkey(hotkeys['drawer.scaleDown'], () => onScaleDelta(-1), { enabled: isScalable && !editing })
  useHotkey(hotkeys['drawer.restart'], () => onRestart(), { enabled: isRestartable && !editing })
  useHotkey(hotkeys['drawer.cordon'], () => onToggleCordon(), { enabled: isNode && !editing })
  useHotkey(hotkeys['drawer.delete'], () => onPromptDelete(), { enabled: !editing })
  useHotkey('Escape', () => onClose(), { ignoreInputs: false })
  return null
}

export function DetailDrawer({
  target,
  onClose,
  onUpdateTarget,
  onNotify,
}: {
  target: DrawerTarget | null
  onClose: () => void
  onUpdateTarget?: (next: DrawerTarget | null) => void
  onNotify?: (tone: ToastTone, title: string, detail?: string) => void
}) {
  const dialogRef = useRef<HTMLDialogElement>(null)
  const triggerRef = useRef<HTMLElement | null>(null)
  const tabRefs = useRef<Array<HTMLButtonElement | null>>([])

  const [tab, setTab] = useState<DrawerTab>('overview')
  const [manifestFmt, setManifestFmt] = useState<'yaml' | 'json'>('yaml')
  const [copied, setCopied] = useState(false)

  // Live edit & ops state
  const [editing, setEditing] = useState(false)
  const [editDraft, setEditDraft] = useState('')
  const [confirmDelete, setConfirmDelete] = useState(false)
  const [opBusy, setOpBusy] = useState(false)
  const [opError, setOpError] = useState<string | null>(null)

  // Pod logs controls
  const [tailLines, setTailLines] = useState(200)
  const [container, setContainer] = useState('')

  const isPod = target?.kind === 'Pod'
  const isSecret = target?.kind === 'Secret'
  const isNode = target?.kind === 'Node'
  const isScalable = target?.kind === 'Deployment' || target?.kind === 'StatefulSet' || target?.kind === 'ReplicaSet'
  const isRestartable = target?.kind === 'Deployment' || target?.kind === 'StatefulSet' || target?.kind === 'DaemonSet'
  const res = target?.resource
  const safeRes = useMemo(() => (res ? redactResource({ ...res, kind: target?.kind || res.kind }) : null), [res, target?.kind])

  const tabs: Array<{ id: DrawerTab; label: string; keyNum: string }> = useMemo(() => {
    const base: Array<{ id: DrawerTab; label: string; keyNum: string }> = [
      { id: 'overview', label: 'Overview', keyNum: '1' },
      { id: 'labels', label: 'Labels & Annotations', keyNum: '2' },
      { id: 'events', label: 'Events', keyNum: '3' },
      { id: 'manifest', label: 'YAML / JSON', keyNum: '4' },
    ]
    if (isPod) base.push({ id: 'logs', label: 'Logs', keyNum: '5' })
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
      setEditing(false)
      setConfirmDelete(false)
      setOpError(null)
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
    if (editing) {
      setEditing(false)
      setOpError(null)
      return
    }
    if (confirmDelete) {
      setConfirmDelete(false)
      return
    }
    onClose()
  }

  const startEdit = () => {
    if (!res || isSecret) return
    setTab('manifest')
    setManifestFmt('json')
    setEditDraft(JSON.stringify({ ...res, kind: target?.kind || res.kind }, null, 2))
    setOpError(null)
    setEditing(true)
  }

  const handleSaveEdit = async () => {
    if (!target || opBusy) return
    setOpError(null)
    let parsed: K8sResource
    try {
      parsed = JSON.parse(editDraft) as K8sResource
    } catch (e) {
      setOpError(`Invalid JSON: ${(e as Error).message}`)
      return
    }
    setOpBusy(true)
    try {
      const updated = await updateResource(parsed, target.kind)
      invalidateAllK8sQueries()
      setEditing(false)
      onUpdateTarget?.({ ...target, resource: updated })
      onNotify?.('ok', `Updated ${target.kind}/${updated.metadata.name}`)
    } catch (err) {
      const msg = err instanceof K8sApiError ? `${err.status}: ${err.message}` : String(err)
      setOpError(msg)
      onNotify?.('err', `Failed to update ${target.kind}`, msg)
    } finally {
      setOpBusy(false)
    }
  }

  const handleScale = async (delta: number) => {
    if (!target || !res || !isScalable || opBusy) return
    const cur =
      ((res as Deployment | StatefulSet).spec?.replicas ?? 1)
    const next = Math.max(0, cur + delta)
    if (next === cur) return
    setOpBusy(true)
    setOpError(null)
    try {
      const updated = await scaleWorkload(
        target.kind as 'Deployment' | 'StatefulSet' | 'ReplicaSet',
        res.metadata.namespace || 'default',
        res.metadata.name,
        next,
      )
      invalidateAllK8sQueries()
      onUpdateTarget?.({ ...target, resource: updated })
      onNotify?.('ok', `Scaled ${target.kind}/${res.metadata.name} to ${next} replica${next === 1 ? '' : 's'}`)
    } catch (err) {
      const msg = err instanceof K8sApiError ? `${err.status}: ${err.message}` : String(err)
      setOpError(msg)
      onNotify?.('err', `Scale failed`, msg)
    } finally {
      setOpBusy(false)
    }
  }

  const handleRestart = async () => {
    if (!target || !res || !isRestartable || opBusy) return
    setOpBusy(true)
    setOpError(null)
    try {
      const updated = await restartWorkload(
        target.kind as 'Deployment' | 'StatefulSet' | 'DaemonSet',
        res.metadata.namespace || 'default',
        res.metadata.name,
      )
      invalidateAllK8sQueries()
      onUpdateTarget?.({ ...target, resource: updated })
      onNotify?.('ok', `Rollout restart triggered`, `${target.kind}/${res.metadata.name}`)
    } catch (err) {
      const msg = err instanceof K8sApiError ? `${err.status}: ${err.message}` : String(err)
      setOpError(msg)
      onNotify?.('err', 'Rollout restart failed', msg)
    } finally {
      setOpBusy(false)
    }
  }

  const handleToggleCordon = async () => {
    if (!target || !res || !isNode || opBusy) return
    const node = res as Node
    const nextUnsched = !Boolean(node.spec?.unschedulable)
    setOpBusy(true)
    setOpError(null)
    try {
      const updated = await setNodeUnschedulable(node.metadata.name, nextUnsched)
      invalidateAllK8sQueries()
      onUpdateTarget?.({ ...target, resource: updated })
      onNotify?.(
        nextUnsched ? 'warn' : 'ok',
        `${nextUnsched ? 'Cordoned' : 'Uncordoned'} node ${node.metadata.name}`,
      )
    } catch (err) {
      const msg = err instanceof K8sApiError ? `${err.status}: ${err.message}` : String(err)
      setOpError(msg)
      onNotify?.('err', 'Node cordon update failed', msg)
    } finally {
      setOpBusy(false)
    }
  }

  const handleDeleteConfirmed = async () => {
    if (!target || !res || opBusy) return
    setOpBusy(true)
    setOpError(null)
    try {
      const spec = resolveResourceSpec(res, target.kind, true)
      await deleteResource(spec)
      invalidateAllK8sQueries()
      onNotify?.('ok', `Deleted ${target.kind}/${res.metadata.name}`)
      setConfirmDelete(false)
      onClose()
    } catch (err) {
      const msg = err instanceof K8sApiError ? `${err.status}: ${err.message}` : String(err)
      setOpError(msg)
      onNotify?.('err', `Delete failed`, msg)
    } finally {
      setOpBusy(false)
    }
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
        <HotkeysProvider scope="detail-drawer" exclusive={{ allow: ['global'] }}>
          <DrawerHotkeys
            isPod={isPod}
            isSecret={isSecret}
            isScalable={isScalable}
            isRestartable={isRestartable}
            isNode={isNode}
            editing={editing}
            onSelectTab={setTab}
            onToggleFormat={() => setManifestFmt((f) => (f === 'yaml' ? 'json' : 'yaml'))}
            onStartEdit={startEdit}
            onSaveEdit={() => void handleSaveEdit()}
            onScaleDelta={(d) => void handleScale(d)}
            onRestart={() => void handleRestart()}
            onToggleCordon={() => void handleToggleCordon()}
            onPromptDelete={() => setConfirmDelete(true)}
            onClose={handleClose}
          />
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
                {isNode && Boolean((res as Node).spec?.unschedulable) && (
                  <StatusBadge tone="warn" label="Cordoned" />
                )}
              </div>
            </div>
            <button
              type="button"
              className="btn btn-icon"
              aria-label="Close detail drawer"
              onClick={onClose}
            >
              <IconClose size={16} />
            </button>
          </div>

          <div className="drawer-actions">
            {isScalable && (
              <div className="scale-pill" role="group" aria-label="Scale replicas">
                <button
                  type="button"
                  className="btn btn-icon btn-sm"
                  aria-label="Decrease replicas"
                  title="Scale down (-)"
                  disabled={opBusy || ((res as Deployment | StatefulSet).spec?.replicas ?? 1) <= 0}
                  onClick={() => void handleScale(-1)}
                >
                  <IconMinus size={13} />
                </button>
                <span className="scale-count num">
                  {(res as Deployment | StatefulSet).spec?.replicas ?? 1} rep
                </span>
                <button
                  type="button"
                  className="btn btn-icon btn-sm"
                  aria-label="Increase replicas"
                  title="Scale up (=)"
                  disabled={opBusy}
                  onClick={() => void handleScale(1)}
                >
                  <IconPlus size={13} />
                </button>
              </div>
            )}
            {isRestartable && (
              <button
                type="button"
                className="btn btn-sm"
                disabled={opBusy}
                onClick={() => void handleRestart()}
                title="Trigger rolling restart"
              >
                <IconRotate size={13} />
                <span>Restart</span>
                <Kbd id="drawer.restart" />
              </button>
            )}
            {isNode && (
              <button
                type="button"
                className="btn btn-sm"
                disabled={opBusy}
                onClick={() => void handleToggleCordon()}
                title="Toggle node unschedulable state"
              >
                <IconShieldOff size={13} />
                <span>{(res as Node).spec?.unschedulable ? 'Uncordon' : 'Cordon'}</span>
                <Kbd id="drawer.cordon" />
              </button>
            )}
            {!isSecret && (
              <button
                type="button"
                className={`btn btn-sm ${editing ? 'btn-active' : ''}`}
                disabled={opBusy}
                onClick={() => (editing ? setEditing(false) : startEdit())}
              >
                <IconEdit size={13} />
                <span>{editing ? 'Cancel Edit' : 'Edit'}</span>
                {!editing && <Kbd id="drawer.edit" />}
              </button>
            )}
            <button
              type="button"
              className="btn btn-sm btn-danger"
              style={{ marginLeft: 'auto' }}
              disabled={opBusy}
              onClick={() => setConfirmDelete((v) => !v)}
            >
              <IconTrash size={13} />
              <span>Delete</span>
              <Kbd id="drawer.delete" />
            </button>
          </div>

          {confirmDelete && (
            <div className="drawer-confirm">
              <div style={{ fontSize: 'var(--text-sm)' }}>
                Delete <strong>{target.kind}/{res?.metadata.name}</strong>
                {res?.metadata.namespace ? ` in ${res.metadata.namespace}` : ''}?
              </div>
              <div style={{ display: 'flex', gap: 6 }}>
                <button type="button" className="btn btn-sm" onClick={() => setConfirmDelete(false)} disabled={opBusy}>
                  Cancel
                </button>
                <button
                  type="button"
                  className="btn btn-sm btn-danger-solid"
                  onClick={() => void handleDeleteConfirmed()}
                  disabled={opBusy}
                >
                  {opBusy ? 'Deleting...' : 'Confirm Delete'}
                </button>
              </div>
            </div>
          )}

          {opError && (
            <div style={{ padding: '8px 20px 0' }}>
              <div className="banner" data-tone="err">
                <div>{opError}</div>
              </div>
            </div>
          )}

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
                <span>{t.label}</span>
                <kbd className="kbd kbd-subtle">{t.keyNum}</kbd>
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
                  {editing ? (
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                      <StatusBadge tone="info" label="Editing JSON" />
                      <span style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>
                        Save with <Kbd id="drawer.save" />
                      </span>
                    </div>
                  ) : (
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
                  )}
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                    {editing ? (
                      <>
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => {
                            setEditing(false)
                            setOpError(null)
                          }}
                          disabled={opBusy}
                        >
                          Cancel
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm btn-primary"
                          onClick={() => void handleSaveEdit()}
                          disabled={opBusy}
                        >
                          <IconSave size={13} />
                          <span>{opBusy ? 'Saving...' : 'Save Changes'}</span>
                        </button>
                      </>
                    ) : (
                      <>
                        {!isSecret && (
                          <button type="button" className="btn btn-sm" onClick={startEdit}>
                            <IconEdit size={13} />
                            <span>Edit JSON</span>
                            <Kbd id="drawer.edit" />
                          </button>
                        )}
                        <button type="button" className="btn btn-sm" onClick={() => void handleCopy()}>
                          <IconCopy size={14} />
                          <span>{copied ? 'Copied' : 'Copy'}</span>
                        </button>
                      </>
                    )}
                  </div>
                </div>
                {isSecret && (
                  <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>
                    Secret <code className="mono">data</code> fields are redacted prior to serialization and cannot be edited here.
                  </div>
                )}
                {editing ? (
                  <textarea
                    className="textarea code-editor drawer-editor"
                    aria-label="Edit resource JSON manifest"
                    value={editDraft}
                    onInput={(e) => setEditDraft((e.target as HTMLTextAreaElement).value)}
                    spellcheck={false}
                  />
                ) : (
                  <pre className="code-block">{manifestText}</pre>
                )}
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
        </HotkeysProvider>
      )}
    </dialog>
  )
}
