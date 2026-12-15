import { useMemo } from 'preact/hooks'
import type { DrawerTarget } from '../components/DetailDrawer'
import { IconLock } from '../components/Icons'
import { EmptyState, ErrorBanner, KeyChips, SectionCard, StatusBadge } from '../components/Primitives'
import { formatAge } from '../lib/format'
import type { ConfigMap, Secret, ServiceAccount } from '../lib/k8s-types'
import { useK8sList } from '../lib/query'

export function ConfigView({
  namespace,
  search,
  onInspect,
}: {
  namespace: string
  search: string
  onInspect: (target: DrawerTarget) => void
}) {
  const cmQ = useK8sList<ConfigMap>({ group: '', version: 'v1', resource: 'configmaps', namespace })
  const secQ = useK8sList<Secret>({ group: '', version: 'v1', resource: 'secrets', namespace }, { watch: false })
  const saQ = useK8sList<ServiceAccount>({ group: '', version: 'v1', resource: 'serviceaccounts', namespace }, { watch: false })

  const q = search.trim().toLowerCase()
  const match = (name: string, ns?: string) => !q || name.toLowerCase().includes(q) || (ns ?? '').toLowerCase().includes(q)

  const cms = useMemo(() => cmQ.items.filter((c) => match(c.metadata.name, c.metadata.namespace)), [cmQ.items, q])
  const secrets = useMemo(() => secQ.items.filter((s) => match(s.metadata.name, s.metadata.namespace)), [secQ.items, q])
  const sas = useMemo(() => saQ.items.filter((s) => match(s.metadata.name, s.metadata.namespace)), [saQ.items, q])

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Configuration</h1>
          <p className="page-subtitle">ConfigMaps, Secrets (keys only — values masked), and ServiceAccounts</p>
        </div>
        <div className="filter-bar">
          <StatusBadge tone="info" label={`${cmQ.items.length} ConfigMaps`} />
          <StatusBadge tone="accent" label={`${secQ.items.length} Secrets`} />
          <StatusBadge tone="neutral" label={`${saQ.items.length} ServiceAccounts`} />
        </div>
      </div>

      <ErrorBanner error={cmQ.error || secQ.error || saQ.error} onRetry={() => void cmQ.refetch()} />

      <SectionCard title="ConfigMaps" count={cms.length}>
        {cmQ.isLoading ? (
          <EmptyState title="Loading ConfigMaps..." />
        ) : cms.length === 0 ? (
          <EmptyState title="No ConfigMaps found" />
        ) : (
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Namespace</th>
                  <th>Data Keys</th>
                  <th>Age</th>
                </tr>
              </thead>
              <tbody>
                {cms.map((cm) => {
                  const keys = [...Object.keys(cm.data ?? {}), ...Object.keys(cm.binaryData ?? {})]
                  return (
                    <tr key={cm.metadata.uid || cm.metadata.name} className="clickable" onClick={() => onInspect({ resource: cm, kind: 'ConfigMap' })}>
                      <td>
                        <button type="button" className="row-link" onClick={(e) => { e.stopPropagation(); onInspect({ resource: cm, kind: 'ConfigMap' }) }}>
                          {cm.metadata.name}
                        </button>
                      </td>
                      <td className="mono">{cm.metadata.namespace}</td>
                      <td>
                        <KeyChips keys={keys} max={6} emptyText="Empty" />
                      </td>
                      <td className="num">{formatAge(cm.metadata.creationTimestamp)}</td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
      </SectionCard>

      <SectionCard
        title="Secrets"
        count={secrets.length}
        actions={
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5, fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>
            <IconLock size={13} />
            <span>Values masked (keys only)</span>
          </span>
        }
      >
        {secQ.isLoading ? (
          <EmptyState title="Loading Secrets..." />
        ) : secrets.length === 0 ? (
          <EmptyState title="No Secrets found" />
        ) : (
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Namespace</th>
                  <th>Type</th>
                  <th>Keys (Values Masked)</th>
                  <th>Age</th>
                </tr>
              </thead>
              <tbody>
                {secrets.map((sec) => {
                  // Only extract key names — NEVER read or render values
                  const keys = Object.keys(sec.data ?? {})
                  return (
                    <tr key={sec.metadata.uid || sec.metadata.name} className="clickable" onClick={() => onInspect({ resource: sec, kind: 'Secret' })}>
                      <td>
                        <button type="button" className="row-link" onClick={(e) => { e.stopPropagation(); onInspect({ resource: sec, kind: 'Secret' }) }}>
                          {sec.metadata.name}
                        </button>
                      </td>
                      <td className="mono">{sec.metadata.namespace}</td>
                      <td className="mono" style={{ fontSize: 'var(--text-xs)' }}>
                        {sec.type ?? 'Opaque'}
                      </td>
                      <td>
                        <KeyChips keys={keys} max={5} emptyText="0 keys" />
                      </td>
                      <td className="num">{formatAge(sec.metadata.creationTimestamp)}</td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
      </SectionCard>

      <SectionCard title="ServiceAccounts" count={sas.length}>
        {sas.length === 0 ? (
          <EmptyState title="No ServiceAccounts found" />
        ) : (
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Namespace</th>
                  <th>Secrets</th>
                  <th>Image Pull Secrets</th>
                  <th>Age</th>
                </tr>
              </thead>
              <tbody>
                {sas.map((sa) => (
                  <tr key={sa.metadata.uid || sa.metadata.name} className="clickable" onClick={() => onInspect({ resource: sa, kind: 'ServiceAccount' })}>
                    <td>
                      <button type="button" className="row-link" onClick={(e) => { e.stopPropagation(); onInspect({ resource: sa, kind: 'ServiceAccount' }) }}>
                        {sa.metadata.name}
                      </button>
                    </td>
                    <td className="mono">{sa.metadata.namespace}</td>
                    <td className="num">{sa.secrets?.length ?? 0}</td>
                    <td className="num">{sa.imagePullSecrets?.length ?? 0}</td>
                    <td className="num">{formatAge(sa.metadata.creationTimestamp)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </SectionCard>
    </>
  )
}
