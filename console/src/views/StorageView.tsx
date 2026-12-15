import { useMemo } from 'preact/hooks'
import type { DrawerTarget } from '../components/DetailDrawer'
import { EmptyState, ErrorBanner, KeyChips, SectionCard, StatusBadge } from '../components/Primitives'
import { formatAge, formatBytes, parseBytes, type StatusTone } from '../lib/format'
import type { PersistentVolume, PersistentVolumeClaim, StorageClass } from '../lib/k8s-types'
import { useK8sList } from '../lib/query'

function phaseTone(phase?: string): StatusTone {
  if (phase === 'Bound' || phase === 'Available') return 'ok'
  if (phase === 'Pending' || phase === 'Released') return 'warn'
  if (phase === 'Failed' || phase === 'Lost') return 'err'
  return 'neutral'
}

export function StorageView({
  namespace,
  search,
  onInspect,
}: {
  namespace: string
  search: string
  onInspect: (target: DrawerTarget) => void
}) {
  const pvcQ = useK8sList<PersistentVolumeClaim>({ group: '', version: 'v1', resource: 'persistentvolumeclaims', namespace })
  const pvQ = useK8sList<PersistentVolume>({ group: '', version: 'v1', resource: 'persistentvolumes', namespaced: false })
  const scQ = useK8sList<StorageClass>({ group: 'storage.k8s.io', version: 'v1', resource: 'storageclasses', namespaced: false }, { watch: false })

  const q = search.trim().toLowerCase()
  const match = (name: string, ns?: string) => !q || name.toLowerCase().includes(q) || (ns ?? '').toLowerCase().includes(q)

  const pvcs = useMemo(() => pvcQ.items.filter((p) => match(p.metadata.name, p.metadata.namespace)), [pvcQ.items, q])
  const pvs = useMemo(() => pvQ.items.filter((p) => match(p.metadata.name)), [pvQ.items, q])
  const scs = useMemo(() => scQ.items.filter((s) => match(s.metadata.name)), [scQ.items, q])

  const boundPvcs = pvcQ.items.filter((p) => p.status?.phase === 'Bound').length
  const availPvs = pvQ.items.filter((p) => p.status?.phase === 'Available' || p.status?.phase === 'Bound').length
  const totalBytes = useMemo(
    () =>
      pvQ.items.reduce((acc, pv) => acc + parseBytes(pv.spec?.capacity?.storage), 0) ||
      pvcQ.items.reduce((acc, pvc) => acc + parseBytes(pvc.status?.capacity?.storage || pvc.spec?.resources?.requests?.storage), 0),
    [pvQ.items, pvcQ.items],
  )

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Storage</h1>
          <p className="page-subtitle">PersistentVolumeClaims, PersistentVolumes, and StorageClasses</p>
        </div>
      </div>

      <ErrorBanner error={pvcQ.error || pvQ.error || scQ.error} onRetry={() => void pvcQ.refetch()} />

      <div className="grid-4">
        <div className="card kpi-card">
          <span className="kpi-label">Claims (PVC)</span>
          <div className="kpi-value">{pvcQ.items.length}</div>
          <div className="kpi-sub">{boundPvcs} bound</div>
        </div>
        <div className="card kpi-card">
          <span className="kpi-label">Volumes (PV)</span>
          <div className="kpi-value">{pvQ.items.length}</div>
          <div className="kpi-sub">{availPvs} active / available</div>
        </div>
        <div className="card kpi-card">
          <span className="kpi-label">StorageClasses</span>
          <div className="kpi-value">{scQ.items.length}</div>
          <div className="kpi-sub">Provisioner classes</div>
        </div>
        <div className="card kpi-card">
          <span className="kpi-label">Total Capacity</span>
          <div className="kpi-value">{formatBytes(totalBytes)}</div>
          <div className="kpi-sub">Provisioned storage</div>
        </div>
      </div>

      <SectionCard title="PersistentVolumeClaims" count={pvcs.length}>
        {pvcQ.isLoading ? (
          <EmptyState title="Loading claims..." />
        ) : pvcs.length === 0 ? (
          <EmptyState title="No PersistentVolumeClaims" />
        ) : (
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Namespace</th>
                  <th>Status</th>
                  <th>Capacity</th>
                  <th>Access Modes</th>
                  <th>Storage Class</th>
                  <th>Volume</th>
                  <th>Age</th>
                </tr>
              </thead>
              <tbody>
                {pvcs.map((pvc) => (
                  <tr key={pvc.metadata.uid || pvc.metadata.name} className="clickable" onClick={() => onInspect({ resource: pvc, kind: 'PersistentVolumeClaim' })}>
                    <td>
                      <button type="button" className="row-link" onClick={(e) => { e.stopPropagation(); onInspect({ resource: pvc, kind: 'PersistentVolumeClaim' }) }}>
                        {pvc.metadata.name}
                      </button>
                    </td>
                    <td className="mono">{pvc.metadata.namespace}</td>
                    <td>
                      <StatusBadge tone={phaseTone(pvc.status?.phase)} label={pvc.status?.phase ?? 'Unknown'} />
                    </td>
                    <td className="mono num">
                      {pvc.status?.capacity?.storage || pvc.spec?.resources?.requests?.storage || '—'}
                    </td>
                    <td>
                      <KeyChips keys={pvc.status?.accessModes ?? pvc.spec?.accessModes ?? []} max={3} emptyText="—" />
                    </td>
                    <td className="mono">{pvc.spec?.storageClassName ?? '—'}</td>
                    <td className="mono">{pvc.spec?.volumeName ?? '—'}</td>
                    <td className="num">{formatAge(pvc.metadata.creationTimestamp)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </SectionCard>

      <SectionCard title="PersistentVolumes" count={pvs.length}>
        {pvs.length === 0 ? (
          <EmptyState title="No PersistentVolumes" />
        ) : (
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Status</th>
                  <th>Capacity</th>
                  <th>Access Modes</th>
                  <th>Reclaim Policy</th>
                  <th>Storage Class</th>
                  <th>Claim</th>
                </tr>
              </thead>
              <tbody>
                {pvs.map((pv) => (
                  <tr key={pv.metadata.uid || pv.metadata.name} className="clickable" onClick={() => onInspect({ resource: pv, kind: 'PersistentVolume' })}>
                    <td>
                      <button type="button" className="row-link" onClick={(e) => { e.stopPropagation(); onInspect({ resource: pv, kind: 'PersistentVolume' }) }}>
                        {pv.metadata.name}
                      </button>
                    </td>
                    <td>
                      <StatusBadge tone={phaseTone(pv.status?.phase)} label={pv.status?.phase ?? 'Unknown'} />
                    </td>
                    <td className="mono num">{pv.spec?.capacity?.storage ?? '—'}</td>
                    <td>
                      <KeyChips keys={pv.spec?.accessModes ?? []} max={3} emptyText="—" />
                    </td>
                    <td>{pv.spec?.persistentVolumeReclaimPolicy ?? '—'}</td>
                    <td className="mono">{pv.spec?.storageClassName ?? '—'}</td>
                    <td className="mono">
                      {pv.spec?.claimRef ? `${pv.spec.claimRef.namespace}/${pv.spec.claimRef.name}` : '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </SectionCard>

      <SectionCard title="StorageClasses" count={scs.length}>
        {scs.length === 0 ? (
          <EmptyState title="No StorageClasses" />
        ) : (
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Provisioner</th>
                  <th>Reclaim Policy</th>
                  <th>Binding Mode</th>
                  <th>Expansion</th>
                </tr>
              </thead>
              <tbody>
                {scs.map((sc) => (
                  <tr key={sc.metadata.uid || sc.metadata.name} className="clickable" onClick={() => onInspect({ resource: sc, kind: 'StorageClass' })}>
                    <td>
                      <button type="button" className="row-link" onClick={(e) => { e.stopPropagation(); onInspect({ resource: sc, kind: 'StorageClass' }) }}>
                        {sc.metadata.name}
                      </button>
                    </td>
                    <td className="mono">{sc.provisioner ?? '—'}</td>
                    <td>{sc.reclaimPolicy ?? 'Delete'}</td>
                    <td className="mono">{sc.volumeBindingMode ?? 'Immediate'}</td>
                    <td>{sc.allowVolumeExpansion ? 'Allowed' : 'No'}</td>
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
