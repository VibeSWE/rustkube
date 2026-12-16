import { useMemo, useState } from 'preact/hooks'
import type { DrawerTarget } from '../components/DetailDrawer'
import { IconArrowRight } from '../components/Icons'
import { EmptyState, ErrorBanner, KeyChips, SectionCard, StatusBadge } from '../components/Primitives'
import { formatAge } from '../lib/format'
import type { RbacBinding, RbacRole } from '../lib/k8s-types'
import { useK8sList } from '../lib/query'

function summarizeRole(role: RbacRole): {
  ruleCount: number
  isWildcard: boolean
  verbs: string[]
  resources: string[]
} {
  const rules = role.rules ?? []
  const verbSet = new Set<string>()
  const resSet = new Set<string>()
  let isWildcard = false
  for (const r of rules) {
    const vs = r.verbs ?? []
    const rs = r.resources ?? []
    if (vs.includes('*') && rs.includes('*')) isWildcard = true
    for (const v of vs) verbSet.add(v)
    for (const res of rs) resSet.add(res)
  }
  return {
    ruleCount: rules.length,
    isWildcard,
    verbs: Array.from(verbSet),
    resources: Array.from(resSet),
  }
}

export function RbacView({
  namespace,
  search,
  onInspect,
}: {
  namespace: string
  search: string
  onInspect: (target: DrawerTarget) => void
}) {
  const [scope, setScope] = useState<'all' | 'cluster' | 'namespaced'>('all')

  const rolesQ = useK8sList<RbacRole>({ group: 'rbac.authorization.k8s.io', version: 'v1', resource: 'roles', namespace }, { watch: false })
  const crQ = useK8sList<RbacRole>({ group: 'rbac.authorization.k8s.io', version: 'v1', resource: 'clusterroles', namespaced: false }, { watch: false })
  const rbQ = useK8sList<RbacBinding>({ group: 'rbac.authorization.k8s.io', version: 'v1', resource: 'rolebindings', namespace }, { watch: false })
  const crbQ = useK8sList<RbacBinding>({ group: 'rbac.authorization.k8s.io', version: 'v1', resource: 'clusterrolebindings', namespaced: false }, { watch: false })

  const q = search.trim().toLowerCase()

  const allRoles = useMemo(() => {
    const combined: Array<{ kind: 'Role' | 'ClusterRole'; item: RbacRole }> = []
    if (scope !== 'cluster') {
      for (const item of rolesQ.items) combined.push({ kind: 'Role', item })
    }
    if (scope !== 'namespaced') {
      for (const item of crQ.items) combined.push({ kind: 'ClusterRole', item })
    }
    return combined.filter(
      ({ item }) =>
        !q ||
        item.metadata.name.toLowerCase().includes(q) ||
        (item.metadata.namespace ?? '').toLowerCase().includes(q),
    )
  }, [rolesQ.items, crQ.items, scope, q])

  const allBindings = useMemo(() => {
    const combined: Array<{ kind: 'RoleBinding' | 'ClusterRoleBinding'; item: RbacBinding }> = []
    if (scope !== 'cluster') {
      for (const item of rbQ.items) combined.push({ kind: 'RoleBinding', item })
    }
    if (scope !== 'namespaced') {
      for (const item of crbQ.items) combined.push({ kind: 'ClusterRoleBinding', item })
    }
    return combined.filter(({ item }) => {
      if (!q) return true
      return (
        item.metadata.name.toLowerCase().includes(q) ||
        (item.metadata.namespace ?? '').toLowerCase().includes(q) ||
        (item.roleRef?.name ?? '').toLowerCase().includes(q) ||
        (item.subjects ?? []).some((s) => s.name.toLowerCase().includes(q))
      )
    })
  }, [rbQ.items, crbQ.items, scope, q])

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Access Control (RBAC)</h1>
          <p className="page-subtitle">Roles, ClusterRoles, and Subject → Role binding mappings</p>
        </div>
        <div className="segmented" role="group" aria-label="RBAC scope">
          {(['all', 'cluster', 'namespaced'] as const).map((s) => (
            <button key={s} type="button" aria-pressed={scope === s} onClick={() => setScope(s)}>
              {s === 'all' ? 'All' : s === 'cluster' ? 'Cluster' : 'Namespaced'}
            </button>
          ))}
        </div>
      </div>

      <ErrorBanner error={crQ.error || crbQ.error || rolesQ.error || rbQ.error} onRetry={() => void crQ.refetch()} />

      <SectionCard title="Subject → Role Bindings" count={allBindings.length}>
        {allBindings.length === 0 ? (
          <EmptyState title="No bindings found" />
        ) : (
          <div className="flow-list">
            {allBindings.slice(0, 40).map(({ kind, item }) => {
              const subjects = item.subjects ?? []
              return (
                <div key={`${kind}-${item.metadata.uid || item.metadata.name}`} className="flow-row">
                  <div>
                    <button
                      type="button"
                      className="row-link"
                      onClick={() => onInspect({ resource: item, kind })}
                    >
                      {item.metadata.name}
                    </button>
                    <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', marginTop: 2 }}>
                      {kind}
                      {item.metadata.namespace ? ` · ${item.metadata.namespace}` : ' · cluster'}
                    </div>
                  </div>

                  <div className="flow-arrow" aria-hidden="true">
                    <IconArrowRight size={16} />
                  </div>

                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12, flexWrap: 'wrap' }}>
                    <div className="chip-list">
                      {subjects.length === 0 ? (
                        <span style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>No subjects</span>
                      ) : (
                        subjects.slice(0, 6).map((s, idx) => (
                          <span key={idx} className="chip">
                            {s.kind}: {s.namespace ? `${s.namespace}/` : ''}
                            {s.name}
                          </span>
                        ))
                      )}
                      {subjects.length > 6 && <span className="chip">+{subjects.length - 6} more</span>}
                    </div>
                    {item.roleRef && (
                      <StatusBadge
                        tone={item.roleRef.name === 'cluster-admin' ? 'err' : 'info'}
                        label={`${item.roleRef.kind}/${item.roleRef.name}`}
                      />
                    )}
                  </div>
                </div>
              )
            })}
          </div>
        )}
      </SectionCard>

      <SectionCard title="Roles & ClusterRoles" count={allRoles.length}>
        {allRoles.length === 0 ? (
          <EmptyState title="No roles found" />
        ) : (
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Kind / Scope</th>
                  <th>Rules</th>
                  <th>Verbs Summary</th>
                  <th>Resources Summary</th>
                  <th>Age</th>
                </tr>
              </thead>
              <tbody>
                {allRoles.slice(0, 80).map(({ kind, item }) => {
                  const sum = summarizeRole(item)
                  return (
                    <tr
                      key={`${kind}-${item.metadata.uid || item.metadata.name}`}
                      className="clickable"
                      onClick={() => onInspect({ resource: item, kind })}
                    >
                      <td>
                        <button
                          type="button"
                          className="row-link"
                          onClick={(e) => {
                            e.stopPropagation()
                            onInspect({ resource: item, kind })
                          }}
                        >
                          {item.metadata.name}
                        </button>
                      </td>
                      <td className="mono" style={{ fontSize: 'var(--text-xs)' }}>
                        {kind === 'ClusterRole' ? 'ClusterRole' : `Role (${item.metadata.namespace})`}
                      </td>
                      <td className="num">
                        {sum.isWildcard ? (
                          <StatusBadge tone="err" label={`Full (*) · ${sum.ruleCount}`} />
                        ) : (
                          <span>{sum.ruleCount}</span>
                        )}
                      </td>
                      <td>
                        <KeyChips keys={sum.verbs} max={5} emptyText="—" />
                      </td>
                      <td>
                        <KeyChips keys={sum.resources} max={4} emptyText="—" />
                      </td>
                      <td className="num">{formatAge(item.metadata.creationTimestamp)}</td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
      </SectionCard>
    </>
  )
}
