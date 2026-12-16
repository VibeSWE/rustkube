import { useMemo, useState } from 'preact/hooks'
import type { DrawerTarget } from '../components/DetailDrawer'
import { EmptyState, ErrorBanner, KeyChips, SectionCard, StatusBadge } from '../components/Primitives'
import { discoverAllResources } from '../lib/api'
import { formatAge } from '../lib/format'
import type { DiscoveredResource, K8sResource } from '../lib/k8s-types'
import { useK8sList, useQuery } from '../lib/query'
import { exploreResourcePath, navigate } from '../lib/router'

const CORE_GROUPS = new Set([
  '',
  'apps',
  'batch',
  'networking.k8s.io',
  'discovery.k8s.io',
  'storage.k8s.io',
  'rbac.authorization.k8s.io',
  'autoscaling',
  'policy',
  'coordination.k8s.io',
  'certificates.k8s.io',
  'admissionregistration.k8s.io',
  'apiextensions.k8s.io',
  'apiregistration.k8s.io',
  'scheduling.k8s.io',
  'node.k8s.io',
  'events.k8s.io',
  'flowcontrol.apiserver.k8s.io',
  'metrics.k8s.io',
])

export function useDiscoveredResources() {
  return useQuery<DiscoveredResource[]>(
    ['k8s-discovery'],
    (signal) => discoverAllResources(signal),
    { staleTime: 60_000 },
  )
}

export function ExploreCatalogView({ search }: { search: string }) {
  const [filterKind, setFilterKind] = useState<'all' | 'core' | 'crd'>('all')
  const discQ = useDiscoveredResources()

  const q = search.trim().toLowerCase()

  const filtered = useMemo(() => {
    return (discQ.data ?? []).filter((r) => {
      const isCrd = r.group !== '' && !CORE_GROUPS.has(r.group)
      if (filterKind === 'crd' && !isCrd) return false
      if (filterKind === 'core' && isCrd) return false
      if (!q) return true
      return (
        r.name.toLowerCase().includes(q) ||
        r.kind.toLowerCase().includes(q) ||
        r.group.toLowerCase().includes(q) ||
        r.shortNames.some((s) => s.toLowerCase().includes(q))
      )
    })
  }, [discQ.data, filterKind, q])

  const grouped = useMemo(() => {
    const map = new Map<string, DiscoveredResource[]>()
    for (const r of filtered) {
      const key = r.group ? `${r.group}/${r.version}` : `core/${r.version}`
      const arr = map.get(key) ?? []
      arr.push(r)
      map.set(key, arr)
    }
    return Array.from(map.entries())
  }, [filtered])

  const crdCount = useMemo(
    () => (discQ.data ?? []).filter((r) => r.group !== '' && !CORE_GROUPS.has(r.group)).length,
    [discQ.data],
  )

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Explore API Resources</h1>
          <p className="page-subtitle">
            Discovery-driven catalog of all built-in Kubernetes APIs and CustomResourceDefinitions (CRDs)
          </p>
        </div>
        <div className="segmented" role="group" aria-label="API category filter">
          <button type="button" aria-pressed={filterKind === 'all'} onClick={() => setFilterKind('all')}>
            All ({discQ.data?.length ?? 0})
          </button>
          <button type="button" aria-pressed={filterKind === 'core'} onClick={() => setFilterKind('core')}>
            Built-in
          </button>
          <button type="button" aria-pressed={filterKind === 'crd'} onClick={() => setFilterKind('crd')}>
            CRDs ({crdCount})
          </button>
        </div>
      </div>

      <ErrorBanner error={discQ.error} onRetry={() => void discQ.refetch()} />

      {discQ.isPending ? (
        <div className="card">
          <EmptyState title="Discovering cluster API groups..." detail="Querying /api and /apis endpoints." />
        </div>
      ) : grouped.length === 0 ? (
        <div className="card">
          <EmptyState title="No API resources found" detail="Adjust your search or category filter." />
        </div>
      ) : (
        grouped.map(([groupLabel, resources]) => (
          <SectionCard key={groupLabel} title={groupLabel} count={resources.length}>
            <div className="table-scroll">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Resource</th>
                    <th>Kind</th>
                    <th>Scope</th>
                    <th>Short Names</th>
                    <th>Verbs</th>
                  </tr>
                </thead>
                <tbody>
                  {resources.map((r) => (
                    <tr
                      key={`${r.groupVersion}/${r.name}`}
                      className="clickable"
                      onClick={() => navigate(exploreResourcePath(r.group, r.version, r.name))}
                    >
                      <td>
                        <button
                          type="button"
                          className="row-link"
                          onClick={(e) => {
                            e.stopPropagation()
                            navigate(exploreResourcePath(r.group, r.version, r.name))
                          }}
                        >
                          {r.name}
                        </button>
                      </td>
                      <td style={{ fontWeight: 600 }}>{r.kind}</td>
                      <td>
                        <StatusBadge
                          tone={r.namespaced ? 'info' : 'neutral'}
                          label={r.namespaced ? 'Namespaced' : 'Cluster'}
                        />
                      </td>
                      <td>
                        <KeyChips keys={r.shortNames} max={3} emptyText="—" />
                      </td>
                      <td>
                        <KeyChips keys={r.verbs} max={5} emptyText="—" />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </SectionCard>
        ))
      )}
    </>
  )
}

export function ExploreResourceListView({
  group,
  version,
  resource,
  namespace,
  search,
  onInspect,
}: {
  group: string
  version: string
  resource: string
  namespace: string
  search: string
  onInspect: (target: DrawerTarget) => void
}) {
  const discQ = useDiscoveredResources()
  const meta = useMemo(
    () => discQ.data?.find((r) => r.group === group && r.version === version && r.name === resource),
    [discQ.data, group, version, resource],
  )

  const namespaced = meta ? meta.namespaced : true
  const listQ = useK8sList<K8sResource>(
    {
      group,
      version,
      resource,
      namespaced,
      namespace: namespaced ? namespace : '_all',
    },
    { watch: true },
  )

  const q = search.trim().toLowerCase()
  const filtered = useMemo(
    () =>
      listQ.items.filter(
        (it) =>
          !q ||
          it.metadata.name.toLowerCase().includes(q) ||
          (it.metadata.namespace ?? '').toLowerCase().includes(q),
      ),
    [listQ.items, q],
  )

  const kindName = meta?.kind || listQ.items[0]?.kind || resource

  return (
    <>
      <div className="page-header">
        <div>
          <div style={{ marginBottom: 4 }}>
            <button type="button" className="btn btn-sm btn-ghost" onClick={() => navigate('/explore')}>
              ← Back to Explore All
            </button>
          </div>
          <h1 className="page-title">{kindName}</h1>
          <p className="page-subtitle mono">
            {group ? `${group}/${version}` : version} · {resource} · {namespaced ? 'Namespaced' : 'Cluster-scoped'}
          </p>
        </div>
      </div>

      <ErrorBanner error={listQ.error} onRetry={() => void listQ.refetch()} />

      <SectionCard title={`${kindName} Objects`} count={filtered.length}>
        {listQ.isLoading ? (
          <EmptyState title={`Loading ${resource}...`} />
        ) : filtered.length === 0 ? (
          <EmptyState title={`No ${kindName} objects found`} detail="No resources matched the current namespace or filter." />
        ) : (
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Name</th>
                  {namespaced && <th>Namespace</th>}
                  <th>Status / Phase</th>
                  <th>Labels</th>
                  <th>Age</th>
                </tr>
              </thead>
              <tbody>
                {filtered.slice(0, 200).map((it) => {
                  const phase =
                    typeof it.status?.phase === 'string'
                      ? it.status.phase
                      : Array.isArray(it.status?.conditions) && it.status.conditions.length > 0
                        ? String((it.status.conditions[0] as { type?: string })?.type ?? 'Active')
                        : null
                  const labelKeys = Object.entries(it.metadata.labels ?? {}).map(([k, v]) => `${k}=${v}`)
                  return (
                    <tr
                      key={it.metadata.uid || `${it.metadata.namespace ?? ''}/${it.metadata.name}`}
                      className="clickable"
                      onClick={() => onInspect({ resource: it, kind: it.kind || kindName })}
                    >
                      <td>
                        <button
                          type="button"
                          className="row-link"
                          onClick={(e) => {
                            e.stopPropagation()
                            onInspect({ resource: it, kind: it.kind || kindName })
                          }}
                        >
                          {it.metadata.name}
                        </button>
                      </td>
                      {namespaced && <td className="mono">{it.metadata.namespace ?? '—'}</td>}
                      <td>{phase ? <StatusBadge tone="info" label={phase} /> : '—'}</td>
                      <td>
                        <KeyChips keys={labelKeys} max={3} emptyText="None" />
                      </td>
                      <td className="num">{formatAge(it.metadata.creationTimestamp)}</td>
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
