import { useMemo } from 'preact/hooks'
import type { DrawerTarget } from '../components/DetailDrawer'
import { IconArrowRight } from '../components/Icons'
import { EmptyState, ErrorBanner, KeyChips, SectionCard, StatusBadge } from '../components/Primitives'
import { formatAge, matchesSelector, podStatusSummary, type StatusTone } from '../lib/format'
import type { Endpoints, EndpointSlice, Ingress, NetworkPolicy, Pod, Service } from '../lib/k8s-types'
import { useK8sList } from '../lib/query'

function svcTone(type?: string): StatusTone {
  if (type === 'LoadBalancer') return 'accent'
  if (type === 'NodePort') return 'ok'
  if (type === 'ExternalName') return 'warn'
  return 'info'
}

export function NetworkingView({
  namespace,
  search,
  onInspect,
}: {
  namespace: string
  search: string
  onInspect: (target: DrawerTarget) => void
}) {
  const svcQ = useK8sList<Service>({ group: '', version: 'v1', resource: 'services', namespace })
  const podsQ = useK8sList<Pod>({ group: '', version: 'v1', resource: 'pods', namespace })
  const epSlicesQ = useK8sList<EndpointSlice>({ group: 'discovery.k8s.io', version: 'v1', resource: 'endpointslices', namespace }, { watch: false })
  const epQ = useK8sList<Endpoints>({ group: '', version: 'v1', resource: 'endpoints', namespace }, { watch: false })
  const ingQ = useK8sList<Ingress>({ group: 'networking.k8s.io', version: 'v1', resource: 'ingresses', namespace }, { watch: false })
  const netPolQ = useK8sList<NetworkPolicy>({ group: 'networking.k8s.io', version: 'v1', resource: 'networkpolicies', namespace }, { watch: false })

  const q = search.trim().toLowerCase()
  const match = (name: string, ns?: string) => !q || name.toLowerCase().includes(q) || (ns ?? '').toLowerCase().includes(q)

  const services = useMemo(() => svcQ.items.filter((s) => match(s.metadata.name, s.metadata.namespace)), [svcQ.items, q])
  const ingresses = useMemo(() => ingQ.items.filter((i) => match(i.metadata.name, i.metadata.namespace)), [ingQ.items, q])
  const netPols = useMemo(() => netPolQ.items.filter((p) => match(p.metadata.name, p.metadata.namespace)), [netPolQ.items, q])

  const routing = useMemo(() => {
    return services
      .filter((s) => s.spec?.selector && Object.keys(s.spec.selector).length > 0)
      .map((svc) => {
        const matchedPods = podsQ.items.filter(
          (p) => p.metadata.namespace === svc.metadata.namespace && matchesSelector(svc.spec?.selector, p.metadata.labels),
        )
        return { svc, matchedPods }
      })
  }, [services, podsQ.items])

  const useSlices = epSlicesQ.items.length > 0 && !epSlicesQ.error

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Networking</h1>
          <p className="page-subtitle">
            Services, selector-to-pod routing, EndpointSlices, Ingresses, and NetworkPolicies
          </p>
        </div>
      </div>

      <ErrorBanner error={svcQ.error} onRetry={() => void svcQ.refetch()} />

      <SectionCard title="Services" count={services.length}>
        {svcQ.isLoading ? (
          <EmptyState title="Loading services..." />
        ) : services.length === 0 ? (
          <EmptyState title="No services found" />
        ) : (
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Namespace</th>
                  <th>Type</th>
                  <th>Cluster IP</th>
                  <th>Ports</th>
                  <th>Selector</th>
                  <th>Age</th>
                </tr>
              </thead>
              <tbody>
                {services.map((s) => {
                  const type = s.spec?.type ?? 'ClusterIP'
                  const ports = (s.spec?.ports ?? []).map(
                    (p) => `${p.port}${p.nodePort ? `:${p.nodePort}` : ''}→${p.targetPort ?? p.port}/${p.protocol ?? 'TCP'}`,
                  )
                  const selEntries = Object.entries(s.spec?.selector ?? {}).map(([k, v]) => `${k}=${v}`)
                  return (
                    <tr
                      key={s.metadata.uid || `${s.metadata.namespace}/${s.metadata.name}`}
                      className="clickable"
                      onClick={() => onInspect({ resource: s, kind: 'Service' })}
                    >
                      <td>
                        <button type="button" className="row-link" onClick={(e) => { e.stopPropagation(); onInspect({ resource: s, kind: 'Service' }) }}>
                          {s.metadata.name}
                        </button>
                      </td>
                      <td className="mono">{s.metadata.namespace}</td>
                      <td>
                        <StatusBadge tone={svcTone(type)} label={type} />
                      </td>
                      <td className="mono num">{s.spec?.clusterIP ?? 'None'}</td>
                      <td>
                        <KeyChips keys={ports} max={4} emptyText="—" />
                      </td>
                      <td>
                        <KeyChips keys={selEntries} max={3} emptyText="None" />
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

      <SectionCard title="Service-to-Pod Selector Matching" count={routing.length}>
        {routing.length === 0 ? (
          <EmptyState title="No selector-backed services" detail="Services without a pod selector (such as ExternalName or headless manual endpoints) are omitted here." />
        ) : (
          <div className="flow-list">
            {routing.slice(0, 40).map(({ svc, matchedPods }) => (
              <div key={svc.metadata.uid || svc.metadata.name} className="flow-row">
                <div>
                  <button
                    type="button"
                    className="row-link"
                    onClick={() => onInspect({ resource: svc, kind: 'Service' })}
                  >
                    {svc.metadata.name}
                  </button>
                  <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>
                    {svc.metadata.namespace} · <span className="mono">{svc.spec?.clusterIP ?? 'None'}</span>
                  </div>
                  <div className="chip-list" style={{ marginTop: 4 }}>
                    {Object.entries(svc.spec?.selector ?? {}).slice(0, 3).map(([k, v]) => (
                      <span key={k} className="chip">
                        {k}={v}
                      </span>
                    ))}
                  </div>
                </div>

                <div className="flow-arrow" aria-hidden="true">
                  <IconArrowRight size={16} />
                </div>

                <div className="flow-targets">
                  {matchedPods.length === 0 ? (
                    <StatusBadge tone="warn" label="0 matching pods" />
                  ) : (
                    <>
                      {matchedPods.slice(0, 10).map((p) => {
                        const st = podStatusSummary(p)
                        return (
                          <button
                            key={p.metadata.uid || p.metadata.name}
                            type="button"
                            className="pod-pill"
                            onClick={() => onInspect({ resource: p, kind: 'Pod' })}
                          >
                            <StatusBadge tone={st.tone} label={st.label} />
                            <span className="mono">{p.metadata.name}</span>
                            {p.status?.podIP && <span className="mono" style={{ color: 'var(--text-muted)' }}>{p.status.podIP}</span>}
                          </button>
                        )
                      })}
                      {matchedPods.length > 10 && <span className="chip">+{matchedPods.length - 10} more pods</span>}
                    </>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </SectionCard>

      <div className="grid-2">
        <SectionCard title={useSlices ? 'EndpointSlices' : 'Endpoints'} count={useSlices ? epSlicesQ.items.length : epQ.items.length}>
          {useSlices ? (
            <div className="table-scroll">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Name</th>
                    <th>Namespace</th>
                    <th>Type</th>
                    <th>Ready / Total</th>
                  </tr>
                </thead>
                <tbody>
                  {epSlicesQ.items.slice(0, 50).map((es) => {
                    const eps = es.endpoints ?? []
                    const ready = eps.filter((e) => e.conditions?.ready !== false).length
                    return (
                      <tr key={es.metadata.uid || es.metadata.name} className="clickable" onClick={() => onInspect({ resource: es, kind: 'EndpointSlice' })}>
                        <td>
                          <button type="button" className="row-link" onClick={(e) => { e.stopPropagation(); onInspect({ resource: es, kind: 'EndpointSlice' }) }}>
                            {es.metadata.name}
                          </button>
                        </td>
                        <td className="mono">{es.metadata.namespace}</td>
                        <td className="mono">{es.addressType ?? 'IPv4'}</td>
                        <td className="num">
                          {ready} / {eps.length}
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          ) : epQ.items.length === 0 ? (
            <EmptyState title="No endpoints found" />
          ) : (
            <div className="table-scroll">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Name</th>
                    <th>Namespace</th>
                    <th>Ready IPs</th>
                  </tr>
                </thead>
                <tbody>
                  {epQ.items.slice(0, 50).map((ep) => {
                    const readyCount = (ep.subsets ?? []).reduce((a, s) => a + (s.addresses?.length ?? 0), 0)
                    return (
                      <tr key={ep.metadata.uid || ep.metadata.name} className="clickable" onClick={() => onInspect({ resource: ep, kind: 'Endpoints' })}>
                        <td>
                          <button type="button" className="row-link" onClick={(e) => { e.stopPropagation(); onInspect({ resource: ep, kind: 'Endpoints' }) }}>
                            {ep.metadata.name}
                          </button>
                        </td>
                        <td className="mono">{ep.metadata.namespace}</td>
                        <td className="num">{readyCount}</td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          )}
        </SectionCard>

        <SectionCard title="Ingresses" count={ingresses.length}>
          {ingresses.length === 0 ? (
            <EmptyState title="No ingresses" />
          ) : (
            <div className="table-scroll">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Name</th>
                    <th>Namespace</th>
                    <th>Class</th>
                    <th>Hosts</th>
                  </tr>
                </thead>
                <tbody>
                  {ingresses.map((ing) => {
                    const hosts = (ing.spec?.rules ?? []).map((r) => r.host || '*')
                    return (
                      <tr key={ing.metadata.uid || ing.metadata.name} className="clickable" onClick={() => onInspect({ resource: ing, kind: 'Ingress' })}>
                        <td>
                          <button type="button" className="row-link" onClick={(e) => { e.stopPropagation(); onInspect({ resource: ing, kind: 'Ingress' }) }}>
                            {ing.metadata.name}
                          </button>
                        </td>
                        <td className="mono">{ing.metadata.namespace}</td>
                        <td className="mono">{ing.spec?.ingressClassName ?? '—'}</td>
                        <td>
                          <KeyChips keys={hosts} max={3} emptyText="*" />
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          )}
        </SectionCard>
      </div>

      <SectionCard title="NetworkPolicies" count={netPols.length}>
        {netPols.length === 0 ? (
          <EmptyState title="No network policies" />
        ) : (
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Namespace</th>
                  <th>Policy Types</th>
                  <th>Pod Selector</th>
                  <th>Age</th>
                </tr>
              </thead>
              <tbody>
                {netPols.map((np) => {
                  const sel = Object.entries(np.spec?.podSelector?.matchLabels ?? {}).map(([k, v]) => `${k}=${v}`)
                  return (
                    <tr key={np.metadata.uid || np.metadata.name} className="clickable" onClick={() => onInspect({ resource: np, kind: 'NetworkPolicy' })}>
                      <td>
                        <button type="button" className="row-link" onClick={(e) => { e.stopPropagation(); onInspect({ resource: np, kind: 'NetworkPolicy' }) }}>
                          {np.metadata.name}
                        </button>
                      </td>
                      <td className="mono">{np.metadata.namespace}</td>
                      <td>
                        <KeyChips keys={np.spec?.policyTypes ?? ['Ingress']} max={3} />
                      </td>
                      <td>
                        <KeyChips keys={sel} max={3} emptyText="All pods" />
                      </td>
                      <td className="num">{formatAge(np.metadata.creationTimestamp)}</td>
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
