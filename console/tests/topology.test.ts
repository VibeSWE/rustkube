import { describe, expect, test } from 'bun:test'
import type { DaemonSet, Deployment, Ingress, Node, Pod, Service, StatefulSet } from '../src/lib/k8s-types'
import { buildTopologyModel, resolveActiveTrace } from '../src/lib/topology'

function makeNode(name: string, ready = true, role = 'control-plane'): Node {
  return {
    metadata: {
      name,
      labels: { [`node-role.kubernetes.io/${role}`]: '' },
    },
    status: {
      conditions: [{ type: 'Ready', status: ready ? 'True' : 'False' }],
      addresses: [{ type: 'InternalIP', address: `10.0.0.${name.slice(-1)}` }],
    },
  }
}

function makePod(opts: {
  name: string
  namespace: string
  nodeName?: string
  labels?: Record<string, string>
  owner?: { kind: string; name: string }
  phase?: string
  ready?: boolean
  restarts?: number
}): Pod {
  return {
    metadata: {
      uid: `uid-${opts.namespace}-${opts.name}`,
      name: opts.name,
      namespace: opts.namespace,
      labels: opts.labels,
      ownerReferences: opts.owner
        ? [{ apiVersion: 'apps/v1', kind: opts.owner.kind, name: opts.owner.name, uid: `own-${opts.owner.name}`, controller: true }]
        : undefined,
    },
    spec: {
      nodeName: opts.nodeName,
      containers: [{ name: 'main', image: 'busybox' }],
    },
    status: {
      phase: opts.phase ?? 'Running',
      containerStatuses:
        (opts.phase ?? 'Running') === 'Succeeded'
          ? [{ name: 'main', ready: false, restartCount: 0, image: 'busybox', state: { terminated: { reason: 'Completed' } } }]
          : [{ name: 'main', ready: opts.ready ?? true, restartCount: opts.restarts ?? 0, image: 'busybox' }],
    },
  }
}

function makeService(opts: {
  name: string
  namespace: string
  clusterIP?: string
  type?: string
  selector?: Record<string, string>
  port?: number
}): Service {
  return {
    metadata: {
      uid: `svc-${opts.namespace}-${opts.name}`,
      name: opts.name,
      namespace: opts.namespace,
    },
    spec: {
      type: opts.type ?? 'ClusterIP',
      clusterIP: opts.clusterIP ?? '10.43.0.10',
      selector: opts.selector,
      ports: opts.port ? [{ port: opts.port, targetPort: opts.port, protocol: 'TCP' }] : undefined,
    },
  }
}

describe('buildTopologyModel', () => {
  const nodes: Node[] = [makeNode('rk-cp-1', true), makeNode('rk-cp-2', true), makeNode('rk-cp-3', true)]

  const deployments: Deployment[] = [
    { metadata: { name: 'coredns', namespace: 'kube-system' }, spec: { replicas: 2 } },
    { metadata: { name: 'keda-operator', namespace: 'keda' }, spec: { replicas: 1 } },
    { metadata: { name: 'keda-admission-webhook', namespace: 'keda' }, spec: { replicas: 1 } },
  ]

  const statefulSets: StatefulSet[] = [
    { metadata: { name: 'pg-rehearsal', namespace: 'pg-rehearsal' }, spec: { replicas: 1 } },
  ]

  const daemonSets: DaemonSet[] = [
    { metadata: { name: 'node-inspector', namespace: 'ops-rehearsal' }, status: { desiredNumberScheduled: 3 } },
  ]

  const pods: Pod[] = [
    makePod({
      name: 'coredns-7d6dd6f8d6-vd7',
      namespace: 'kube-system',
      nodeName: 'rk-cp-1',
      labels: { 'k8s-app': 'kube-dns' },
      owner: { kind: 'ReplicaSet', name: 'coredns-7d6dd6f8d6' },
    }),
    makePod({
      name: 'coredns-7d6dd6f8d6-n8t',
      namespace: 'kube-system',
      nodeName: 'rk-cp-2',
      labels: { 'k8s-app': 'kube-dns' },
      owner: { kind: 'ReplicaSet', name: 'coredns-7d6dd6f8d6' },
    }),
    makePod({
      name: 'keda-operator-abc12-xyz',
      namespace: 'keda',
      nodeName: 'rk-cp-1',
      labels: { app: 'keda-operator' },
      owner: { kind: 'ReplicaSet', name: 'keda-operator-abc12' },
    }),
    makePod({
      name: 'keda-admission-webhook-def34-uvw',
      namespace: 'keda',
      nodeName: 'rk-cp-2',
      labels: { app: 'keda-admission-webhook' },
      owner: { kind: 'ReplicaSet', name: 'keda-admission-webhook-def34' },
    }),
    makePod({
      name: 'pg-rehearsal-0',
      namespace: 'pg-rehearsal',
      nodeName: 'rk-cp-2',
      labels: { app: 'pg-rehearsal' },
      owner: { kind: 'StatefulSet', name: 'pg-rehearsal' },
    }),
    makePod({
      name: 'node-inspector-gjfgc',
      namespace: 'ops-rehearsal',
      nodeName: 'rk-cp-1',
      owner: { kind: 'DaemonSet', name: 'node-inspector' },
    }),
    makePod({
      name: 'heartbeat-manual-mxcqg',
      namespace: 'ops-rehearsal',
      nodeName: 'rk-cp-3',
      phase: 'Succeeded',
      owner: { kind: 'Job', name: 'heartbeat-manual' },
    }),
    makePod({
      name: 'tun-cap-probe',
      namespace: 'tailscale-rehearsal',
      nodeName: 'rk-cp-3',
      phase: 'Succeeded',
    }),
  ]

  const services: Service[] = [
    makeService({ name: 'kube-dns', namespace: 'kube-system', clusterIP: '10.43.0.10', selector: { 'k8s-app': 'kube-dns' }, port: 53 }),
    makeService({ name: 'keda-operator', namespace: 'keda', clusterIP: '10.43.48.33', selector: { app: 'keda-operator' }, port: 8080 }),
    makeService({ name: 'keda-admission-webhook', namespace: 'keda', clusterIP: '10.43.115.96', selector: { app: 'keda-admission-webhook' }, port: 443 }),
    makeService({ name: 'pg-rehearsal', namespace: 'pg-rehearsal', clusterIP: 'None', selector: { app: 'pg-rehearsal' }, port: 5432 }),
    makeService({ name: 'orphan-svc', namespace: 'keda', clusterIP: '10.43.99.99', selector: { app: 'missing' }, port: 80 }),
    makeService({ name: 'kubernetes', namespace: 'default', clusterIP: '10.43.0.1', port: 443 }),
  ]

  const ingresses: Ingress[] = [
    {
      metadata: { uid: 'ing-keda', name: 'keda-public', namespace: 'keda' },
      spec: {
        rules: [
          {
            host: 'keda.example.local',
            http: {
              paths: [{ path: '/', backend: { service: { name: 'keda-operator', port: { number: 8080 } } } }],
            },
          },
        ],
      },
    },
  ]

  test('groups pods by namespace and workload, wires services and ingresses cleanly', () => {
    const model = buildTopologyModel({ nodes, pods, services, deployments, statefulSets, daemonSets, ingresses })

    expect(model.summary.totalNodes).toBe(3)
    expect(model.summary.readyNodes).toBe(3)
    expect(model.summary.totalPods).toBe(8)
    expect(model.summary.runningPods).toBe(6)
    expect(model.summary.completedPods).toBe(2)
    expect(model.summary.totalServices).toBe(6)
    expect(model.summary.unbackedServices).toBe(1)
    expect(model.summary.selectorlessServices).toBe(1)
    expect(model.summary.backedServices).toBe(4)

    // Headless service is labeled clearly
    const pgSvc = model.services.find((s) => s.name === 'pg-rehearsal')
    expect(pgSvc?.displayType).toBe('Headless')
    expect(pgSvc?.totalPodCount).toBe(1)
    expect(pgSvc?.unbacked).toBe(false)

    // Selectorless service (kubernetes) is not falsely flagged as unbacked
    const k8sSvc = model.services.find((s) => s.name === 'kubernetes')
    expect(k8sSvc?.hasSelector).toBe(false)
    expect(k8sSvc?.unbacked).toBe(false)

    // Unbacked selector service is flagged
    const orphanSvc = model.services.find((s) => s.name === 'orphan-svc')
    expect(orphanSvc?.unbacked).toBe(true)
    expect(orphanSvc?.tone).toBe('warn')

    // Crossing-minimized order in keda: ingressed service (keda-operator) comes first, and its workload aligns first
    const kedaNs = model.namespaces.find((ns) => ns.name === 'keda')!
    expect(kedaNs.services[0]?.name).toBe('keda-operator')
    expect(kedaNs.workloads[0]?.name).toBe('keda-operator')
    expect(kedaNs.workloads[1]?.name).toBe('keda-admission-webhook')
    expect(kedaNs.ingressEdges).toHaveLength(1)
    expect(kedaNs.serviceEdges).toHaveLength(2)
  })

  test('filters active pods (hides completed) and issues accurately', () => {
    const activeModel = buildTopologyModel({ nodes, pods, services, deployments, statefulSets, daemonSets, statusFilter: 'active' })
    expect(activeModel.pods.some((p) => p.isCompleted)).toBe(false)
    expect(activeModel.namespaces.some((ns) => ns.name === 'tailscale-rehearsal')).toBe(false)

    const issuesModel = buildTopologyModel({ nodes, pods, services, deployments, statefulSets, daemonSets, statusFilter: 'issues' })
    // orphan-svc (unbacked) should surface in issues view
    expect(issuesModel.services.map((s) => s.name)).toContain('orphan-svc')
    // Healthy coredns should not clutter issues view
    expect(issuesModel.services.map((s) => s.name)).not.toContain('kube-dns')
  })

  test('traces connections transitively for ingress, service, pod, and node', () => {
    const model = buildTopologyModel({ nodes, pods, services, deployments, statefulSets, daemonSets, ingresses })

    const dnsSvc = model.services.find((s) => s.name === 'kube-dns')!
    const dnsTrace = resolveActiveTrace(model, { kind: 'service', id: dnsSvc.id })!
    expect(dnsTrace.podIds.size).toBe(2)
    expect(Array.from(dnsTrace.nodeNames).sort()).toEqual(['rk-cp-1', 'rk-cp-2'])
    expect(dnsTrace.inspectTarget?.kind).toBe('Service')

    const kedaPod = model.pods.find((p) => p.name === 'keda-operator-abc12-xyz')!
    const podTrace = resolveActiveTrace(model, { kind: 'pod', id: kedaPod.id })!
    expect(podTrace.serviceIds.size).toBe(1)
    expect(podTrace.ingressIds.size).toBe(1)
    expect(podTrace.nodeNames.has('rk-cp-1')).toBe(true)

    const nodeTrace = resolveActiveTrace(model, { kind: 'node', name: 'rk-cp-2' })!
    expect(nodeTrace.podIds.size).toBe(3)
    expect(nodeTrace.serviceIds.size).toBe(3)
  })
})
