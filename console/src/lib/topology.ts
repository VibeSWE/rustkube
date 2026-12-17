import type { DrawerTarget } from '../components/DetailDrawer'
import { isNodeReady, matchesSelector, nodeRoles, podStatusSummary, type StatusTone } from './format'
import type { DaemonSet, Deployment, Ingress, K8sResource, Node, Pod, Service, StatefulSet } from './k8s-types'

export type TopologyViewMode = 'flow' | 'nodes'
export type TopologyStatusFilter = 'all' | 'active' | 'issues'

export type TopologyFocus =
  | { kind: 'ingress'; id: string }
  | { kind: 'service'; id: string }
  | { kind: 'workload'; id: string }
  | { kind: 'pod'; id: string }
  | { kind: 'node'; name: string }

export interface TopoPod {
  id: string
  pod: Pod
  name: string
  shortName: string
  namespace: string
  nodeName: string
  workloadId: string
  serviceIds: string[]
  serviceNames: string[]
  statusLabel: string
  tone: StatusTone
  readyCount: number
  totalCount: number
  restarts: number
  isCompleted: boolean
  hasIssue: boolean
}

export interface TopoWorkload {
  id: string
  kind: string
  shortKind: string
  name: string
  namespace: string
  resource?: K8sResource
  resourceKind: string
  pods: TopoPod[]
  serviceIds: string[]
  nodeNames: string[]
  desiredReplicas?: number
  readyReplicas: number
  runningReplicas: number
  tone: StatusTone
  statusText: string
  hasIssue: boolean
  isCompletedOnly: boolean
}

export interface TopoService {
  id: string
  svc: Service
  name: string
  namespace: string
  displayType: string
  clusterIP: string
  portsSummary: string
  hasSelector: boolean
  selectorSummary: string
  podIds: string[]
  workloadIds: string[]
  ingressIds: string[]
  nodeNames: string[]
  readyPodCount: number
  totalPodCount: number
  unbacked: boolean
  tone: StatusTone
}

export interface TopoIngress {
  id: string
  ingress: Ingress
  name: string
  namespace: string
  hostsSummary: string
  serviceIds: string[]
  missingServiceNames: string[]
  tone: StatusTone
}

export interface TopoServiceEdge {
  id: string
  svcId: string
  workloadId: string
  podCount: number
  readyCount: number
  tone: StatusTone
}

export interface TopoIngressEdge {
  id: string
  ingressId: string
  svcId: string
}

export interface TopoNamespace {
  name: string
  ingresses: TopoIngress[]
  services: TopoService[]
  workloads: TopoWorkload[]
  serviceEdges: TopoServiceEdge[]
  ingressEdges: TopoIngressEdge[]
  podCount: number
  runningPodCount: number
  issueCount: number
  unbackedServiceCount: number
}

export interface TopoNode {
  name: string
  node?: Node
  ready: boolean
  unschedulable: boolean
  roles: string[]
  internalIP?: string
  kubeletVersion?: string
  pods: TopoPod[]
  podsByNamespace: Array<{ namespace: string; pods: TopoPod[] }>
  counts: { ok: number; warn: number; err: number; neutral: number }
  serviceIds: string[]
}

export interface TopologySummary {
  totalNodes: number
  readyNodes: number
  unscheduledPods: number
  totalServices: number
  backedServices: number
  unbackedServices: number
  selectorlessServices: number
  totalWorkloads: number
  degradedWorkloads: number
  totalPods: number
  runningPods: number
  issuePods: number
  completedPods: number
  totalNamespaces: number
  totalIngresses: number
}

export interface TopologyModel {
  namespaces: TopoNamespace[]
  nodes: TopoNode[]
  services: TopoService[]
  ingresses: TopoIngress[]
  workloads: TopoWorkload[]
  pods: TopoPod[]
  summary: TopologySummary
  byId: {
    ingress: Map<string, TopoIngress>
    service: Map<string, TopoService>
    workload: Map<string, TopoWorkload>
    pod: Map<string, TopoPod>
    node: Map<string, TopoNode>
  }
}

export interface TopologyBuildInput {
  nodes: Node[]
  pods: Pod[]
  services: Service[]
  deployments?: Deployment[]
  statefulSets?: StatefulSet[]
  daemonSets?: DaemonSet[]
  ingresses?: Ingress[]
  search?: string
  statusFilter?: TopologyStatusFilter
  nodeFilter?: string | null
}

export interface ActiveTrace {
  focus: TopologyFocus
  ingressIds: Set<string>
  serviceIds: Set<string>
  workloadIds: Set<string>
  podIds: Set<string>
  nodeNames: Set<string>
  kindLabel: string
  title: string
  detail: string
  tone: StatusTone
  inspectTarget?: DrawerTarget
}

function shortKindLabel(kind: string): string {
  switch (kind) {
    case 'Deployment':
      return 'Deploy'
    case 'StatefulSet':
      return 'STS'
    case 'DaemonSet':
      return 'DS'
    case 'ReplicaSet':
      return 'RS'
    case 'CronJob':
      return 'Cron'
    case 'Job':
      return 'Job'
    case 'Pod':
      return 'Pod'
    default:
      return kind.slice(0, 6)
  }
}

function formatServicePorts(svc: Service): string {
  const ports = svc.spec?.ports ?? []
  if (ports.length === 0) return ''
  const shown = ports.slice(0, 3).map((p) => {
    const proto = p.protocol && p.protocol !== 'TCP' ? `/${p.protocol}` : ''
    const target = p.targetPort !== undefined && String(p.targetPort) !== String(p.port) ? `→${p.targetPort}` : ''
    return `:${p.port}${target}${proto}`
  })
  return ports.length > 3 ? `${shown.join(', ')} +${ports.length - 3}` : shown.join(', ')
}

function formatIngressHosts(ing: Ingress): string {
  const hosts: string[] = []
  for (const rule of ing.spec?.rules ?? []) {
    if (rule.host && !hosts.includes(rule.host)) hosts.push(rule.host)
  }
  if (hosts.length === 0) return '*'
  if (hosts.length <= 2) return hosts.join(', ')
  return `${hosts[0]} +${hosts.length - 1}`
}

function shortenPodName(podName: string, workloadKind: string, workloadName: string): string {
  if (workloadKind === 'Pod' || podName === workloadName) return podName
  if (podName.startsWith(`${workloadName}-`)) {
    const suffix = podName.slice(workloadName.length + 1)
    if (suffix.length > 0) return `…-${suffix}`
  }
  return podName
}

interface ResolvedOwner {
  kind: string
  name: string
  resource?: K8sResource
  resourceKind: string
  desiredReplicas?: number
}

function resolvePodOwner(
  pod: Pod,
  deployByNs: Map<string, Deployment[]>,
  stsByNs: Map<string, Map<string, StatefulSet>>,
  dsByNs: Map<string, Map<string, DaemonSet>>,
): ResolvedOwner {
  const ns = pod.metadata.namespace ?? 'default'
  const owners = pod.metadata.ownerReferences ?? []
  const owner = owners.find((o) => o.controller) ?? owners[0]
  if (!owner) {
    return { kind: 'Pod', name: pod.metadata.name, resource: pod, resourceKind: 'Pod' }
  }

  if (owner.kind === 'ReplicaSet') {
    const deploys = deployByNs.get(ns) ?? []
    let matched: Deployment | undefined
    for (const d of deploys) {
      if (owner.name.startsWith(`${d.metadata.name}-`)) {
        if (!matched || d.metadata.name.length > matched.metadata.name.length) {
          matched = d
        }
      }
    }
    if (matched) {
      return {
        kind: 'Deployment',
        name: matched.metadata.name,
        resource: matched,
        resourceKind: 'Deployment',
        desiredReplicas: matched.spec?.replicas ?? 1,
      }
    }
    // Infer Deployment name when ReplicaSet hash suffix matches standard 5-10 alnum hash
    const inferred = owner.name.replace(/-[a-z0-9]{5,10}$/, '')
    if (inferred && inferred !== owner.name) {
      return { kind: 'Deployment', name: inferred, resource: pod, resourceKind: 'Pod' }
    }
    return { kind: 'ReplicaSet', name: owner.name, resource: pod, resourceKind: 'Pod' }
  }

  if (owner.kind === 'StatefulSet') {
    const sts = stsByNs.get(ns)?.get(owner.name)
    return {
      kind: 'StatefulSet',
      name: owner.name,
      resource: sts ?? pod,
      resourceKind: sts ? 'StatefulSet' : 'Pod',
      desiredReplicas: sts?.spec?.replicas,
    }
  }

  if (owner.kind === 'DaemonSet') {
    const ds = dsByNs.get(ns)?.get(owner.name)
    return {
      kind: 'DaemonSet',
      name: owner.name,
      resource: ds ?? pod,
      resourceKind: ds ? 'DaemonSet' : 'Pod',
      desiredReplicas: ds?.status?.desiredNumberScheduled,
    }
  }

  return { kind: owner.kind, name: owner.name, resource: pod, resourceKind: 'Pod' }
}

function summarizeWorkload(
  kind: string,
  pods: TopoPod[],
  desiredReplicas?: number,
): { tone: StatusTone; statusText: string; hasIssue: boolean; isCompletedOnly: boolean; readyReplicas: number; runningReplicas: number } {
  const readyReplicas = pods.filter((p) => p.tone === 'ok').length
  const runningReplicas = pods.filter((p) => p.pod.status?.phase === 'Running').length
  const errCount = pods.filter((p) => p.tone === 'err').length
  const warnCount = pods.filter((p) => p.tone === 'warn').length
  const completedCount = pods.filter((p) => p.isCompleted).length
  const isCompletedOnly = pods.length > 0 && completedCount === pods.length

  if (pods.length === 0) {
    if (desiredReplicas === 0) {
      return { tone: 'neutral', statusText: '0/0 scaled', hasIssue: false, isCompletedOnly: false, readyReplicas: 0, runningReplicas: 0 }
    }
    if (desiredReplicas !== undefined && desiredReplicas > 0) {
      return { tone: 'warn', statusText: `0/${desiredReplicas}`, hasIssue: true, isCompletedOnly: false, readyReplicas: 0, runningReplicas: 0 }
    }
    return { tone: 'neutral', statusText: '0 pods', hasIssue: false, isCompletedOnly: false, readyReplicas: 0, runningReplicas: 0 }
  }

  if (isCompletedOnly) {
    return {
      tone: 'neutral',
      statusText: completedCount === 1 ? 'Completed' : `${completedCount} Completed`,
      hasIssue: false,
      isCompletedOnly: true,
      readyReplicas,
      runningReplicas,
    }
  }

  const target = desiredReplicas ?? pods.filter((p) => !p.isCompleted).length
  const statusText = kind === 'Job' ? `${readyReplicas}/${target} active` : `${readyReplicas}/${target}`
  if (errCount > 0) {
    return { tone: 'err', statusText, hasIssue: true, isCompletedOnly: false, readyReplicas, runningReplicas }
  }
  if (warnCount > 0 || (desiredReplicas !== undefined && readyReplicas < desiredReplicas)) {
    return { tone: 'warn', statusText, hasIssue: true, isCompletedOnly: false, readyReplicas, runningReplicas }
  }
  return { tone: 'ok', statusText, hasIssue: false, isCompletedOnly: false, readyReplicas, runningReplicas }
}

export function buildTopologyModel(input: TopologyBuildInput): TopologyModel {
  const deployments = input.deployments ?? []
  const statefulSets = input.statefulSets ?? []
  const daemonSets = input.daemonSets ?? []
  const ingressesRaw = input.ingresses ?? []
  const q = (input.search ?? '').trim().toLowerCase()
  const statusFilter: TopologyStatusFilter = input.statusFilter ?? 'all'
  const nodeFilter = input.nodeFilter ?? null

  // Index known controllers by namespace
  const deployByNs = new Map<string, Deployment[]>()
  for (const d of deployments) {
    const ns = d.metadata.namespace ?? 'default'
    const arr = deployByNs.get(ns) ?? []
    arr.push(d)
    deployByNs.set(ns, arr)
  }

  const stsByNs = new Map<string, Map<string, StatefulSet>>()
  for (const s of statefulSets) {
    const ns = s.metadata.namespace ?? 'default'
    let map = stsByNs.get(ns)
    if (!map) {
      map = new Map()
      stsByNs.set(ns, map)
    }
    map.set(s.metadata.name, s)
  }

  const dsByNs = new Map<string, Map<string, DaemonSet>>()
  for (const d of daemonSets) {
    const ns = d.metadata.namespace ?? 'default'
    let map = dsByNs.get(ns)
    if (!map) {
      map = new Map()
      dsByNs.set(ns, map)
    }
    map.set(d.metadata.name, d)
  }

  // Build full unfiltered pod + workload structures first so selector matching is always accurate
  const workloadMap = new Map<string, TopoWorkload>()
  const allPods: TopoPod[] = []
  const podById = new Map<string, TopoPod>()

  for (const pod of input.pods) {
    const ns = pod.metadata.namespace ?? 'default'
    const owner = resolvePodOwner(pod, deployByNs, stsByNs, dsByNs)
    const workloadId = `${ns}/${owner.kind}/${owner.name}`
    const st = podStatusSummary(pod)
    const isCompleted = pod.status?.phase === 'Succeeded'
    const hasIssue = st.tone === 'err' || st.tone === 'warn' || st.restarts >= 3
    const podId = pod.metadata.uid || `pod:${ns}/${pod.metadata.name}`
    const topoPod: TopoPod = {
      id: podId,
      pod,
      name: pod.metadata.name,
      shortName: shortenPodName(pod.metadata.name, owner.kind, owner.name),
      namespace: ns,
      nodeName: pod.spec?.nodeName || 'Unscheduled',
      workloadId,
      serviceIds: [],
      serviceNames: [],
      statusLabel: st.label,
      tone: st.tone,
      readyCount: st.readyCount,
      totalCount: st.totalCount,
      restarts: st.restarts,
      isCompleted,
      hasIssue,
    }
    allPods.push(topoPod)
    podById.set(podId, topoPod)

    let wl = workloadMap.get(workloadId)
    if (!wl) {
      wl = {
        id: workloadId,
        kind: owner.kind,
        shortKind: shortKindLabel(owner.kind),
        name: owner.name,
        namespace: ns,
        resource: owner.resource,
        resourceKind: owner.resourceKind,
        pods: [],
        serviceIds: [],
        nodeNames: [],
        desiredReplicas: owner.desiredReplicas,
        readyReplicas: 0,
        runningReplicas: 0,
        tone: 'neutral',
        statusText: '',
        hasIssue: false,
        isCompletedOnly: false,
      }
      workloadMap.set(workloadId, wl)
    }
    wl.pods.push(topoPod)
  }

  // Ensure zero-pod Deployments / StatefulSets / DaemonSets are also visible in workload map
  for (const d of deployments) {
    const ns = d.metadata.namespace ?? 'default'
    const id = `${ns}/Deployment/${d.metadata.name}`
    if (!workloadMap.has(id)) {
      workloadMap.set(id, {
        id,
        kind: 'Deployment',
        shortKind: 'Deploy',
        name: d.metadata.name,
        namespace: ns,
        resource: d,
        resourceKind: 'Deployment',
        pods: [],
        serviceIds: [],
        nodeNames: [],
        desiredReplicas: d.spec?.replicas ?? 1,
        readyReplicas: 0,
        runningReplicas: 0,
        tone: 'neutral',
        statusText: '',
        hasIssue: false,
        isCompletedOnly: false,
      })
    }
  }
  for (const s of statefulSets) {
    const ns = s.metadata.namespace ?? 'default'
    const id = `${ns}/StatefulSet/${s.metadata.name}`
    if (!workloadMap.has(id)) {
      workloadMap.set(id, {
        id,
        kind: 'StatefulSet',
        shortKind: 'STS',
        name: s.metadata.name,
        namespace: ns,
        resource: s,
        resourceKind: 'StatefulSet',
        pods: [],
        serviceIds: [],
        nodeNames: [],
        desiredReplicas: s.spec?.replicas ?? 1,
        readyReplicas: 0,
        runningReplicas: 0,
        tone: 'neutral',
        statusText: '',
        hasIssue: false,
        isCompletedOnly: false,
      })
    }
  }
  for (const d of daemonSets) {
    const ns = d.metadata.namespace ?? 'default'
    const id = `${ns}/DaemonSet/${d.metadata.name}`
    if (!workloadMap.has(id)) {
      workloadMap.set(id, {
        id,
        kind: 'DaemonSet',
        shortKind: 'DS',
        name: d.metadata.name,
        namespace: ns,
        resource: d,
        resourceKind: 'DaemonSet',
        pods: [],
        serviceIds: [],
        nodeNames: [],
        desiredReplicas: d.status?.desiredNumberScheduled ?? 0,
        readyReplicas: 0,
        runningReplicas: 0,
        tone: 'neutral',
        statusText: '',
        hasIssue: false,
        isCompletedOnly: false,
      })
    }
  }

  // Finalize workload metadata
  for (const wl of workloadMap.values()) {
    wl.pods.sort((a, b) => a.name.localeCompare(b.name))
    wl.nodeNames = Array.from(new Set(wl.pods.map((p) => p.nodeName))).sort()
    const stats = summarizeWorkload(wl.kind, wl.pods, wl.desiredReplicas)
    wl.tone = stats.tone
    wl.statusText = stats.statusText
    wl.hasIssue = stats.hasIssue
    wl.isCompletedOnly = stats.isCompletedOnly
    wl.readyReplicas = stats.readyReplicas
    wl.runningReplicas = stats.runningReplicas
  }

  // Build Services and wire Service <-> Pod / Workload links
  const allServices: TopoService[] = []
  const svcByNsName = new Map<string, TopoService>()

  for (const svc of input.services) {
    const ns = svc.metadata.namespace ?? 'default'
    const id = svc.metadata.uid || `svc:${ns}/${svc.metadata.name}`
    const selector = svc.spec?.selector
    const hasSelector = Boolean(selector && Object.keys(selector).length > 0)
    const rawType = svc.spec?.type ?? 'ClusterIP'
    const clusterIP = svc.spec?.clusterIP ?? 'None'
    const displayType = rawType === 'ClusterIP' && clusterIP === 'None' ? 'Headless' : rawType

    const matchedPods: TopoPod[] = []
    const wlIds = new Set<string>()
    const nodeNames = new Set<string>()
    let readyCount = 0

    if (hasSelector) {
      for (const tp of allPods) {
        if (tp.namespace === ns && matchesSelector(selector, tp.pod.metadata.labels)) {
          matchedPods.push(tp)
          wlIds.add(tp.workloadId)
          nodeNames.add(tp.nodeName)
          if (tp.tone === 'ok') readyCount += 1
          tp.serviceIds.push(id)
          tp.serviceNames.push(svc.metadata.name)
          const wl = workloadMap.get(tp.workloadId)
          if (wl && !wl.serviceIds.includes(id)) wl.serviceIds.push(id)
        }
      }
    }

    const unbacked = hasSelector && matchedPods.length === 0
    const tone: StatusTone = !hasSelector
      ? 'neutral'
      : unbacked
        ? 'warn'
        : readyCount > 0
          ? 'ok'
          : 'warn'

    const selectorSummary = hasSelector
      ? Object.entries(selector ?? {})
          .map(([k, v]) => `${k}=${v}`)
          .join(', ')
      : ''

    const topoSvc: TopoService = {
      id,
      svc,
      name: svc.metadata.name,
      namespace: ns,
      displayType,
      clusterIP,
      portsSummary: formatServicePorts(svc),
      hasSelector,
      selectorSummary,
      podIds: matchedPods.map((p) => p.id),
      workloadIds: Array.from(wlIds),
      ingressIds: [],
      nodeNames: Array.from(nodeNames).sort(),
      readyPodCount: readyCount,
      totalPodCount: matchedPods.length,
      unbacked,
      tone,
    }
    allServices.push(topoSvc)
    svcByNsName.set(`${ns}/${svc.metadata.name}`, topoSvc)
  }

  // Build Ingresses and wire Ingress -> Service links
  const allIngresses: TopoIngress[] = []
  for (const ing of ingressesRaw) {
    const ns = ing.metadata.namespace ?? 'default'
    const id = ing.metadata.uid || `ing:${ns}/${ing.metadata.name}`
    const targetSvcNames = new Set<string>()
    for (const rule of ing.spec?.rules ?? []) {
      for (const path of rule.http?.paths ?? []) {
        const svcName = path.backend?.service?.name
        if (svcName) targetSvcNames.add(svcName)
      }
    }

    const serviceIds: string[] = []
    const missingServiceNames: string[] = []
    for (const svcName of targetSvcNames) {
      const target = svcByNsName.get(`${ns}/${svcName}`)
      if (target) {
        serviceIds.push(target.id)
        target.ingressIds.push(id)
      } else {
        missingServiceNames.push(svcName)
      }
    }

    const tone: StatusTone = missingServiceNames.length > 0 ? 'warn' : serviceIds.length > 0 ? 'info' : 'neutral'
    allIngresses.push({
      id,
      ingress: ing,
      name: ing.metadata.name,
      namespace: ns,
      hostsSummary: formatIngressHosts(ing),
      serviceIds,
      missingServiceNames,
      tone,
    })
  }

  // Compute global cluster summary from unfiltered cluster data so KPI cards remain authoritative
  const readyNodes = input.nodes.filter(isNodeReady).length
  const unscheduledPods = allPods.filter((p) => p.nodeName === 'Unscheduled').length
  const runningPods = allPods.filter((p) => p.pod.status?.phase === 'Running').length
  const issuePods = allPods.filter((p) => p.hasIssue).length
  const completedPods = allPods.filter((p) => p.isCompleted).length
  const unbackedServices = allServices.filter((s) => s.unbacked).length
  const selectorlessServices = allServices.filter((s) => !s.hasSelector).length
  const backedServices = allServices.length - unbackedServices - selectorlessServices
  const allWorkloads = Array.from(workloadMap.values())
  const degradedWorkloads = allWorkloads.filter((w) => w.hasIssue).length
  const allNsSet = new Set<string>()
  for (const p of allPods) allNsSet.add(p.namespace)
  for (const s of allServices) allNsSet.add(s.namespace)
  for (const w of allWorkloads) allNsSet.add(w.namespace)
  for (const i of allIngresses) allNsSet.add(i.namespace)

  const summary: TopologySummary = {
    totalNodes: input.nodes.length,
    readyNodes,
    unscheduledPods,
    totalServices: allServices.length,
    backedServices,
    unbackedServices,
    selectorlessServices,
    totalWorkloads: allWorkloads.length,
    degradedWorkloads,
    totalPods: allPods.length,
    runningPods,
    issuePods,
    completedPods,
    totalNamespaces: allNsSet.size,
    totalIngresses: allIngresses.length,
  }

  // Apply interactive filters (statusFilter, nodeFilter, search)
  const podPassesStatus = (p: TopoPod) => {
    if (statusFilter === 'active') return !p.isCompleted
    if (statusFilter === 'issues') return p.hasIssue
    return true
  }

  const podPassesNode = (p: TopoPod) => !nodeFilter || p.nodeName === nodeFilter

  const matchesText = (...values: Array<string | undefined>) =>
    !q || values.some((v) => v && v.toLowerCase().includes(q))

  // Filter pods
  const visiblePods = allPods.filter((p) => {
    if (!podPassesStatus(p) || !podPassesNode(p)) return false
    if (!q) return true
    const wl = workloadMap.get(p.workloadId)
    return matchesText(p.name, p.namespace, p.nodeName, p.statusLabel, wl?.name, ...p.serviceNames)
  })
  const visiblePodIds = new Set(visiblePods.map((p) => p.id))

  // Filter workloads
  const visibleWorkloads: TopoWorkload[] = []
  const visibleWorkloadById = new Map<string, TopoWorkload>()

  for (const wl of allWorkloads) {
    const filteredWlPods = wl.pods.filter((p) => visiblePodIds.has(p.id))
    const keepEmpty =
      wl.pods.length === 0 &&
      !nodeFilter &&
      (statusFilter === 'all' ||
        (statusFilter === 'active' && (wl.desiredReplicas ?? 0) > 0) ||
        (statusFilter === 'issues' && wl.hasIssue)) &&
      matchesText(wl.name, wl.namespace, wl.kind)

    if (filteredWlPods.length === 0 && !keepEmpty) continue

    const cloned: TopoWorkload = {
      ...wl,
      pods: filteredWlPods,
      nodeNames: Array.from(new Set(filteredWlPods.map((p) => p.nodeName))).sort(),
    }
    visibleWorkloads.push(cloned)
    visibleWorkloadById.set(cloned.id, cloned)
  }

  // Filter services
  const visibleServices = allServices.filter((s) => {
    const hasVisiblePod = s.podIds.some((pid) => visiblePodIds.has(pid))
    if (nodeFilter && !s.nodeNames.includes(nodeFilter)) return false
    if (statusFilter === 'issues' && !s.unbacked && !hasVisiblePod) return false
    if (statusFilter === 'active' && !hasVisiblePod && !s.unbacked && s.hasSelector) return false
    if (!q) return true
    return (
      matchesText(s.name, s.namespace, s.displayType, s.clusterIP, s.portsSummary, s.selectorSummary) ||
      hasVisiblePod
    )
  })
  const visibleServiceIds = new Set(visibleServices.map((s) => s.id))

  // Filter ingresses
  const visibleIngresses = allIngresses.filter((ing) => {
    const hasVisibleSvc = ing.serviceIds.some((sid) => visibleServiceIds.has(sid))
    if (nodeFilter && !hasVisibleSvc) return false
    if (statusFilter === 'issues' && ing.missingServiceNames.length === 0 && !hasVisibleSvc) return false
    if (!q) return true
    return matchesText(ing.name, ing.namespace, ing.hostsSummary) || hasVisibleSvc
  })

  // Build per-namespace swimlanes with crossing-minimized ordering
  const nsNames = new Set<string>()
  for (const w of visibleWorkloads) nsNames.add(w.namespace)
  for (const s of visibleServices) nsNames.add(s.namespace)
  for (const i of visibleIngresses) nsNames.add(i.namespace)

  const namespaces: TopoNamespace[] = Array.from(nsNames)
    .sort((a, b) => a.localeCompare(b))
    .map((nsName) => {
      const nsServices = visibleServices
        .filter((s) => s.namespace === nsName)
        .sort((a, b) => {
          // Ingressed first, then backed services, then unbacked, then selectorless, then alphabetical
          const rank = (s: TopoService) =>
            (s.ingressIds.length > 0 ? 0 : 10) +
            (s.totalPodCount > 0 ? 0 : s.unbacked ? 2 : 4)
          return rank(a) - rank(b) || a.name.localeCompare(b.name)
        })

      const svcOrder = new Map<string, number>()
      nsServices.forEach((s, idx) => svcOrder.set(s.id, idx))

      const nsIngresses = visibleIngresses
        .filter((i) => i.namespace === nsName)
        .sort((a, b) => {
          const minA = Math.min(999, ...a.serviceIds.map((id) => svcOrder.get(id) ?? 999))
          const minB = Math.min(999, ...b.serviceIds.map((id) => svcOrder.get(id) ?? 999))
          return minA - minB || a.name.localeCompare(b.name)
        })

      // Align workloads to the vertical order of the services that route to them to prevent edge crossings
      const nsWorkloads = visibleWorkloads
        .filter((w) => w.namespace === nsName)
        .sort((a, b) => {
          const idxsA = a.serviceIds.map((id) => svcOrder.get(id)).filter((v): v is number => v !== undefined)
          const idxsB = b.serviceIds.map((id) => svcOrder.get(id)).filter((v): v is number => v !== undefined)
          const avgA = idxsA.length ? idxsA.reduce((acc, v) => acc + v, 0) / idxsA.length : 1000
          const avgB = idxsB.length ? idxsB.reduce((acc, v) => acc + v, 0) / idxsB.length : 1000
          if (avgA !== avgB) return avgA - avgB
          if (a.isCompletedOnly !== b.isCompletedOnly) return a.isCompletedOnly ? 1 : -1
          return a.name.localeCompare(b.name)
        })

      const nsWorkloadIds = new Set(nsWorkloads.map((w) => w.id))
      const serviceEdges: TopoServiceEdge[] = []
      for (const s of nsServices) {
        for (const wlId of s.workloadIds) {
          if (!nsWorkloadIds.has(wlId)) continue
          const wl = visibleWorkloadById.get(wlId)
          if (!wl) continue
          const matchedInWl = wl.pods.filter((p) => p.serviceIds.includes(s.id))
          if (matchedInWl.length === 0) continue
          const readyInWl = matchedInWl.filter((p) => p.tone === 'ok').length
          const edgeTone: StatusTone =
            matchedInWl.some((p) => p.tone === 'err')
              ? 'err'
              : readyInWl > 0
                ? 'ok'
                : 'warn'
          serviceEdges.push({
            id: `${s.id}=>${wlId}`,
            svcId: s.id,
            workloadId: wlId,
            podCount: matchedInWl.length,
            readyCount: readyInWl,
            tone: edgeTone,
          })
        }
      }

      const nsSvcIdSet = new Set(nsServices.map((s) => s.id))
      const ingressEdges: TopoIngressEdge[] = []
      for (const ing of nsIngresses) {
        for (const sid of ing.serviceIds) {
          if (nsSvcIdSet.has(sid)) {
            ingressEdges.push({ id: `${ing.id}=>${sid}`, ingressId: ing.id, svcId: sid })
          }
        }
      }

      const nsPods = nsWorkloads.flatMap((w) => w.pods)
      return {
        name: nsName,
        ingresses: nsIngresses,
        services: nsServices,
        workloads: nsWorkloads,
        serviceEdges,
        ingressEdges,
        podCount: nsPods.length,
        runningPodCount: nsPods.filter((p) => p.pod.status?.phase === 'Running').length,
        issueCount: nsPods.filter((p) => p.hasIssue).length,
        unbackedServiceCount: nsServices.filter((s) => s.unbacked).length,
      }
    })

  // Build Node Placement structures
  const nodeObjByName = new Map<string, Node>()
  for (const n of input.nodes) nodeObjByName.set(n.metadata.name, n)

  const nodeNamesOrder: string[] = input.nodes.map((n) => n.metadata.name).sort((a, b) => a.localeCompare(b))
  for (const p of visiblePods) {
    if (!nodeNamesOrder.includes(p.nodeName)) nodeNamesOrder.push(p.nodeName)
  }

  const nodes: TopoNode[] = []
  for (const nodeName of nodeNamesOrder) {
    if (nodeFilter && nodeName !== nodeFilter) continue
    const nodeObj = nodeObjByName.get(nodeName)
    const nodePods = visiblePods
      .filter((p) => p.nodeName === nodeName)
      .sort((a, b) => a.namespace.localeCompare(b.namespace) || a.name.localeCompare(b.name))

    // Hide empty nodes if a search query or issues filter doesn't match the node itself
    const nodeReady = nodeObj ? isNodeReady(nodeObj) : nodeName !== 'Unscheduled'
    if (nodePods.length === 0) {
      if (nodeName === 'Unscheduled') continue
      if (statusFilter === 'issues' && nodeReady) continue
      if (q && !matchesText(nodeName, ...(nodeObj ? nodeRoles(nodeObj) : []))) continue
    }

    const byNs = new Map<string, TopoPod[]>()
    const counts = { ok: 0, warn: 0, err: 0, neutral: 0 }
    const svcIdSet = new Set<string>()
    for (const p of nodePods) {
      const list = byNs.get(p.namespace) ?? []
      list.push(p)
      byNs.set(p.namespace, list)
      if (p.tone === 'ok') counts.ok += 1
      else if (p.tone === 'warn') counts.warn += 1
      else if (p.tone === 'err') counts.err += 1
      else counts.neutral += 1
      for (const sid of p.serviceIds) svcIdSet.add(sid)
    }

    const internalIP = nodeObj?.status?.addresses?.find((a) => a.type === 'InternalIP')?.address
    nodes.push({
      name: nodeName,
      node: nodeObj,
      ready: nodeReady,
      unschedulable: Boolean(nodeObj?.spec?.unschedulable),
      roles: nodeObj ? nodeRoles(nodeObj) : ['unscheduled'],
      internalIP,
      kubeletVersion: nodeObj?.status?.nodeInfo?.kubeletVersion,
      pods: nodePods,
      podsByNamespace: Array.from(byNs.entries()).map(([namespace, pods]) => ({ namespace, pods })),
      counts,
      serviceIds: Array.from(svcIdSet),
    })
  }

  // Build quick lookup maps
  const byId = {
    ingress: new Map(visibleIngresses.map((i) => [i.id, i])),
    service: new Map(visibleServices.map((s) => [s.id, s])),
    workload: new Map(visibleWorkloads.map((w) => [w.id, w])),
    pod: new Map(visiblePods.map((p) => [p.id, p])),
    node: new Map(nodes.map((n) => [n.name, n])),
  }

  return {
    namespaces,
    nodes,
    services: visibleServices,
    ingresses: visibleIngresses,
    workloads: visibleWorkloads,
    pods: visiblePods,
    summary,
    byId,
  }
}

export function resolveActiveTrace(model: TopologyModel, focus: TopologyFocus | null): ActiveTrace | null {
  if (!focus) return null

  const ingressIds = new Set<string>()
  const serviceIds = new Set<string>()
  const workloadIds = new Set<string>()
  const podIds = new Set<string>()
  const nodeNames = new Set<string>()

  if (focus.kind === 'ingress') {
    const ing = model.byId.ingress.get(focus.id)
    if (!ing) return null
    ingressIds.add(ing.id)
    for (const sid of ing.serviceIds) {
      serviceIds.add(sid)
      const svc = model.byId.service.get(sid)
      if (!svc) continue
      for (const wid of svc.workloadIds) workloadIds.add(wid)
      for (const pid of svc.podIds) {
        const p = model.byId.pod.get(pid)
        if (p) {
          podIds.add(pid)
          nodeNames.add(p.nodeName)
        }
      }
    }
    const detail =
      serviceIds.size > 0
        ? `Hosts ${ing.hostsSummary} → ${serviceIds.size} ${serviceIds.size === 1 ? 'service' : 'services'} (${podIds.size} ${podIds.size === 1 ? 'pod' : 'pods'})`
        : ing.missingServiceNames.length > 0
          ? `Hosts ${ing.hostsSummary} → missing service ${ing.missingServiceNames.join(', ')}`
          : `Hosts ${ing.hostsSummary} · no backend services matched`
    return {
      focus,
      ingressIds,
      serviceIds,
      workloadIds,
      podIds,
      nodeNames,
      kindLabel: 'Ingress',
      title: `${ing.namespace}/${ing.name}`,
      detail,
      tone: ing.tone,
      inspectTarget: { resource: ing.ingress, kind: 'Ingress' },
    }
  }

  if (focus.kind === 'service') {
    const svc = model.byId.service.get(focus.id)
    if (!svc) return null
    serviceIds.add(svc.id)
    for (const iid of svc.ingressIds) ingressIds.add(iid)
    for (const wid of svc.workloadIds) workloadIds.add(wid)
    for (const pid of svc.podIds) {
      const p = model.byId.pod.get(pid)
      if (p) {
        podIds.add(pid)
        nodeNames.add(p.nodeName)
      }
    }
    const nodesText = nodeNames.size > 0 ? ` across ${Array.from(nodeNames).sort().join(', ')}` : ''
    const ipPort = [svc.displayType, svc.clusterIP !== 'None' ? svc.clusterIP : '', svc.portsSummary]
      .filter(Boolean)
      .join(' · ')
    const routeText = !svc.hasSelector
      ? 'No pod selector (manual endpoints or ExternalName)'
      : podIds.size === 0
        ? `0 matching pods (selector: ${svc.selectorSummary})`
        : `Routes to ${podIds.size} ${podIds.size === 1 ? 'pod' : 'pods'}${nodesText}`
    return {
      focus,
      ingressIds,
      serviceIds,
      workloadIds,
      podIds,
      nodeNames,
      kindLabel: 'Service',
      title: `${svc.namespace}/${svc.name}`,
      detail: `${ipPort} — ${routeText}`,
      tone: svc.tone,
      inspectTarget: { resource: svc.svc, kind: 'Service' },
    }
  }

  if (focus.kind === 'workload') {
    const wl = model.byId.workload.get(focus.id)
    if (!wl) return null
    workloadIds.add(wl.id)
    for (const p of wl.pods) {
      podIds.add(p.id)
      nodeNames.add(p.nodeName)
    }
    for (const sid of wl.serviceIds) {
      serviceIds.add(sid)
      const svc = model.byId.service.get(sid)
      if (svc) {
        for (const iid of svc.ingressIds) ingressIds.add(iid)
      }
    }
    const svcNames = Array.from(serviceIds)
      .map((id) => model.byId.service.get(id)?.name)
      .filter(Boolean)
    const expText = svcNames.length > 0 ? `Exposed by ${svcNames.join(', ')}` : 'Internal workload (no Service)'
    const nodeText = nodeNames.size > 0 ? ` · on ${Array.from(nodeNames).sort().join(', ')}` : ''
    return {
      focus,
      ingressIds,
      serviceIds,
      workloadIds,
      podIds,
      nodeNames,
      kindLabel: wl.kind,
      title: `${wl.namespace}/${wl.name}`,
      detail: `${wl.statusText} · ${expText}${nodeText}`,
      tone: wl.tone,
      inspectTarget: wl.resource ? { resource: wl.resource, kind: wl.resourceKind } : undefined,
    }
  }

  if (focus.kind === 'pod') {
    const tp = model.byId.pod.get(focus.id)
    if (!tp) return null
    podIds.add(tp.id)
    workloadIds.add(tp.workloadId)
    nodeNames.add(tp.nodeName)
    for (const sid of tp.serviceIds) {
      serviceIds.add(sid)
      const svc = model.byId.service.get(sid)
      if (svc) {
        for (const iid of svc.ingressIds) ingressIds.add(iid)
      }
    }
    const svcText = tp.serviceNames.length > 0 ? `Served by ${tp.serviceNames.join(', ')}` : 'Not matched by any Service'
    const restartText = tp.restarts > 0 ? ` · ${tp.restarts} restarts` : ''
    return {
      focus,
      ingressIds,
      serviceIds,
      workloadIds,
      podIds,
      nodeNames,
      kindLabel: 'Pod',
      title: `${tp.namespace}/${tp.name}`,
      detail: `${tp.statusLabel} (${tp.readyCount}/${tp.totalCount})${restartText} · on ${tp.nodeName} · ${svcText}`,
      tone: tp.tone,
      inspectTarget: { resource: tp.pod, kind: 'Pod' },
    }
  }

  if (focus.kind === 'node') {
    const tn = model.byId.node.get(focus.name)
    if (!tn) return null
    nodeNames.add(tn.name)
    for (const p of tn.pods) {
      podIds.add(p.id)
      workloadIds.add(p.workloadId)
      for (const sid of p.serviceIds) {
        serviceIds.add(sid)
        const svc = model.byId.service.get(sid)
        if (svc) {
          for (const iid of svc.ingressIds) ingressIds.add(iid)
        }
      }
    }
    const roleText = tn.roles.join(', ')
    return {
      focus,
      ingressIds,
      serviceIds,
      workloadIds,
      podIds,
      nodeNames,
      kindLabel: 'Node',
      title: tn.name,
      detail: `${tn.ready ? 'Ready' : 'NotReady'} (${roleText}) · ${tn.pods.length} ${tn.pods.length === 1 ? 'pod' : 'pods'} · ${serviceIds.size} ${serviceIds.size === 1 ? 'service' : 'services'} targeting this node`,
      tone: tn.ready ? 'ok' : 'err',
      inspectTarget: tn.node ? { resource: tn.node, kind: 'Node' } : undefined,
    }
  }

  return null
}
