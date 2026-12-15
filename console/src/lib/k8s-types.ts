export interface ObjectMeta {
  name: string
  namespace?: string
  uid?: string
  resourceVersion?: string
  creationTimestamp?: string
  labels?: Record<string, string>
  annotations?: Record<string, string>
  ownerReferences?: OwnerReference[]
  finalizers?: string[]
}

export interface OwnerReference {
  apiVersion: string
  kind: string
  name: string
  uid: string
  controller?: boolean
}

export interface Condition {
  type: string
  status: string
  reason?: string
  message?: string
  lastTransitionTime?: string
  lastHeartbeatTime?: string
  lastUpdateTime?: string
}

export interface K8sResource {
  apiVersion?: string
  kind?: string
  metadata: ObjectMeta
  spec?: Record<string, unknown>
  status?: Record<string, unknown>
  data?: Record<string, unknown>
  stringData?: Record<string, unknown>
  type?: string
  rules?: RbacRule[]
  subjects?: RbacSubject[]
  roleRef?: RbacRoleRef
  provisioner?: string
  reclaimPolicy?: string
  volumeBindingMode?: string
  allowVolumeExpansion?: boolean
  [key: string]: unknown
}

export interface K8sList<T = K8sResource> {
  apiVersion?: string
  kind?: string
  metadata?: {
    resourceVersion?: string
    continue?: string
  }
  items: T[]
}

export interface K8sStatusBody {
  kind?: 'Status'
  status?: string
  message?: string
  reason?: string
  code?: number
}

export interface ContainerStatus {
  name: string
  ready: boolean
  restartCount: number
  image: string
  started?: boolean
  state?: {
    running?: { startedAt?: string }
    waiting?: { reason?: string; message?: string }
    terminated?: { reason?: string; exitCode?: number; message?: string }
  }
}

export interface Pod extends K8sResource {
  kind?: 'Pod'
  spec?: {
    nodeName?: string
    serviceAccountName?: string
    restartPolicy?: string
    containers?: Array<{
      name: string
      image: string
      ports?: Array<{ containerPort: number; protocol?: string; name?: string }>
      resources?: {
        requests?: Record<string, string>
        limits?: Record<string, string>
      }
    }>
    initContainers?: Array<{ name: string; image: string }>
  }
  status?: {
    phase?: string
    podIP?: string
    hostIP?: string
    startTime?: string
    qosClass?: string
    reason?: string
    message?: string
    conditions?: Condition[]
    containerStatuses?: ContainerStatus[]
    initContainerStatuses?: ContainerStatus[]
  }
}

export interface Deployment extends K8sResource {
  spec?: {
    replicas?: number
    strategy?: { type?: string }
    selector?: { matchLabels?: Record<string, string> }
  }
  status?: {
    replicas?: number
    readyReplicas?: number
    availableReplicas?: number
    updatedReplicas?: number
    unavailableReplicas?: number
    conditions?: Condition[]
  }
}

export interface StatefulSet extends K8sResource {
  spec?: {
    replicas?: number
    serviceName?: string
    selector?: { matchLabels?: Record<string, string> }
  }
  status?: {
    replicas?: number
    readyReplicas?: number
    currentReplicas?: number
    updatedReplicas?: number
    conditions?: Condition[]
  }
}

export interface DaemonSet extends K8sResource {
  spec?: {
    selector?: { matchLabels?: Record<string, string> }
  }
  status?: {
    desiredNumberScheduled?: number
    currentNumberScheduled?: number
    numberReady?: number
    numberAvailable?: number
    updatedNumberScheduled?: number
    conditions?: Condition[]
  }
}

export interface Job extends K8sResource {
  spec?: {
    completions?: number
    parallelism?: number
  }
  status?: {
    active?: number
    succeeded?: number
    failed?: number
    startTime?: string
    completionTime?: string
    conditions?: Condition[]
  }
}

export interface CronJob extends K8sResource {
  spec?: {
    schedule?: string
    suspend?: boolean
  }
  status?: {
    active?: Array<{ name?: string }>
    lastScheduleTime?: string
    lastSuccessfulTime?: string
  }
}

export interface Node extends K8sResource {
  spec?: {
    unschedulable?: boolean
    podCIDR?: string
    taints?: Array<{ key: string; value?: string; effect: string }>
  }
  status?: {
    conditions?: Condition[]
    capacity?: Record<string, string>
    allocatable?: Record<string, string>
    addresses?: Array<{ type: string; address: string }>
    nodeInfo?: {
      kubeletVersion?: string
      osImage?: string
      operatingSystem?: string
      architecture?: string
      containerRuntimeVersion?: string
      kernelVersion?: string
    }
  }
}

export interface NodeMetrics extends K8sResource {
  timestamp?: string
  window?: string
  usage?: {
    cpu?: string
    memory?: string
  }
}

export interface ServicePort {
  name?: string
  protocol?: string
  port: number
  targetPort?: number | string
  nodePort?: number
}

export interface Service extends K8sResource {
  spec?: {
    type?: string
    clusterIP?: string
    externalIPs?: string[]
    ports?: ServicePort[]
    selector?: Record<string, string>
  }
  status?: {
    loadBalancer?: {
      ingress?: Array<{ ip?: string; hostname?: string }>
    }
  }
}

export interface EndpointSlice extends K8sResource {
  addressType?: string
  endpoints?: Array<{
    addresses?: string[]
    conditions?: { ready?: boolean }
    targetRef?: { kind?: string; name?: string; namespace?: string }
  }>
  ports?: Array<{ name?: string; port?: number; protocol?: string }>
}

export interface Endpoints extends K8sResource {
  subsets?: Array<{
    addresses?: Array<{ ip: string; targetRef?: { kind?: string; name?: string } }>
    notReadyAddresses?: Array<{ ip: string }>
    ports?: Array<{ name?: string; port: number; protocol?: string }>
  }>
}

export interface Ingress extends K8sResource {
  spec?: {
    ingressClassName?: string
    rules?: Array<{
      host?: string
      http?: {
        paths?: Array<{
          path?: string
          pathType?: string
          backend?: {
            service?: { name: string; port?: { number?: number; name?: string } }
          }
        }>
      }
    }>
    tls?: Array<{ hosts?: string[]; secretName?: string }>
  }
}

export interface NetworkPolicy extends K8sResource {
  spec?: {
    podSelector?: { matchLabels?: Record<string, string> }
    policyTypes?: string[]
    ingress?: unknown[]
    egress?: unknown[]
  }
}

export interface PersistentVolumeClaim extends K8sResource {
  spec?: {
    accessModes?: string[]
    storageClassName?: string
    volumeName?: string
    resources?: { requests?: { storage?: string } }
  }
  status?: {
    phase?: string
    accessModes?: string[]
    capacity?: { storage?: string }
  }
}

export interface PersistentVolume extends K8sResource {
  spec?: {
    capacity?: { storage?: string }
    accessModes?: string[]
    persistentVolumeReclaimPolicy?: string
    storageClassName?: string
    claimRef?: { namespace?: string; name?: string }
  }
  status?: {
    phase?: string
  }
}

export interface StorageClass extends K8sResource {
  provisioner?: string
  reclaimPolicy?: string
  volumeBindingMode?: string
  allowVolumeExpansion?: boolean
}

export interface ConfigMap extends K8sResource {
  data?: Record<string, string>
  binaryData?: Record<string, string>
}

export interface Secret extends K8sResource {
  type?: string
  data?: Record<string, string>
}

export interface ServiceAccount extends K8sResource {
  secrets?: Array<{ name?: string }>
  imagePullSecrets?: Array<{ name?: string }>
}

export interface RbacRule {
  apiGroups?: string[]
  resources?: string[]
  verbs?: string[]
  nonResourceURLs?: string[]
}

export interface RbacSubject {
  kind: string
  name: string
  namespace?: string
  apiGroup?: string
}

export interface RbacRoleRef {
  kind: string
  name: string
  apiGroup?: string
}

export interface RbacRole extends K8sResource {
  rules?: RbacRule[]
}

export interface RbacBinding extends K8sResource {
  subjects?: RbacSubject[]
  roleRef?: RbacRoleRef
}

export interface K8sEvent extends K8sResource {
  type?: string
  reason?: string
  message?: string
  count?: number
  firstTimestamp?: string
  lastTimestamp?: string
  eventTime?: string
  involvedObject?: {
    kind?: string
    name?: string
    namespace?: string
    uid?: string
    apiVersion?: string
  }
  source?: {
    component?: string
    host?: string
  }
  reportingComponent?: string
}

export interface DiscoveredResource {
  group: string
  version: string
  groupVersion: string
  name: string
  singularName: string
  kind: string
  namespaced: boolean
  verbs: string[]
  shortNames: string[]
}

export interface Namespace extends K8sResource {
  status?: { phase?: string }
}
