//! `EndpointSlice` controller (upstream `pkg/controller/endpointslice/`).
//!
//! Mirrors selector-based Services into `discovery.k8s.io/v1` `EndpointSlice`
//! objects owned by the Service (`kubernetes.io/service-name`,
//! `endpointslice.kubernetes.io/managed-by: endpointslice-controller.k8s.io`):
//! per-address-family (`IPv4`/`IPv6`) and per-port-set grouping, chunking at
//! `maxEndpointsPerSlice` (default 100), `ready`/`serving`/`terminating`
//! conditions, `nodeName`, `zone`, `hostname`, `targetRef`, named/numeric
//! `targetPort` resolution (`FindPort`), `publishNotReadyAddresses`, empty
//! placeholder slices, and cleanup of managed slices when a Service is deleted,
//! loses its selector, or becomes `ExternalName`.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, PoisonError};

use rk_api_core::{Node, ObjectReference, Pod, Service, ServicePort};
use rk_api_discovery::{
    Endpoint, EndpointConditions, EndpointHints, EndpointPort, EndpointSlice, ForNode, ForZone,
};
use rk_client_api::{CreateOptions, ListOptions, NamespaceScope, RkClient};
use rk_controller_runtime::{
    Controller, ControllerConfig, ControllerError, ReconcileAction, ReconcileContext, Reconciler,
    WriteSink,
};
use rk_informer::{IndexDef, InformerEvent, Lister, ObjectKey, SharedIndexInformer};

use crate::resource::Kube;
use crate::util::{
    ControllerContext, ensure_pod_node_name_index, is_conflict, is_not_found, is_pod_ready,
    labels_contain, map_selector_to_soa, new_controller_ref, observed_delete_options,
};
use crate::workloads::nodelifecycle::POD_NODE_NAME_INDEX;

/// Secondary index name mapping `namespace/service-name` -> `EndpointSlice`s.
pub const ENDPOINT_SLICE_SERVICE_NAME_INDEX: &str = "rk-endpointslice-service-name";

/// `kubernetes.io/service-name`.
pub const SERVICE_NAME_LABEL: &str = "kubernetes.io/service-name";
/// `endpointslice.kubernetes.io/managed-by`.
pub const MANAGED_BY_LABEL: &str = "endpointslice.kubernetes.io/managed-by";
/// Value of [`MANAGED_BY_LABEL`] owned by this controller.
pub const MANAGED_BY_VALUE: &str = "endpointslice-controller.k8s.io";
/// `service.kubernetes.io/headless`.
pub const HEADLESS_LABEL: &str = "service.kubernetes.io/headless";
/// `topology.kubernetes.io/zone`.
pub const ZONE_LABEL: &str = "topology.kubernetes.io/zone";
/// Upstream `--max-endpoints-per-slice` default.
pub const DEFAULT_MAX_ENDPOINTS_PER_SLICE: usize = 100;
/// Upstream hard cap on `--max-endpoints-per-slice`.
pub const MAX_ENDPOINTS_PER_SLICE_LIMIT: usize = 1000;

type SvcObj = Kube<Service>;
type PodObj = Kube<Pod>;
type NodeObj = Kube<Node>;
type SliceObj = Kube<EndpointSlice>;

/// `true` when the Service is managed by this controller (selector-based,
/// non-`ExternalName`).
#[must_use]
pub fn service_wants_slices(svc: &Service) -> bool {
    svc.spec.type_ != "ExternalName" && svc.spec.selector.as_ref().is_some_and(|s| !s.is_empty())
}

/// Upstream `staging/src/k8s.io/endpointslice/utils.go:279-335`
/// (`getAddressTypesForService`).
///
/// Honors explicit `spec.ipFamilies` (`"IPv4"` / `"IPv6"`), then infers the
/// family from any allocated `spec.clusterIPs` / `spec.clusterIP`. For a
/// legacy headless Service whose `ipFamilies` were not stored on an older
/// revision, respects `spec.ipFamilyPolicy == "SingleStack"` (defaulting to
/// `["IPv4"]` instead of emitting a stray empty IPv6 slice) and falls back to
/// `["IPv4", "IPv6"]` only when neither `ipFamilies` nor `SingleStack` policy
/// is present.
#[must_use]
pub fn address_types(svc: &Service) -> Vec<&'static str> {
    let mut out = Vec::new();
    for fam in &svc.spec.ip_families {
        let t = match fam.as_str() {
            "IPv4" => "IPv4",
            "IPv6" => "IPv6",
            _ => continue,
        };
        if !out.contains(&t) {
            out.push(t);
        }
    }
    if !out.is_empty() {
        return out;
    }
    if let Some(ip) = svc
        .spec
        .cluster_ips
        .iter()
        .chain([&svc.spec.cluster_ip])
        .map(String::as_str)
        .find(|ip| !ip.is_empty() && *ip != "None")
    {
        return vec![if ip.contains(':') { "IPv6" } else { "IPv4" }];
    }
    if svc.spec.ip_family_policy.as_deref() == Some("SingleStack") {
        return vec!["IPv4"];
    }
    vec!["IPv4", "IPv6"]
}

fn proto_or_tcp(p: &str) -> &str {
    if p.is_empty() { "TCP" } else { p }
}

/// Upstream `podutil.FindPort(pod, svcPort)`.
#[must_use]
pub fn find_port(pod: &Pod, sp: &ServicePort) -> Option<i32> {
    let target = &sp.target_port;
    if !target.is_string() {
        let v = target.int_val();
        return Some(if v == 0 { sp.port } else { v });
    }
    let name = target.str_value();
    let proto = proto_or_tcp(&sp.protocol);
    let restartable_inits = pod
        .spec
        .init_containers
        .iter()
        .filter(|c| c.restart_policy.as_deref() == Some("Always"));
    pod.spec
        .containers
        .iter()
        .flatten()
        .chain(restartable_inits)
        .flat_map(|c| c.ports.iter())
        .find(|p| p.name == name && proto_or_tcp(&p.protocol) == proto)
        .map(|p| p.container_port)
}

/// Upstream `ShouldPodBeInEndpoints(pod, includeTerminating = true)`
/// (v1.37 `endpointslice/utils.go`): terminal Pods (`Succeeded` / `Failed`)
/// are excluded regardless of `restartPolicy`, as are Pods without an IP.
#[must_use]
pub fn pod_in_endpoints(pod: &Pod) -> bool {
    if crate::util::is_pod_terminal(pod) {
        return false;
    }
    !(pod.status.pod_ip.is_empty() && pod.status.pod_ips.is_empty())
}

fn pod_addresses(pod: &Pod, address_type: &str) -> Vec<String> {
    let want_v6 = address_type == "IPv6";
    let mut ips: Vec<String> = pod
        .status
        .pod_ips
        .iter()
        .map(|p| p.ip.clone())
        .filter(|ip| ip.contains(':') == want_v6)
        .collect();
    if ips.is_empty() && pod.status.pod_ips.is_empty() && pod.status.pod_ip.contains(':') == want_v6
    {
        ips.push(pod.status.pod_ip.clone());
    }
    ips.truncate(1);
    ips
}

fn endpoint_ports(pod: &Pod, svc: &Service) -> Vec<EndpointPort> {
    svc.spec
        .ports
        .iter()
        .filter_map(|sp| {
            find_port(pod, sp).map(|port| EndpointPort {
                name: Some(sp.name.clone()),
                protocol: Some(proto_or_tcp(&sp.protocol).to_owned()),
                port: Some(port),
                app_protocol: sp.app_protocol.clone(),
            })
        })
        .collect()
}

/// Upstream `podToEndpoint`.
#[must_use]
pub fn pod_to_endpoint(
    pod: &Pod,
    svc: &Service,
    node: Option<&Node>,
    address_type: &str,
) -> Endpoint {
    // `serving` always reflects actual Pod readiness; `publishNotReadyAddresses`
    // only forces `ready` (upstream `podToEndpoint`).
    let serving = is_pod_ready(pod);
    let terminating = pod.metadata.deletion_timestamp.is_some();
    let ready = svc.spec.publish_not_ready_addresses || (serving && !terminating);
    let zone = node
        .and_then(|n| n.metadata.label(ZONE_LABEL))
        .filter(|z| !z.is_empty());
    let hostname = (!pod.spec.hostname.is_empty() && pod.spec.subdomain == svc.metadata.name)
        .then(|| pod.spec.hostname.clone());
    let hints = endpoint_hints(svc, pod, zone);
    Endpoint {
        addresses: Some(pod_addresses(pod, address_type)),
        conditions: EndpointConditions {
            ready: Some(ready),
            serving: Some(serving),
            terminating: Some(terminating),
        },
        hostname,
        target_ref: Some(Box::new(ObjectReference {
            kind: "Pod".to_owned(),
            namespace: pod.metadata.namespace.clone(),
            name: pod.metadata.name.clone(),
            uid: pod.metadata.uid.clone(),
            ..ObjectReference::default()
        })),
        deprecated_topology: None,
        node_name: (!pod.spec.node_name.is_empty()).then(|| pod.spec.node_name.clone()),
        zone: zone.map(str::to_owned),
        hints,
    }
}

/// Computes `EndpointHints` from `Service.spec.trafficDistribution` (KEP-4444 /
/// KEP-3015: `PreferSameNode`, `PreferSameZone`, `PreferClose`) or the legacy
/// `service.kubernetes.io/topology-mode: Auto` annotation.
fn endpoint_hints(svc: &Service, pod: &Pod, zone: Option<&str>) -> Option<Box<EndpointHints>> {
    let dist = svc.spec.traffic_distribution.as_deref();
    let legacy_auto = dist.is_none()
        && svc
            .metadata
            .annotations
            .as_ref()
            .and_then(|a| {
                a.get("service.kubernetes.io/topology-mode")
                    .or_else(|| a.get("service.kubernetes.io/topology-aware-hints"))
            })
            .is_some_and(|v| v.eq_ignore_ascii_case("Auto"));
    match dist {
        Some("PreferSameNode") => {
            let for_nodes = if pod.spec.node_name.is_empty() {
                Vec::new()
            } else {
                vec![ForNode {
                    name: pod.spec.node_name.clone(),
                }]
            };
            let for_zones = zone
                .map(|z| vec![ForZone { name: z.to_owned() }])
                .unwrap_or_default();
            if for_nodes.is_empty() && for_zones.is_empty() {
                None
            } else {
                Some(Box::new(EndpointHints {
                    for_zones,
                    for_nodes,
                }))
            }
        }
        Some("PreferSameZone" | "PreferClose") => zone.map(|z| {
            Box::new(EndpointHints {
                for_zones: vec![ForZone { name: z.to_owned() }],
                for_nodes: Vec::new(),
            })
        }),
        _ if legacy_auto => zone.map(|z| {
            Box::new(EndpointHints {
                for_zones: vec![ForZone { name: z.to_owned() }],
                for_nodes: Vec::new(),
            })
        }),
        _ => None,
    }
}

/// One desired slice: `(addressType, ports, endpoints)`.
#[derive(Clone, Debug, PartialEq)]
pub struct DesiredSlice {
    /// `IPv4` / `IPv6`.
    pub address_type: &'static str,
    /// Port set shared by every endpoint in this slice.
    pub ports: Vec<EndpointPort>,
    /// At most `max_endpoints_per_slice` endpoints.
    pub endpoints: Vec<Endpoint>,
}

/// Computes the full desired slice set for `svc` over `pods`.
///
/// `node_of` resolves a Pod's `spec.nodeName`; unless the Service sets
/// `publishNotReadyAddresses`, a Pod whose Node does not exist — including a
/// Pod with an empty / unset `spec.nodeName`, whose Node lookup can never
/// succeed — is skipped (upstream `reconciler.go`: the Service is retried
/// while the endpoint is left out). Use [`desired_slices_checked`] to learn
/// whether any Pod was skipped.
#[must_use]
pub fn desired_slices(
    svc: &Service,
    pods: &[Arc<PodObj>],
    node_of: &dyn Fn(&str) -> Option<Arc<NodeObj>>,
    max_per_slice: usize,
) -> Vec<DesiredSlice> {
    desired_slices_checked(svc, pods, node_of, max_per_slice).0
}

/// [`desired_slices`] plus the number of Pods skipped because their Node is
/// missing.
#[must_use]
pub fn desired_slices_checked(
    svc: &Service,
    pods: &[Arc<PodObj>],
    node_of: &dyn Fn(&str) -> Option<Arc<NodeObj>>,
    max_per_slice: usize,
) -> (Vec<DesiredSlice>, usize) {
    let max = max_per_slice.clamp(1, MAX_ENDPOINTS_PER_SLICE_LIMIT);
    let selector = svc.spec.selector.clone().unwrap_or_default();
    let mut members: Vec<&Arc<PodObj>> = pods
        .iter()
        .filter(|p| p.metadata.namespace == svc.metadata.namespace)
        .filter(|p| labels_contain(p.metadata.labels_or_empty(), &selector))
        .filter(|p| pod_in_endpoints(p))
        .collect();
    let mut missing_node = 0usize;
    if !svc.spec.publish_not_ready_addresses {
        members.retain(|p| {
            let missing = p.spec.node_name.is_empty() || node_of(&p.spec.node_name).is_none();
            missing_node += usize::from(missing);
            !missing
        });
    }
    members.sort_by(|a, b| a.metadata.name.cmp(&b.metadata.name));
    let mut out = Vec::new();
    for address_type in address_types(svc) {
        let mut groups: Vec<(Vec<EndpointPort>, Vec<Endpoint>)> = Vec::new();
        for pod in &members {
            if pod_addresses(pod, address_type).is_empty() {
                continue;
            }
            let node = node_of(&pod.spec.node_name);
            let ep = pod_to_endpoint(pod, svc, node.as_deref().map(|n| &n.0), address_type);
            let ports = endpoint_ports(pod, svc);
            match groups.iter_mut().find(|(p, _)| *p == ports) {
                Some((_, eps)) => eps.push(ep),
                None => groups.push((ports, vec![ep])),
            }
        }
        if groups.is_empty() {
            out.push(DesiredSlice {
                address_type,
                ports: Vec::new(),
                endpoints: Vec::new(),
            });
            continue;
        }
        for (ports, eps) in groups {
            for chunk in eps.chunks(max) {
                out.push(DesiredSlice {
                    address_type,
                    ports: ports.clone(),
                    endpoints: chunk.to_vec(),
                });
            }
        }
    }
    (out, missing_node)
}

fn slice_labels(svc: &Service) -> BTreeMap<String, String> {
    let mut labels: BTreeMap<String, String> = svc
        .metadata
        .labels
        .iter()
        .flatten()
        .filter(|(k, _)| k.as_str() != SERVICE_NAME_LABEL && k.as_str() != MANAGED_BY_LABEL)
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    labels.insert(SERVICE_NAME_LABEL.to_owned(), svc.metadata.name.clone());
    labels.insert(MANAGED_BY_LABEL.to_owned(), MANAGED_BY_VALUE.to_owned());
    if svc.spec.cluster_ip == "None" {
        labels.insert(HEADLESS_LABEL.to_owned(), String::new());
    }
    labels
}

fn slice_matches(
    slice: &EndpointSlice,
    want: &DesiredSlice,
    labels: &BTreeMap<String, String>,
    svc_uid: &str,
) -> bool {
    slice.address_type == want.address_type
        && slice.ports.as_deref().unwrap_or_default() == want.ports.as_slice()
        && slice.endpoints.as_deref().unwrap_or_default() == want.endpoints.as_slice()
        && slice.metadata.labels.as_ref() == Some(labels)
        && slice
            .metadata
            .owner_references
            .iter()
            .any(|r| r.uid == svc_uid && r.controller == Some(true))
}

/// `true` when `slice` is managed by this controller for some Service.
#[must_use]
pub fn is_managed_slice(slice: &EndpointSlice) -> bool {
    slice.metadata.label(MANAGED_BY_LABEL) == Some(MANAGED_BY_VALUE)
        && slice.metadata.label(SERVICE_NAME_LABEL).is_some()
}

/// Consecutive stale-cache syncs of one Service after which [`SliceTracker`]
/// stops waiting for its informer (about 20 s of rate-limited requeues), so a
/// write whose watch event never arrives cannot wedge the Service. F-133: the
/// count proves nothing about the cache, so that sync reads the Service's
/// slices from the API server instead ([`CacheView::Unproven`]).
const MAX_STALE_SYNCS: u32 = 12;

/// What [`SliceTracker::view`] says about the informer's slices of a Service.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CacheView {
    /// The cache shows every write of this controller: sync from it.
    Fresh,
    /// The cache predates one of this controller's writes: retry later.
    Stale,
    /// Still stale after [`MAX_STALE_SYNCS`] retries: sync from an
    /// authoritative list instead (never from this cache, F-133).
    Unproven,
}

/// This controller's own slice writes for one Service, not yet seen in the cache.
#[derive(Debug, Default)]
struct TrackedService {
    /// UID of the Service these writes were made for.
    service_uid: String,
    /// Slice UID -> `resourceVersion` this controller wrote (`None`: it deleted it).
    slices: BTreeMap<String, Option<u64>>,
    /// Consecutive syncs that found the cache older than these writes.
    stale_syncs: u32,
}

/// Upstream `EndpointSliceTracker` (`staging/src/k8s.io/endpointslice/
/// endpointslice_tracker.go`, `StaleSlices`): remembers the slices this
/// controller created, updated or deleted until its informer cache shows them.
///
/// F-113 (rc2 conformance, `endpointslice.go:776`): without it a sync that runs
/// before the watch delivered the controller's own create sees the slice
/// missing and creates it again, publishing duplicate endpoints for one Pod
/// while another Pod's slice is still missing.
#[derive(Debug, Default)]
struct SliceTracker(Mutex<BTreeMap<ObjectKey, TrackedService>>);

/// A numeric `resourceVersion` (`None` when unset or opaque).
fn slice_rv(slice: &EndpointSlice) -> Option<u64> {
    slice.metadata.resource_version.parse().ok()
}

impl SliceTracker {
    fn with<R>(&self, f: impl FnOnce(&mut BTreeMap<ObjectKey, TrackedService>) -> R) -> R {
        f(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Records a slice this controller created or updated for the Service
    /// `service_uid` (as the server returned it).
    fn wrote(&self, key: &ObjectKey, service_uid: &str, slice: &EndpointSlice) {
        if let (Some(rv), false) = (slice_rv(slice), slice.metadata.uid.is_empty()) {
            self.with(|m| {
                let t = m.entry(key.clone()).or_default();
                service_uid.clone_into(&mut t.service_uid);
                t.slices.insert(slice.metadata.uid.clone(), Some(rv));
            });
        }
    }

    /// Records a slice this controller deleted.
    fn deleted(&self, key: &ObjectKey, service_uid: &str, slice: &EndpointSlice) {
        if !slice.metadata.uid.is_empty() {
            self.with(|m| {
                let t = m.entry(key.clone()).or_default();
                service_uid.clone_into(&mut t.service_uid);
                t.slices.insert(slice.metadata.uid.clone(), None);
            });
        }
    }

    /// The informer observed `slice`'s deletion (upstream `HandleDeletion`).
    fn observed_deletion(&self, slice: &EndpointSlice) {
        let Some(key) = slice_service_key(slice) else {
            return;
        };
        self.with(|m| {
            if let Some(t) = m.get_mut(&key) {
                t.slices.remove(&slice.metadata.uid);
                if t.slices.is_empty() {
                    m.remove(&key);
                }
            }
        });
    }

    /// F-133: an authoritative list of `key`'s slices replaced the cache for
    /// one sync. The cache must show exactly those (at least at their listed
    /// revisions) before a later sync trusts it again, so its stale absence
    /// can never re-create one of them; earlier writes the list supersedes are
    /// dropped and the stale count restarts.
    fn track_listed(&self, key: &ObjectKey, service_uid: &str, listed: &[Arc<SliceObj>]) {
        self.with(|m| {
            let slices: BTreeMap<String, Option<u64>> = listed
                .iter()
                .filter(|s| !s.metadata.uid.is_empty())
                .filter_map(|s| Some((s.metadata.uid.clone(), Some(slice_rv(s)?))))
                .collect();
            if slices.is_empty() {
                m.remove(key);
            } else {
                let t = m.entry(key.clone()).or_default();
                service_uid.clone_into(&mut t.service_uid);
                t.slices = slices;
                t.stale_syncs = 0;
            }
        });
    }

    /// Drops everything tracked for `key` (its Service is gone).
    fn forget(&self, key: &ObjectKey) {
        self.with(|m| m.remove(key));
    }

    /// Whether `cached` (the informer's slices of `key`) shows this
    /// controller's own writes. Writes the cache already shows are pruned; the
    /// rest stay tracked (also when [`CacheView::Unproven`]: the caller then
    /// syncs from an authoritative list and [`Self::track_listed`]s it).
    ///
    /// Writes made for another `service_uid` are dropped first (v1.38
    /// `StaleSlices`): the garbage collector deletes the slices of a Service
    /// that was deleted and recreated, so waiting for the cache to show them
    /// would only hold the new Service back.
    fn view(&self, key: &ObjectKey, service_uid: &str, cached: &[Arc<SliceObj>]) -> CacheView {
        self.with(|m| {
            let Some(t) = m.get_mut(key) else {
                return CacheView::Fresh;
            };
            if t.service_uid != service_uid {
                if !t.service_uid.is_empty() && !service_uid.is_empty() {
                    m.remove(key);
                    return CacheView::Fresh;
                }
                service_uid.clone_into(&mut t.service_uid);
            }
            let mut stale = false;
            t.slices.retain(|uid, wrote| {
                let seen = cached.iter().find(|s| s.metadata.uid == *uid);
                let pending = match (*wrote, seen) {
                    // Shown once the cache holds at least the written revision.
                    (Some(rv), Some(s)) => slice_rv(s).is_some_and(|c| c < rv),
                    (Some(_), None) | (None, Some(_)) => true,
                    (None, None) => false,
                };
                stale |= pending;
                pending
            });
            if !stale {
                m.remove(key);
                return CacheView::Fresh;
            }
            t.stale_syncs += 1;
            if t.stale_syncs > MAX_STALE_SYNCS {
                return CacheView::Unproven;
            }
            CacheView::Stale
        })
    }
}

/// `EndpointSlice` reconciler.
pub struct EndpointSliceController<C, S> {
    ctx: ControllerContext<C, S>,
    svc_lister: Lister<SvcObj>,
    pod_lister: Lister<PodObj>,
    node_lister: Lister<NodeObj>,
    slice_lister: Lister<SliceObj>,
    max_per_slice: usize,
    tracker: Arc<SliceTracker>,
}

impl<C, S> core::fmt::Debug for EndpointSliceController<C, S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EndpointSliceController")
            .field("max_per_slice", &self.max_per_slice)
            .finish_non_exhaustive()
    }
}

fn map_pod_event(svc_lister: &Lister<SvcObj>, event: &InformerEvent<PodObj>) -> Vec<ObjectKey> {
    let new_pod = event.object();
    let new_labels = new_pod.metadata.labels_or_empty();
    let old_labels = event
        .old_object()
        .map(|old| old.metadata.labels_or_empty())
        .filter(|old| *old != new_labels);
    svc_lister
        .list_namespace(&new_pod.metadata.namespace)
        .iter()
        .filter(|s| service_wants_slices(s))
        .filter(|s| {
            s.spec.selector.as_ref().is_some_and(|sel| {
                labels_contain(new_labels, sel)
                    || old_labels.is_some_and(|old| labels_contain(old, sel))
            })
        })
        .map(|s| ObjectKey::namespaced(&s.metadata.namespace, &s.metadata.name))
        .collect()
}

/// Node add / delete (and label changes, which carry the endpoint `zone`)
/// requeue every Service selecting a Pod scheduled to that Node, so deleting
/// a Node removes its stale endpoints and a late Node re-admits them.
fn map_node_event(
    svc_lister: &Lister<SvcObj>,
    pod_lister: &Lister<PodObj>,
    event: &InformerEvent<NodeObj>,
) -> Vec<ObjectKey> {
    let relevant = match event {
        InformerEvent::Added(_) | InformerEvent::Deleted(_) => true,
        InformerEvent::Modified { old, new } => old.metadata.labels != new.metadata.labels,
        InformerEvent::Resync(_) => false,
    };
    if !relevant {
        return Vec::new();
    }
    let node = event.object().metadata.name.as_str();
    let pods: Vec<Arc<PodObj>> = if let Ok(indexed) = pod_lister.by_index(POD_NODE_NAME_INDEX, node)
    {
        indexed
    } else {
        pod_lister
            .list_all()
            .into_iter()
            .filter(|p| p.spec.node_name == node)
            .collect()
    };
    if pods.is_empty() {
        return Vec::new();
    }
    let mut svcs_by_ns: HashMap<&str, Vec<Arc<SvcObj>>> = HashMap::new();
    let mut keys: Vec<ObjectKey> = Vec::new();
    for pod in &pods {
        let ns = pod.metadata.namespace.as_str();
        let svcs = svcs_by_ns
            .entry(ns)
            .or_insert_with(|| svc_lister.list_namespace(ns));
        let labels = pod.metadata.labels_or_empty();
        for s in svcs {
            if service_wants_slices(s)
                && s.spec
                    .selector
                    .as_ref()
                    .is_some_and(|sel| labels_contain(labels, sel))
            {
                let k = ObjectKey::namespaced(&s.metadata.namespace, &s.metadata.name);
                if !keys.contains(&k) {
                    keys.push(k);
                }
            }
        }
    }
    keys
}

fn slice_service_key(slice: &EndpointSlice) -> Option<ObjectKey> {
    let svc = slice.metadata.label(SERVICE_NAME_LABEL)?;
    Some(ObjectKey::namespaced(&slice.metadata.namespace, svc))
}

/// Upstream `onEndpointSliceAdd/Update/Delete`: on update, when the
/// `kubernetes.io/service-name` label changed, BOTH the previous and the new
/// Service are enqueued; when `managed-by` changed (e.g. away from this
/// controller) the previously associated Service is enqueued so it
/// immediately recreates its slices.
fn map_slice_event(event: &InformerEvent<SliceObj>) -> Vec<ObjectKey> {
    let slice = event.object();
    let mut keys = Vec::new();
    if let Some(old) = event.old_object() {
        let svc_changed =
            old.metadata.label(SERVICE_NAME_LABEL) != slice.metadata.label(SERVICE_NAME_LABEL);
        let managed_changed = is_managed_slice(old) != is_managed_slice(slice)
            || old.metadata.label(MANAGED_BY_LABEL) != slice.metadata.label(MANAGED_BY_LABEL);
        if svc_changed || managed_changed {
            keys.extend(slice_service_key(slice));
            keys.extend(slice_service_key(old));
            keys.dedup();
            return keys;
        }
    }
    if is_managed_slice(slice) {
        keys.extend(slice_service_key(slice));
    }
    keys
}

impl<C, S> EndpointSliceController<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    /// Creates the reconciler over shared informers.
    #[must_use]
    pub fn new(
        ctx: ControllerContext<C, S>,
        svc_informer: &SharedIndexInformer<SvcObj>,
        pod_informer: &SharedIndexInformer<PodObj>,
        node_informer: &SharedIndexInformer<NodeObj>,
        slice_informer: &SharedIndexInformer<SliceObj>,
        max_per_slice: usize,
    ) -> Self {
        ensure_pod_node_name_index(pod_informer);
        if let Ok(def) = IndexDef::new(
            ENDPOINT_SLICE_SERVICE_NAME_INDEX,
            |slice: &SliceObj, out| {
                if let Some(svc) = slice.metadata.label(SERVICE_NAME_LABEL) {
                    out.push(format!("{}/{svc}", slice.metadata.namespace));
                }
            },
        ) {
            drop(slice_informer.add_index(def));
        }
        Self {
            ctx,
            svc_lister: svc_informer.lister(),
            pod_lister: pod_informer.lister(),
            node_lister: node_informer.lister(),
            slice_lister: slice_informer.lister(),
            max_per_slice: max_per_slice.clamp(1, MAX_ENDPOINTS_PER_SLICE_LIMIT),
            tracker: Arc::default(),
        }
    }

    /// Builds the informer-wired [`Controller`].
    pub fn into_controller(
        self,
        config: ControllerConfig,
        svc_informer: &SharedIndexInformer<SvcObj>,
        pod_informer: &SharedIndexInformer<PodObj>,
        node_informer: &SharedIndexInformer<NodeObj>,
        slice_informer: &SharedIndexInformer<SliceObj>,
    ) -> Result<Controller<ObjectKey, Self>, ControllerError> {
        let svc_lister = self.svc_lister.clone();
        let (node_svcs, node_pods) = (self.svc_lister.clone(), self.pod_lister.clone());
        let tracker = Arc::clone(&self.tracker);
        let ctrl = Controller::new(self, config)?;
        ctrl.watch_informer_keys(svc_informer);
        ctrl.watch_informer_many(pod_informer, move |ev| map_pod_event(&svc_lister, ev));
        ctrl.watch_informer_many(slice_informer, move |ev| {
            if let InformerEvent::Deleted(slice) = ev {
                tracker.observed_deletion(slice);
            }
            map_slice_event(ev)
        });
        ctrl.watch_informer_many(node_informer, move |ev| {
            map_node_event(&node_svcs, &node_pods, ev)
        });
        Ok(ctrl)
    }

    /// The Service's managed slices as the API server holds them now (a
    /// consistent list, F-133).
    async fn live_slices(&self, key: &ObjectKey) -> Result<Vec<Arc<SliceObj>>, ControllerError> {
        let opts = ListOptions {
            label_selector: format!(
                "{MANAGED_BY_LABEL}={MANAGED_BY_VALUE},{SERVICE_NAME_LABEL}={}",
                key.name()
            ),
            ..ListOptions::default()
        };
        let list = self
            .ctx
            .client
            .list_typed::<SliceObj>(
                &self.ctx.request,
                NamespaceScope::namespaced(key.namespace().to_owned()),
                &opts,
            )
            .await?;
        Ok(list
            .items
            .into_iter()
            .filter(|s| {
                is_managed_slice(s) && s.metadata.label(SERVICE_NAME_LABEL) == Some(key.name())
            })
            .map(Arc::new)
            .collect())
    }

    fn existing_slices(&self, ns: &str, svc_name: &str) -> Vec<Arc<SliceObj>> {
        let idx_key = format!("{ns}/{svc_name}");
        if let Ok(indexed) = self
            .slice_lister
            .by_index(ENDPOINT_SLICE_SERVICE_NAME_INDEX, &idx_key)
        {
            return indexed
                .into_iter()
                .filter(|s| {
                    s.metadata.namespace == ns
                        && is_managed_slice(s)
                        && s.metadata.label(SERVICE_NAME_LABEL) == Some(svc_name)
                })
                .collect();
        }
        self.slice_lister
            .list_namespace(ns)
            .into_iter()
            .filter(|s| {
                is_managed_slice(s) && s.metadata.label(SERVICE_NAME_LABEL) == Some(svc_name)
            })
            .collect()
    }

    /// Deletes a stale slice pinned to exactly the observed object (`uid`
    /// AND `resourceVersion`), so neither a same-name slice recreated after
    /// the cache snapshot nor a slice whose `managed-by` / `service-name`
    /// labels were rewritten under the same UID is ever deleted. `Ok(false)`
    /// on `409` (changed since observed): the caller requeues and re-evaluates
    /// ownership from fresh state.
    async fn delete_slice(&self, slice: &EndpointSlice) -> Result<bool, ControllerError> {
        let opts = observed_delete_options(&slice.metadata);
        match self
            .ctx
            .sink
            .delete_typed::<SliceObj>(
                &self.ctx.request,
                NamespaceScope::namespaced(slice.metadata.namespace.clone()),
                &slice.metadata.name,
                &opts,
            )
            .await
        {
            Ok(_) => Ok(true),
            Err(e) if is_not_found(&e) => Ok(true),
            Err(e) if is_conflict(&e) => Ok(false),
            Err(e) => Err(e),
        }
    }

    fn build_slice(
        &self,
        svc: &Service,
        want: &DesiredSlice,
        labels: &BTreeMap<String, String>,
    ) -> EndpointSlice {
        let mut slice = EndpointSlice::default();
        slice.metadata.namespace.clone_from(&svc.metadata.namespace);
        slice.metadata.generate_name = format!("{}-", svc.metadata.name);
        slice.metadata.labels = Some(labels.clone());
        slice.metadata.owner_references = vec![new_controller_ref(svc)];
        want.address_type.clone_into(&mut slice.address_type);
        slice.endpoints = Some(want.endpoints.clone());
        slice.ports = Some(want.ports.clone());
        slice
    }

    async fn sync(&self, key: &ObjectKey) -> Result<ReconcileAction, ControllerError> {
        let existing = self.existing_slices(key.namespace(), key.name());
        let svc = self
            .svc_lister
            .get(key.namespace(), key.name())
            .filter(|s| s.metadata.deletion_timestamp.is_none() && service_wants_slices(s));
        let Some(svc) = svc else {
            self.tracker.forget(key);
            let mut action = ReconcileAction::Done;
            for slice in &existing {
                if !self.delete_slice(slice).await? {
                    action = ReconcileAction::Requeue;
                }
            }
            return Ok(action);
        };
        let existing = match self.tracker.view(key, &svc.metadata.uid, &existing) {
            CacheView::Fresh => existing,
            // Upstream `NewStaleInformerCache`: retry (rate-limited) once the
            // informer shows this controller's own last writes.
            CacheView::Stale => return Ok(ReconcileAction::Requeue),
            // F-133: a cache that never caught up is never proof that a slice
            // is missing; this sync works from the API server's current list
            // (a failed list retries, creating nothing).
            CacheView::Unproven => {
                let live = self.live_slices(key).await?;
                self.tracker.track_listed(key, &svc.metadata.uid, &live);
                live
            }
        };
        let pods = map_selector_to_soa(svc.spec.selector.as_ref())
            .map(|sel| {
                self.pod_lister
                    .list_namespace_by_selector(key.namespace(), &sel)
            })
            .unwrap_or_default();
        let node_lister = &self.node_lister;
        let node_of = |name: &str| -> Option<Arc<NodeObj>> {
            if name.is_empty() {
                None
            } else {
                node_lister.get_cluster(name)
            }
        };
        let (desired, missing_node) =
            desired_slices_checked(&svc, &pods, &node_of, self.max_per_slice);
        let labels = slice_labels(&svc);
        let uid = svc.metadata.uid.as_str();

        // 1. Keep exact matches untouched.
        let mut unmatched_existing: Vec<Arc<SliceObj>> = Vec::new();
        let mut pending: Vec<&DesiredSlice> = desired.iter().collect();
        for slice in existing {
            if let Some(pos) = pending
                .iter()
                .position(|w| slice_matches(&slice, w, &labels, uid))
            {
                pending.swap_remove(pos);
            } else {
                unmatched_existing.push(slice);
            }
        }
        // 2. Reuse remaining existing slices of the same address type in place.
        let mut to_create = Vec::new();
        for want in pending {
            let reuse = unmatched_existing
                .iter()
                .position(|s| s.address_type == want.address_type);
            match reuse {
                Some(pos) => {
                    let current = unmatched_existing.swap_remove(pos);
                    let mut updated = (*current).clone();
                    updated.metadata.labels = Some(labels.clone());
                    updated.metadata.owner_references = vec![new_controller_ref(&svc.0)];
                    updated.endpoints = Some(want.endpoints.clone());
                    updated.ports = Some(want.ports.clone());
                    // Upstream controller bootstrap RBAC grants `update` without `patch`.
                    let written = match self
                        .ctx
                        .sink
                        .update_typed(
                            &self.ctx.request,
                            &updated,
                            &rk_client_api::UpdateOptions::default(),
                        )
                        .await
                    {
                        Ok(w) => w,
                        Err(e) if is_conflict(&e) => return Ok(ReconcileAction::Requeue),
                        Err(e) => return Err(e),
                    };
                    self.tracker.wrote(key, uid, &written);
                }
                None => to_create.push(want),
            }
        }
        // 3. Create missing slices, then delete stale ones.
        for want in to_create {
            let slice = Kube::new(self.build_slice(&svc, want, &labels));
            let written = match self
                .ctx
                .sink
                .create_typed(&self.ctx.request, &slice, &CreateOptions::default())
                .await
            {
                Ok(w) => w,
                Err(e) if is_conflict(&e) => return Ok(ReconcileAction::Requeue),
                Err(e) => return Err(e),
            };
            self.tracker.wrote(key, uid, &written);
        }
        let mut action = ReconcileAction::Done;
        for stale in unmatched_existing {
            if self.delete_slice(&stale).await? {
                self.tracker.deleted(key, uid, &stale);
            } else {
                // Changed since observed: re-evaluate ownership next sync.
                action = ReconcileAction::Requeue;
            }
        }
        if missing_node > 0 {
            // Upstream returns an error so the Service is retried until the
            // Node shows up (or the Pod is garbage-collected).
            return Err(ControllerError::reconcile(format!(
                "skipped {missing_node} Pod(s) for Service {}/{}: Node not found",
                svc.metadata.namespace, svc.metadata.name
            )));
        }
        Ok(action)
    }
}

impl<C, S> Reconciler<ObjectKey> for EndpointSliceController<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    async fn reconcile(
        &self,
        key: ObjectKey,
        _ctx: &ReconcileContext,
    ) -> Result<ReconcileAction, ControllerError> {
        self.sync(&key).await
    }
}

/// Identity of the standalone EndpointSlice controller
/// ([`run_endpointslice_controller`]; upstream's
/// `system:controller:endpointslice-controller`).
pub const ENDPOINTSLICE_CONTROLLER_USER: &str = "system:controller:endpointslice-controller";

/// The standalone EndpointSlice controller's request identity.
#[must_use]
pub fn endpointslice_controller_identity() -> rk_client_api::Identity {
    let mut id = rk_client_api::Identity::new(ENDPOINTSLICE_CONTROLLER_USER);
    id.groups = vec!["system:authenticated".to_owned()];
    id
}

/// Runs ONLY the EndpointSlice controller as `request` until `shutdown`:
/// informers for exactly the four kinds it reads (Services, Pods, Nodes,
/// EndpointSlices) and an unfenced live write sink, so the identity needs
/// nothing beyond upstream's `system:controller:endpointslice-controller`
/// role (unlike [`crate::ControllerManager`], which always caches Secrets,
/// ConfigMaps, … for its other controllers). `ready_tx` reports whether
/// the initial cache sync succeeded.
pub async fn run_endpointslice_controller<C>(
    client: C,
    request: rk_client_api::RequestContext,
    workers: usize,
    ready_tx: Option<tokio::sync::oneshot::Sender<bool>>,
    mut shutdown: rk_informer::ShutdownSignal,
) where
    C: RkClient + Clone + Send + Sync + 'static,
{
    let base_cfg = rk_informer::InformerConfig::new()
        .with_request_context(request.clone())
        .with_strip_managed_fields(true);
    let factory =
        rk_informer::SharedInformerFactory::with_default_config(client.clone(), base_cfg.clone());
    let built = (|| -> Result<_, ControllerError> {
        let strip_pod = Arc::new(|pod: &mut PodObj| {
            let p = &mut pod.0;
            p.metadata.managed_fields = Vec::new();
            p.metadata.annotations = None;
            p.metadata.owner_references = Vec::new();
            p.metadata.finalizers = Vec::new();

            let node_name = core::mem::take(&mut p.spec.node_name);
            let hostname = core::mem::take(&mut p.spec.hostname);
            let subdomain = core::mem::take(&mut p.spec.subdomain);
            let restart_policy = core::mem::take(&mut p.spec.restart_policy);
            let containers = p.spec.containers.take().map(|cs| {
                cs.into_iter()
                    .filter(|c| !c.ports.is_empty())
                    .map(|c| rk_api_core::Container {
                        ports: c.ports,
                        ..rk_api_core::Container::default()
                    })
                    .collect::<Vec<_>>()
            });
            let init_containers = core::mem::take(&mut p.spec.init_containers)
                .into_iter()
                .filter(|c| c.restart_policy.as_deref() == Some("Always") && !c.ports.is_empty())
                .map(|c| rk_api_core::Container {
                    ports: c.ports,
                    restart_policy: c.restart_policy,
                    ..rk_api_core::Container::default()
                })
                .collect::<Vec<_>>();
            p.spec = rk_api_core::PodSpec {
                node_name,
                hostname,
                subdomain,
                restart_policy,
                containers,
                init_containers,
                ..rk_api_core::PodSpec::default()
            };

            let phase = core::mem::take(&mut p.status.phase);
            let pod_ip = core::mem::take(&mut p.status.pod_ip);
            let pod_ips = core::mem::take(&mut p.status.pod_ips);
            let mut conditions = core::mem::take(&mut p.status.conditions);
            conditions.retain(|c| c.type_ == "Ready");
            p.status = rk_api_core::PodStatus {
                phase,
                pod_ip,
                pod_ips,
                conditions,
                ..rk_api_core::PodStatus::default()
            };
        });
        let strip_node = Arc::new(|node: &mut NodeObj| {
            let n = &mut node.0;
            n.metadata.managed_fields = Vec::new();
            n.metadata.annotations = None;
            n.metadata.owner_references = Vec::new();
            n.metadata.finalizers = Vec::new();
            n.spec = Default::default();
            n.status = Default::default();
        });
        let (svcs, pods, nodes, slices) = (
            factory.informer::<SvcObj>()?,
            factory.informer_with_transform::<PodObj>(base_cfg.clone(), strip_pod)?,
            factory.informer_with_transform::<NodeObj>(base_cfg, strip_node)?,
            factory.informer::<SliceObj>()?,
        );
        let ctx = ControllerContext::new(
            client.clone(),
            rk_controller_runtime::LiveWriteSink::new(client.clone()),
            request,
            rk_controller_runtime::RuntimeClock::System,
        );
        EndpointSliceController::new(
            ctx,
            &svcs,
            &pods,
            &nodes,
            &slices,
            DEFAULT_MAX_ENDPOINTS_PER_SLICE,
        )
        .into_controller(
            ControllerConfig::new("endpointslice").with_max_concurrent_reconciles(workers.max(1)),
            &svcs,
            &pods,
            &nodes,
            &slices,
        )
    })();
    let started = match built {
        Ok(ctrl) => factory.start().ok().map(|h| (ctrl, h)),
        Err(_) => None,
    };
    let Some((ctrl, handle)) = started else {
        if let Some(tx) = ready_tx {
            let _sent = tx.send(false);
        }
        return;
    };
    let synced = tokio::select! {
        () = shutdown.cancelled() => false,
        res = handle.wait_for_cache_sync() => res.is_ok(),
    };
    if let Some(tx) = ready_tx {
        let _sent = tx.send(synced);
    }
    if synced {
        let _stats = ctrl.run(shutdown).await;
    }
    handle.shutdown_and_join().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_api_core::{Container, ContainerPort, PodIP};
    use rk_api_meta::IntOrString;

    fn svc(selector: &[(&str, &str)]) -> Service {
        let mut s = Service::default();
        s.metadata.name = "web".to_owned();
        s.metadata.namespace = "ns".to_owned();
        s.spec.selector = Some(
            selector
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
        );
        s.spec.cluster_ip = "10.0.0.1".to_owned();
        s.spec.ports.push(ServicePort {
            name: "http".to_owned(),
            protocol: "TCP".to_owned(),
            port: 80,
            target_port: IntOrString::from("web"),
            ..ServicePort::default()
        });
        s
    }

    fn pod(name: &str, ip: &str, ready: bool, port: Option<i32>) -> Arc<PodObj> {
        let mut p = Pod::default();
        p.metadata.name = name.to_owned();
        p.metadata.namespace = "ns".to_owned();
        p.metadata.labels = Some([("app".to_owned(), "web".to_owned())].into());
        p.spec.node_name = "n1".to_owned();
        p.status.pod_ip = ip.to_owned();
        p.status.pod_ips = vec![PodIP { ip: ip.to_owned() }];
        let mut c = Container::default();
        if let Some(port) = port {
            c.ports.push(ContainerPort {
                name: "web".to_owned(),
                container_port: port,
                protocol: "TCP".to_owned(),
                ..ContainerPort::default()
            });
        }
        p.spec.containers = Some(vec![c]);
        if ready {
            p.status.conditions.push(rk_api_core::PodCondition {
                type_: "Ready".to_owned(),
                status: "True".to_owned(),
                ..Default::default()
            });
        }
        Arc::new(Kube(p))
    }

    /// Resolves only Node `n1`.
    fn n1(name: &str) -> Option<Arc<NodeObj>> {
        (name == "n1").then(|| {
            let mut n = Node::default();
            n.metadata.name = "n1".to_owned();
            Arc::new(Kube(n))
        })
    }

    #[test]
    fn groups_by_ports_and_chunks() {
        let s = svc(&[("app", "web")]);
        let pods: Vec<_> = (0..5)
            .map(|i| {
                pod(
                    &format!("p{i}"),
                    &format!("10.1.0.{i}"),
                    i % 2 == 0,
                    Some(8080),
                )
            })
            .chain(core::iter::once(pod(
                "other-port",
                "10.1.0.9",
                true,
                Some(9090),
            )))
            .chain(core::iter::once(pod("no-port", "10.1.0.10", true, None)))
            .collect();
        let out = desired_slices(&s, &pods, &n1, 2);
        // 5 pods on 8080 -> 3 slices (2,2,1); 1 pod on 9090; 1 pod with no ports.
        assert_eq!(out.len(), 5);
        assert!(
            out.iter()
                .all(|d| d.address_type == "IPv4" && d.endpoints.len() <= 2)
        );
        let ready: Vec<bool> = out
            .iter()
            .flat_map(|d| d.endpoints.iter())
            .filter_map(|e| e.conditions.ready)
            .collect();
        assert_eq!(ready.iter().filter(|r| **r).count(), 5);
    }

    #[test]
    fn publish_not_ready_marks_ready() {
        let mut s = svc(&[("app", "web")]);
        s.spec.publish_not_ready_addresses = true;
        let p = pod("p", "10.0.0.5", false, Some(1));
        let ep = pod_to_endpoint(&p, &s, None, "IPv4");
        assert_eq!(ep.conditions.ready, Some(true));
        // `serving` tracks real readiness, never forced by publishNotReady.
        assert_eq!(ep.conditions.serving, Some(false));
        assert_eq!(ep.conditions.terminating, Some(false));
    }

    #[test]
    fn terminal_pods_excluded_regardless_of_restart_policy() {
        for policy in ["Always", "OnFailure", "Never", ""] {
            for phase_ in ["Succeeded", "Failed"] {
                let mut p = (*pod("p", "10.0.0.5", true, Some(1))).clone();
                p.spec.restart_policy = policy.to_owned();
                p.status.phase = phase_.to_owned();
                assert!(!pod_in_endpoints(&p), "{policy}/{phase_}");
            }
        }
        assert!(pod_in_endpoints(&pod("p", "10.0.0.5", true, Some(1))));
    }

    #[test]
    fn pods_on_missing_nodes_skipped_unless_publish_not_ready() {
        let mut s = svc(&[("app", "web")]);
        let mut on_ghost = (*pod("ghost", "10.0.0.7", true, Some(80))).clone();
        on_ghost.spec.node_name = "gone".to_owned();
        let pods = vec![Arc::new(on_ghost), pod("ok", "10.0.0.8", true, Some(80))];
        let (out, missing) = desired_slices_checked(&s, &pods, &n1, 100);
        assert_eq!(missing, 1);
        assert_eq!(out.iter().map(|d| d.endpoints.len()).sum::<usize>(), 1);
        s.spec.publish_not_ready_addresses = true;
        let (out, missing) = desired_slices_checked(&s, &pods, &n1, 100);
        assert_eq!(missing, 0);
        assert_eq!(out.iter().map(|d| d.endpoints.len()).sum::<usize>(), 2);
    }

    /// R2 P2-9: an IP-bearing Pod with an empty `spec.nodeName` is excluded
    /// from an ordinary Service (its Node lookup can never succeed) and the
    /// Service is retried; `publishNotReadyAddresses` still publishes it.
    #[test]
    fn r2_p2_9_ip_bearing_pod_without_node_name_is_excluded() {
        let mut s = svc(&[("app", "web")]);
        let mut unbound = (*pod("unbound", "10.0.0.9", true, Some(80))).clone();
        unbound.spec.node_name.clear();
        let pods = vec![Arc::new(unbound), pod("ok", "10.0.0.8", true, Some(80))];
        let (out, missing) = desired_slices_checked(&s, &pods, &n1, 100);
        assert_eq!(missing, 1);
        let addrs: Vec<&str> = out
            .iter()
            .flat_map(|d| d.endpoints.iter())
            .flat_map(|e| e.addresses.iter().flatten().map(String::as_str))
            .collect();
        assert_eq!(addrs, ["10.0.0.8"]);
        s.spec.publish_not_ready_addresses = true;
        let (out, missing) = desired_slices_checked(&s, &pods, &n1, 100);
        assert_eq!(missing, 0);
        assert_eq!(out.iter().map(|d| d.endpoints.len()).sum::<usize>(), 2);
    }

    fn tracked_slice(uid: &str, rv: &str) -> Arc<SliceObj> {
        let mut s = EndpointSlice::default();
        s.metadata.namespace = "default".to_owned();
        s.metadata.uid = uid.to_owned();
        s.metadata.resource_version = rv.to_owned();
        s.metadata.labels = Some(BTreeMap::from([(
            SERVICE_NAME_LABEL.to_owned(),
            "web".to_owned(),
        )]));
        Arc::new(Kube::new(s))
    }

    /// F-113: a sync never acts on a cache that predates the controller's
    /// own creates, updates or deletes; writes the cache shows (or whose
    /// deletion the informer observed) stop counting, and a write whose
    /// event never arrives stops blocking after [`MAX_STALE_SYNCS`] (then an
    /// authoritative list decides, F-133).
    #[test]
    fn f113_tracker_waits_for_the_cache_to_show_its_own_writes() {
        let t = SliceTracker::default();
        let key = ObjectKey::namespaced("default", "web");
        let (a, b) = (tracked_slice("a", "10"), tracked_slice("b", "11"));
        assert_eq!(
            t.view(&key, "svc", &[]),
            CacheView::Fresh,
            "nothing written yet"
        );

        t.wrote(&key, "svc", &a);
        t.wrote(&key, "svc", &b);
        assert_eq!(
            t.view(&key, "svc", &[]),
            CacheView::Stale,
            "own creates not cached yet"
        );
        assert_eq!(
            t.view(&key, "svc", &[Arc::clone(&a)]),
            CacheView::Stale,
            "one create still missing"
        );
        assert_eq!(
            t.view(&key, "svc", &[Arc::clone(&a), Arc::clone(&b)]),
            CacheView::Fresh
        );
        assert_eq!(
            t.view(&key, "svc", &[]),
            CacheView::Fresh,
            "shown writes are pruned"
        );

        let b12 = tracked_slice("b", "12");
        t.wrote(&key, "svc", &b12);
        assert_eq!(
            t.view(&key, "svc", &[Arc::clone(&b)]),
            CacheView::Stale,
            "cache older than the update"
        );
        assert_eq!(t.view(&key, "svc", &[Arc::clone(&b12)]), CacheView::Fresh);

        t.deleted(&key, "svc", &a);
        assert_eq!(
            t.view(&key, "svc", &[Arc::clone(&a)]),
            CacheView::Stale,
            "own delete not cached yet"
        );
        assert_eq!(t.view(&key, "svc", &[]), CacheView::Fresh);

        let c = tracked_slice("c", "20");
        t.wrote(&key, "svc", &c);
        t.observed_deletion(&c);
        assert_eq!(
            t.view(&key, "svc", &[]),
            CacheView::Fresh,
            "created then deleted before any sync"
        );

        // F-133: a lost watch event never wedges the Service, and the retry
        // limit is never taken as proof that the cache is current.
        t.wrote(&key, "svc", &tracked_slice("d", "30"));
        for _ in 0..MAX_STALE_SYNCS {
            assert_eq!(t.view(&key, "svc", &[]), CacheView::Stale);
        }
        assert_eq!(t.view(&key, "svc", &[]), CacheView::Unproven);
        assert_eq!(
            t.view(&key, "svc", &[]),
            CacheView::Unproven,
            "the write stays tracked until an authoritative list replaced the cache"
        );
        // The listed slices replace it: the still-empty cache stays untrusted.
        let d = tracked_slice("d", "31");
        t.track_listed(&key, "svc", &[Arc::clone(&d)]);
        assert_eq!(t.view(&key, "svc", &[]), CacheView::Stale);
        assert_eq!(t.view(&key, "svc", &[Arc::clone(&d)]), CacheView::Fresh);
        t.track_listed(&key, "svc", &[]);
        assert_eq!(t.view(&key, "svc", &[]), CacheView::Fresh, "nothing listed");

        // Upstream v1.38 `TestEndpointSliceTrackerStaleSlicesServiceRecreated`:
        // writes made for a Service's predecessor do not count.
        t.wrote(&key, "svc", &c);
        assert_eq!(t.view(&key, "svc", &[]), CacheView::Stale);
        assert_eq!(t.view(&key, "svc-2", &[]), CacheView::Fresh);
        t.wrote(&key, "svc-2", &tracked_slice("e", "40"));
        assert_eq!(t.view(&key, "svc-2", &[]), CacheView::Stale);
        t.forget(&key);

        t.wrote(&key, "svc", &c);
        t.forget(&key);
        assert_eq!(
            t.view(&key, "svc", &[]),
            CacheView::Fresh,
            "a deleted Service drops its writes"
        );
    }

    #[test]
    fn slice_relabel_enqueues_old_and_new_service() {
        let mut old = EndpointSlice::default();
        old.metadata.namespace = "ns".to_owned();
        old.metadata.labels = Some(
            [
                (SERVICE_NAME_LABEL.to_owned(), "a".to_owned()),
                (MANAGED_BY_LABEL.to_owned(), MANAGED_BY_VALUE.to_owned()),
            ]
            .into(),
        );
        let mut new = old.clone();
        new.metadata
            .labels
            .get_or_insert_with(BTreeMap::new)
            .insert(SERVICE_NAME_LABEL.to_owned(), "b".to_owned());
        let ev = InformerEvent::Modified {
            old: Arc::new(Kube(old.clone())),
            new: Arc::new(Kube(new)),
        };
        let keys = map_slice_event(&ev);
        assert!(keys.contains(&ObjectKey::namespaced("ns", "a")));
        assert!(keys.contains(&ObjectKey::namespaced("ns", "b")));
        // managed-by moved away from this controller: old Service still synced.
        let mut foreign = old.clone();
        foreign
            .metadata
            .labels
            .get_or_insert_with(BTreeMap::new)
            .insert(MANAGED_BY_LABEL.to_owned(), "someone-else".to_owned());
        let ev = InformerEvent::Modified {
            old: Arc::new(Kube(old)),
            new: Arc::new(Kube(foreign)),
        };
        assert_eq!(map_slice_event(&ev), vec![ObjectKey::namespaced("ns", "a")]);
    }

    #[test]
    fn headless_without_families_uses_both_types_and_placeholders() {
        let mut s = svc(&[("app", "web")]);
        s.spec.cluster_ip = "None".to_owned();
        assert_eq!(address_types(&s), ["IPv4", "IPv6"]);
        let none = |_: &str| None;
        let out = desired_slices(&s, &[], &none, 100);
        assert_eq!(out.len(), 2);
        assert!(out.iter().all(|d| d.endpoints.is_empty()));
    }

    #[test]
    fn sn5_headless_with_defaulted_ipv4_family_creates_only_ipv4_slice() {
        let mut s = svc(&[("app", "web")]);
        s.spec.cluster_ip = "None".to_owned();
        s.spec.cluster_ips = vec!["None".to_owned()];
        s.spec.ip_families = vec!["IPv4".to_owned()];
        s.spec.ip_family_policy = Some("SingleStack".to_owned());
        assert_eq!(address_types(&s), ["IPv4"]);
        let none = |_: &str| None;
        let out = desired_slices(&s, &[], &none, 100);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].address_type, "IPv4");
    }

    #[test]
    fn p1_2_legacy_headless_single_stack_without_ip_families_creates_only_ipv4_slice() {
        let mut s = svc(&[("app", "web")]);
        s.spec.cluster_ip = "None".to_owned();
        s.spec.ip_family_policy = Some("SingleStack".to_owned());
        assert!(s.spec.ip_families.is_empty());
        assert_eq!(address_types(&s), ["IPv4"]);
        let none = |_: &str| None;
        let out = desired_slices(&s, &[], &none, 100);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].address_type, "IPv4");
    }

    #[test]
    fn traffic_distribution_populates_for_nodes_and_for_zones_hints() {
        let mut s = svc(&[("app", "web")]);
        s.spec.traffic_distribution = Some("PreferSameNode".to_owned());
        let mut p = Pod::default();
        p.metadata.name = "web-0".to_owned();
        p.metadata.namespace = "ns".to_owned();
        p.spec.node_name = "node-a".to_owned();
        p.status.pod_ip = "10.0.0.2".to_owned();
        let mut n = Node::default();
        n.metadata.name = "node-a".to_owned();
        n.metadata.labels = Some(BTreeMap::from([(
            ZONE_LABEL.to_owned(),
            "zone-1".to_owned(),
        )]));

        let ep = pod_to_endpoint(&p, &s, Some(&n), "IPv4");
        let hints = ep.hints.as_deref().expect("PreferSameNode hints");
        assert_eq!(hints.for_nodes.len(), 1);
        assert_eq!(hints.for_nodes[0].name, "node-a");
        assert_eq!(hints.for_zones.len(), 1);
        assert_eq!(hints.for_zones[0].name, "zone-1");

        s.spec.traffic_distribution = Some("PreferSameZone".to_owned());
        let ep_z = pod_to_endpoint(&p, &s, Some(&n), "IPv4");
        let hints_z = ep_z.hints.as_deref().expect("PreferSameZone hints");
        assert!(hints_z.for_nodes.is_empty());
        assert_eq!(hints_z.for_zones.len(), 1);
        assert_eq!(hints_z.for_zones[0].name, "zone-1");
    }

    #[test]
    fn kep1669_terminating_pod_conditions_track_ready_serving_terminating() {
        let mut s = svc(&[("app", "web")]);
        let mut p = pod("web-0", "10.0.0.2", true, Some(8080)).0.clone();

        // Running + Ready + not deleting -> ready=true, serving=true, terminating=false.
        let ep_ready = pod_to_endpoint(&p, &s, None, "IPv4");
        assert_eq!(ep_ready.conditions.ready, Some(true));
        assert_eq!(ep_ready.conditions.serving, Some(true));
        assert_eq!(ep_ready.conditions.terminating, Some(false));

        // Running + Ready + deleting -> ready=false, serving=true, terminating=true (KEP-1669 fallback).
        p.metadata.deletion_timestamp = Some(rk_api_meta::Time::from_unix_seconds(1_700_000_100));
        let ep_term_serving = pod_to_endpoint(&p, &s, None, "IPv4");
        assert_eq!(ep_term_serving.conditions.ready, Some(false));
        assert_eq!(ep_term_serving.conditions.serving, Some(true));
        assert_eq!(ep_term_serving.conditions.terminating, Some(true));

        // Running + NotReady + deleting -> ready=false, serving=false, terminating=true.
        p.status.conditions.clear();
        let ep_term_unready = pod_to_endpoint(&p, &s, None, "IPv4");
        assert_eq!(ep_term_unready.conditions.ready, Some(false));
        assert_eq!(ep_term_unready.conditions.serving, Some(false));
        assert_eq!(ep_term_unready.conditions.terminating, Some(true));

        // publishNotReadyAddresses forces ready=true while keeping serving=false, terminating=true.
        s.spec.publish_not_ready_addresses = true;
        let ep_publish = pod_to_endpoint(&p, &s, None, "IPv4");
        assert_eq!(ep_publish.conditions.ready, Some(true));
        assert_eq!(ep_publish.conditions.serving, Some(false));
        assert_eq!(ep_publish.conditions.terminating, Some(true));
    }
}
