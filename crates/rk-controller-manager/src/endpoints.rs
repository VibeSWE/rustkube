//! Legacy `core/v1` selector-backed `Endpoints` controller (upstream
//! `pkg/controller/endpoint/endpoints_controller.go` and
//! `pkg/api/v1/endpoints/util.go`).
//!
//! * Reconciles `core/v1` `Endpoints` subsets (`addresses`,
//!   `notReadyAddresses`, `ports`) for every non-`ExternalName` Service that
//!   specifies a non-empty `spec.selector`.
//! * Skips selector-less Services and `ExternalName` Services completely so
//!   manually maintained `Endpoints` are never overwritten or deleted.
//! * Respects `spec.publishNotReadyAddresses`, headless Services
//!   (`clusterIP: None` with or without ports), terminating/unscheduled/terminal
//!   Pods, canonical `RepackSubsets` grouping & sorting, and `maxCapacity`
//!   (1000) truncation with `endpoints.kubernetes.io/over-capacity: truncated`.
//! * Watches `Endpoints` **only** on `Deleted` events (matching upstream
//!   `endpoints_controller.go`), so standalone manual `Endpoints` without a
//!   Service are never spuriously deleted.

use core::cmp::Ordering;
use core::net::IpAddr;
use std::collections::BTreeMap;
use std::sync::Arc;

use rk_api_core::{
    EndpointAddress, EndpointPort, EndpointSubset, Endpoints, ObjectReference, Pod, Service,
    ServicePort,
};
use rk_api_meta::{DeleteOptions, Preconditions};
use rk_client_api::{CreateOptions, NamespaceScope, RkClient, UpdateOptions};
use rk_controller_runtime::{
    Controller, ControllerConfig, ControllerError, ReconcileAction, ReconcileContext, Reconciler,
    WriteSink,
};
use rk_informer::{InformerEvent, Lister, ObjectKey, SharedIndexInformer};

use crate::endpointslice::{HEADLESS_LABEL, find_port};
use crate::resource::Kube;
use crate::util::{
    ControllerContext, is_conflict, is_namespace_terminating, is_not_found, is_pod_ready,
    is_pod_terminal, labels_contain, map_selector_to_soa, object_ref,
};

/// Maximum addresses stored in a single `v1/Endpoints` resource before
/// truncation (`pkg/controller/endpoint/endpoints_controller.go:maxCapacity`).
pub const MAX_CAPACITY: usize = 1000;
/// `endpoints.kubernetes.io/over-capacity`.
pub const OVER_CAPACITY_ANNOTATION: &str = "endpoints.kubernetes.io/over-capacity";
/// Value of [`OVER_CAPACITY_ANNOTATION`] when addresses were truncated.
pub const OVER_CAPACITY_TRUNCATED: &str = "truncated";
/// `endpoints.kubernetes.io/managed-by`.
pub const LABEL_MANAGED_BY: &str = "endpoints.kubernetes.io/managed-by";
/// Upstream controller name written to [`LABEL_MANAGED_BY`] and events.
pub const CONTROLLER_NAME: &str = "endpoint-controller";
/// `control-plane.alpha.kubernetes.io/leader` (never deleted as orphan).
pub const LEADER_ELECTION_ANNOTATION: &str = "control-plane.alpha.kubernetes.io/leader";

type SvcObj = Kube<Service>;
type PodObj = Kube<Pod>;
type EpObj = Kube<Endpoints>;

/// `true` when `svc` is managed by the selector-backed `Endpoints` controller
/// (non-`ExternalName` with a non-empty selector).
#[must_use]
pub fn service_wants_endpoints(svc: &Service) -> bool {
    svc.spec.type_ != "ExternalName" && svc.spec.selector.as_ref().is_some_and(|s| !s.is_empty())
}

/// `true` when `ep` is an observed controller-managed `Endpoints` resource
/// eligible for cleanup on missing Service (carries
/// `endpoints.kubernetes.io/managed-by: endpoint-controller` and is NOT a
/// leader-election lock).
#[must_use]
pub fn is_managed_endpoints(ep: &Endpoints) -> bool {
    let is_leader_lock = ep
        .metadata
        .annotations
        .as_ref()
        .is_some_and(|a| a.contains_key(LEADER_ELECTION_ANNOTATION));
    !is_leader_lock && ep.metadata.label(LABEL_MANAGED_BY) == Some(CONTROLLER_NAME)
}

/// Upstream `helper.IsServiceIPSet`: `true` when `clusterIP` is assigned and
/// not `"None"`.
#[must_use]
pub fn is_service_ip_set(svc: &Service) -> bool {
    !svc.spec.cluster_ip.is_empty() && svc.spec.cluster_ip != "None"
}

/// Upstream `endpointsliceutil.ShouldPodBeInEndpoints(pod, includeTerminating)`.
///
/// For `v1/Endpoints`, `includeTerminating` is `svc.spec.publish_not_ready_addresses`.
/// Terminal pods (`Succeeded` / `Failed`) and pods without an assigned IP
/// (including unscheduled pods) are always excluded.
#[must_use]
pub fn should_pod_be_in_endpoints(pod: &Pod, include_terminating: bool) -> bool {
    if is_pod_terminal(pod) {
        return false;
    }
    if pod.status.pod_ip.is_empty() && pod.status.pod_ips.is_empty() {
        return false;
    }
    if !include_terminating && pod.metadata.deletion_timestamp.is_some() {
        return false;
    }
    true
}

/// Upstream `endpointsliceutil.ShouldSetHostname(pod, svc)`.
#[must_use]
pub fn should_set_hostname(pod: &Pod, svc: &Service) -> bool {
    !pod.spec.hostname.is_empty()
        && pod.spec.subdomain == svc.metadata.name
        && svc.metadata.namespace == pod.metadata.namespace
}

fn proto_or_tcp(p: &str) -> &str {
    if p.is_empty() { "TCP" } else { p }
}

fn primary_wants_ipv6(svc: &Service, pod: &Pod) -> bool {
    if let Some(first) = svc.spec.ip_families.first() {
        return first == "IPv6";
    }
    if is_service_ip_set(svc) {
        return svc
            .spec
            .cluster_ip
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_ipv6());
    }
    pod.status
        .pod_ip
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.is_ipv6())
}

/// Upstream `podToEndpointAddressForService`: selects the first Pod IP
/// matching the Service's primary IP family and builds an [`EndpointAddress`].
#[must_use]
pub fn pod_to_endpoint_address(svc: &Service, pod: &Pod) -> Option<EndpointAddress> {
    let want_v6 = primary_wants_ipv6(svc, pod);
    let mut chosen: Option<String> = None;
    for pip in &pod.status.pod_ips {
        if let Ok(ip) = pip.ip.parse::<IpAddr>() {
            if ip.is_ipv6() == want_v6 {
                chosen = Some(ip.to_string());
                break;
            }
        }
    }
    if chosen.is_none() && pod.status.pod_ips.is_empty() {
        if let Ok(ip) = pod.status.pod_ip.parse::<IpAddr>() {
            if ip.is_ipv6() == want_v6 {
                chosen = Some(ip.to_string());
            }
        }
    }
    let ip = chosen?;
    let hostname = if should_set_hostname(pod, svc) {
        pod.spec.hostname.clone()
    } else {
        String::new()
    };
    Some(EndpointAddress {
        ip,
        hostname,
        node_name: (!pod.spec.node_name.is_empty()).then(|| pod.spec.node_name.clone()),
        target_ref: Some(Box::new(ObjectReference {
            kind: "Pod".to_owned(),
            namespace: pod.metadata.namespace.clone(),
            name: pod.metadata.name.clone(),
            uid: pod.metadata.uid.clone(),
            ..ObjectReference::default()
        })),
    })
}

fn endpoint_port_from_service_port(sp: &ServicePort, port_num: i32) -> EndpointPort {
    EndpointPort {
        name: sp.name.clone(),
        port: port_num,
        protocol: proto_or_tcp(&sp.protocol).to_owned(),
        app_protocol: sp.app_protocol.clone(),
    }
}

/// Ordering key for [`EndpointAddress`] (IP then `targetRef.uid`), matching
/// upstream `pkg/api/v1/endpoints/util.go:LessEndpointAddress`.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct AddressKey {
    ip: String,
    uid: String,
}

impl AddressKey {
    fn of(addr: &EndpointAddress) -> Self {
        Self {
            ip: addr.ip.clone(),
            uid: addr
                .target_ref
                .as_deref()
                .map_or_else(String::new, |r| r.uid.clone()),
        }
    }
}

/// Ordering key for [`EndpointPort`] (with `port = -1` as sentinel for portless
/// headless subsets).
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct PortKey {
    name: String,
    port: i32,
    protocol: String,
    app_protocol: Option<String>,
}

impl PortKey {
    const SENTINEL_PORT: i32 = -1;

    fn sentinel() -> Self {
        Self {
            name: String::new(),
            port: Self::SENTINEL_PORT,
            protocol: String::new(),
            app_protocol: None,
        }
    }

    fn of(p: &EndpointPort) -> Self {
        Self {
            name: p.name.clone(),
            port: p.port,
            protocol: p.protocol.clone(),
            app_protocol: p.app_protocol.clone(),
        }
    }

    fn into_port(self) -> Option<EndpointPort> {
        (self.port > 0).then_some(EndpointPort {
            name: self.name,
            port: self.port,
            protocol: self.protocol,
            app_protocol: self.app_protocol,
        })
    }
}

fn cmp_endpoint_address(a: &EndpointAddress, b: &EndpointAddress) -> Ordering {
    let ip_cmp = a.ip.cmp(&b.ip);
    if ip_cmp != Ordering::Equal {
        return ip_cmp;
    }
    match (a.target_ref.as_deref(), b.target_ref.as_deref()) {
        (Some(_), None) => Ordering::Greater,
        (None, Some(_)) => Ordering::Less,
        (None, None) => Ordering::Equal,
        (Some(ar), Some(br)) => ar.uid.cmp(&br.uid),
    }
}

fn cmp_endpoint_port(a: &EndpointPort, b: &EndpointPort) -> Ordering {
    PortKey::of(a).cmp(&PortKey::of(b))
}

fn cmp_subset(a: &EndpointSubset, b: &EndpointSubset) -> Ordering {
    let a_ports: Vec<PortKey> = a.ports.iter().map(PortKey::of).collect();
    let b_ports: Vec<PortKey> = b.ports.iter().map(PortKey::of).collect();
    a_ports
        .cmp(&b_ports)
        .then_with(|| {
            let aa: Vec<AddressKey> = a.addresses.iter().map(AddressKey::of).collect();
            let ba: Vec<AddressKey> = b.addresses.iter().map(AddressKey::of).collect();
            aa.cmp(&ba)
        })
        .then_with(|| {
            let an: Vec<AddressKey> = a.not_ready_addresses.iter().map(AddressKey::of).collect();
            let bn: Vec<AddressKey> = b.not_ready_addresses.iter().map(AddressKey::of).collect();
            an.cmp(&bn)
        })
}

/// Port of upstream `pkg/api/v1/endpoints/util.go:RepackSubsets`.
///
/// Expands subsets to `(port -> address -> ready)` (deduplicating addresses by
/// `(ip, targetRef.uid)` with NotReady trumping Ready), groups ports that share
/// the exact same address+readiness set into a single [`EndpointSubset`], and
/// sorts addresses, ports, and subsets deterministically.
#[must_use]
pub fn repack_subsets(subsets: &[EndpointSubset]) -> Vec<EndpointSubset> {
    let mut all_addrs: BTreeMap<AddressKey, EndpointAddress> = BTreeMap::new();
    let mut port_to_addrs: BTreeMap<PortKey, BTreeMap<AddressKey, bool>> = BTreeMap::new();

    let mut record = |addr: &EndpointAddress, port: &PortKey, ready: bool| {
        let key = AddressKey::of(addr);
        all_addrs.entry(key.clone()).or_insert_with(|| addr.clone());
        let entry = port_to_addrs.entry(port.clone()).or_default();
        // NotReady trumps Ready (matching upstream `mapAddressByPort`).
        match entry.get_mut(&key) {
            Some(was_ready) => {
                if *was_ready {
                    *was_ready = ready;
                }
            }
            None => {
                entry.insert(key, ready);
            }
        }
    };

    for subset in subsets {
        if subset.ports.is_empty() {
            let sentinel = PortKey::sentinel();
            for addr in &subset.addresses {
                record(addr, &sentinel, true);
            }
            for addr in &subset.not_ready_addresses {
                record(addr, &sentinel, false);
            }
        } else {
            for port in &subset.ports {
                let pkey = PortKey::of(port);
                for addr in &subset.addresses {
                    record(addr, &pkey, true);
                }
                for addr in &subset.not_ready_addresses {
                    record(addr, &pkey, false);
                }
            }
        }
    }

    // Group ports that have identical `(AddressKey -> ready)` maps.
    let mut grouped: BTreeMap<Vec<(AddressKey, bool)>, Vec<PortKey>> = BTreeMap::new();
    for (port, addrs) in port_to_addrs {
        let sig: Vec<(AddressKey, bool)> = addrs.into_iter().collect();
        grouped.entry(sig).or_default().push(port);
    }

    let mut out = Vec::with_capacity(grouped.len());
    for (sig, port_keys) in grouped {
        let mut ready_addrs = Vec::new();
        let mut not_ready_addrs = Vec::new();
        for (akey, ready) in sig {
            if let Some(addr) = all_addrs.get(&akey) {
                if ready {
                    ready_addrs.push(addr.clone());
                } else {
                    not_ready_addrs.push(addr.clone());
                }
            }
        }
        ready_addrs.sort_by(cmp_endpoint_address);
        not_ready_addrs.sort_by(cmp_endpoint_address);
        let mut ports: Vec<EndpointPort> = port_keys
            .into_iter()
            .filter_map(PortKey::into_port)
            .collect();
        ports.sort_by(cmp_endpoint_port);
        if !ready_addrs.is_empty() || !not_ready_addrs.is_empty() {
            out.push(EndpointSubset {
                addresses: ready_addrs,
                not_ready_addresses: not_ready_addrs,
                ports,
            });
        }
    }
    out.sort_by(cmp_subset);
    out
}

/// Truncates `subsets` to at most `max_capacity` total addresses, prioritizing
/// Ready addresses over NotReady addresses proportionally across subsets
/// (upstream `truncateEndpoints`). Returns `true` if truncation occurred.
pub fn truncate_subsets(subsets: &mut Vec<EndpointSubset>, max_capacity: usize) -> bool {
    let total_ready: usize = subsets.iter().map(|s| s.addresses.len()).sum();
    let total_not_ready: usize = subsets.iter().map(|s| s.not_ready_addresses.len()).sum();
    if total_ready.saturating_add(total_not_ready) <= max_capacity {
        return false;
    }

    let truncate_ready = total_ready > max_capacity;
    let (max_keep, num_total) = if truncate_ready {
        (max_capacity, total_ready)
    } else {
        (max_capacity.saturating_sub(total_ready), total_not_ready)
    };
    let mut can_be_added = max_keep;

    for subset in subsets.iter_mut() {
        let num_in_subset = if truncate_ready {
            subset.addresses.len()
        } else {
            subset.not_ready_addresses.len()
        };
        let to_be_added = if num_total == 0 {
            0
        } else {
            // Exact integer ceil((num_in_subset * max_keep) / num_total).
            let numer = u128::try_from(num_in_subset)
                .unwrap_or(0)
                .saturating_mul(u128::try_from(max_keep).unwrap_or(0));
            let denom = u128::try_from(num_total).unwrap_or(1);
            let ceil = numer.saturating_add(denom.saturating_sub(1)) / denom;
            usize::try_from(ceil)
                .unwrap_or(can_be_added)
                .min(can_be_added)
        };
        if truncate_ready {
            subset.addresses.truncate(to_be_added);
            subset.not_ready_addresses.clear();
            can_be_added = can_be_added.saturating_sub(subset.addresses.len());
        } else {
            subset.not_ready_addresses.truncate(to_be_added);
            can_be_added = can_be_added.saturating_sub(subset.not_ready_addresses.len());
        }
    }
    subsets.retain(|s| !s.addresses.is_empty() || !s.not_ready_addresses.is_empty());
    true
}

/// Computes the canonical repacked subsets for selector-backed Service `svc`
/// across `pods`.
#[must_use]
pub fn compute_subsets(svc: &Service, pods: &[Arc<PodObj>]) -> Vec<EndpointSubset> {
    let Some(selector) = svc.spec.selector.as_ref().filter(|s| !s.is_empty()) else {
        return Vec::new();
    };
    let tolerate_unready = svc.spec.publish_not_ready_addresses;
    let mut raw = Vec::new();

    for pod in pods {
        if pod.metadata.namespace != svc.metadata.namespace {
            continue;
        }
        if !labels_contain(pod.metadata.labels_or_empty(), selector) {
            continue;
        }
        if !should_pod_be_in_endpoints(pod, tolerate_unready) {
            continue;
        }
        let Some(addr) = pod_to_endpoint_address(svc, pod) else {
            continue;
        };
        let ready = tolerate_unready || is_pod_ready(pod);
        if svc.spec.ports.is_empty() {
            if svc.spec.cluster_ip == "None" {
                raw.push(subset_entry(addr, None, ready));
            }
        } else {
            for sp in &svc.spec.ports {
                let Some(port_num) = find_port(pod, sp) else {
                    continue;
                };
                let epp = endpoint_port_from_service_port(sp, port_num);
                raw.push(subset_entry(addr.clone(), Some(epp), ready));
            }
        }
    }
    repack_subsets(&raw)
}

fn subset_entry(addr: EndpointAddress, port: Option<EndpointPort>, ready: bool) -> EndpointSubset {
    let ports = port.into_iter().collect();
    if ready {
        EndpointSubset {
            addresses: vec![addr],
            not_ready_addresses: Vec::new(),
            ports,
        }
    } else {
        EndpointSubset {
            addresses: Vec::new(),
            not_ready_addresses: vec![addr],
            ports,
        }
    }
}

fn desired_labels(svc: &Service) -> BTreeMap<String, String> {
    let mut labels = svc.metadata.labels.clone().unwrap_or_default();
    if !is_service_ip_set(svc) {
        labels.insert(HEADLESS_LABEL.to_owned(), String::new());
    } else {
        labels.remove(HEADLESS_LABEL);
    }
    labels.insert(LABEL_MANAGED_BY.to_owned(), CONTROLLER_NAME.to_owned());
    labels
}

fn addr_eq_ignore_rv(a: &EndpointAddress, b: &EndpointAddress) -> bool {
    if a.ip != b.ip || a.hostname != b.hostname || a.node_name != b.node_name {
        return false;
    }
    match (a.target_ref.as_deref(), b.target_ref.as_deref()) {
        (None, None) => true,
        (Some(ar), Some(br)) => {
            ar.kind == br.kind
                && ar.namespace == br.namespace
                && ar.name == br.name
                && ar.uid == br.uid
                && ar.api_version == br.api_version
                && ar.field_path == br.field_path
        }
        _ => false,
    }
}

fn subsets_eq_ignore_rv(a: &[EndpointSubset], b: &[EndpointSubset]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b.iter()).all(|(sa, sb)| {
        sa.ports == sb.ports
            && sa.addresses.len() == sb.addresses.len()
            && sa
                .addresses
                .iter()
                .zip(sb.addresses.iter())
                .all(|(x, y)| addr_eq_ignore_rv(x, y))
            && sa.not_ready_addresses.len() == sb.not_ready_addresses.len()
            && sa
                .not_ready_addresses
                .iter()
                .zip(sb.not_ready_addresses.iter())
                .all(|(x, y)| addr_eq_ignore_rv(x, y))
    })
}

fn capacity_annotation_matches(
    annotations: Option<&BTreeMap<String, String>>,
    truncated: bool,
) -> bool {
    let val = annotations
        .and_then(|a| a.get(OVER_CAPACITY_ANNOTATION))
        .map(String::as_str);
    if truncated {
        val == Some(OVER_CAPACITY_TRUNCATED)
    } else {
        val.is_none()
    }
}

/// Informers required by [`EndpointsController`].
#[derive(Clone)]
pub struct EndpointsInformers {
    /// `core/v1` `Service`s.
    pub services: SharedIndexInformer<SvcObj>,
    /// `core/v1` `Pod`s.
    pub pods: SharedIndexInformer<PodObj>,
    /// `core/v1` `Endpoints`.
    pub endpoints: SharedIndexInformer<EpObj>,
}

impl core::fmt::Debug for EndpointsInformers {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EndpointsInformers").finish_non_exhaustive()
    }
}

/// Cap on tracked per-key conflict streaks so transient cardinality spikes
/// cannot grow controller memory unboundedly.
const MAX_CONFLICT_STREAKS: usize = 1024;
/// First consecutive 409 conflict that emits a bounded diagnostic Warning event.
const PERSISTENT_CONFLICT_FIRST_WARN: u32 = 5;
/// Repeat cadence for diagnostic Warning events while conflicts persist.
const PERSISTENT_CONFLICT_WARN_EVERY: u32 = 16;

fn should_warn_conflict_streak(streak: u32) -> bool {
    streak == PERSISTENT_CONFLICT_FIRST_WARN
        || (streak > PERSISTENT_CONFLICT_FIRST_WARN
            && streak.is_multiple_of(PERSISTENT_CONFLICT_WARN_EVERY))
}

/// Legacy selector-backed `v1/Endpoints` reconciler.
pub struct EndpointsController<C, S> {
    ctx: ControllerContext<C, S>,
    svc_lister: Lister<SvcObj>,
    pod_lister: Lister<PodObj>,
    ep_lister: Lister<EpObj>,
    max_capacity: usize,
    conflict_streaks: std::sync::Mutex<BTreeMap<ObjectKey, u32>>,
}

impl<C, S> core::fmt::Debug for EndpointsController<C, S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EndpointsController")
            .field("max_capacity", &self.max_capacity)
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
        .filter(|s| service_wants_endpoints(s))
        .filter(|s| {
            s.spec.selector.as_ref().is_some_and(|sel| {
                labels_contain(new_labels, sel)
                    || old_labels.is_some_and(|old| labels_contain(old, sel))
            })
        })
        .map(|s| ObjectKey::namespaced(&s.metadata.namespace, &s.metadata.name))
        .collect()
}

/// Matches upstream `endpointsInformer`: ONLY enqueue on `Deleted` events so
/// deleting a selector-backed Service's Endpoints triggers recreation, while
/// standalone manual Endpoints (without any Service) are never disturbed.
fn map_endpoints_event(event: &InformerEvent<EpObj>) -> Vec<ObjectKey> {
    match event {
        InformerEvent::Deleted(ep) => {
            vec![ObjectKey::namespaced(
                &ep.metadata.namespace,
                &ep.metadata.name,
            )]
        }
        InformerEvent::Added(_) | InformerEvent::Modified { .. } | InformerEvent::Resync(_) => {
            Vec::new()
        }
    }
}

impl<C, S> EndpointsController<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    /// Creates the reconciler over shared informers.
    #[must_use]
    pub fn new(ctx: ControllerContext<C, S>, informers: &EndpointsInformers) -> Self {
        Self {
            ctx,
            svc_lister: informers.services.lister(),
            pod_lister: informers.pods.lister(),
            ep_lister: informers.endpoints.lister(),
            max_capacity: MAX_CAPACITY,
            conflict_streaks: std::sync::Mutex::new(BTreeMap::new()),
        }
    }

    fn note_conflict(&self, key: &ObjectKey) -> u32 {
        let mut map = self
            .conflict_streaks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !map.contains_key(key) && map.len() >= MAX_CONFLICT_STREAKS {
            return 1;
        }
        let entry = map.entry(key.clone()).or_insert(0);
        *entry = entry.saturating_add(1);
        *entry
    }

    fn clear_conflict(&self, key: &ObjectKey) {
        let mut map = self
            .conflict_streaks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.remove(key);
    }

    /// Overrides the over-capacity truncation limit (default [`MAX_CAPACITY`]).
    #[must_use]
    pub fn with_max_capacity(mut self, max_capacity: usize) -> Self {
        self.max_capacity = max_capacity.max(1);
        self
    }

    /// Builds the informer-wired [`Controller`].
    pub fn into_controller(
        self,
        config: ControllerConfig,
        informers: &EndpointsInformers,
    ) -> Result<Controller<ObjectKey, Self>, ControllerError> {
        let svc_lister = self.svc_lister.clone();
        let ctrl = Controller::new(self, config)?;
        ctrl.watch_informer_keys(&informers.services);
        ctrl.watch_informer_many(&informers.pods, move |ev| map_pod_event(&svc_lister, ev));
        ctrl.watch_informer_many(&informers.endpoints, map_endpoints_event);
        Ok(ctrl)
    }

    /// Reconciles one `namespace/name` Service/Endpoints key.
    /// Reconciles one Service key, clearing any recorded conflict streak on
    /// every non-conflict outcome (success, no-op convergence, deletion,
    /// selector removal, or non-conflict error) without holding the lock across
    /// `.await`.
    pub async fn sync(&self, key: &ObjectKey) -> Result<ReconcileAction, ControllerError> {
        let res = self.sync_inner(key).await;
        if !matches!(res, Ok(ReconcileAction::Requeue)) {
            self.clear_conflict(key);
        }
        res
    }

    #[allow(clippy::too_many_lines)]
    async fn sync_inner(&self, key: &ObjectKey) -> Result<ReconcileAction, ControllerError> {
        let Some(svc) = self.svc_lister.get(key.namespace(), key.name()) else {
            // Service deleted: delete ONLY an observed controller-managed
            // Endpoints object in cache (never issue a blind DELETE when cache
            // is empty, and never delete leader-election locks or standalone /
            // replacement manual Endpoints), pinned with exact UID + RV
            // preconditions.
            let Some(existing) = self.ep_lister.get(key.namespace(), key.name()) else {
                return Ok(ReconcileAction::Done);
            };
            if !is_managed_endpoints(&existing) {
                return Ok(ReconcileAction::Done);
            }
            let opts = DeleteOptions {
                preconditions: Some(Box::new(Preconditions {
                    uid: (!existing.metadata.uid.is_empty()).then(|| existing.metadata.uid.clone()),
                    resource_version: (!existing.metadata.resource_version.is_empty())
                        .then(|| existing.metadata.resource_version.clone()),
                })),
                ..DeleteOptions::default()
            };
            return match self
                .ctx
                .sink
                .delete_typed::<EpObj>(
                    &self.ctx.request,
                    NamespaceScope::namespaced(key.namespace().to_owned()),
                    key.name(),
                    &opts,
                )
                .await
            {
                Ok(_) => Ok(ReconcileAction::Done),
                Err(e) if is_not_found(&e) => Ok(ReconcileAction::Done),
                // A 409 Conflict means the Endpoints object changed after our
                // informer observed its UID/RV (e.g. an annotation edit on a
                // still-managed Endpoints, or ownership removal). Because the
                // Endpoints informer intentionally ignores `Modified` events
                // and the deleted Service will not re-enqueue this key,
                // requeue so we re-read the fresh Endpoints, recheck ownership,
                // and either retry deletion or leave a manual replacement alone.
                Err(e) if is_conflict(&e) => Ok(ReconcileAction::Requeue),
                Err(e) => Err(e),
            };
        };

        if !service_wants_endpoints(&svc) {
            // Selector-less and ExternalName services are never managed here.
            return Ok(ReconcileAction::Done);
        }

        let pods = map_selector_to_soa(svc.spec.selector.as_ref())
            .map(|sel| {
                self.pod_lister
                    .list_namespace_by_selector(key.namespace(), &sel)
            })
            .unwrap_or_default();
        let mut subsets = compute_subsets(&svc, &pods);
        let truncated = truncate_subsets(&mut subsets, self.max_capacity);
        let labels = desired_labels(&svc);

        let current = self.ep_lister.get(key.namespace(), key.name());
        let create = current.is_none();

        if let Some(cur) = current.as_ref() {
            let same_subsets = subsets_eq_ignore_rv(&cur.subsets, &subsets)
                || subsets_eq_ignore_rv(&repack_subsets(&cur.subsets), &subsets);
            if same_subsets
                && cur.metadata.labels.as_ref() == Some(&labels)
                && capacity_annotation_matches(cur.metadata.annotations.as_ref(), truncated)
            {
                return Ok(ReconcileAction::Done);
            }
        }

        let mut next = match current.as_ref() {
            Some(cur) => (**cur).clone(),
            None => {
                let mut ep = Endpoints::default();
                ep.metadata.name.clone_from(&svc.metadata.name);
                ep.metadata.namespace.clone_from(&svc.metadata.namespace);
                Kube::new(ep)
            }
        };
        next.subsets = subsets;
        next.metadata.labels = Some(labels);
        let ann = next.metadata.annotations.get_or_insert_with(BTreeMap::new);
        if truncated {
            ann.insert(
                OVER_CAPACITY_ANNOTATION.to_owned(),
                OVER_CAPACITY_TRUNCATED.to_owned(),
            );
        } else {
            ann.remove(OVER_CAPACITY_ANNOTATION);
            if ann.is_empty() {
                next.metadata.annotations = None;
            }
        }

        // Upstream controller bootstrap RBAC grants `update` (without `patch`)
        // on Endpoints, so retain PUT/update for RBAC parity.
        let res = if create {
            self.ctx
                .sink
                .create_typed(&self.ctx.request, &next, &CreateOptions::default())
                .await
        } else {
            self.ctx
                .sink
                .update_typed(&self.ctx.request, &next, &UpdateOptions::default())
                .await
        };

        match res {
            Ok(_) => Ok(ReconcileAction::Done),
            Err(e) if create && is_namespace_terminating(&e) => Ok(ReconcileAction::Done),
            // A 409 Conflict comes either from a concurrent object-RV update
            // or from an HA leader-election Lease fence check while the
            // refreshed revision is still propagating (`409 AlreadyExists` is
            // excluded by `is_conflict` and stays an error). Requeue without
            // inflating `stats.errors` (matching the delete path), and emit a
            // bounded Warning event only if conflicts persist.
            Err(e) if is_conflict(&e) => {
                let streak = self.note_conflict(key);
                if should_warn_conflict_streak(streak) {
                    let reason = if create {
                        "FailedToCreateEndpoint"
                    } else {
                        "FailedToUpdateEndpoint"
                    };
                    self.ctx.emit_event(
                        CONTROLLER_NAME,
                        object_ref(&next.0),
                        "Warning",
                        reason,
                        format!(
                            "Persistent conflict ({streak} consecutive) while {} endpoint {}/{}: {e}",
                            if create { "creating" } else { "updating" },
                            svc.metadata.namespace,
                            svc.metadata.name
                        ),
                    );
                }
                Ok(ReconcileAction::Requeue)
            }
            Err(e) => {
                let reason = if create {
                    "FailedToCreateEndpoint"
                } else {
                    "FailedToUpdateEndpoint"
                };
                self.ctx.emit_event(
                    CONTROLLER_NAME,
                    object_ref(&next.0),
                    "Warning",
                    reason,
                    format!(
                        "Failed to {} endpoint {}/{}: {e}",
                        if create { "create" } else { "update" },
                        svc.metadata.namespace,
                        svc.metadata.name
                    ),
                );
                Err(e)
            }
        }
    }
}

impl<C, S> Reconciler<ObjectKey> for EndpointsController<C, S>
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

#[cfg(test)]
mod tests {
    use super::*;
    use rk_api_core::{Container, ContainerPort, PodCondition, PodIP};
    use rk_api_meta::{IntOrString, Time};

    fn make_pod(
        name: &str,
        ip: &str,
        ready: bool,
        terminating: bool,
        labels: &[(&str, &str)],
        ports: &[(&str, i32)],
    ) -> Arc<PodObj> {
        let mut p = Pod::default();
        p.metadata.name = name.to_owned();
        p.metadata.namespace = "default".to_owned();
        p.metadata.uid = format!("uid-{name}");
        p.metadata.labels = Some(
            labels
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
        );
        if terminating {
            p.metadata.deletion_timestamp = Some(Time::from_unix_seconds(1_000));
        }
        p.spec.node_name = "node-a".to_owned();
        p.spec.containers = Some(vec![Container {
            name: "c".to_owned(),
            image: "nginx".to_owned(),
            ports: ports
                .iter()
                .map(|(pname, num)| ContainerPort {
                    name: (*pname).to_owned(),
                    container_port: *num,
                    protocol: "TCP".to_owned(),
                    ..ContainerPort::default()
                })
                .collect(),
            ..Container::default()
        }]);
        if !ip.is_empty() {
            p.status.pod_ip = ip.to_owned();
            p.status.pod_ips = vec![PodIP { ip: ip.to_owned() }];
        }
        if ready {
            p.status.conditions = vec![PodCondition {
                type_: "Ready".to_owned(),
                status: "True".to_owned(),
                ..PodCondition::default()
            }];
        }
        Arc::new(Kube::new(p))
    }

    #[test]
    fn computes_named_ports_ready_not_ready_and_skips_terminating_unless_publish_not_ready() {
        let mut svc = Service::default();
        svc.metadata.name = "svc".to_owned();
        svc.metadata.namespace = "default".to_owned();
        svc.spec.cluster_ip = "10.96.0.10".to_owned();
        svc.spec.selector = Some(BTreeMap::from([("app".to_owned(), "demo".to_owned())]));
        svc.spec.ports = vec![ServicePort {
            name: "http".to_owned(),
            port: 80,
            target_port: IntOrString::from_str("web"),
            protocol: "TCP".to_owned(),
            ..ServicePort::default()
        }];

        let pods = vec![
            make_pod(
                "p1",
                "10.0.0.1",
                true,
                false,
                &[("app", "demo")],
                &[("web", 3000)],
            ),
            make_pod(
                "p2",
                "10.0.0.2",
                false,
                false,
                &[("app", "demo")],
                &[("web", 3000)],
            ),
            make_pod(
                "p3",
                "10.0.0.3",
                true,
                false,
                &[("app", "demo")],
                &[("web", 3001)],
            ),
            make_pod(
                "p4",
                "10.0.0.4",
                true,
                true,
                &[("app", "demo")],
                &[("web", 3000)],
            ),
            make_pod("p5", "", true, false, &[("app", "demo")], &[("web", 3000)]),
        ];

        let subsets = compute_subsets(&svc, &pods);
        assert_eq!(subsets.len(), 2);
        assert_eq!(subsets.first().unwrap().ports.first().unwrap().port, 3000);
        assert_eq!(subsets.first().unwrap().addresses.len(), 1);
        assert_eq!(subsets.first().unwrap().not_ready_addresses.len(), 1);
        assert_eq!(subsets.get(1).unwrap().ports.first().unwrap().port, 3001);
        assert_eq!(subsets.get(1).unwrap().addresses.len(), 1);

        // With publishNotReadyAddresses = true, terminating & unready pods are Ready.
        svc.spec.publish_not_ready_addresses = true;
        let subsets2 = compute_subsets(&svc, &pods);
        assert_eq!(subsets2.len(), 2);
        assert_eq!(subsets2.first().unwrap().addresses.len(), 3);
        assert!(subsets2.first().unwrap().not_ready_addresses.is_empty());
    }

    #[test]
    fn headless_without_ports_still_produces_addresses() {
        let mut svc = Service::default();
        svc.metadata.name = "headless".to_owned();
        svc.metadata.namespace = "default".to_owned();
        svc.spec.cluster_ip = "None".to_owned();
        svc.spec.selector = Some(BTreeMap::from([("app".to_owned(), "hl".to_owned())]));
        let pods = vec![make_pod(
            "p1",
            "10.0.0.9",
            true,
            false,
            &[("app", "hl")],
            &[],
        )];
        let subsets = compute_subsets(&svc, &pods);
        assert_eq!(subsets.len(), 1);
        assert!(subsets.first().unwrap().ports.is_empty());
        assert_eq!(subsets.first().unwrap().addresses.len(), 1);
        assert_eq!(
            desired_labels(&svc).get(HEADLESS_LABEL).map(String::as_str),
            Some("")
        );
    }

    #[test]
    fn truncate_prioritizes_ready_over_not_ready() {
        let mut subsets = vec![EndpointSubset {
            addresses: (0..4)
                .map(|i| EndpointAddress {
                    ip: format!("10.0.0.{i}"),
                    ..EndpointAddress::default()
                })
                .collect(),
            not_ready_addresses: (0..6)
                .map(|i| EndpointAddress {
                    ip: format!("10.0.1.{i}"),
                    ..EndpointAddress::default()
                })
                .collect(),
            ports: vec![EndpointPort {
                port: 80,
                protocol: "TCP".to_owned(),
                ..EndpointPort::default()
            }],
        }];
        assert!(truncate_subsets(&mut subsets, 5));
        assert_eq!(subsets.first().unwrap().addresses.len(), 4);
        assert_eq!(subsets.first().unwrap().not_ready_addresses.len(), 1);

        assert!(truncate_subsets(&mut subsets, 3));
        assert_eq!(subsets.first().unwrap().addresses.len(), 3);
        assert!(subsets.first().unwrap().not_ready_addresses.is_empty());
    }

    /// Astra R3 P1-5: When guarded Endpoints DELETE returns 409 Conflict after
    /// a selector-backed Service is deleted, `EndpointsController` must requeue
    /// automatically (NOT return `Done`), re-read the updated Endpoints from the
    /// informer, and:
    /// 1. delete it on retry if it is still controller-managed (e.g. concurrent
    ///    annotation update);
    /// 2. preserve it without another DELETE if ownership was removed on the
    ///    concurrent edit.
    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn r4_p1_5_guarded_delete_conflict_requeues_and_rechecks_ownership() {
        use std::sync::Mutex;
        use std::time::{Duration, Instant};

        use rk_api_meta::Status;
        use rk_client_api::mock::{MockClient, MockWatchHandle, MockWatchStream};
        use rk_client_api::{
            ClientError, ClientWatchEvent, CollectionRef, ContentFormat, DeleteCollectionOptions,
            DeleteCollectionResult, DeleteResult, EncodedBody, GetOptions, ListOptions, ListResult,
            ObjectRef, PatchBody, PatchOptions, RawObject, RequestContext, ResourceObject,
            Subresource, WatchOptions,
        };
        use rk_controller_runtime::{LiveWriteSink, RuntimeClock};
        use rk_informer::{SharedInformerFactory, ShutdownController};

        #[derive(Clone)]
        struct RoutedWatchClient {
            inner: MockClient,
            streams: Arc<Mutex<BTreeMap<String, MockWatchStream>>>,
        }

        impl RkClient for RoutedWatchClient {
            type Watch = MockWatchStream;
            type TypedWatch<T: ResourceObject> =
                rk_client_api::MappedWatchStream<MockWatchStream, T>;

            fn preferred_format(&self) -> ContentFormat {
                self.inner.preferred_format()
            }

            fn get(
                &self,
                ctx: &RequestContext,
                target: &ObjectRef,
                opts: &GetOptions,
            ) -> impl core::future::Future<Output = Result<RawObject, ClientError>> + Send
            {
                self.inner.get(ctx, target, opts)
            }

            fn list(
                &self,
                ctx: &RequestContext,
                collection: &CollectionRef,
                opts: &ListOptions,
            ) -> impl core::future::Future<Output = Result<ListResult<RawObject>, ClientError>> + Send
            {
                self.inner.list(ctx, collection, opts)
            }

            fn create(
                &self,
                ctx: &RequestContext,
                collection: &CollectionRef,
                body: EncodedBody,
                opts: &CreateOptions,
            ) -> impl core::future::Future<Output = Result<RawObject, ClientError>> + Send
            {
                self.inner.create(ctx, collection, body, opts)
            }

            fn update(
                &self,
                ctx: &RequestContext,
                target: &ObjectRef,
                body: EncodedBody,
                opts: &UpdateOptions,
            ) -> impl core::future::Future<Output = Result<RawObject, ClientError>> + Send
            {
                self.inner.update(ctx, target, body, opts)
            }

            fn patch(
                &self,
                ctx: &RequestContext,
                target: &ObjectRef,
                patch: PatchBody,
                opts: &PatchOptions,
            ) -> impl core::future::Future<Output = Result<RawObject, ClientError>> + Send
            {
                self.inner.patch(ctx, target, patch, opts)
            }

            fn delete(
                &self,
                ctx: &RequestContext,
                target: &ObjectRef,
                opts: &DeleteOptions,
            ) -> impl core::future::Future<Output = Result<DeleteResult<RawObject>, ClientError>> + Send
            {
                self.inner.delete(ctx, target, opts)
            }

            fn delete_collection(
                &self,
                ctx: &RequestContext,
                collection: &CollectionRef,
                opts: &DeleteCollectionOptions,
            ) -> impl core::future::Future<Output = Result<DeleteCollectionResult, ClientError>> + Send
            {
                self.inner.delete_collection(ctx, collection, opts)
            }

            fn watch(
                &self,
                _ctx: &RequestContext,
                collection: &CollectionRef,
                _opts: &WatchOptions,
            ) -> impl core::future::Future<Output = Result<Self::Watch, ClientError>> + Send
            {
                let res = self
                    .streams
                    .lock()
                    .unwrap()
                    .remove(&collection.gvr.resource)
                    .ok_or_else(|| ClientError::stream_closed("no test watch stream"));
                core::future::ready(res)
            }

            fn watch_typed<T: ResourceObject>(
                &self,
                ctx: &RequestContext,
                namespace: NamespaceScope,
                opts: &WatchOptions,
            ) -> impl core::future::Future<Output = Result<Self::TypedWatch<T>, ClientError>> + Send
            {
                rk_client_api::watch_typed_mapped(self, ctx, namespace, opts)
            }

            fn get_subresource(
                &self,
                ctx: &RequestContext,
                target: &ObjectRef,
                subresource: &Subresource,
                opts: &GetOptions,
            ) -> impl core::future::Future<Output = Result<RawObject, ClientError>> + Send
            {
                self.inner.get_subresource(ctx, target, subresource, opts)
            }

            fn update_subresource(
                &self,
                ctx: &RequestContext,
                target: &ObjectRef,
                subresource: &Subresource,
                body: EncodedBody,
                opts: &UpdateOptions,
            ) -> impl core::future::Future<Output = Result<RawObject, ClientError>> + Send
            {
                self.inner
                    .update_subresource(ctx, target, subresource, body, opts)
            }

            fn patch_subresource(
                &self,
                ctx: &RequestContext,
                target: &ObjectRef,
                subresource: &Subresource,
                patch: PatchBody,
                opts: &PatchOptions,
            ) -> impl core::future::Future<Output = Result<RawObject, ClientError>> + Send
            {
                self.inner
                    .patch_subresource(ctx, target, subresource, patch, opts)
            }

            fn create_subresource(
                &self,
                ctx: &RequestContext,
                target: &ObjectRef,
                subresource: &Subresource,
                body: EncodedBody,
                opts: &CreateOptions,
            ) -> impl core::future::Future<Output = Result<RawObject, ClientError>> + Send
            {
                self.inner
                    .create_subresource(ctx, target, subresource, body, opts)
            }
        }

        struct EpTestState {
            live_rv: String,
            mutate_once: Option<EpObj>,
            delete_rvs: Vec<String>,
            deleted: bool,
        }

        #[derive(Clone)]
        struct ConflictOnceSink {
            inner: LiveWriteSink<RoutedWatchClient>,
            ep_watch: MockWatchHandle,
            state: Arc<Mutex<BTreeMap<String, EpTestState>>>,
        }

        impl WriteSink for ConflictOnceSink {
            fn preferred_format(&self) -> ContentFormat {
                self.inner.preferred_format()
            }

            fn create(
                &self,
                ctx: &RequestContext,
                collection: &CollectionRef,
                body: EncodedBody,
                opts: &CreateOptions,
            ) -> impl core::future::Future<Output = Result<RawObject, ControllerError>> + Send
            {
                self.inner.create(ctx, collection, body, opts)
            }

            fn update(
                &self,
                ctx: &RequestContext,
                target: &ObjectRef,
                body: EncodedBody,
                opts: &UpdateOptions,
            ) -> impl core::future::Future<Output = Result<RawObject, ControllerError>> + Send
            {
                self.inner.update(ctx, target, body, opts)
            }

            fn patch(
                &self,
                ctx: &RequestContext,
                target: &ObjectRef,
                patch: PatchBody,
                opts: &PatchOptions,
            ) -> impl core::future::Future<Output = Result<RawObject, ControllerError>> + Send
            {
                self.inner.patch(ctx, target, patch, opts)
            }

            fn delete(
                &self,
                _ctx: &RequestContext,
                target: &ObjectRef,
                opts: &DeleteOptions,
            ) -> impl core::future::Future<
                Output = Result<DeleteResult<RawObject>, ControllerError>,
            > + Send {
                let name = target.name.clone();
                let pre_rv = opts
                    .preconditions
                    .as_deref()
                    .and_then(|p| p.resource_version.clone())
                    .unwrap_or_default();
                let result = {
                    let mut guard = self.state.lock().unwrap();
                    let entry = guard.get_mut(&name).expect("tracked endpoints");
                    entry.delete_rvs.push(pre_rv.clone());
                    if let Some(updated) = entry.mutate_once.take() {
                        entry
                            .live_rv
                            .clone_from(&updated.0.metadata.resource_version);
                        let raw = RawObject::from_body(
                            updated
                                .encode(ContentFormat::Protobuf)
                                .expect("encode updated Endpoints"),
                        )
                        .with_resource_version(updated.0.metadata.resource_version.clone());
                        assert!(self.ep_watch.push_event(ClientWatchEvent::Modified(raw)));
                    }
                    if pre_rv != entry.live_rv {
                        Err(ControllerError::from(ClientError::from_status(Status {
                            code: 409,
                            reason: "Conflict".to_owned(),
                            message: format!(
                                "resourceVersion precondition failed: got {pre_rv}, live {}",
                                entry.live_rv
                            ),
                            ..Status::default()
                        })))
                    } else {
                        entry.deleted = true;
                        Ok(DeleteResult::Status(Box::new(Status {
                            code: 200,
                            status: "Success".to_owned(),
                            ..Status::default()
                        })))
                    }
                };
                core::future::ready(result)
            }

            fn create_subresource(
                &self,
                ctx: &RequestContext,
                target: &ObjectRef,
                subresource: &Subresource,
                body: EncodedBody,
                opts: &CreateOptions,
            ) -> impl core::future::Future<Output = Result<RawObject, ControllerError>> + Send
            {
                self.inner
                    .create_subresource(ctx, target, subresource, body, opts)
            }

            fn update_subresource(
                &self,
                ctx: &RequestContext,
                target: &ObjectRef,
                subresource: &Subresource,
                body: EncodedBody,
                opts: &UpdateOptions,
            ) -> impl core::future::Future<Output = Result<RawObject, ControllerError>> + Send
            {
                self.inner
                    .update_subresource(ctx, target, subresource, body, opts)
            }

            fn patch_subresource(
                &self,
                ctx: &RequestContext,
                target: &ObjectRef,
                subresource: &Subresource,
                patch: PatchBody,
                opts: &PatchOptions,
            ) -> impl core::future::Future<Output = Result<RawObject, ControllerError>> + Send
            {
                self.inner
                    .patch_subresource(ctx, target, subresource, patch, opts)
            }
        }

        let make_svc = |name: &str, uid: &str, rv: &str| -> SvcObj {
            let mut s = Service::default();
            s.metadata.name = name.to_owned();
            s.metadata.namespace = "default".to_owned();
            s.metadata.uid = uid.to_owned();
            s.metadata.resource_version = rv.to_owned();
            s.spec.cluster_ip = "10.96.0.10".to_owned();
            s.spec.selector = Some(BTreeMap::from([("app".to_owned(), name.to_owned())]));
            Kube::new(s)
        };
        let make_ep =
            |name: &str, uid: &str, rv: &str, managed: bool, ann: Option<&str>| -> EpObj {
                let mut ep = Endpoints::default();
                ep.metadata.name = name.to_owned();
                ep.metadata.namespace = "default".to_owned();
                ep.metadata.uid = uid.to_owned();
                ep.metadata.resource_version = rv.to_owned();
                if managed {
                    ep.metadata.labels = Some(BTreeMap::from([(
                        LABEL_MANAGED_BY.to_owned(),
                        CONTROLLER_NAME.to_owned(),
                    )]));
                }
                if let Some(v) = ann {
                    ep.metadata.annotations = Some(BTreeMap::from([(
                        "example.com/note".to_owned(),
                        v.to_owned(),
                    )]));
                }
                Kube::new(ep)
            };

        let mock = MockClient::new();
        let svc_ann = make_svc("ann-svc", "uid-svc-ann", "1");
        let ep_ann = make_ep("ann-svc", "uid-ep-ann", "10", true, None);
        let svc_unm = make_svc("unm-svc", "uid-svc-unm", "1");
        let ep_unm = make_ep("unm-svc", "uid-ep-unm", "10", true, None);

        for svc in [&svc_ann, &svc_unm] {
            let raw = RawObject::from_body(svc.encode(ContentFormat::Protobuf).unwrap())
                .with_resource_version(svc.0.metadata.resource_version.clone());
            mock.seed_object(
                &ObjectRef::new(
                    SvcObj::gvr(),
                    NamespaceScope::namespaced("default"),
                    &svc.0.metadata.name,
                ),
                raw,
            )
            .unwrap();
        }
        for ep in [&ep_ann, &ep_unm] {
            let raw = RawObject::from_body(ep.encode(ContentFormat::Protobuf).unwrap())
                .with_resource_version(ep.0.metadata.resource_version.clone());
            mock.seed_object(
                &ObjectRef::new(
                    EpObj::gvr(),
                    NamespaceScope::namespaced("default"),
                    &ep.0.metadata.name,
                ),
                raw,
            )
            .unwrap();
        }

        let (svc_watch, svc_stream) = MockWatchStream::pair();
        let (_pod_watch, pod_stream) = MockWatchStream::pair();
        let (ep_watch, ep_stream) = MockWatchStream::pair();
        let client = RoutedWatchClient {
            inner: mock,
            streams: Arc::new(Mutex::new(BTreeMap::from([
                ("services".to_owned(), svc_stream),
                ("pods".to_owned(), pod_stream),
                ("endpoints".to_owned(), ep_stream),
            ]))),
        };

        let factory = SharedInformerFactory::new(client.clone());
        let informers = EndpointsInformers {
            services: factory.informer::<SvcObj>().unwrap(),
            pods: factory.informer::<PodObj>().unwrap(),
            endpoints: factory.informer::<EpObj>().unwrap(),
        };
        let factory_handle = factory.start().unwrap();
        factory_handle
            .wait_for_cache_sync()
            .await
            .expect("informers sync");

        let state = Arc::new(Mutex::new(BTreeMap::from([
            (
                "ann-svc".to_owned(),
                EpTestState {
                    live_rv: "10".to_owned(),
                    mutate_once: Some(make_ep("ann-svc", "uid-ep-ann", "11", true, Some("edited"))),
                    delete_rvs: Vec::new(),
                    deleted: false,
                },
            ),
            (
                "unm-svc".to_owned(),
                EpTestState {
                    live_rv: "10".to_owned(),
                    mutate_once: Some(make_ep("unm-svc", "uid-ep-unm", "11", false, None)),
                    delete_rvs: Vec::new(),
                    deleted: false,
                },
            ),
        ])));
        let sink = ConflictOnceSink {
            inner: LiveWriteSink::new(client.clone()),
            ep_watch: ep_watch.clone(),
            state: Arc::clone(&state),
        };
        let ctx = ControllerContext::new(
            client,
            sink,
            RequestContext::default(),
            RuntimeClock::System,
        );
        let ctrl = EndpointsController::new(ctx, &informers)
            .into_controller(ControllerConfig::new("endpoints-p1-5-test"), &informers)
            .unwrap();
        let shutdown = ShutdownController::new();
        let sig = shutdown.signal();
        let ctrl_task = tokio::spawn(async move { ctrl.run(sig).await });

        // Delete both selector-backed Services via the Service watch stream.
        assert!(
            svc_watch.push_event(ClientWatchEvent::Deleted(
                RawObject::from_body(svc_ann.encode(ContentFormat::Protobuf).unwrap())
                    .with_resource_version("2"),
            ))
        );
        assert!(
            svc_watch.push_event(ClientWatchEvent::Deleted(
                RawObject::from_body(svc_unm.encode(ContentFormat::Protobuf).unwrap())
                    .with_resource_version("2"),
            ))
        );

        // Wait until `ann-svc` is deleted after requeue AND `unm-svc` has seen
        // its initial 409 conflict and updated informer cache.
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            let done = {
                let guard = state.lock().unwrap();
                let ann_deleted = guard.get("ann-svc").is_some_and(|e| e.deleted);
                let unm_tried = guard
                    .get("unm-svc")
                    .is_some_and(|e| !e.delete_rvs.is_empty());
                ann_deleted && unm_tried
            };
            if done {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // Let any requeue for `unm-svc` finish and verify it does NOT delete.
        tokio::time::sleep(Duration::from_millis(80)).await;

        shutdown.shutdown();
        let stats = ctrl_task.await.unwrap().unwrap();
        let _ = factory_handle.shutdown_and_join().await;

        let guard = state.lock().unwrap();
        let ann = guard.get("ann-svc").unwrap();
        assert!(
            ann.deleted,
            "managed Endpoints must be deleted after 409 Conflict requeue; attempts={:?}",
            ann.delete_rvs
        );
        assert!(
            ann.delete_rvs.first().map(String::as_str) == Some("10")
                && ann.delete_rvs.last().map(String::as_str) == Some("11"),
            "must retry guarded DELETE with fresh RV 11 after RV 10 conflicted: {:?}",
            ann.delete_rvs
        );

        let unm = guard.get("unm-svc").unwrap();
        assert!(
            !unm.deleted,
            "Endpoints whose managed-by label was removed on the concurrent edit must be preserved"
        );
        assert!(
            unm.delete_rvs.iter().all(|rv| rv == "10"),
            "requeued pass seeing ownership removed must NOT issue a DELETE at RV 11: {:?}",
            unm.delete_rvs
        );
        assert!(
            stats.requeued >= 2,
            "both 409 Conflicts must have requeued through the controller workqueue: {stats:?}"
        );
    }

    #[test]
    fn persistent_conflict_warning_cadence_is_bounded() {
        let warned: Vec<u32> = (1..=40)
            .filter(|&s| should_warn_conflict_streak(s))
            .collect();
        assert_eq!(warned, vec![5, 16, 32]);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn create_and_update_classify_conflict_already_exists_and_non_409() {
        use std::sync::Mutex;

        use rk_api_meta::Status;
        use rk_client_api::mock::MockClient;
        use rk_client_api::{
            ClientError, CollectionRef, ContentFormat, DeleteResult, EncodedBody, ObjectRef,
            PatchBody, PatchOptions, RawObject, RequestContext, ResourceObject, Subresource,
        };
        use rk_controller_runtime::RuntimeClock;
        use rk_informer::SharedInformerFactory;

        #[derive(Clone)]
        struct ScriptedSink {
            next: Arc<Mutex<std::collections::VecDeque<Result<RawObject, ControllerError>>>>,
            events: Arc<Mutex<Vec<String>>>,
        }

        impl WriteSink for ScriptedSink {
            fn preferred_format(&self) -> ContentFormat {
                ContentFormat::Json
            }
            fn create(
                &self,
                _ctx: &RequestContext,
                collection: &CollectionRef,
                body: EncodedBody,
                _opts: &CreateOptions,
            ) -> impl core::future::Future<Output = Result<RawObject, ControllerError>> + Send
            {
                if collection.gvr.resource == "events" {
                    let s = String::from_utf8_lossy(&body.bytes).into_owned();
                    self.events.lock().unwrap().push(s);
                    return core::future::ready(Ok(RawObject::from_body(body)));
                }
                core::future::ready(self.next.lock().unwrap().pop_front().unwrap())
            }
            fn update(
                &self,
                _ctx: &RequestContext,
                _target: &ObjectRef,
                _body: EncodedBody,
                _opts: &UpdateOptions,
            ) -> impl core::future::Future<Output = Result<RawObject, ControllerError>> + Send
            {
                core::future::ready(self.next.lock().unwrap().pop_front().unwrap())
            }
            fn patch(
                &self,
                _ctx: &RequestContext,
                _target: &ObjectRef,
                _patch: PatchBody,
                _opts: &PatchOptions,
            ) -> impl core::future::Future<Output = Result<RawObject, ControllerError>> + Send
            {
                core::future::ready(Err(ControllerError::from_client(ClientError::from(
                    Status::failure(501, "NotImplemented", "unused"),
                ))))
            }
            fn delete(
                &self,
                _ctx: &RequestContext,
                _target: &ObjectRef,
                _opts: &DeleteOptions,
            ) -> impl core::future::Future<
                Output = Result<DeleteResult<RawObject>, ControllerError>,
            > + Send {
                core::future::ready(Err(ControllerError::from_client(ClientError::from(
                    Status::failure(501, "NotImplemented", "unused"),
                ))))
            }
            fn create_subresource(
                &self,
                _ctx: &RequestContext,
                _target: &ObjectRef,
                _subresource: &Subresource,
                _body: EncodedBody,
                _opts: &CreateOptions,
            ) -> impl core::future::Future<Output = Result<RawObject, ControllerError>> + Send
            {
                core::future::ready(Err(ControllerError::from_client(ClientError::from(
                    Status::failure(501, "NotImplemented", "unused"),
                ))))
            }
            fn update_subresource(
                &self,
                _ctx: &RequestContext,
                _target: &ObjectRef,
                _subresource: &Subresource,
                _body: EncodedBody,
                _opts: &UpdateOptions,
            ) -> impl core::future::Future<Output = Result<RawObject, ControllerError>> + Send
            {
                core::future::ready(Err(ControllerError::from_client(ClientError::from(
                    Status::failure(501, "NotImplemented", "unused"),
                ))))
            }
            fn patch_subresource(
                &self,
                _ctx: &RequestContext,
                _target: &ObjectRef,
                _subresource: &Subresource,
                _patch: PatchBody,
                _opts: &PatchOptions,
            ) -> impl core::future::Future<Output = Result<RawObject, ControllerError>> + Send
            {
                core::future::ready(Err(ControllerError::from_client(ClientError::from(
                    Status::failure(501, "NotImplemented", "unused"),
                ))))
            }
        }

        let err = |code: i32, reason: &str, msg: &str| {
            Err(ControllerError::from_client(ClientError::from(
                Status::failure(code, reason, msg.to_owned()),
            )))
        };

        let mock = MockClient::new();
        let mut svc = Service::default();
        svc.metadata.name = "web".to_owned();
        svc.metadata.namespace = "default".to_owned();
        svc.spec.selector = Some(BTreeMap::from([("app".to_owned(), "web".to_owned())]));
        let svc_obj = Kube::new(svc);
        mock.seed_object(
            &ObjectRef::new(SvcObj::gvr(), NamespaceScope::namespaced("default"), "web"),
            RawObject::from_body(svc_obj.encode(ContentFormat::Json).unwrap()),
        )
        .unwrap();

        let factory = SharedInformerFactory::new(mock.clone());
        let informers = EndpointsInformers {
            services: factory.informer::<SvcObj>().unwrap(),
            pods: factory.informer::<PodObj>().unwrap(),
            endpoints: factory.informer::<EpObj>().unwrap(),
        };
        let handle = factory.start().unwrap();
        handle.wait_for_cache_sync().await.unwrap();

        let ok_ep = Ok(RawObject::from_body(EncodedBody::new(
            ContentFormat::Json,
            rk_client_api::Bytes::from_static(br#"{"apiVersion":"v1","kind":"Endpoints","metadata":{"name":"web","namespace":"default"}}"#),
        )));
        let queue = std::collections::VecDeque::from([
            // 1. Object RV conflict -> Requeue
            err(409, "Conflict", "object RV changed"),
            // 2. Lease fence conflict -> Requeue
            err(409, "Conflict", "leader election Lease fence lost"),
            // 3-5. Persistent conflicts up to 5 -> Requeue
            err(409, "Conflict", "still conflicting"),
            err(409, "Conflict", "still conflicting"),
            err(409, "Conflict", "still conflicting"),
            // 6. Success clears streak
            ok_ep,
            // 7. AlreadyExists (409, reason=AlreadyExists) stays Err
            err(409, "AlreadyExists", "already exists"),
            // 8. Fresh conflict after error starts at 1, then non-409 clears it
            err(409, "Conflict", "intermittent"),
            // 9. Non-409 (500) stays Err and clears streak
            err(500, "InternalError", "boom"),
            // 10. Conflict on a key that then becomes selectorless/missing clears streak
            err(409, "Conflict", "before no-op convergence"),
        ]);
        let sink = ScriptedSink {
            next: Arc::new(Mutex::new(queue)),
            events: Arc::new(Mutex::new(Vec::new())),
        };
        let ctx =
            ControllerContext::new(mock, sink, RequestContext::default(), RuntimeClock::System);
        let ctrl = EndpointsController::new(ctx, &informers);
        let key = ObjectKey::namespaced("default", "web");

        for i in 1..=5 {
            let act = ctrl.sync(&key).await.expect("409 must requeue");
            assert_eq!(act, ReconcileAction::Requeue, "attempt {i}");
            assert_eq!(
                ctrl.conflict_streaks.lock().unwrap().get(&key).copied(),
                Some(i)
            );
        }
        assert_eq!(ctrl.sync(&key).await.unwrap(), ReconcileAction::Done);
        assert!(!ctrl.conflict_streaks.lock().unwrap().contains_key(&key));
        assert!(ctrl.sync(&key).await.is_err(), "AlreadyExists must error");
        assert_eq!(ctrl.sync(&key).await.unwrap(), ReconcileAction::Requeue);
        assert_eq!(
            ctrl.conflict_streaks.lock().unwrap().get(&key).copied(),
            Some(1)
        );
        assert!(ctrl.sync(&key).await.is_err(), "500 must error");
        assert!(!ctrl.conflict_streaks.lock().unwrap().contains_key(&key));

        // Conflict -> no-op convergence (deleted Service -> Done) clears streak.
        assert_eq!(ctrl.sync(&key).await.unwrap(), ReconcileAction::Requeue);
        assert_eq!(
            ctrl.conflict_streaks.lock().unwrap().get(&key).copied(),
            Some(1)
        );
        let gone_key = ObjectKey::namespaced("default", "gone");
        ctrl.conflict_streaks
            .lock()
            .unwrap()
            .insert(gone_key.clone(), 4);
        assert_eq!(ctrl.sync(&gone_key).await.unwrap(), ReconcileAction::Done);
        assert!(
            !ctrl
                .conflict_streaks
                .lock()
                .unwrap()
                .contains_key(&gone_key)
        );
        handle.shutdown_and_join().await;
    }
}
