//! `EndpointSliceMirroring` controller (upstream
//! `pkg/controller/endpointslicemirroring/`).
//!
//! Mirrors custom / selector-less `core/v1` `Endpoints` into
//! `discovery.k8s.io/v1` `EndpointSlice` objects:
//! * Labels mirrored slices with `kubernetes.io/service-name: <endpoints.name>`
//!   and `endpointslice.kubernetes.io/managed-by: endpointslicemirroring-controller.k8s.io`,
//!   plus all custom labels from the `Endpoints` object.
//! * Copies `Endpoints` annotations except
//!   `endpoints.kubernetes.io/last-change-trigger-time` and
//!   `kubectl.kubernetes.io/last-applied-configuration`.
//! * Sets `ownerReferences` pointing to the `v1` `Endpoints` object
//!   (`controller: true`, `blockOwnerDeletion: true`).
//! * Groups endpoints by `(addressType, ports)` (IPv4 vs IPv6), mapping
//!   `addresses` -> `conditions.ready = true`, `notReadyAddresses` ->
//!   `conditions.ready = false`, preserving `hostname`, `nodeName`, `targetRef`.
//! * Respects `endpointslice.kubernetes.io/skip-mirror: "true"` and
//!   leader-election annotations (`control-plane.alpha.kubernetes.io/leader`).
//! * Cleans up mirrored slices whenever the `Endpoints` or `Service` is deleted,
//!   the `Service` gains a selector, or `skip-mirror: "true"` is applied.

use core::net::IpAddr;
use std::collections::BTreeMap;
use std::sync::Arc;

use rk_api_core::{EndpointAddress, EndpointPort as CoreEndpointPort, Endpoints, Service};
use rk_api_discovery::{Endpoint, EndpointConditions, EndpointPort, EndpointSlice};
use rk_client_api::{CreateOptions, NamespaceScope, RkClient, UpdateOptions};
use rk_controller_runtime::{
    Controller, ControllerConfig, ControllerError, ReconcileAction, ReconcileContext, Reconciler,
    WriteSink,
};
use rk_informer::{InformerEvent, Lister, ObjectKey, SharedIndexInformer};

use crate::endpoints::{LEADER_ELECTION_ANNOTATION, repack_subsets};
use crate::endpointslice::{MANAGED_BY_LABEL, SERVICE_NAME_LABEL};
use crate::resource::Kube;
use crate::util::{
    ControllerContext, is_conflict, is_namespace_terminating, is_not_found, new_controller_ref,
    object_ref, observed_delete_options,
};

/// Value of `endpointslice.kubernetes.io/managed-by` owned by this controller.
pub const MANAGED_BY_VALUE: &str = "endpointslicemirroring-controller.k8s.io";
/// `endpointslice.kubernetes.io/skip-mirror`.
pub const LABEL_SKIP_MIRROR: &str = "endpointslice.kubernetes.io/skip-mirror";
/// Event component matching upstream `endpoint-slice-mirroring-controller`.
pub const EVENT_COMPONENT: &str = "endpoint-slice-mirroring-controller";
/// Default maximum endpoints mirrored per `EndpointSubset`.
pub const DEFAULT_MAX_ENDPOINTS_PER_SUBSET: usize = 1000;
/// `endpoints.kubernetes.io/last-change-trigger-time` (omitted when mirroring).
pub const LAST_CHANGE_TRIGGER_TIME_ANNOTATION: &str =
    "endpoints.kubernetes.io/last-change-trigger-time";
/// `kubectl.kubernetes.io/last-applied-configuration` (omitted when mirroring).
pub const LAST_APPLIED_CONFIG_ANNOTATION: &str = "kubectl.kubernetes.io/last-applied-configuration";

type SvcObj = Kube<Service>;
type EpObj = Kube<Endpoints>;
type SliceObj = Kube<EndpointSlice>;

/// `true` when `ep` has `endpointslice.kubernetes.io/skip-mirror: "true"`.
#[must_use]
pub fn skip_mirror(ep: &Endpoints) -> bool {
    ep.metadata.label(LABEL_SKIP_MIRROR) == Some("true")
}

/// `true` when `ep` carries a leader-election annotation.
#[must_use]
pub fn has_leader_election(ep: &Endpoints) -> bool {
    ep.metadata
        .annotations
        .as_ref()
        .is_some_and(|a| a.contains_key(LEADER_ELECTION_ANNOTATION))
}

/// Upstream `Controller.shouldMirror`: returns `false` when `skip-mirror=true`
/// or the Endpoints carries a leader-election annotation.
#[must_use]
pub fn should_mirror(ep: &Endpoints) -> bool {
    !skip_mirror(ep) && !has_leader_election(ep)
}

/// `true` when `slice` is managed by the EndpointSliceMirroring controller.
#[must_use]
pub fn is_mirrored_slice(slice: &EndpointSlice) -> bool {
    slice.metadata.label(MANAGED_BY_LABEL) == Some(MANAGED_BY_VALUE)
        && slice.metadata.label(SERVICE_NAME_LABEL).is_some()
}

fn service_has_selector(svc: &Service) -> bool {
    svc.spec.selector.as_ref().is_some_and(|s| !s.is_empty())
}

fn proto_or_tcp(p: &str) -> &str {
    if p.is_empty() { "TCP" } else { p }
}

fn convert_ports(ep_ports: &[CoreEndpointPort]) -> Vec<EndpointPort> {
    let mut out: Vec<EndpointPort> = ep_ports
        .iter()
        .map(|p| EndpointPort {
            name: Some(p.name.clone()),
            port: Some(p.port),
            protocol: Some(proto_or_tcp(&p.protocol).to_owned()),
            app_protocol: p.app_protocol.clone(),
        })
        .collect();
    out.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.port.cmp(&b.port))
            .then_with(|| a.protocol.cmp(&b.protocol))
            .then_with(|| a.app_protocol.cmp(&b.app_protocol))
    });
    out
}

fn convert_address(addr: &EndpointAddress, ready: bool) -> Option<(&'static str, Endpoint)> {
    let ip = addr.ip.parse::<IpAddr>().ok()?;
    let addr_type = if ip.is_ipv6() { "IPv6" } else { "IPv4" };
    let ep = Endpoint {
        addresses: Some(vec![ip.to_string()]),
        conditions: EndpointConditions {
            ready: Some(ready),
            serving: None,
            terminating: None,
        },
        hostname: (!addr.hostname.is_empty()).then(|| addr.hostname.clone()),
        target_ref: addr.target_ref.clone(),
        deprecated_topology: None,
        node_name: addr.node_name.clone().filter(|n| !n.is_empty()),
        zone: None,
        hints: None,
    };
    Some((addr_type, ep))
}

/// One desired mirrored slice: `(addressType, ports, endpoints)`.
#[derive(Clone, Debug, PartialEq)]
pub struct DesiredMirroredSlice {
    /// `"IPv4"` or `"IPv6"`.
    pub address_type: &'static str,
    /// Canonical sorted ports shared by every endpoint in this slice.
    pub ports: Vec<EndpointPort>,
    /// Endpoints in this slice (sorted deterministically by IP).
    pub endpoints: Vec<Endpoint>,
}

/// Output of [`compute_mirrored_slices`].
#[derive(Clone, Debug, Default, PartialEq)]
pub struct MirrorPlan {
    /// Desired mirrored slices (non-empty endpoint groups only).
    pub slices: Vec<DesiredMirroredSlice>,
    /// Count of invalid IP addresses skipped.
    pub invalid_addresses: usize,
    /// Count of valid addresses skipped due to `max_endpoints_per_subset`.
    pub over_limit_addresses: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct PortSig {
    name: Option<String>,
    port: Option<i32>,
    protocol: Option<String>,
    app_protocol: Option<String>,
}

/// Canonical identity tuple matching upstream
/// `k8s.io/endpointslice/util/endpointset.go` (`EndpointSet`), so distinct
/// endpoints sharing an IP (e.g., different `targetRef` UIDs or `hostname`s)
/// never overwrite each other.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct TargetRefKey {
    kind: String,
    namespace: String,
    name: String,
    uid: String,
    api_version: String,
    resource_version: String,
    field_path: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct EndpointKey {
    addresses: Vec<String>,
    hostname: Option<String>,
    node_name: Option<String>,
    zone: Option<String>,
    target_ref: Option<TargetRefKey>,
    ready: Option<bool>,
    serving: Option<bool>,
    terminating: Option<bool>,
}

fn endpoint_key(ep: &Endpoint) -> EndpointKey {
    EndpointKey {
        addresses: ep.addresses.clone().unwrap_or_default(),
        hostname: ep.hostname.clone(),
        node_name: ep.node_name.clone(),
        zone: ep.zone.clone(),
        target_ref: ep.target_ref.as_deref().map(|r| TargetRefKey {
            kind: r.kind.clone(),
            namespace: r.namespace.clone(),
            name: r.name.clone(),
            uid: r.uid.clone(),
            api_version: r.api_version.clone(),
            resource_version: r.resource_version.clone(),
            field_path: r.field_path.clone(),
        }),
        ready: ep.conditions.ready,
        serving: ep.conditions.serving,
        terminating: ep.conditions.terminating,
    }
}

fn port_sig(ports: &[EndpointPort]) -> Vec<PortSig> {
    ports
        .iter()
        .map(|p| PortSig {
            name: p.name.clone(),
            port: p.port,
            protocol: p.protocol.clone(),
            app_protocol: p.app_protocol.clone(),
        })
        .collect()
}

/// Computes desired mirrored [`EndpointSlice`] definitions from `endpoints`.
#[must_use]
pub fn compute_mirrored_slices(endpoints: &Endpoints, max_per_subset: usize) -> MirrorPlan {
    let limit = max_per_subset.max(1);
    let subsets = repack_subsets(&endpoints.subsets);
    let mut plan = MirrorPlan::default();

    // Keyed by (address_type, canonical port signature) -> (ports, EndpointKey -> Endpoint)
    type GroupKey = (&'static str, Vec<PortSig>);
    let mut groups: BTreeMap<GroupKey, (Vec<EndpointPort>, BTreeMap<EndpointKey, Endpoint>)> =
        BTreeMap::new();

    for subset in &subsets {
        let ports = convert_ports(&subset.ports);
        let psig = port_sig(&ports);
        let mut added_in_subset = 0usize;

        for (addr, ready) in subset
            .addresses
            .iter()
            .map(|a| (a, true))
            .chain(subset.not_ready_addresses.iter().map(|a| (a, false)))
        {
            if added_in_subset >= limit {
                plan.over_limit_addresses += 1;
                continue;
            }
            let Some((addr_type, ep)) = convert_address(addr, ready) else {
                plan.invalid_addresses += 1;
                continue;
            };
            added_in_subset += 1;
            let key = endpoint_key(&ep);
            let entry = groups
                .entry((addr_type, psig.clone()))
                .or_insert_with(|| (ports.clone(), BTreeMap::new()));
            entry.1.insert(key, ep);
        }
    }

    for ((address_type, _), (ports, by_key)) in groups {
        if by_key.is_empty() {
            continue;
        }
        plan.slices.push(DesiredMirroredSlice {
            address_type,
            ports,
            endpoints: by_key.into_values().collect(),
        });
    }

    plan
}

fn mirrored_labels(ep: &Endpoints) -> BTreeMap<String, String> {
    let mut labels = ep.metadata.labels.clone().unwrap_or_default();
    labels.insert(SERVICE_NAME_LABEL.to_owned(), ep.metadata.name.clone());
    labels.insert(MANAGED_BY_LABEL.to_owned(), MANAGED_BY_VALUE.to_owned());
    labels
}

fn mirrored_annotations(ep: &Endpoints) -> Option<BTreeMap<String, String>> {
    let ann: BTreeMap<String, String> = ep
        .metadata
        .annotations
        .iter()
        .flatten()
        .filter(|(k, _)| {
            k.as_str() != LAST_CHANGE_TRIGGER_TIME_ANNOTATION
                && k.as_str() != LAST_APPLIED_CONFIG_ANNOTATION
        })
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    (!ann.is_empty()).then_some(ann)
}

fn generate_name_prefix(ep_name: &str) -> String {
    // Keep prefix within DNS-1123 subdomain limit minus random suffix (5 chars).
    if ep_name.len() < 240 {
        format!("{ep_name}-")
    } else {
        ep_name.to_owned()
    }
}

fn slice_matches(
    slice: &EndpointSlice,
    want: &DesiredMirroredSlice,
    labels: &BTreeMap<String, String>,
    annotations: Option<&BTreeMap<String, String>>,
    ep: &Endpoints,
) -> bool {
    let slice_ann = slice
        .metadata
        .annotations
        .as_ref()
        .filter(|m| !m.is_empty());
    let mut existing_ports = slice.ports.clone().unwrap_or_default();
    existing_ports.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.port.cmp(&b.port))
            .then_with(|| a.protocol.cmp(&b.protocol))
            .then_with(|| a.app_protocol.cmp(&b.app_protocol))
    });
    let owner_ok = slice.metadata.owner_references.iter().any(|r| {
        r.kind == "Endpoints"
            && r.name == ep.metadata.name
            && r.uid == ep.metadata.uid
            && r.controller == Some(true)
    });
    slice.address_type == want.address_type
        && existing_ports == want.ports
        && slice.endpoints.as_deref().unwrap_or_default() == want.endpoints.as_slice()
        && slice.metadata.labels.as_ref() == Some(labels)
        && slice_ann == annotations
        && owner_ok
}

/// Informers required by [`EndpointSliceMirroringController`].
#[derive(Clone)]
pub struct EndpointSliceMirroringInformers {
    /// `core/v1` `Endpoints`.
    pub endpoints: SharedIndexInformer<EpObj>,
    /// `discovery.k8s.io/v1` `EndpointSlice`s.
    pub slices: SharedIndexInformer<SliceObj>,
    /// `core/v1` `Service`s.
    pub services: SharedIndexInformer<SvcObj>,
}

impl core::fmt::Debug for EndpointSliceMirroringInformers {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EndpointSliceMirroringInformers")
            .finish_non_exhaustive()
    }
}

/// `EndpointSliceMirroring` reconciler.
pub struct EndpointSliceMirroringController<C, S> {
    ctx: ControllerContext<C, S>,
    ep_lister: Lister<EpObj>,
    slice_lister: Lister<SliceObj>,
    svc_lister: Lister<SvcObj>,
    max_per_subset: usize,
}

impl<C, S> core::fmt::Debug for EndpointSliceMirroringController<C, S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EndpointSliceMirroringController")
            .field("max_per_subset", &self.max_per_subset)
            .finish_non_exhaustive()
    }
}

fn ep_key(ep: &Endpoints) -> ObjectKey {
    ObjectKey::namespaced(&ep.metadata.namespace, &ep.metadata.name)
}

fn svc_key(svc: &Service) -> ObjectKey {
    ObjectKey::namespaced(&svc.metadata.namespace, &svc.metadata.name)
}

fn slice_service_key(slice: &EndpointSlice) -> Option<ObjectKey> {
    let svc = slice.metadata.label(SERVICE_NAME_LABEL)?;
    (!svc.is_empty()).then(|| ObjectKey::namespaced(&slice.metadata.namespace, svc))
}

fn map_endpoints_event(event: &InformerEvent<EpObj>) -> Vec<ObjectKey> {
    match event {
        InformerEvent::Added(ep) | InformerEvent::Deleted(ep) | InformerEvent::Resync(ep) => {
            if should_mirror(ep) {
                vec![ep_key(ep)]
            } else {
                Vec::new()
            }
        }
        InformerEvent::Modified { old, new } => {
            if should_mirror(new) || should_mirror(old) {
                vec![ep_key(new)]
            } else {
                Vec::new()
            }
        }
    }
}

fn map_service_event(event: &InformerEvent<SvcObj>) -> Vec<ObjectKey> {
    match event {
        InformerEvent::Added(svc) | InformerEvent::Deleted(svc) | InformerEvent::Resync(svc) => {
            if !service_has_selector(svc) {
                vec![svc_key(svc)]
            } else {
                Vec::new()
            }
        }
        InformerEvent::Modified { old, new } => {
            if service_has_selector(old) != service_has_selector(new) {
                vec![svc_key(new)]
            } else {
                Vec::new()
            }
        }
    }
}

fn map_slice_event(event: &InformerEvent<SliceObj>) -> Vec<ObjectKey> {
    let slice = event.object();
    let mut keys = Vec::new();
    if let Some(old) = event.old_object() {
        let svc_changed =
            old.metadata.label(SERVICE_NAME_LABEL) != slice.metadata.label(SERVICE_NAME_LABEL);
        let managed_changed = is_mirrored_slice(old) != is_mirrored_slice(slice)
            || old.metadata.label(MANAGED_BY_LABEL) != slice.metadata.label(MANAGED_BY_LABEL);
        if svc_changed || managed_changed {
            keys.extend(slice_service_key(slice));
            keys.extend(slice_service_key(old));
            keys.dedup();
            return keys;
        }
    }
    if is_mirrored_slice(slice) {
        keys.extend(slice_service_key(slice));
    }
    keys
}

impl<C, S> EndpointSliceMirroringController<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    /// Creates the reconciler over shared informers.
    #[must_use]
    pub fn new(ctx: ControllerContext<C, S>, informers: &EndpointSliceMirroringInformers) -> Self {
        Self {
            ctx,
            ep_lister: informers.endpoints.lister(),
            slice_lister: informers.slices.lister(),
            svc_lister: informers.services.lister(),
            max_per_subset: DEFAULT_MAX_ENDPOINTS_PER_SUBSET,
        }
    }

    /// Overrides the maximum endpoints mirrored per subset.
    #[must_use]
    pub fn with_max_per_subset(mut self, max_per_subset: usize) -> Self {
        self.max_per_subset = max_per_subset.max(1);
        self
    }

    /// Builds the informer-wired [`Controller`].
    pub fn into_controller(
        self,
        config: ControllerConfig,
        informers: &EndpointSliceMirroringInformers,
    ) -> Result<Controller<ObjectKey, Self>, ControllerError> {
        let ctrl = Controller::new(self, config)?;
        ctrl.watch_informer_many(&informers.endpoints, map_endpoints_event);
        ctrl.watch_informer_many(&informers.services, map_service_event);
        ctrl.watch_informer_many(&informers.slices, map_slice_event);
        Ok(ctrl)
    }

    fn existing_mirrored_slices(&self, ns: &str, name: &str) -> Vec<Arc<SliceObj>> {
        self.slice_lister
            .list_namespace(ns)
            .into_iter()
            .filter(|s| is_mirrored_slice(s) && s.metadata.label(SERVICE_NAME_LABEL) == Some(name))
            .collect()
    }

    /// Deletes a stale mirrored slice pinned to exactly the observed object
    /// (`uid` AND `resourceVersion`). `Ok(false)` when the slice changed since
    /// it was observed (`409`: e.g. its `managed-by` / `service-name` labels
    /// were rewritten under the same UID) — the caller requeues and
    /// re-evaluates ownership from fresh state instead of deleting it.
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

    /// Deletes `stale` slices; [`ReconcileAction::Requeue`] when any of them
    /// changed since observed (re-evaluated on the next sync).
    async fn delete_stale(
        &self,
        stale: impl IntoIterator<Item = Arc<SliceObj>>,
    ) -> Result<ReconcileAction, ControllerError> {
        let mut action = ReconcileAction::Done;
        for slice in stale {
            if !self.delete_slice(&slice).await? {
                action = ReconcileAction::Requeue;
            }
        }
        Ok(action)
    }

    async fn delete_all_mirrored(
        &self,
        ns: &str,
        name: &str,
    ) -> Result<ReconcileAction, ControllerError> {
        self.delete_stale(self.existing_mirrored_slices(ns, name))
            .await
    }

    fn build_slice(
        ep: &Endpoints,
        want: &DesiredMirroredSlice,
        labels: &BTreeMap<String, String>,
        annotations: Option<&BTreeMap<String, String>>,
    ) -> EndpointSlice {
        let mut slice = EndpointSlice::default();
        slice.metadata.namespace.clone_from(&ep.metadata.namespace);
        slice.metadata.generate_name = generate_name_prefix(&ep.metadata.name);
        slice.metadata.labels = Some(labels.clone());
        slice.metadata.annotations = annotations.cloned();
        slice.metadata.owner_references = vec![new_controller_ref(ep)];
        want.address_type.clone_into(&mut slice.address_type);
        slice.ports = Some(want.ports.clone());
        slice.endpoints = Some(want.endpoints.clone());
        slice
    }

    async fn sync(&self, key: &ObjectKey) -> Result<ReconcileAction, ControllerError> {
        let Some(ep) = self.ep_lister.get(key.namespace(), key.name()) else {
            return self.delete_all_mirrored(key.namespace(), key.name()).await;
        };
        if !should_mirror(&ep) {
            return self.delete_all_mirrored(key.namespace(), key.name()).await;
        }
        let Some(svc) = self.svc_lister.get(key.namespace(), key.name()) else {
            return self.delete_all_mirrored(key.namespace(), key.name()).await;
        };
        if service_has_selector(&svc) {
            return self.delete_all_mirrored(key.namespace(), key.name()).await;
        }

        let plan = compute_mirrored_slices(&ep, self.max_per_subset);
        if plan.invalid_addresses > 0 {
            self.ctx.emit_event(
                EVENT_COMPONENT,
                object_ref(&ep.0),
                "Warning",
                "InvalidIPAddress",
                format!(
                    "Skipped {} invalid IP addresses when mirroring to EndpointSlices",
                    plan.invalid_addresses
                ),
            );
        }
        if plan.over_limit_addresses > 0 {
            self.ctx.emit_event(
                EVENT_COMPONENT,
                object_ref(&ep.0),
                "Warning",
                "TooManyAddressesToMirror",
                format!(
                    "A max of {} addresses can be mirrored to EndpointSlices per Endpoints subset. {} addresses were skipped",
                    self.max_per_subset, plan.over_limit_addresses
                ),
            );
        }

        let labels = mirrored_labels(&ep);
        let annotations = mirrored_annotations(&ep);
        let existing = self.existing_mirrored_slices(key.namespace(), key.name());

        // 1. Keep exact matches untouched.
        let mut unmatched_existing: Vec<Arc<SliceObj>> = Vec::new();
        let mut pending: Vec<&DesiredMirroredSlice> = plan.slices.iter().collect();
        for slice in existing {
            if let Some(pos) = pending
                .iter()
                .position(|w| slice_matches(&slice, w, &labels, annotations.as_ref(), &ep))
            {
                pending.swap_remove(pos);
            } else {
                unmatched_existing.push(slice);
            }
        }

        // 2. Reuse remaining existing slices of the same addressType in place.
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
                    updated.metadata.annotations.clone_from(&annotations);
                    updated.metadata.owner_references = vec![new_controller_ref(&ep.0)];
                    updated.ports = Some(want.ports.clone());
                    updated.endpoints = Some(want.endpoints.clone());
                    self.ctx
                        .sink
                        .update_typed(&self.ctx.request, &updated, &UpdateOptions::default())
                        .await?;
                }
                None => to_create.push(want),
            }
        }

        // 3. Create missing slices (only if Endpoints is not being deleted).
        if ep.metadata.deletion_timestamp.is_none() {
            for want in to_create {
                let slice = Kube::new(Self::build_slice(&ep, want, &labels, annotations.as_ref()));
                match self
                    .ctx
                    .sink
                    .create_typed(&self.ctx.request, &slice, &CreateOptions::default())
                    .await
                {
                    Ok(_) => {}
                    Err(e) if is_namespace_terminating(&e) => return Ok(ReconcileAction::Done),
                    Err(e) => return Err(e),
                }
            }
        }

        // 4. Delete remaining stale mirrored slices (pinned to the observed
        //    `uid` + `resourceVersion`; a changed slice is re-evaluated).
        self.delete_stale(unmatched_existing).await
    }
}

impl<C, S> Reconciler<ObjectKey> for EndpointSliceMirroringController<C, S>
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
    use rk_api_core::{EndpointSubset, ObjectReference};

    #[test]
    fn mirrors_multiple_subsets_ipv4_ipv6_ready_not_ready_and_filters_annotations() {
        let mut ep = Endpoints::default();
        ep.metadata.name = "custom-svc".to_owned();
        ep.metadata.namespace = "default".to_owned();
        ep.metadata.uid = "ep-uid-1".to_owned();
        ep.metadata.labels = Some(BTreeMap::from([("env".to_owned(), "prod".to_owned())]));
        ep.metadata.annotations = Some(BTreeMap::from([
            ("custom/key".to_owned(), "val".to_owned()),
            (
                LAST_CHANGE_TRIGGER_TIME_ANNOTATION.to_owned(),
                "2026-01-01T00:00:00Z".to_owned(),
            ),
            (LAST_APPLIED_CONFIG_ANNOTATION.to_owned(), "{}".to_owned()),
        ]));
        ep.subsets = vec![
            EndpointSubset {
                addresses: vec![
                    EndpointAddress {
                        ip: "10.1.2.3".to_owned(),
                        hostname: "web-0".to_owned(),
                        node_name: Some("node-a".to_owned()),
                        target_ref: Some(Box::new(ObjectReference {
                            kind: "Pod".to_owned(),
                            name: "pod-0".to_owned(),
                            ..ObjectReference::default()
                        })),
                    },
                    EndpointAddress {
                        ip: "2001:db8::1".to_owned(),
                        ..EndpointAddress::default()
                    },
                    EndpointAddress {
                        ip: "not-an-ip".to_owned(),
                        ..EndpointAddress::default()
                    },
                ],
                not_ready_addresses: vec![EndpointAddress {
                    ip: "10.1.2.4".to_owned(),
                    ..EndpointAddress::default()
                }],
                ports: vec![CoreEndpointPort {
                    name: "http".to_owned(),
                    port: 80,
                    protocol: "TCP".to_owned(),
                    app_protocol: None,
                }],
            },
            EndpointSubset {
                addresses: vec![EndpointAddress {
                    ip: "10.1.2.3".to_owned(),
                    ..EndpointAddress::default()
                }],
                not_ready_addresses: Vec::new(),
                ports: vec![CoreEndpointPort {
                    name: "admin".to_owned(),
                    port: 9090,
                    protocol: "TCP".to_owned(),
                    app_protocol: None,
                }],
            },
        ];

        let plan = compute_mirrored_slices(&ep, DEFAULT_MAX_ENDPOINTS_PER_SUBSET);
        assert_eq!(plan.invalid_addresses, 1);
        assert_eq!(plan.over_limit_addresses, 0);
        // 3 slices: IPv4 port 80 (2 endpoints), IPv4 port 9090 (1 endpoint), IPv6 port 80 (1 endpoint)
        assert_eq!(plan.slices.len(), 3);

        let labels = mirrored_labels(&ep);
        assert_eq!(labels.get("env").map(String::as_str), Some("prod"));
        assert_eq!(
            labels.get(SERVICE_NAME_LABEL).map(String::as_str),
            Some("custom-svc")
        );
        assert_eq!(
            labels.get(MANAGED_BY_LABEL).map(String::as_str),
            Some(MANAGED_BY_VALUE)
        );

        let ann = mirrored_annotations(&ep).unwrap();
        assert_eq!(ann.len(), 1);
        assert_eq!(ann.get("custom/key").map(String::as_str), Some("val"));
    }

    #[test]
    fn should_mirror_respects_skip_mirror_and_leader_election() {
        let mut ep = Endpoints::default();
        assert!(should_mirror(&ep));

        ep.metadata.labels = Some(BTreeMap::from([(
            LABEL_SKIP_MIRROR.to_owned(),
            "true".to_owned(),
        )]));
        assert!(!should_mirror(&ep));

        ep.metadata.labels = None;
        ep.metadata.annotations = Some(BTreeMap::from([(
            LEADER_ELECTION_ANNOTATION.to_owned(),
            "{}".to_owned(),
        )]));
        assert!(!should_mirror(&ep));
    }

    /// R3b P1-8: two addresses sharing the same IP and ports but different
    /// target Pod UIDs and hostnames (one ready, one not ready) MUST both
    /// survive in the mirrored EndpointSlice with exact readiness.
    #[test]
    fn r3b_p1_8_preserves_distinct_endpoints_sharing_ip_with_exact_readiness() {
        let mut ep = Endpoints::default();
        ep.metadata.name = "shared-ip-svc".to_owned();
        ep.metadata.namespace = "default".to_owned();
        ep.metadata.uid = "ep-shared-uid".to_owned();
        ep.subsets = vec![EndpointSubset {
            addresses: vec![EndpointAddress {
                ip: "10.10.0.5".to_owned(),
                hostname: "pod-a".to_owned(),
                node_name: Some("node-1".to_owned()),
                target_ref: Some(Box::new(ObjectReference {
                    kind: "Pod".to_owned(),
                    namespace: "default".to_owned(),
                    name: "pod-a".to_owned(),
                    uid: "uid-pod-a".to_owned(),
                    ..ObjectReference::default()
                })),
            }],
            not_ready_addresses: vec![EndpointAddress {
                ip: "10.10.0.5".to_owned(),
                hostname: "pod-b".to_owned(),
                node_name: Some("node-1".to_owned()),
                target_ref: Some(Box::new(ObjectReference {
                    kind: "Pod".to_owned(),
                    namespace: "default".to_owned(),
                    name: "pod-b".to_owned(),
                    uid: "uid-pod-b".to_owned(),
                    ..ObjectReference::default()
                })),
            }],
            ports: vec![CoreEndpointPort {
                name: "http".to_owned(),
                port: 8080,
                protocol: "TCP".to_owned(),
                app_protocol: None,
            }],
        }];

        let plan = compute_mirrored_slices(&ep, DEFAULT_MAX_ENDPOINTS_PER_SUBSET);
        assert_eq!(plan.invalid_addresses, 0);
        assert_eq!(plan.over_limit_addresses, 0);
        assert_eq!(plan.slices.len(), 1);
        let eps = &plan.slices.first().unwrap().endpoints;
        assert_eq!(
            eps.len(),
            2,
            "both distinct endpoints sharing 10.10.0.5 must survive mirroring"
        );
        let pod_a = eps
            .iter()
            .find(|e| e.hostname.as_deref() == Some("pod-a"))
            .expect("pod-a endpoint missing");
        let pod_b = eps
            .iter()
            .find(|e| e.hostname.as_deref() == Some("pod-b"))
            .expect("pod-b endpoint missing");
        assert_eq!(
            pod_a.addresses.as_deref(),
            Some(&["10.10.0.5".to_owned()][..])
        );
        assert_eq!(pod_a.conditions.ready, Some(true));
        assert_eq!(
            pod_a.target_ref.as_deref().map(|r| r.uid.as_str()),
            Some("uid-pod-a")
        );
        assert_eq!(
            pod_b.addresses.as_deref(),
            Some(&["10.10.0.5".to_owned()][..])
        );
        assert_eq!(pod_b.conditions.ready, Some(false));
        assert_eq!(
            pod_b.target_ref.as_deref().map(|r| r.uid.as_str()),
            Some("uid-pod-b")
        );
    }
}
