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

use std::collections::BTreeMap;
use std::sync::Arc;

use rk_api_core::{Node, ObjectReference, Pod, Service, ServicePort};
use rk_api_discovery::{Endpoint, EndpointConditions, EndpointPort, EndpointSlice};
use rk_api_meta::DeleteOptions;
use rk_client_api::{CreateOptions, NamespaceScope, RkClient, UpdateOptions};
use rk_controller_runtime::{
    Controller, ControllerConfig, ControllerError, ReconcileAction, ReconcileContext, Reconciler,
    WriteSink,
};
use rk_informer::{InformerEvent, Lister, ObjectKey, SharedIndexInformer};

use crate::resource::Kube;
use crate::util::{
    ControllerContext, is_not_found, is_pod_ready, labels_contain, new_controller_ref,
};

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

/// Upstream `getAddressTypesForService`.
#[must_use]
pub fn address_types(svc: &Service) -> Vec<&'static str> {
    let mut out = Vec::new();
    for fam in &svc.spec.ip_families {
        let t = if fam == "IPv6" { "IPv6" } else { "IPv4" };
        if !out.contains(&t) {
            out.push(t);
        }
    }
    if !out.is_empty() {
        return out;
    }
    let ip = svc.spec.cluster_ip.as_str();
    if !ip.is_empty() && ip != "None" {
        return vec![if ip.contains(':') { "IPv6" } else { "IPv4" }];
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

/// Upstream `ShouldPodBeInEndpoints(pod, includeTerminating = true)`.
#[must_use]
pub fn pod_in_endpoints(pod: &Pod) -> bool {
    if pod.status.pod_ip.is_empty() && pod.status.pod_ips.is_empty() {
        return false;
    }
    match pod.spec.restart_policy.as_str() {
        "Never" => pod.status.phase != "Failed" && pod.status.phase != "Succeeded",
        "OnFailure" => pod.status.phase != "Succeeded",
        _ => true,
    }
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
    let serving = svc.spec.publish_not_ready_addresses || is_pod_ready(pod);
    let terminating = pod.metadata.deletion_timestamp.is_some();
    let ready = svc.spec.publish_not_ready_addresses || (serving && !terminating);
    let zone = node
        .and_then(|n| n.metadata.label(ZONE_LABEL))
        .filter(|z| !z.is_empty());
    let hostname = (!pod.spec.hostname.is_empty() && pod.spec.subdomain == svc.metadata.name)
        .then(|| pod.spec.hostname.clone());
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
        hints: None,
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
#[must_use]
pub fn desired_slices(
    svc: &Service,
    pods: &[Arc<PodObj>],
    node_of: &dyn Fn(&str) -> Option<Arc<NodeObj>>,
    max_per_slice: usize,
) -> Vec<DesiredSlice> {
    let max = max_per_slice.clamp(1, MAX_ENDPOINTS_PER_SLICE_LIMIT);
    let selector = svc.spec.selector.clone().unwrap_or_default();
    let mut members: Vec<&Arc<PodObj>> = pods
        .iter()
        .filter(|p| p.metadata.namespace == svc.metadata.namespace)
        .filter(|p| labels_contain(p.metadata.labels_or_empty(), &selector))
        .filter(|p| pod_in_endpoints(p))
        .collect();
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
    out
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

/// `EndpointSlice` reconciler.
pub struct EndpointSliceController<C, S> {
    ctx: ControllerContext<C, S>,
    svc_lister: Lister<SvcObj>,
    pod_lister: Lister<PodObj>,
    node_lister: Lister<NodeObj>,
    slice_lister: Lister<SliceObj>,
    max_per_slice: usize,
}

impl<C, S> core::fmt::Debug for EndpointSliceController<C, S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EndpointSliceController")
            .field("max_per_slice", &self.max_per_slice)
            .finish_non_exhaustive()
    }
}

fn services_selecting(svc_lister: &Lister<SvcObj>, pod: &Pod) -> Vec<ObjectKey> {
    let labels = pod.metadata.labels_or_empty();
    svc_lister
        .list_namespace(&pod.metadata.namespace)
        .iter()
        .filter(|s| service_wants_slices(s))
        .filter(|s| {
            s.spec
                .selector
                .as_ref()
                .is_some_and(|sel| labels_contain(labels, sel))
        })
        .map(|s| ObjectKey::namespaced(&s.metadata.namespace, &s.metadata.name))
        .collect()
}

fn map_pod_event(svc_lister: &Lister<SvcObj>, event: &InformerEvent<PodObj>) -> Vec<ObjectKey> {
    let mut keys = services_selecting(svc_lister, event.object());
    if let Some(old) = event.old_object() {
        for k in services_selecting(svc_lister, old) {
            if !keys.contains(&k) {
                keys.push(k);
            }
        }
    }
    keys
}

fn map_slice_event(event: &InformerEvent<SliceObj>) -> Option<ObjectKey> {
    let slice = event.object();
    if !is_managed_slice(slice) {
        return None;
    }
    let svc = slice.metadata.label(SERVICE_NAME_LABEL)?;
    Some(ObjectKey::namespaced(&slice.metadata.namespace, svc))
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
        Self {
            ctx,
            svc_lister: svc_informer.lister(),
            pod_lister: pod_informer.lister(),
            node_lister: node_informer.lister(),
            slice_lister: slice_informer.lister(),
            max_per_slice: max_per_slice.clamp(1, MAX_ENDPOINTS_PER_SLICE_LIMIT),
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
        let ctrl = Controller::new(self, config)?;
        ctrl.watch_informer_keys(svc_informer);
        ctrl.watch_informer_many(pod_informer, move |ev| map_pod_event(&svc_lister, ev));
        ctrl.watch_informer(slice_informer, map_slice_event);
        ctrl.wait_for_informer_sync(node_informer);
        Ok(ctrl)
    }

    fn existing_slices(&self, ns: &str, svc_name: &str) -> Vec<Arc<SliceObj>> {
        self.slice_lister
            .list_namespace(ns)
            .into_iter()
            .filter(|s| {
                is_managed_slice(s) && s.metadata.label(SERVICE_NAME_LABEL) == Some(svc_name)
            })
            .collect()
    }

    async fn delete_slice(&self, slice: &EndpointSlice) -> Result<(), ControllerError> {
        match self
            .ctx
            .sink
            .delete_typed::<SliceObj>(
                &self.ctx.request,
                NamespaceScope::namespaced(slice.metadata.namespace.clone()),
                &slice.metadata.name,
                &DeleteOptions::default(),
            )
            .await
        {
            Ok(_) => Ok(()),
            Err(e) if is_not_found(&e) => Ok(()),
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
            for slice in &existing {
                self.delete_slice(slice).await?;
            }
            return Ok(ReconcileAction::Done);
        };
        let pods = self.pod_lister.list_namespace(key.namespace());
        let node_lister = &self.node_lister;
        let node_of = |name: &str| -> Option<Arc<NodeObj>> {
            if name.is_empty() {
                None
            } else {
                node_lister.get_cluster(name)
            }
        };
        let desired = desired_slices(&svc, &pods, &node_of, self.max_per_slice);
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
                    self.ctx
                        .sink
                        .update_typed(&self.ctx.request, &updated, &UpdateOptions::default())
                        .await?;
                }
                None => to_create.push(want),
            }
        }
        // 3. Create missing slices, then delete stale ones.
        for want in to_create {
            let slice = Kube::new(self.build_slice(&svc, want, &labels));
            self.ctx
                .sink
                .create_typed(&self.ctx.request, &slice, &CreateOptions::default())
                .await?;
        }
        for stale in unmatched_existing {
            self.delete_slice(&stale).await?;
        }
        Ok(ReconcileAction::Done)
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
        let none = |_: &str| None;
        let out = desired_slices(&s, &pods, &none, 2);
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
        assert_eq!(ep.conditions.serving, Some(true));
        assert_eq!(ep.conditions.terminating, Some(false));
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
}
