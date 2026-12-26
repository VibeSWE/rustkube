//! Upstream `plugin/pkg/auth/authorizer/node`: the **Node authorizer** over a
//! materialized, incrementally maintained [`NodeGraph`].
//!
//! # Graph
//!
//! [`NodeGraph`] keeps, per node, reference-counted edges to every object a
//! Pod bound to that node (`spec.nodeName`) may legitimately need:
//!
//! * `Secret`s: `imagePullSecrets`, `secret` / projected-`secret` volumes,
//!   inline CSI `nodePublishSecretRef`, `env[].valueFrom.secretKeyRef`,
//!   `envFrom[].secretRef` (init, app and ephemeral containers);
//! * `ConfigMap`s: `configMap` / projected-`configMap` volumes, `env` /
//!   `envFrom` references;
//! * `PersistentVolumeClaim`s: `persistentVolumeClaim` volumes and generic
//!   ephemeral volumes (`<pod>-<volume>`), then PVC -> `PersistentVolume`
//!   ONLY for a **reciprocal** binding (`pvc.status.phase == Bound`,
//!   `pvc.spec.volumeName == pv` AND `pv.spec.claimRef == (namespace, name,
//!   non-empty uid)` of that very PVC) -> the PV's **node-side** CSI secrets
//!   (`nodeStageSecretRef`, `nodePublishSecretRef`, `nodeExpandSecretRef`;
//!   the controller-only `controllerPublishSecretRef` /
//!   `controllerExpandSecretRef` are never reachable from a kubelet);
//! * the Pod's `ServiceAccount` (`get serviceaccounts` and
//!   `serviceaccounts/token`).
//!
//! Independently of Pods it keeps one `VolumeAttachment` name ->
//! `spec.nodeName` entry per attachment
//! ([`NodeGraph::upsert_volume_attachment`]).
//!
//! It also records the owning node (`spec.nodeName`) of every
//! `PodCertificateRequest` ([`NodeGraph::upsert_pod_certificate_request`]),
//! so a node may only `get` / `delete` its own requests.
//!
//! Every mutation is `O(edges of the changed object)`: a Pod upsert removes
//! the Pod's previous edges and adds its new ones; a PVC / PV upsert replaces
//! one map entry. Reads take a shared [`RwLock`] and perform only `&str`
//! hash lookups (no allocation). Memory is bounded by the live objects:
//! deleting a Pod (or unbinding it) drops its edges and empty per-node maps.
//!
//! # Authorizer
//!
//! [`NodeAuthorizer`] returns [`Decision::NoOpinion`] immediately for any
//! caller that is not `system:node:<name>` **in** `system:nodes` (zero cost
//! for ordinary users and ServiceAccounts). For a node identity it applies
//! upstream `NodeAuthorizer.Authorize`:
//!
//! * `secrets`, `configmaps`, `persistentvolumeclaims`, `persistentvolumes`,
//!   `serviceaccounts`: named `get` ONLY (never `list` / `watch`, so a node
//!   can never hold a watch open across the Pod's deletion) and only along
//!   a graph path from the node; `persistentvolumeclaims/status` `get` /
//!   `update` / `patch` likewise;
//! * `serviceaccounts/token` `create` ONLY for a ServiceAccount used by a Pod
//!   bound to the node;
//! * `coordination.k8s.io` `leases`: only `kube-node-lease/<node>`
//!   (`create` is name-less and left to `NodeRestriction`);
//! * `storage.k8s.io` `csinodes`: only `<node>`;
//! * `storage.k8s.io` `volumeattachments`: named `get` ONLY, and only for an
//!   attachment whose `spec.nodeName` is the node (upstream's
//!   VolumeAttachment -> Node graph edge): a kubelet never reads another
//!   node's attachment, whose `status.attachmentMetadata` is driver-supplied;
//! * `nodes` / `nodes/status` writes (`update`, `patch`, `delete`) only on
//!   the node's own object;
//! * `certificates.k8s.io` `podcertificaterequests`: `create` (bound by
//!   `NodeRestriction`), named `get` / `delete` only of requests whose
//!   `spec.nodeName` is the node (graph lookup), and `list` / `watch` only
//!   with a field selector pinning `spec.nodeName=<node>`;
//! * everything else: upstream `NodeRules()` (pods / services / endpoints /
//!   endpointslices / nodes reads, mirror-pod create/delete, `pods/status`,
//!   `pods/eviction`, events, CSRs, …).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use rk_api_core::{EnvFromSource, EnvVar, PersistentVolume, PersistentVolumeClaim, Pod};
use rk_authz_eval::{Decision, Rule, Target};
use rk_client_api::{GROUP_SYSTEM_NODES, NODE_USER_PREFIX};

use crate::sar::{Attributes, Authorizer, AuthorizerResult, RuleResolution, Subject};

/// Namespace of node heartbeat Leases.
pub const NODE_LEASE_NAMESPACE: &str = "kube-node-lease";

/// `namespace -> name -> refcount`.
type NsNames = HashMap<Arc<str>, HashMap<Arc<str>, u32>>;

/// Per-node reference counts.
#[derive(Debug, Default)]
struct NodeEdges {
    secrets: NsNames,
    configmaps: NsNames,
    pvcs: NsNames,
    /// PVCs referenced by non-terminal Pods (`persistentvolumeclaims/status`).
    live_pvcs: NsNames,
    service_accounts: NsNames,
    /// DRA `resource.k8s.io/resourceclaims` referenced by Pods bound to this node.
    resource_claims: NsNames,
    pods: u32,
}

impl NodeEdges {
    fn is_empty(&self) -> bool {
        self.pods == 0
            && self.secrets.is_empty()
            && self.configmaps.is_empty()
            && self.pvcs.is_empty()
            && self.live_pvcs.is_empty()
            && self.service_accounts.is_empty()
            && self.resource_claims.is_empty()
    }
}

fn ns_contains(map: &NsNames, ns: &str, name: &str) -> bool {
    map.get(ns).is_some_and(|m| m.contains_key(name))
}

fn ns_add(map: &mut NsNames, ns: &Arc<str>, names: &[Arc<str>]) {
    if names.is_empty() {
        return;
    }
    let inner = if let Some(existing) = map.get_mut(ns.as_ref()) {
        existing
    } else {
        map.entry(Arc::clone(ns)).or_default()
    };
    for n in names {
        if let Some(c) = inner.get_mut(n.as_ref()) {
            *c += 1;
        } else {
            inner.insert(Arc::clone(n), 1);
        }
    }
}

fn ns_remove(map: &mut NsNames, ns: &str, names: &[Arc<str>]) {
    let Some(inner) = map.get_mut(ns) else {
        return;
    };
    for n in names {
        if let Some(c) = inner.get_mut(n.as_ref()) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                inner.remove(n.as_ref());
            }
        }
    }
    if inner.is_empty() {
        map.remove(ns);
    }
}

/// The deduplicated references of one bound Pod.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PodRefs {
    /// Node the Pod is bound to.
    pub node: String,
    /// Secret names.
    pub secrets: Vec<String>,
    /// ConfigMap names.
    pub configmaps: Vec<String>,
    /// PersistentVolumeClaim names.
    pub pvcs: Vec<String>,
    /// DRA `resource.k8s.io` ResourceClaim names referenced by this Pod.
    pub resource_claims: Vec<String>,
    /// ServiceAccount name (empty: no ServiceAccount edge; upstream never
    /// defaults an empty `spec.serviceAccountName` to `default`).
    pub service_account: String,
    /// `status.phase` is `Succeeded` or `Failed`.
    pub terminal: bool,
}

/// Compact internal Pod reference record sharing `Arc<str>` names with
/// [`NodeEdges`] and avoiding spare `Vec` capacity.
#[derive(Debug, PartialEq, Eq)]
struct StoredPodRefs {
    node: Arc<str>,
    secrets: Box<[Arc<str>]>,
    configmaps: Box<[Arc<str>]>,
    pvcs: Box<[Arc<str>]>,
    resource_claims: Box<[Arc<str>]>,
    service_account: Option<Arc<str>>,
    terminal: bool,
}

enum PodRefKind<'a> {
    Secret(&'a str),
    ConfigMap(&'a str),
    Pvc(&'a str),
    EphemeralPvc(&'a str, &'a str),
    ResourceClaim(&'a str),
}

fn push_unique(v: &mut Vec<String>, s: &str) {
    if !s.is_empty() && !v.iter().any(|x| x == s) {
        v.push(s.to_owned());
    }
}

fn visit_env(
    env: &[EnvVar],
    env_from: &[EnvFromSource],
    f: &mut impl FnMut(PodRefKind<'_>) -> bool,
) -> bool {
    for e in env {
        if let Some(vf) = &e.value_from {
            if let Some(r) = &vf.secret_key_ref {
                if !f(PodRefKind::Secret(&r.local_object_reference.name)) {
                    return false;
                }
            }
            if let Some(r) = &vf.config_map_key_ref {
                if !f(PodRefKind::ConfigMap(&r.local_object_reference.name)) {
                    return false;
                }
            }
        }
    }
    for ef in env_from {
        if let Some(r) = &ef.secret_ref {
            if !f(PodRefKind::Secret(&r.local_object_reference.name)) {
                return false;
            }
        }
        if let Some(r) = &ef.config_map_ref {
            if !f(PodRefKind::ConfigMap(&r.local_object_reference.name)) {
                return false;
            }
        }
    }
    true
}

fn visit_pod_resource_claims(pod: &Pod, f: &mut impl FnMut(PodRefKind<'_>) -> bool) -> bool {
    for rc in &pod.spec.resource_claims {
        if let Some(name) = rc.resource_claim_name.as_deref() {
            if !f(PodRefKind::ResourceClaim(name)) {
                return false;
            }
        }
    }
    for rcs in &pod.status.resource_claim_statuses {
        if let Some(name) = rcs.resource_claim_name.as_deref() {
            if !f(PodRefKind::ResourceClaim(name)) {
                return false;
            }
        }
    }
    if let Some(ext) = &pod.status.extended_resource_claim_status {
        if !f(PodRefKind::ResourceClaim(&ext.resource_claim_name)) {
            return false;
        }
    }
    true
}

fn visit_pod_sources(pod: &Pod, mut f: impl FnMut(PodRefKind<'_>) -> bool) -> bool {
    let spec = &pod.spec;
    for s in &spec.image_pull_secrets {
        if !f(PodRefKind::Secret(&s.name)) {
            return false;
        }
    }
    for vol in &spec.volumes {
        let src = &vol.volume_source;
        if let Some(s) = &src.secret {
            if !f(PodRefKind::Secret(&s.secret_name)) {
                return false;
            }
        }
        if let Some(cm) = &src.config_map {
            if !f(PodRefKind::ConfigMap(&cm.local_object_reference.name)) {
                return false;
            }
        }
        if let Some(csi) = &src.csi {
            if let Some(r) = &csi.node_publish_secret_ref {
                if !f(PodRefKind::Secret(&r.name)) {
                    return false;
                }
            }
        }
        if let Some(r) = src.iscsi.as_ref().and_then(|i| i.secret_ref.as_ref()) {
            if !f(PodRefKind::Secret(&r.name)) {
                return false;
            }
        }
        let flex = src.flex_volume.as_ref();
        if let Some(r) = flex.and_then(|fv| fv.secret_ref.as_ref()) {
            if !f(PodRefKind::Secret(&r.name)) {
                return false;
            }
        }
        if let Some(pvc) = &src.persistent_volume_claim {
            if !f(PodRefKind::Pvc(&pvc.claim_name)) {
                return false;
            }
        }
        if src.ephemeral.is_some() && !f(PodRefKind::EphemeralPvc(&pod.metadata.name, &vol.name)) {
            return false;
        }
        if let Some(proj) = &src.projected {
            for p in proj.sources.iter().flatten() {
                if let Some(s) = &p.secret {
                    if !f(PodRefKind::Secret(&s.local_object_reference.name)) {
                        return false;
                    }
                }
                if let Some(cm) = &p.config_map {
                    if !f(PodRefKind::ConfigMap(&cm.local_object_reference.name)) {
                        return false;
                    }
                }
            }
        }
    }
    for c in spec
        .init_containers
        .iter()
        .chain(spec.containers.iter().flatten())
    {
        if !visit_env(&c.env, &c.env_from, &mut f) {
            return false;
        }
    }
    for ec in &spec.ephemeral_containers {
        let c = &ec.ephemeral_container_common;
        if !visit_env(&c.env, &c.env_from, &mut f) {
            return false;
        }
    }
    visit_pod_resource_claims(pod, &mut f)
}

/// `true` iff `s == "{a}-{b}"`, without allocating a formatted `String`.
fn eq_hyphen(s: &str, a: &str, b: &str) -> bool {
    a.len()
        .checked_add(1)
        .and_then(|n| n.checked_add(b.len()))
        .is_some_and(|total| {
            s.len() == total
                && s.starts_with(a)
                && s.as_bytes().get(a.len()) == Some(&b'-')
                && s.ends_with(b)
        })
}

fn mark_seen(slice: &[Arc<str>], seen: &mut u64, name: &str) -> bool {
    if name.is_empty() {
        return true;
    }
    match slice.iter().position(|x| x.as_ref() == name) {
        Some(idx) => {
            *seen |= 1u64 << idx;
            true
        }
        None => false,
    }
}

fn mark_seen_hyphen(slice: &[Arc<str>], seen: &mut u64, a: &str, b: &str) -> bool {
    match slice.iter().position(|x| eq_hyphen(x, a, b)) {
        Some(idx) => {
            *seen |= 1u64 << idx;
            true
        }
        None => false,
    }
}

fn all_seen(seen: u64, len: usize) -> bool {
    u32::try_from(len).is_ok_and(|n| seen.count_ones() == n)
}

/// Allocation-free check whether `pod` has the exact same node, terminal flag,
/// and deduplicated reference sets as `stored` (short-circuits no-op Pod status
/// heartbeats). Returns `false` conservatively if any reference slice exceeds
/// 64 entries so the caller falls back to full `pod_refs` comparison.
fn pod_matches_stored(pod: &Pod, stored: &StoredPodRefs) -> bool {
    let spec = &pod.spec;
    let terminal = matches!(pod.status.phase.as_str(), "Succeeded" | "Failed");
    if stored.terminal != terminal || stored.node.as_ref() != spec.node_name.as_str() {
        return false;
    }
    if is_mirror_pod(pod) {
        return stored.service_account.is_none()
            && stored.secrets.is_empty()
            && stored.configmaps.is_empty()
            && stored.pvcs.is_empty()
            && stored.resource_claims.is_empty();
    }
    if stored.service_account.as_deref().unwrap_or("") != spec.service_account_name.as_str() {
        return false;
    }
    if stored.secrets.len() > 64
        || stored.configmaps.len() > 64
        || stored.pvcs.len() > 64
        || stored.resource_claims.len() > 64
    {
        return false;
    }
    let (mut seen_secrets, mut seen_cms, mut seen_pvcs, mut seen_claims) = (0u64, 0u64, 0u64, 0u64);
    let ok = visit_pod_sources(pod, |kind| match kind {
        PodRefKind::Secret(s) => mark_seen(&stored.secrets, &mut seen_secrets, s),
        PodRefKind::ConfigMap(cm) => mark_seen(&stored.configmaps, &mut seen_cms, cm),
        PodRefKind::Pvc(pvc) => mark_seen(&stored.pvcs, &mut seen_pvcs, pvc),
        PodRefKind::EphemeralPvc(p, v) => mark_seen_hyphen(&stored.pvcs, &mut seen_pvcs, p, v),
        PodRefKind::ResourceClaim(rc) => mark_seen(&stored.resource_claims, &mut seen_claims, rc),
    });
    ok && all_seen(seen_secrets, stored.secrets.len())
        && all_seen(seen_cms, stored.configmaps.len())
        && all_seen(seen_pvcs, stored.pvcs.len())
        && all_seen(seen_claims, stored.resource_claims.len())
}

fn slice_eq_arc(a: &[String], b: &[Arc<str>]) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b.iter())
            .all(|(x, y)| x.as_str() == y.as_ref())
}

fn refs_eq_stored(refs: &PodRefs, stored: &StoredPodRefs) -> bool {
    refs.terminal == stored.terminal
        && refs.node.as_str() == stored.node.as_ref()
        && refs.service_account.as_str() == stored.service_account.as_deref().unwrap_or("")
        && slice_eq_arc(&refs.secrets, &stored.secrets)
        && slice_eq_arc(&refs.configmaps, &stored.configmaps)
        && slice_eq_arc(&refs.pvcs, &stored.pvcs)
        && slice_eq_arc(&refs.resource_claims, &stored.resource_claims)
}

/// `metadata.annotations` key marking a kubelet mirror Pod.
pub const MIRROR_POD_ANNOTATION: &str = "kubernetes.io/config.mirror";

/// `true` for a mirror Pod (carries [`MIRROR_POD_ANNOTATION`]).
#[must_use]
pub fn is_mirror_pod(pod: &Pod) -> bool {
    pod.metadata
        .annotations
        .as_ref()
        .is_some_and(|a| a.contains_key(MIRROR_POD_ANNOTATION))
}

/// Extracts every graph-relevant reference of `pod` (`None` when unbound).
///
/// Mirrors upstream `plugin/pkg/auth/authorizer/node/graph.go` `AddPod`:
/// a **mirror Pod** keeps only its Pod -> Node edge (a node must never be
/// able to create a Pod that grants it access to other API objects), and a
/// ServiceAccount edge exists only for an explicitly non-empty
/// `spec.serviceAccountName` (never a synthesized `default`).
#[must_use]
pub fn pod_refs(pod: &Pod) -> Option<PodRefs> {
    let spec = &pod.spec;
    if spec.node_name.is_empty() {
        return None;
    }
    let mut refs = PodRefs {
        node: spec.node_name.clone(),
        terminal: matches!(pod.status.phase.as_str(), "Succeeded" | "Failed"),
        ..PodRefs::default()
    };
    if is_mirror_pod(pod) {
        return Some(refs);
    }
    refs.service_account.clone_from(&spec.service_account_name);
    visit_pod_sources(pod, |kind| {
        match kind {
            PodRefKind::Secret(s) => push_unique(&mut refs.secrets, s),
            PodRefKind::ConfigMap(cm) => push_unique(&mut refs.configmaps, cm),
            PodRefKind::Pvc(pvc) => push_unique(&mut refs.pvcs, pvc),
            PodRefKind::EphemeralPvc(pod_name, vol_name) => {
                if !refs
                    .pvcs
                    .iter()
                    .any(|x| eq_hyphen(x.as_str(), pod_name, vol_name))
                {
                    refs.pvcs.push(format!("{pod_name}-{vol_name}"));
                }
            }
            PodRefKind::ResourceClaim(rc) => push_unique(&mut refs.resource_claims, rc),
        }
        true
    });
    Some(refs)
}

/// A `Bound` PVC's side of a PVC <-> PV binding.
#[derive(Clone, Debug, PartialEq, Eq)]
struct PvcBinding {
    /// `spec.volumeName`.
    volume: String,
    /// `metadata.uid` (non-empty).
    uid: String,
}

/// A PV's graph-relevant state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct PvInfo {
    /// `spec.claimRef` `(namespace, name, uid)` (uid non-empty).
    claim: Option<(String, String, String)>,
    /// Node-side CSI secret `(namespace, name)` references.
    secrets: Vec<(String, String)>,
}

#[derive(Debug, Default)]
struct GraphInner {
    /// `namespace -> name` of every bound Pod -> its references.
    pods: HashMap<Arc<str>, HashMap<Box<str>, StoredPodRefs>>,
    /// Node name -> reference counts.
    nodes: HashMap<Arc<str>, NodeEdges>,
    /// PVC namespace -> name -> binding (only `Bound` PVCs with a volume
    /// name and a uid).
    pvc_volume: HashMap<Arc<str>, HashMap<Box<str>, PvcBinding>>,
    /// PV name -> claim reference + node-side CSI secrets.
    pvs: HashMap<Box<str>, PvInfo>,
    /// `VolumeAttachment` name -> `spec.nodeName`.
    attachments: HashMap<Box<str>, Arc<str>>,
    /// `PodCertificateRequest` namespace -> name -> `spec.nodeName`.
    pcrs: HashMap<Arc<str>, HashMap<Box<str>, Arc<str>>>,
}

fn intern_edge_name(map: Option<&NsNames>, ns: &str, name: String) -> Arc<str> {
    if let Some((existing, _)) = map
        .and_then(|m| m.get(ns))
        .and_then(|inner| inner.get_key_value(name.as_str()))
    {
        return Arc::clone(existing);
    }
    Arc::from(name)
}

fn remove_pod_entry(
    pods: &mut HashMap<Arc<str>, HashMap<Box<str>, StoredPodRefs>>,
    ns: &str,
    name: &str,
) -> Option<StoredPodRefs> {
    let inner = pods.get_mut(ns)?;
    let removed = inner.remove(name)?;
    if inner.is_empty() {
        pods.remove(ns);
    }
    Some(removed)
}

impl GraphInner {
    fn intern_ns(&self, ns: &str) -> Arc<str> {
        if let Some((k, _)) = self.pods.get_key_value(ns) {
            return Arc::clone(k);
        }
        if let Some((k, _)) = self.pvc_volume.get_key_value(ns) {
            return Arc::clone(k);
        }
        if let Some((k, _)) = self.pcrs.get_key_value(ns) {
            return Arc::clone(k);
        }
        Arc::from(ns)
    }

    fn intern_node(&self, node: &str) -> Arc<str> {
        if let Some((k, _)) = self.nodes.get_key_value(node) {
            return Arc::clone(k);
        }
        Arc::from(node)
    }

    fn build_stored_refs(&self, ns: &str, refs: PodRefs) -> StoredPodRefs {
        let edges = self.nodes.get(refs.node.as_str());
        let node = self
            .nodes
            .get_key_value(refs.node.as_str())
            .map_or_else(|| Arc::from(refs.node), |(k, _)| Arc::clone(k));
        let secrets = refs
            .secrets
            .into_iter()
            .map(|s| intern_edge_name(edges.map(|e| &e.secrets), ns, s))
            .collect();
        let configmaps = refs
            .configmaps
            .into_iter()
            .map(|cm| intern_edge_name(edges.map(|e| &e.configmaps), ns, cm))
            .collect();
        let pvcs = refs
            .pvcs
            .into_iter()
            .map(|pvc| intern_edge_name(edges.map(|e| &e.pvcs), ns, pvc))
            .collect();
        let resource_claims = refs
            .resource_claims
            .into_iter()
            .map(|rc| intern_edge_name(edges.map(|e| &e.resource_claims), ns, rc))
            .collect();
        let service_account = (!refs.service_account.is_empty()).then(|| {
            intern_edge_name(edges.map(|e| &e.service_accounts), ns, refs.service_account)
        });
        StoredPodRefs {
            node,
            secrets,
            configmaps,
            pvcs,
            resource_claims,
            service_account,
            terminal: refs.terminal,
        }
    }

    fn add_pod_edges(&mut self, ns: &Arc<str>, refs: &StoredPodRefs) {
        let edges = if let Some(existing) = self.nodes.get_mut(refs.node.as_ref()) {
            existing
        } else {
            self.nodes.entry(Arc::clone(&refs.node)).or_default()
        };
        edges.pods += 1;
        ns_add(&mut edges.secrets, ns, &refs.secrets);
        ns_add(&mut edges.configmaps, ns, &refs.configmaps);
        ns_add(&mut edges.pvcs, ns, &refs.pvcs);
        ns_add(&mut edges.resource_claims, ns, &refs.resource_claims);
        if !refs.terminal {
            ns_add(&mut edges.live_pvcs, ns, &refs.pvcs);
        }
        if let Some(sa) = &refs.service_account {
            ns_add(&mut edges.service_accounts, ns, core::slice::from_ref(sa));
        }
    }

    fn remove_pod_edges(&mut self, ns: &str, refs: &StoredPodRefs) {
        let Some(edges) = self.nodes.get_mut(refs.node.as_ref()) else {
            return;
        };
        edges.pods = edges.pods.saturating_sub(1);
        ns_remove(&mut edges.secrets, ns, &refs.secrets);
        ns_remove(&mut edges.configmaps, ns, &refs.configmaps);
        ns_remove(&mut edges.pvcs, ns, &refs.pvcs);
        ns_remove(&mut edges.resource_claims, ns, &refs.resource_claims);
        if !refs.terminal {
            ns_remove(&mut edges.live_pvcs, ns, &refs.pvcs);
        }
        if let Some(sa) = &refs.service_account {
            ns_remove(&mut edges.service_accounts, ns, core::slice::from_ref(sa));
        }
        if edges.is_empty() {
            self.nodes.remove(refs.node.as_ref());
        }
    }

    /// The PV reciprocally bound to PVC `ns/claim` (`None` unless the PVC
    /// is `Bound` to a PV whose `claimRef` names this PVC's uid).
    fn bound_pv(&self, ns: &str, claim: &str) -> Option<(&str, &PvInfo)> {
        let b = self.pvc_volume.get(ns)?.get(claim)?;
        let pv = self.pvs.get(b.volume.as_str())?;
        let (cns, cname, cuid) = pv.claim.as_ref()?;
        (cns == ns && cname == claim && *cuid == b.uid).then_some((b.volume.as_str(), pv))
    }

    /// Some PVC of `node` is reciprocally bound to PV `pv`.
    fn node_has_pv(&self, edges: &NodeEdges, pv: &str) -> bool {
        edges.pvcs.iter().any(|(ns, claims)| {
            claims
                .keys()
                .any(|c| self.bound_pv(ns, c).is_some_and(|(v, _)| v == pv))
        })
    }

    /// The PV of some PVC of `node` references Secret `ns/name` node-side.
    fn node_has_pv_secret(&self, edges: &NodeEdges, ns: &str, name: &str) -> bool {
        edges.pvcs.iter().any(|(pvc_ns, claims)| {
            claims.keys().any(|c| {
                self.bound_pv(pvc_ns, c).is_some_and(|(_, info)| {
                    info.secrets.iter().any(|(sn, s)| sn == ns && s == name)
                })
            })
        })
    }
}

fn remove_pvc(map: &mut HashMap<Arc<str>, HashMap<Box<str>, PvcBinding>>, ns: &str, name: &str) {
    if let Some(m) = map.get_mut(ns) {
        m.remove(name);
        if m.is_empty() {
            map.remove(ns);
        }
    }
}

/// Which object a graph query targets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GraphObject<'a> {
    /// Namespaced Secret.
    Secret {
        /// Namespace.
        namespace: &'a str,
        /// Name.
        name: &'a str,
    },
    /// Namespaced ConfigMap.
    ConfigMap {
        /// Namespace.
        namespace: &'a str,
        /// Name.
        name: &'a str,
    },
    /// Namespaced PersistentVolumeClaim.
    PersistentVolumeClaim {
        /// Namespace.
        namespace: &'a str,
        /// Name.
        name: &'a str,
    },
    /// A PersistentVolumeClaim referenced by a **non-terminal** Pod (the
    /// `persistentvolumeclaims/status` path).
    LivePersistentVolumeClaim {
        /// Namespace.
        namespace: &'a str,
        /// Name.
        name: &'a str,
    },
    /// Cluster-scoped PersistentVolume.
    PersistentVolume {
        /// Name.
        name: &'a str,
    },
    /// Namespaced `PodCertificateRequest` (reachable only from the node
    /// named by its `spec.nodeName`).
    PodCertificateRequest {
        /// Namespace.
        namespace: &'a str,
        /// Name.
        name: &'a str,
    },
    /// Namespaced ServiceAccount.
    ServiceAccount {
        /// Namespace.
        namespace: &'a str,
        /// Name.
        name: &'a str,
    },
    /// Cluster-scoped `storage.k8s.io` VolumeAttachment (reachable from the
    /// node its `spec.nodeName` names, with or without Pods).
    VolumeAttachment {
        /// Name.
        name: &'a str,
    },
    /// Namespaced `resource.k8s.io` ResourceClaim referenced by a Pod bound to the node.
    ResourceClaim {
        /// Namespace.
        namespace: &'a str,
        /// Name.
        name: &'a str,
    },
}

/// Thread-safe, incrementally maintained node -> pod -> object graph.
#[derive(Debug, Default)]
pub struct NodeGraph {
    inner: RwLock<GraphInner>,
    /// Highest store revision whose events have been applied (0 = unknown).
    revision: AtomicU64,
}

impl NodeGraph {
    /// An empty graph.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, GraphInner> {
        self.inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, GraphInner> {
        self.inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Adds or replaces `pod` (unbound Pods are removed from the graph).
    pub fn upsert_pod(&self, pod: &Pod) {
        let ns = pod.metadata.namespace.as_str();
        let name = pod.metadata.name.as_str();
        // Fast path for no-op Pod status heartbeats and already-absent unbound
        // Pods: borrowed lookup under a shared read lock with zero allocations.
        {
            let g = self.read();
            let existing = g.pods.get(ns).and_then(|m| m.get(name));
            if pod.spec.node_name.is_empty() {
                if existing.is_none() {
                    return;
                }
            } else if let Some(old) = existing {
                if pod_matches_stored(pod, old) {
                    return;
                }
            }
        }
        let refs = pod_refs(pod);
        let mut g = self.write();
        if let Some(old) = g.pods.get(ns).and_then(|m| m.get(name)) {
            if let Some(refs) = &refs {
                if refs_eq_stored(refs, old) {
                    return;
                }
            }
        } else if refs.is_none() {
            return;
        }
        if let Some(refs) = refs {
            let ns_arc = g.intern_ns(ns);
            let stored = g.build_stored_refs(ns, refs);
            g.add_pod_edges(&ns_arc, &stored);
            let prev = if let Some(ns_map) = g.pods.get_mut(ns) {
                if let Some(slot) = ns_map.get_mut(name) {
                    Some(std::mem::replace(slot, stored))
                } else {
                    ns_map.insert(Box::from(name), stored);
                    None
                }
            } else {
                let mut ns_map = HashMap::new();
                ns_map.insert(Box::from(name), stored);
                g.pods.insert(ns_arc, ns_map);
                None
            };
            if let Some(prev) = prev {
                g.remove_pod_edges(ns, &prev);
            }
        } else if let Some(old) = remove_pod_entry(&mut g.pods, ns, name) {
            g.remove_pod_edges(ns, &old);
        }
    }

    /// Removes the Pod `namespace/name`.
    pub fn delete_pod(&self, namespace: &str, name: &str) {
        let mut g = self.write();
        if let Some(old) = remove_pod_entry(&mut g.pods, namespace, name) {
            g.remove_pod_edges(namespace, &old);
        }
    }

    /// Adds or replaces `pvc`: its PVC -> PV edge exists only while it is
    /// `Bound` with a non-empty `spec.volumeName` and `metadata.uid` (the PV
    /// side must name it back, see [`Self::upsert_pv`]).
    pub fn upsert_pvc(&self, pvc: &PersistentVolumeClaim) {
        let (ns, name) = (pvc.metadata.namespace.as_str(), pvc.metadata.name.as_str());
        let bound = pvc.status.phase == "Bound"
            && !pvc.spec.volume_name.is_empty()
            && !pvc.metadata.uid.is_empty();
        let mut g = self.write();
        if bound {
            let binding = PvcBinding {
                volume: pvc.spec.volume_name.clone(),
                uid: pvc.metadata.uid.clone(),
            };
            if let Some(ns_map) = g.pvc_volume.get_mut(ns) {
                if let Some(slot) = ns_map.get_mut(name) {
                    *slot = binding;
                } else {
                    ns_map.insert(Box::from(name), binding);
                }
            } else {
                let ns_arc = g.intern_ns(ns);
                let mut ns_map = HashMap::new();
                ns_map.insert(Box::from(name), binding);
                g.pvc_volume.insert(ns_arc, ns_map);
            }
        } else {
            remove_pvc(&mut g.pvc_volume, ns, name);
        }
    }

    /// Removes the PVC `namespace/name`.
    pub fn delete_pvc(&self, namespace: &str, name: &str) {
        remove_pvc(&mut self.write().pvc_volume, namespace, name);
    }

    /// Adds or replaces `pv`: its `spec.claimRef` (only with a non-empty
    /// uid) and its **node-side** CSI secrets (`nodeStageSecretRef`,
    /// `nodePublishSecretRef`, `nodeExpandSecretRef`; the controller-side
    /// refs are consumed by the external CSI controller, never a kubelet) or
    /// its iSCSI CHAP secret (in the claim's namespace unless it names one).
    pub fn upsert_pv(&self, pv: &PersistentVolume) {
        let claim = pv
            .spec
            .claim_ref
            .as_ref()
            .filter(|c| !c.uid.is_empty() && !c.name.is_empty())
            .map(|c| (c.namespace.clone(), c.name.clone(), c.uid.clone()));
        let Some(claim) = claim else {
            // An unclaimed PV is reachable from no node.
            self.write().pvs.remove(pv.metadata.name.as_str());
            return;
        };
        let mut secrets = Vec::new();
        if let Some(csi) = &pv.spec.persistent_volume_source.csi {
            for r in [
                &csi.node_stage_secret_ref,
                &csi.node_publish_secret_ref,
                &csi.node_expand_secret_ref,
            ]
            .into_iter()
            .flatten()
            {
                let e = (r.namespace.clone(), r.name.clone());
                if !r.name.is_empty() && !secrets.contains(&e) {
                    secrets.push(e);
                }
            }
        }
        let iscsi = pv.spec.persistent_volume_source.iscsi.as_ref();
        if let Some(r) = iscsi.and_then(|i| i.secret_ref.as_ref()) {
            if !r.name.is_empty() {
                let namespace = if r.namespace.is_empty() {
                    claim.0.clone()
                } else {
                    r.namespace.clone()
                };
                secrets.push((namespace, r.name.clone()));
            }
        }
        let flex = pv.spec.persistent_volume_source.flex_volume.as_ref();
        if let Some(r) = flex.and_then(|fv| fv.secret_ref.as_ref()) {
            if !r.name.is_empty() {
                let namespace = if r.namespace.is_empty() {
                    claim.0.clone()
                } else {
                    r.namespace.clone()
                };
                let e = (namespace, r.name.clone());
                if !secrets.contains(&e) {
                    secrets.push(e);
                }
            }
        }
        let info = PvInfo {
            claim: Some(claim),
            secrets,
        };
        let mut g = self.write();
        if let Some(slot) = g.pvs.get_mut(pv.metadata.name.as_str()) {
            *slot = info;
        } else {
            g.pvs.insert(Box::from(pv.metadata.name.as_str()), info);
        }
    }

    /// Removes the PV `name`.
    pub fn delete_pv(&self, name: &str) {
        self.write().pvs.remove(name);
    }

    /// Adds or replaces the `VolumeAttachment` `name` attached to `node`
    /// (its `spec.nodeName`; an empty node name removes the entry, so an
    /// attachment naming no node is reachable from none).
    pub fn upsert_volume_attachment(&self, name: &str, node: &str) {
        let mut g = self.write();
        if node.is_empty() {
            g.attachments.remove(name);
        } else if g.attachments.get(name).is_none_or(|n| n.as_ref() != node) {
            let node_arc = g.intern_node(node);
            if let Some(slot) = g.attachments.get_mut(name) {
                *slot = node_arc;
            } else {
                g.attachments.insert(Box::from(name), node_arc);
            }
        }
    }

    /// Removes the `VolumeAttachment` `name`.
    pub fn delete_volume_attachment(&self, name: &str) {
        self.write().attachments.remove(name);
    }

    /// Adds or replaces the `PodCertificateRequest` `namespace/name` owned by
    /// `node_name` (its `spec.nodeName`; an empty node owns nothing).
    pub fn upsert_pod_certificate_request(&self, namespace: &str, name: &str, node_name: &str) {
        let mut g = self.write();
        if node_name.is_empty() {
            remove_pcr(&mut g.pcrs, namespace, name);
            return;
        }
        if g.pcrs
            .get(namespace)
            .and_then(|m| m.get(name))
            .is_some_and(|n| n.as_ref() == node_name)
        {
            return;
        }
        let node_arc = g.intern_node(node_name);
        if let Some(ns_map) = g.pcrs.get_mut(namespace) {
            if let Some(slot) = ns_map.get_mut(name) {
                *slot = node_arc;
            } else {
                ns_map.insert(Box::from(name), node_arc);
            }
        } else {
            let ns_arc = g.intern_ns(namespace);
            let mut ns_map = HashMap::new();
            ns_map.insert(Box::from(name), node_arc);
            g.pcrs.insert(ns_arc, ns_map);
        }
    }

    /// Removes the `PodCertificateRequest` `namespace/name`.
    pub fn delete_pod_certificate_request(&self, namespace: &str, name: &str) {
        remove_pcr(&mut self.write().pcrs, namespace, name);
    }

    /// Replaces the whole graph (initial list / relist). `VolumeAttachment`
    /// and `PodCertificateRequest` entries are dropped with the rest: re-add
    /// them with [`Self::upsert_volume_attachment`] /
    /// [`Self::upsert_pod_certificate_request`].
    pub fn replace_all<'a>(
        &self,
        pods: impl IntoIterator<Item = &'a Pod>,
        pvcs: impl IntoIterator<Item = &'a PersistentVolumeClaim>,
        pvs: impl IntoIterator<Item = &'a PersistentVolume>,
    ) {
        let fresh = Self::new();
        for p in pods {
            fresh.upsert_pod(p);
        }
        for c in pvcs {
            fresh.upsert_pvc(c);
        }
        for v in pvs {
            fresh.upsert_pv(v);
        }
        let inner = fresh
            .inner
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *self.write() = inner;
    }

    /// Drops every edge and resets the applied revision (before a relist).
    pub fn clear(&self) {
        *self.write() = GraphInner::default();
        self.revision.store(0, Ordering::Release);
    }

    /// Records that every store event up to `revision` has been applied.
    pub fn set_revision(&self, revision: u64) {
        self.revision.fetch_max(revision, Ordering::AcqRel);
    }

    /// Highest applied store revision (0 = never synced).
    #[must_use]
    pub fn revision(&self) -> u64 {
        self.revision.load(Ordering::Acquire)
    }

    /// Number of bound Pods tracked.
    #[must_use]
    pub fn pod_count(&self) -> usize {
        self.read().pods.values().map(HashMap::len).sum()
    }

    /// Number of nodes with at least one edge.
    #[must_use]
    pub fn node_count(&self) -> usize {
        self.read().nodes.len()
    }

    /// `true` when a path `node -> pod -> … -> object` exists.
    #[must_use]
    pub fn has_path(&self, node: &str, object: GraphObject<'_>) -> bool {
        let g = self.read();
        if let GraphObject::VolumeAttachment { name } = object {
            // Not Pod-derived: a node without any bound Pod still reads its
            // own attachments.
            return g.attachments.get(name).is_some_and(|n| n.as_ref() == node);
        }
        if let GraphObject::PodCertificateRequest { namespace, name } = object {
            return g
                .pcrs
                .get(namespace)
                .and_then(|m| m.get(name))
                .is_some_and(|owner| owner.as_ref() == node);
        }
        let Some(edges) = g.nodes.get(node) else {
            return false;
        };
        match object {
            GraphObject::Secret { namespace, name } => {
                ns_contains(&edges.secrets, namespace, name)
                    || g.node_has_pv_secret(edges, namespace, name)
            }
            GraphObject::ConfigMap { namespace, name } => {
                ns_contains(&edges.configmaps, namespace, name)
            }
            GraphObject::PersistentVolumeClaim { namespace, name } => {
                ns_contains(&edges.pvcs, namespace, name)
            }
            GraphObject::LivePersistentVolumeClaim { namespace, name } => {
                ns_contains(&edges.live_pvcs, namespace, name)
            }
            GraphObject::PersistentVolume { name } => g.node_has_pv(edges, name),
            GraphObject::ServiceAccount { namespace, name } => {
                ns_contains(&edges.service_accounts, namespace, name)
            }
            GraphObject::ResourceClaim { namespace, name } => {
                ns_contains(&edges.resource_claims, namespace, name)
            }
            // Answered above, independent of the node's Pod edges.
            GraphObject::VolumeAttachment { .. } | GraphObject::PodCertificateRequest { .. } => {
                false
            }
        }
    }
}

fn remove_pcr(map: &mut HashMap<Arc<str>, HashMap<Box<str>, Arc<str>>>, ns: &str, name: &str) {
    if let Some(inner) = map.get_mut(ns) {
        inner.remove(name);
        if inner.is_empty() {
            map.remove(ns);
        }
    }
}

/// Upstream `bootstrappolicy.NodeRules()` (graph-scoped resources are
/// additionally restricted by [`NodeAuthorizer`] before these apply).
#[must_use]
pub fn node_rules() -> Vec<Rule> {
    const READ: [&str; 3] = ["get", "list", "watch"];
    vec![
        Rule::new(["create"])
            .groups(["authentication.k8s.io"])
            .resources(["tokenreviews"]),
        Rule::new(["create"])
            .groups(["authorization.k8s.io"])
            .resources(["subjectaccessreviews", "localsubjectaccessreviews"]),
        Rule::new(READ)
            .groups([""])
            .resources(["services", "endpoints"]),
        Rule::new(READ)
            .groups(["discovery.k8s.io"])
            .resources(["endpointslices"]),
        Rule::new(["create", "get", "list", "watch"])
            .groups([""])
            .resources(["nodes"]),
        Rule::new(["update", "patch"])
            .groups([""])
            .resources(["nodes/status", "nodes"]),
        Rule::new(["create", "update", "patch"])
            .groups(["", "events.k8s.io"])
            .resources(["events"]),
        Rule::new(READ).groups([""]).resources(["pods"]),
        Rule::new(["create", "delete"])
            .groups([""])
            .resources(["pods"]),
        Rule::new(["update", "patch"])
            .groups([""])
            .resources(["pods/status"]),
        Rule::new(["create"])
            .groups([""])
            .resources(["pods/eviction"]),
        Rule::new(["create", "get", "list", "watch"])
            .groups(["certificates.k8s.io"])
            .resources(["certificatesigningrequests"]),
        Rule::new(READ)
            .groups(["certificates.k8s.io"])
            .resources(["clustertrustbundles"]),
        Rule::new(["create", "get", "list", "watch", "delete"])
            .groups(["certificates.k8s.io"])
            .resources(["podcertificaterequests"]),
        Rule::new(["get", "create", "update", "patch", "delete"])
            .groups(["coordination.k8s.io"])
            .resources(["leases"]),
        // `get volumeattachments` is deliberately NOT a static rule: like
        // upstream's `vaResource` case it is decided along the attachment ->
        // node edge only ([`GraphObject::VolumeAttachment`]), so nothing can
        // fall through to an unrestricted grant.
        Rule::new(READ)
            .groups(["storage.k8s.io"])
            .resources(["csidrivers"]),
        Rule::new(["get", "create", "update", "patch", "delete"])
            .groups(["storage.k8s.io"])
            .resources(["csinodes"]),
        Rule::new(READ)
            .groups(["node.k8s.io"])
            .resources(["runtimeclasses"]),
        Rule::new([
            "get",
            "list",
            "watch",
            "create",
            "update",
            "patch",
            "delete",
            "deletecollection",
        ])
        .groups(["resource.k8s.io"])
        .resources(["resourceslices"]),
    ]
}

/// Which node names a [`NodeAuthorizer`] serves.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum NodeScope {
    /// Every `system:node:<name>` identity (multi-node clusters).
    #[default]
    AnyNode,
    /// Only these node names (a single-node server that never admits joins:
    /// a stale or renamed node identity gets no opinion).
    Only(Vec<String>),
}

/// The Node authorizer.
#[derive(Debug)]
pub struct NodeAuthorizer {
    graph: std::sync::Arc<NodeGraph>,
    rules: Vec<Rule>,
    scope: NodeScope,
    graph_only: bool,
}

/// Outcome of one evaluation (decision + upstream reason).
type Verdict = (Decision, &'static str);

const NO: Decision = Decision::NoOpinion;

impl NodeAuthorizer {
    /// A Node authorizer over `graph` for every node identity.
    #[must_use]
    pub fn new(graph: std::sync::Arc<NodeGraph>) -> Self {
        Self {
            graph,
            rules: node_rules(),
            scope: NodeScope::AnyNode,
            graph_only: false,
        }
    }

    /// Decides ONLY the graph-scoped resources (Secrets, ConfigMaps, PVCs,
    /// PVs, ServiceAccounts, `persistentvolumeclaims/status`,
    /// `serviceaccounts/token`, `storage.k8s.io` VolumeAttachments) and
    /// has no opinion on anything else, leaving `NodeRules()` to RBAC
    /// (a single-node server whose `ClusterRole/system:node` binding is
    /// admin-editable).
    #[must_use]
    pub const fn graph_only(mut self, graph_only: bool) -> Self {
        self.graph_only = graph_only;
        self
    }

    /// Restricts the node identities served.
    #[must_use]
    pub fn with_scope(mut self, scope: NodeScope) -> Self {
        self.scope = scope;
        self
    }

    /// The backing graph.
    #[must_use]
    pub fn graph(&self) -> &std::sync::Arc<NodeGraph> {
        &self.graph
    }

    /// The same authorizer (scope, mode, rules) over another `graph` (e.g. a
    /// throw-away graph built from one authoritative store snapshot).
    #[must_use]
    pub fn with_graph(&self, graph: std::sync::Arc<NodeGraph>) -> Self {
        Self {
            graph,
            rules: self.rules.clone(),
            scope: self.scope.clone(),
            graph_only: self.graph_only,
        }
    }

    /// `true` when `attrs` is a request of a served node identity whose
    /// decision depends on the graph (core-group `secrets`, `configmaps`,
    /// `persistentvolumeclaims` (+`/status`), `persistentvolumes`,
    /// `serviceaccounts` (+`/token`), `storage.k8s.io` `volumeattachments` and
    /// named `certificates.k8s.io` `podcertificaterequests` `get` / `delete`):
    /// exactly the requests a stale graph could decide
    /// wrongly.
    #[must_use]
    pub fn is_graph_gated(&self, attrs: &Attributes<'_>) -> bool {
        let Target::Resource(res) = attrs.request.target else {
            return false;
        };
        let gated = match res.group {
            "" => matches!(
                res.resource,
                "secrets"
                    | "configmaps"
                    | "persistentvolumeclaims"
                    | "persistentvolumes"
                    | "serviceaccounts"
            ),
            "storage.k8s.io" => res.resource == "volumeattachments",
            "resource.k8s.io" => res.resource == "resourceclaims",
            "certificates.k8s.io" => {
                !self.graph_only
                    && res.resource == "podcertificaterequests"
                    && matches!(attrs.request.verb, "get" | "delete")
            }
            _ => false,
        };
        gated && self.node_name(attrs).is_some()
    }

    /// `Some(node)` when the caller is a node identity served by this authorizer.
    fn node_name<'a>(&self, attrs: &Attributes<'a>) -> Option<&'a str> {
        let user = &attrs.request.user;
        let node = user.name.strip_prefix(NODE_USER_PREFIX)?;
        if node.is_empty() || !user.groups.iter().any(|g| g == GROUP_SYSTEM_NODES) {
            return None;
        }
        match &self.scope {
            NodeScope::AnyNode => Some(node),
            NodeScope::Only(names) => names.iter().any(|n| n == node).then_some(node),
        }
    }

    fn evaluate(&self, attrs: &Attributes<'_>) -> Verdict {
        let Some(node) = self.node_name(attrs) else {
            return (NO, "");
        };
        let req = &attrs.request;
        let Target::Resource(res) = req.target else {
            return (NO, "");
        };
        let verb = req.verb;
        let ns = req.namespace;
        match (res.group, res.resource, res.subresource) {
            ("", "secrets", "") => self.read_namespaced(node, verb, res.name, ns, true),
            ("", "configmaps", "") => self.read_namespaced(node, verb, res.name, ns, false),
            ("", "serviceaccounts", "") => {
                if ns.is_empty() {
                    return (NO, "can only read namespaced object of this type");
                }
                self.get_only(node, verb, res.name, |name| GraphObject::ServiceAccount {
                    namespace: ns,
                    name,
                })
            }
            ("", "persistentvolumeclaims", "") => self.get_only(node, verb, res.name, |name| {
                GraphObject::PersistentVolumeClaim {
                    namespace: ns,
                    name,
                }
            }),
            ("", "persistentvolumeclaims", "status") => {
                if !matches!(verb, "get" | "update" | "patch") {
                    return (
                        NO,
                        "can only get, update or patch persistentvolumeclaims/status",
                    );
                }
                self.path(node, res.name, |name| {
                    GraphObject::LivePersistentVolumeClaim {
                        namespace: ns,
                        name,
                    }
                })
            }
            ("", "persistentvolumes", "") => self.get_only(node, verb, res.name, |name| {
                GraphObject::PersistentVolume { name }
            }),
            // Upstream DRA NodeAuthorizer: named `get` of `resource.k8s.io`
            // `resourceclaims` referenced by a Pod bound to this node.
            ("resource.k8s.io", "resourceclaims", "") => {
                self.read_resource_claim(node, verb, res.name, ns)
            }
            ("", "secrets" | "configmaps" | "persistentvolumeclaims" | "persistentvolumes", _)
            | ("resource.k8s.io", "resourceclaims", _) => {
                (NO, "subresource access is not allowed for nodes")
            }
            ("", "serviceaccounts", "token") => {
                if verb != "create" {
                    return (NO, "can only create tokens for individual service accounts");
                }
                self.path(node, res.name, |name| GraphObject::ServiceAccount {
                    namespace: ns,
                    name,
                })
            }
            // Upstream `vaResource` -> `authorizeGet(vaVertexType)`: a named
            // `get` of an attachment whose `spec.nodeName` is this node.
            ("storage.k8s.io", "volumeattachments", "") => {
                self.get_only(node, verb, res.name, |name| GraphObject::VolumeAttachment {
                    name,
                })
            }
            ("storage.k8s.io", "volumeattachments", _) => (NO, "cannot get subresource"),
            _ if self.graph_only => (NO, ""),
            ("coordination.k8s.io", "leases", "") => {
                if !matches!(verb, "get" | "create" | "update" | "patch" | "delete") {
                    return (
                        NO,
                        "can only get, create, update, patch, or delete a node lease",
                    );
                }
                if ns != NODE_LEASE_NAMESPACE {
                    return (
                        NO,
                        "can only access leases in the kube-node-lease namespace",
                    );
                }
                if verb != "create" && res.name != node {
                    return (
                        NO,
                        "can only access node lease with the same name as the requesting node",
                    );
                }
                (Decision::Allow, "")
            }
            ("storage.k8s.io", "csinodes", "") => {
                if !matches!(verb, "get" | "create" | "update" | "patch" | "delete") {
                    return (
                        NO,
                        "can only get, create, update, patch, or delete a CSINode",
                    );
                }
                if verb != "create" && res.name != node {
                    return (
                        NO,
                        "can only access CSINode with the same name as the requesting node",
                    );
                }
                (Decision::Allow, "")
            }
            ("", "nodes", "" | "status")
                if matches!(verb, "update" | "patch" | "delete")
                    && !res.name.is_empty()
                    && res.name != node =>
            {
                (NO, "can only modify the node object of the requesting node")
            }
            ("certificates.k8s.io", "podcertificaterequests", "") => {
                self.pod_certificate_request(node, attrs, res.name)
            }
            ("certificates.k8s.io", "podcertificaterequests", _) => {
                (NO, "subresource access is not allowed for nodes")
            }
            _ => self.rules_allow(attrs),
        }
    }

    /// `podcertificaterequests`: `create` is left to the rules (and bound by
    /// `NodeRestriction` admission); `get` / `delete` need a named request
    /// whose `spec.nodeName` is `node`; `list` / `watch` need a field
    /// selector pinning `spec.nodeName=<node>`. A node never reads or
    /// deletes another node's requests.
    fn pod_certificate_request(&self, node: &str, attrs: &Attributes<'_>, name: &str) -> Verdict {
        match attrs.request.verb {
            "create" => self.rules_allow(attrs),
            "get" | "delete" => {
                if name.is_empty() {
                    return (
                        NO,
                        "can only get or delete individual podcertificaterequests",
                    );
                }
                let object = GraphObject::PodCertificateRequest {
                    namespace: attrs.request.namespace,
                    name,
                };
                if self.graph.has_path(node, object) {
                    self.rules_allow(attrs)
                } else {
                    (
                        NO,
                        "can only access podcertificaterequests of the requesting node",
                    )
                }
            }
            "list" | "watch" => {
                if crate::selectors::field_selector_pins(
                    attrs.field_selector,
                    "spec.nodeName",
                    node,
                ) {
                    self.rules_allow(attrs)
                } else {
                    (
                        NO,
                        "can only list or watch podcertificaterequests with fieldSelector spec.nodeName=<node>",
                    )
                }
            }
            _ => (
                NO,
                "can only create, get, list, watch, or delete podcertificaterequests",
            ),
        }
    }

    fn rules_allow(&self, attrs: &Attributes<'_>) -> Verdict {
        if self.rules.iter().any(|r| r.allows(&attrs.request)) {
            (Decision::Allow, "")
        } else {
            (NO, "")
        }
    }

    fn path<'n>(
        &self,
        node: &str,
        name: &'n str,
        object: impl FnOnce(&'n str) -> GraphObject<'n>,
    ) -> Verdict {
        if name.is_empty() {
            return (NO, "can only access individual objects");
        }
        if self.graph.has_path(node, object(name)) {
            (Decision::Allow, "")
        } else {
            (NO, "no relationship found between node and this object")
        }
    }

    fn get_only<'n>(
        &self,
        node: &str,
        verb: &str,
        name: &'n str,
        object: impl FnOnce(&'n str) -> GraphObject<'n>,
    ) -> Verdict {
        if verb != "get" {
            return (NO, "can only get individual resources of this type");
        }
        self.path(node, name, object)
    }

    fn read_resource_claim(&self, node: &str, verb: &str, name: &str, ns: &str) -> Verdict {
        if ns.is_empty() {
            return (NO, "can only read namespaced object of this type");
        }
        self.get_only(node, verb, name, |name| GraphObject::ResourceClaim {
            namespace: ns,
            name,
        })
    }

    fn read_namespaced(
        &self,
        node: &str,
        verb: &str,
        name: &str,
        namespace: &str,
        secret: bool,
    ) -> Verdict {
        // `get` ONLY: a named `watch` (or `list`) would outlive the Pod
        // binding that authorized it.
        if verb != "get" {
            return (NO, "can only get individual resources of this type");
        }
        if namespace.is_empty() {
            return (NO, "can only read namespaced object of this type");
        }
        self.path(node, name, |name| {
            if secret {
                GraphObject::Secret { namespace, name }
            } else {
                GraphObject::ConfigMap { namespace, name }
            }
        })
    }
}

impl Authorizer for NodeAuthorizer {
    fn decide(&self, attrs: &Attributes<'_>) -> Decision {
        self.evaluate(attrs).0
    }

    fn explain(&self, attrs: &Attributes<'_>) -> AuthorizerResult {
        let (decision, reason) = self.evaluate(attrs);
        AuthorizerResult {
            decision,
            reason: if decision == Decision::Allow {
                String::new()
            } else {
                reason.to_owned()
            },
            error: String::new(),
        }
    }

    fn rules_for(&self, _user: &Subject<'_>, _namespace: &str) -> RuleResolution {
        // Upstream does not register the Node authorizer as a RuleResolver.
        RuleResolution::default()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::sync::Arc;

    use rk_api_core::{
        PersistentVolumeClaimVolumeSource, PodSpec, SecretVolumeSource, Volume, VolumeSource,
    };
    use rk_api_meta::ObjectMeta;
    use rk_authz_eval::{AuthzRequest, ResourceAttrs, UserInfo};

    use super::*;

    fn pod(ns: &str, name: &str, node: &str, secret: &str, pvc: &str) -> Pod {
        let mut volumes = vec![Volume {
            name: "s".to_owned(),
            volume_source: VolumeSource {
                secret: Some(Box::new(SecretVolumeSource {
                    secret_name: secret.to_owned(),
                    ..SecretVolumeSource::default()
                })),
                ..VolumeSource::default()
            },
        }];
        if !pvc.is_empty() {
            volumes.push(Volume {
                name: "d".to_owned(),
                volume_source: VolumeSource {
                    persistent_volume_claim: Some(Box::new(PersistentVolumeClaimVolumeSource {
                        claim_name: pvc.to_owned(),
                        ..PersistentVolumeClaimVolumeSource::default()
                    })),
                    ..VolumeSource::default()
                },
            });
        }
        Pod {
            metadata: ObjectMeta {
                namespace: ns.to_owned(),
                name: name.to_owned(),
                ..ObjectMeta::default()
            },
            spec: PodSpec {
                node_name: node.to_owned(),
                volumes,
                ..PodSpec::default()
            },
            ..Pod::default()
        }
    }

    fn decide(
        authz: &NodeAuthorizer,
        user: &str,
        groups: &[String],
        verb: &str,
        ns: &str,
        res: ResourceAttrs<'_>,
    ) -> Decision {
        let req = AuthzRequest {
            user: UserInfo::new(user, groups),
            verb,
            namespace: ns,
            target: Target::Resource(res),
        };
        authz.decide(&Attributes::new(req))
    }

    #[test]
    fn secret_access_follows_pod_binding_and_deletion() {
        let graph = Arc::new(NodeGraph::new());
        let authz = NodeAuthorizer::new(Arc::clone(&graph));
        let nodes = vec![GROUP_SYSTEM_NODES.to_owned()];
        let secret = |n| ResourceAttrs::new("", "secrets").name(n);
        graph.upsert_pod(&pod("ns", "p1", "a", "s1", ""));
        graph.upsert_pod(&pod("ns", "p2", "b", "s2", ""));
        assert_eq!(
            decide(&authz, "system:node:a", &nodes, "get", "ns", secret("s1")),
            Decision::Allow
        );
        assert_eq!(
            decide(&authz, "system:node:a", &nodes, "get", "ns", secret("s2")),
            Decision::NoOpinion
        );
        assert_eq!(
            decide(
                &authz,
                "system:node:a",
                &nodes,
                "get",
                "other",
                secret("s1")
            ),
            Decision::NoOpinion
        );
        assert_eq!(
            decide(
                &authz,
                "system:node:a",
                &nodes,
                "list",
                "ns",
                ResourceAttrs::new("", "secrets")
            ),
            Decision::NoOpinion
        );
        // Not in system:nodes: no opinion at all.
        assert_eq!(
            decide(&authz, "system:node:a", &[], "get", "ns", secret("s1")),
            Decision::NoOpinion
        );
        graph.delete_pod("ns", "p1");
        assert_eq!(
            decide(&authz, "system:node:a", &nodes, "get", "ns", secret("s1")),
            Decision::NoOpinion
        );
        assert_eq!(graph.node_count(), 1);
        // Rebinding p2 to `a` moves the edge.
        graph.upsert_pod(&pod("ns", "p2", "a", "s2", ""));
        assert_eq!(
            decide(&authz, "system:node:a", &nodes, "get", "ns", secret("s2")),
            Decision::Allow
        );
        assert_eq!(
            decide(&authz, "system:node:b", &nodes, "get", "ns", secret("s2")),
            Decision::NoOpinion
        );
    }

    #[test]
    fn shared_refs_are_refcounted() {
        let graph = Arc::new(NodeGraph::new());
        graph.upsert_pod(&pod("ns", "p1", "a", "s", ""));
        graph.upsert_pod(&pod("ns", "p2", "a", "s", ""));
        let s = GraphObject::Secret {
            namespace: "ns",
            name: "s",
        };
        graph.delete_pod("ns", "p1");
        assert!(graph.has_path("a", s));
        graph.delete_pod("ns", "p2");
        assert!(!graph.has_path("a", s));
        assert_eq!(graph.node_count(), 0);
        assert_eq!(graph.pod_count(), 0);
        assert_eq!(graph.node_count(), 0);
    }

    fn bound_pvc(ns: &str, name: &str, uid: &str, pv: &str, phase: &str) -> PersistentVolumeClaim {
        let mut pvc = PersistentVolumeClaim::default();
        pvc.metadata.namespace = ns.to_owned();
        pvc.metadata.name = name.to_owned();
        pvc.metadata.uid = uid.to_owned();
        pvc.spec.volume_name = pv.to_owned();
        pvc.status.phase = phase.to_owned();
        pvc
    }

    fn sref(ns: &str, name: &str) -> Option<Box<rk_api_core::SecretReference>> {
        Some(Box::new(rk_api_core::SecretReference {
            namespace: ns.to_owned(),
            name: name.to_owned(),
        }))
    }

    /// A CSI PV claimed by `claim` (`(ns, name, uid)`) with one secret per
    /// CSI secret ref, named after the ref.
    fn csi_pv(name: &str, claim: (&str, &str, &str)) -> PersistentVolume {
        let mut pv = PersistentVolume::default();
        pv.metadata.name = name.to_owned();
        pv.spec.claim_ref = Some(Box::new(rk_api_core::ObjectReference {
            namespace: claim.0.to_owned(),
            name: claim.1.to_owned(),
            uid: claim.2.to_owned(),
            ..rk_api_core::ObjectReference::default()
        }));
        pv.spec.persistent_volume_source.csi =
            Some(Box::new(rk_api_core::CSIPersistentVolumeSource {
                node_publish_secret_ref: sref("drivers", "node-publish"),
                node_stage_secret_ref: sref("drivers", "node-stage"),
                node_expand_secret_ref: sref("drivers", "node-expand"),
                controller_publish_secret_ref: sref("drivers", "controller-publish"),
                controller_expand_secret_ref: sref("drivers", "controller-expand"),
                ..rk_api_core::CSIPersistentVolumeSource::default()
            }));
        pv
    }

    fn has_secret(graph: &NodeGraph, node: &str, ns: &str, name: &str) -> bool {
        graph.has_path(
            node,
            GraphObject::Secret {
                namespace: ns,
                name,
            },
        )
    }

    #[test]
    fn pvc_pv_and_csi_secret_paths() {
        let graph = Arc::new(NodeGraph::new());
        graph.upsert_pod(&pod("ns", "p", "a", "s", "claim"));
        graph.upsert_pvc(&bound_pvc("ns", "claim", "u1", "pv1", "Bound"));
        graph.upsert_pv(&csi_pv("pv1", ("ns", "claim", "u1")));
        assert!(graph.has_path("a", GraphObject::PersistentVolume { name: "pv1" }));
        assert!(!graph.has_path("b", GraphObject::PersistentVolume { name: "pv1" }));
        for s in ["node-publish", "node-stage", "node-expand"] {
            assert!(has_secret(&graph, "a", "drivers", s), "{s}");
        }
        // Controller-only CSI secrets are never reachable from a kubelet.
        for s in ["controller-publish", "controller-expand"] {
            assert!(!has_secret(&graph, "a", "drivers", s), "{s}");
        }
        graph.delete_pv("pv1");
        assert!(!has_secret(&graph, "a", "drivers", "node-publish"));
        assert!(!graph.has_path("a", GraphObject::PersistentVolume { name: "pv1" }));
    }

    /// The CHAP secret of an iSCSI volume: from the claim's namespace unless
    /// the PV names one, or from the pod's for an inline volume.
    #[test]
    fn iscsi_chap_secrets_are_readable_by_the_pods_node_only() {
        let graph = Arc::new(NodeGraph::new());
        let iscsi_pv = |secret_ns: &str| {
            let mut pv = csi_pv("pv1", ("ns", "claim", "u1"));
            pv.spec.persistent_volume_source.csi = None;
            pv.spec.persistent_volume_source.iscsi =
                Some(Box::new(rk_api_core::ISCSIPersistentVolumeSource {
                    secret_ref: sref(secret_ns, "chap"),
                    ..rk_api_core::ISCSIPersistentVolumeSource::default()
                }));
            pv
        };
        let mut p = pod("ns", "p", "a", "s", "claim");
        for secret in ["inline-chap", "second-chap"] {
            p.spec.volumes.push(rk_api_core::Volume {
                name: secret.to_owned(),
                volume_source: rk_api_core::VolumeSource {
                    iscsi: Some(Box::new(rk_api_core::ISCSIVolumeSource {
                        secret_ref: Some(Box::new(rk_api_core::LocalObjectReference {
                            name: secret.to_owned(),
                        })),
                        ..rk_api_core::ISCSIVolumeSource::default()
                    })),
                    ..rk_api_core::VolumeSource::default()
                },
            });
        }
        graph.upsert_pod(&p);
        graph.upsert_pvc(&bound_pvc("ns", "claim", "u1", "pv1", "Bound"));
        graph.upsert_pv(&iscsi_pv(""));
        assert!(has_secret(&graph, "a", "ns", "chap"));
        assert!(has_secret(&graph, "a", "ns", "inline-chap"));
        assert!(has_secret(&graph, "a", "ns", "second-chap"));
        assert!(!has_secret(&graph, "b", "ns", "chap"));
        graph.upsert_pv(&iscsi_pv("storage"));
        assert!(has_secret(&graph, "a", "storage", "chap"));
        assert!(!has_secret(&graph, "a", "ns", "chap"));
    }

    #[test]
    fn pvc_to_pv_edge_requires_reciprocal_bound_binding() {
        let graph = Arc::new(NodeGraph::new());
        let authz = NodeAuthorizer::new(Arc::clone(&graph));
        let nodes = vec![GROUP_SYSTEM_NODES.to_owned()];
        // `victim` (node b) is genuinely bound to pv-v.
        graph.upsert_pod(&pod("ns", "pv-owner", "b", "s", "victim"));
        graph.upsert_pvc(&bound_pvc("ns", "victim", "uid-v", "pv-v", "Bound"));
        graph.upsert_pv(&csi_pv("pv-v", ("ns", "victim", "uid-v")));
        assert!(graph.has_path("b", GraphObject::PersistentVolume { name: "pv-v" }));
        // Node a's Pod uses a conflicting claim naming the same PV.
        graph.upsert_pod(&pod("ns", "thief", "a", "s", "conflict"));
        let pv = |n| ResourceAttrs::new("", "persistentvolumes").name(n);
        let secret = |n| ResourceAttrs::new("", "secrets").name(n);
        for phase in ["Pending", "Bound", "Lost"] {
            graph.upsert_pvc(&bound_pvc("ns", "conflict", "uid-c", "pv-v", phase));
            assert_eq!(
                decide(&authz, "system:node:a", &nodes, "get", "", pv("pv-v")),
                NO,
                "{phase}"
            );
            assert_eq!(
                decide(
                    &authz,
                    "system:node:a",
                    &nodes,
                    "get",
                    "drivers",
                    secret("node-publish")
                ),
                NO,
                "{phase}"
            );
        }
        // A Bound PVC without a uid, or a claimRef without one, binds nothing.
        graph.upsert_pvc(&bound_pvc("ns", "victim", "", "pv-v", "Bound"));
        assert!(!graph.has_path("b", GraphObject::PersistentVolume { name: "pv-v" }));
        graph.upsert_pvc(&bound_pvc("ns", "victim", "uid-v", "pv-v", "Bound"));
        graph.upsert_pv(&csi_pv("pv-v", ("ns", "victim", "")));
        assert!(!graph.has_path("b", GraphObject::PersistentVolume { name: "pv-v" }));
        // An unbound (Pending) claim with a volumeName binds nothing either.
        graph.upsert_pv(&csi_pv("pv-v", ("ns", "victim", "uid-v")));
        graph.upsert_pvc(&bound_pvc("ns", "victim", "uid-v", "pv-v", "Pending"));
        assert!(!graph.has_path("b", GraphObject::PersistentVolume { name: "pv-v" }));
        graph.upsert_pvc(&bound_pvc("ns", "victim", "uid-v", "pv-v", "Bound"));
        assert_eq!(
            decide(&authz, "system:node:b", &nodes, "get", "", pv("pv-v")),
            Decision::Allow
        );
    }

    #[test]
    fn graph_scoped_reads_are_get_only() {
        let graph = Arc::new(NodeGraph::new());
        let authz = NodeAuthorizer::new(Arc::clone(&graph));
        let nodes = vec![GROUP_SYSTEM_NODES.to_owned()];
        let mut p = pod("ns", "p", "a", "s1", "claim");
        p.spec.volumes.push(Volume {
            name: "cm".to_owned(),
            volume_source: VolumeSource {
                config_map: Some(Box::new(rk_api_core::ConfigMapVolumeSource {
                    local_object_reference: rk_api_core::LocalObjectReference {
                        name: "cm1".to_owned(),
                    },
                    ..rk_api_core::ConfigMapVolumeSource::default()
                })),
                ..VolumeSource::default()
            },
        });
        graph.upsert_pod(&p);
        let u = "system:node:a";
        for (resource, name) in [("secrets", "s1"), ("configmaps", "cm1")] {
            let r = || ResourceAttrs::new("", resource).name(name);
            assert_eq!(decide(&authz, u, &nodes, "get", "ns", r()), Decision::Allow);
            for verb in ["watch", "list"] {
                assert_eq!(
                    decide(&authz, u, &nodes, verb, "ns", r()),
                    NO,
                    "{verb} {resource}"
                );
            }
        }
        for verb in ["watch", "list"] {
            assert_eq!(
                decide(
                    &authz,
                    u,
                    &nodes,
                    verb,
                    "ns",
                    ResourceAttrs::new("", "persistentvolumeclaims").name("claim")
                ),
                NO
            );
        }
    }

    /// Upstream `graph.go` `AddPod`: a mirror Pod grants its node nothing
    /// beyond the Pod itself, and an empty `serviceAccountName` never
    /// synthesizes a `default` ServiceAccount edge.
    #[test]
    fn mirror_pods_and_empty_service_account_add_no_edges() {
        let graph = Arc::new(NodeGraph::new());
        let authz = NodeAuthorizer::new(Arc::clone(&graph));
        let nodes = vec![GROUP_SYSTEM_NODES.to_owned()];
        let u = "system:node:a";
        let sa = |n| ResourceAttrs::new("", "serviceaccounts").name(n);
        let secret = |n| ResourceAttrs::new("", "secrets").name(n);
        let mut mirror = pod("ns", "static-web", "a", "mirror-secret", "mirror-claim");
        mirror.spec.service_account_name = "default".to_owned();
        mirror.metadata.annotations = Some(
            [(MIRROR_POD_ANNOTATION.to_owned(), "hash".to_owned())]
                .into_iter()
                .collect(),
        );
        assert!(is_mirror_pod(&mirror));
        graph.upsert_pod(&mirror);
        let refs = pod_refs(&mirror).unwrap();
        assert_eq!(refs.node, "a");
        assert!(refs.secrets.is_empty() && refs.configmaps.is_empty() && refs.pvcs.is_empty());
        assert!(refs.service_account.is_empty());
        assert_eq!(decide(&authz, u, &nodes, "get", "ns", sa("default")), NO);
        assert_eq!(
            decide(&authz, u, &nodes, "get", "ns", secret("mirror-secret")),
            NO
        );
        assert_eq!(
            decide(
                &authz,
                u,
                &nodes,
                "get",
                "ns",
                ResourceAttrs::new("", "persistentvolumeclaims").name("mirror-claim")
            ),
            NO
        );
        // A normal Pod with an empty serviceAccountName: its Secret is
        // reachable, but no `default` ServiceAccount edge appears.
        let plain = pod("ns", "plain", "a", "plain-secret", "");
        assert!(plain.spec.service_account_name.is_empty());
        graph.upsert_pod(&plain);
        assert_eq!(pod_refs(&plain).unwrap().service_account, "");
        assert_eq!(
            decide(&authz, u, &nodes, "get", "ns", secret("plain-secret")),
            Decision::Allow
        );
        assert_eq!(decide(&authz, u, &nodes, "get", "ns", sa("default")), NO);
        assert_eq!(decide(&authz, u, &nodes, "get", "ns", sa("")), NO);
        // The authoritative-snapshot fallback applies identical rules.
        let fallback = NodeGraph::new();
        fallback.upsert_pod(&mirror);
        fallback.upsert_pod(&plain);
        let fb = NodeAuthorizer::new(Arc::new(fallback));
        assert_eq!(decide(&fb, u, &nodes, "get", "ns", sa("default")), NO);
        assert_eq!(
            decide(&fb, u, &nodes, "get", "ns", secret("mirror-secret")),
            NO
        );
        // Deleting both leaves no dangling edges.
        graph.delete_pod("ns", "static-web");
        graph.delete_pod("ns", "plain");
        assert_eq!(graph.pod_count(), 0);
    }

    #[test]
    fn serviceaccount_get_follows_pod_binding() {
        let graph = Arc::new(NodeGraph::new());
        let authz = NodeAuthorizer::new(Arc::clone(&graph));
        let nodes = vec![GROUP_SYSTEM_NODES.to_owned()];
        let mut pa = pod("ns", "pa", "a", "s", "");
        pa.spec.service_account_name = "sa-a".to_owned();
        let mut pb = pod("ns", "pb", "b", "s", "");
        pb.spec.service_account_name = "sa-b".to_owned();
        graph.upsert_pod(&pa);
        graph.upsert_pod(&pb);
        let sa = |n| ResourceAttrs::new("", "serviceaccounts").name(n);
        let u = "system:node:a";
        assert_eq!(
            decide(&authz, u, &nodes, "get", "ns", sa("sa-a")),
            Decision::Allow
        );
        assert_eq!(decide(&authz, u, &nodes, "get", "ns", sa("sa-b")), NO);
        assert_eq!(decide(&authz, u, &nodes, "get", "ns", sa("unused")), NO);
        assert_eq!(decide(&authz, u, &nodes, "list", "ns", sa("")), NO);
        assert_eq!(decide(&authz, u, &nodes, "watch", "ns", sa("sa-a")), NO);
        // Graph-only mode (single node) scopes it identically.
        let graph_only = NodeAuthorizer::new(Arc::clone(&graph)).graph_only(true);
        assert_eq!(
            decide(&graph_only, u, &nodes, "get", "ns", sa("sa-a")),
            Decision::Allow
        );
        assert_eq!(decide(&graph_only, u, &nodes, "get", "ns", sa("sa-b")), NO);
        graph.delete_pod("ns", "pa");
        assert_eq!(decide(&authz, u, &nodes, "get", "ns", sa("sa-a")), NO);
    }

    /// Served-surface R2 finding 1: a kubelet reads only the
    /// VolumeAttachments attached to its own node (two node identities
    /// against two attachments), in both authorizer modes, and never through
    /// `list` / `watch`, a subresource or a write.
    #[test]
    fn volume_attachment_get_follows_spec_node_name() {
        let graph = Arc::new(NodeGraph::new());
        graph.upsert_volume_attachment("va-a", "a");
        graph.upsert_volume_attachment("va-b", "b");
        let g = vec![GROUP_SYSTEM_NODES.to_owned()];
        let va = |n| ResourceAttrs::new("storage.k8s.io", "volumeattachments").name(n);
        for graph_only in [false, true] {
            let authz = NodeAuthorizer::new(Arc::clone(&graph)).graph_only(graph_only);
            for (user, own, other) in [
                ("system:node:a", "va-a", "va-b"),
                ("system:node:b", "va-b", "va-a"),
            ] {
                let d = |verb, attrs| decide(&authz, user, &g, verb, "", attrs);
                assert_eq!(d("get", va(own)), Decision::Allow, "{user} {graph_only}");
                assert_eq!(d("get", va(other)), NO, "{user} {graph_only}");
                assert_eq!(d("get", va("absent")), NO);
                for verb in ["list", "watch", "update", "patch", "delete", "create"] {
                    assert_eq!(d(verb, va(own)), NO, "{verb}");
                    assert_eq!(d(verb, va("")), NO, "{verb}");
                }
                assert_eq!(d("get", va(own).subresource("status")), NO);
                assert_eq!(d("update", va(own).subresource("status")), NO);
            }
            assert!(authz.is_graph_gated(&Attributes::new(AuthzRequest {
                user: UserInfo::new("system:node:a", &g),
                verb: "get",
                namespace: "",
                target: Target::Resource(va("va-a")),
            })));
        }
        // The static rules carry no `volumeattachments` grant to fall
        // through to.
        assert!(node_rules().iter().all(|r| {
            !r.allows(&AuthzRequest {
                user: UserInfo::new("system:node:a", &g),
                verb: "get",
                namespace: "",
                target: Target::Resource(va("va-b")),
            })
        }));
        // Re-attaching to another node moves the edge; deletion removes it.
        let authz = NodeAuthorizer::new(Arc::clone(&graph));
        graph.upsert_volume_attachment("va-a", "b");
        assert_eq!(
            decide(&authz, "system:node:a", &g, "get", "", va("va-a")),
            NO
        );
        assert_eq!(
            decide(&authz, "system:node:b", &g, "get", "", va("va-a")),
            Decision::Allow
        );
        graph.delete_volume_attachment("va-a");
        assert_eq!(
            decide(&authz, "system:node:b", &g, "get", "", va("va-a")),
            NO
        );
        graph.upsert_volume_attachment("va-b", "");
        assert_eq!(
            decide(&authz, "system:node:b", &g, "get", "", va("va-b")),
            NO
        );
    }

    #[test]
    fn leases_nodes_tokens_and_rules() {
        let graph = Arc::new(NodeGraph::new());
        // ServiceAccount admission sets `default` explicitly; the graph
        // never synthesizes it from an empty name.
        let mut p = pod("ns", "p", "a", "s", "");
        p.spec.service_account_name = "default".to_owned();
        graph.upsert_pod(&p);
        let authz = NodeAuthorizer::new(Arc::clone(&graph));
        let g = vec![GROUP_SYSTEM_NODES.to_owned()];
        let lease = |n| ResourceAttrs::new("coordination.k8s.io", "leases").name(n);
        let u = "system:node:a";
        assert_eq!(
            decide(&authz, u, &g, "update", "kube-node-lease", lease("a")),
            Decision::Allow
        );
        assert_eq!(
            decide(&authz, u, &g, "update", "kube-node-lease", lease("b")),
            NO
        );
        assert_eq!(
            decide(&authz, u, &g, "create", "kube-node-lease", lease("")),
            Decision::Allow
        );
        assert_eq!(decide(&authz, u, &g, "update", "default", lease("a")), NO);
        let node = |n| ResourceAttrs::new("", "nodes").name(n);
        assert_eq!(
            decide(&authz, u, &g, "patch", "", node("a")),
            Decision::Allow
        );
        assert_eq!(decide(&authz, u, &g, "patch", "", node("b")), NO);
        assert_eq!(decide(&authz, u, &g, "get", "", node("b")), Decision::Allow);
        assert_eq!(
            decide(&authz, u, &g, "patch", "", node("b").subresource("status")),
            NO
        );
        let token = |n| {
            ResourceAttrs::new("", "serviceaccounts")
                .subresource("token")
                .name(n)
        };
        assert_eq!(
            decide(&authz, u, &g, "create", "ns", token("default")),
            Decision::Allow
        );
        assert_eq!(decide(&authz, u, &g, "create", "ns", token("admin")), NO);
        assert_eq!(
            decide(
                &authz,
                u,
                &g,
                "watch",
                "",
                ResourceAttrs::new("discovery.k8s.io", "endpointslices")
            ),
            Decision::Allow
        );
        assert_eq!(
            decide(
                &authz,
                u,
                &g,
                "delete",
                "ns",
                ResourceAttrs::new("", "services").name("x")
            ),
            NO
        );
        let scoped = NodeAuthorizer::new(graph).with_scope(NodeScope::Only(vec!["b".to_owned()]));
        assert_eq!(decide(&scoped, u, &g, "get", "", node("a")), NO);
    }

    #[test]
    fn pod_certificate_requests_are_node_scoped() {
        let graph = Arc::new(NodeGraph::new());
        let authz = NodeAuthorizer::new(Arc::clone(&graph));
        let nodes = vec![GROUP_SYSTEM_NODES.to_owned()];
        let pcr = |n| ResourceAttrs::new("certificates.k8s.io", "podcertificaterequests").name(n);
        graph.upsert_pod_certificate_request("ns", "mine", "a");
        graph.upsert_pod_certificate_request("ns", "theirs", "b");
        // Own-node named get / delete are allowed; cross-node ones are not.
        for verb in ["get", "delete"] {
            assert_eq!(
                decide(&authz, "system:node:a", &nodes, verb, "ns", pcr("mine")),
                Decision::Allow,
                "{verb}"
            );
            assert_eq!(
                decide(&authz, "system:node:a", &nodes, verb, "ns", pcr("theirs")),
                Decision::NoOpinion,
                "{verb}"
            );
            assert_eq!(
                decide(&authz, "system:node:a", &nodes, verb, "other", pcr("mine")),
                Decision::NoOpinion,
                "{verb}"
            );
            assert_eq!(
                decide(&authz, "system:node:a", &nodes, verb, "ns", pcr("")),
                Decision::NoOpinion,
                "{verb}"
            );
        }
        assert!(authz.is_graph_gated(&Attributes::new(AuthzRequest {
            user: UserInfo::new("system:node:a", &nodes),
            verb: "get",
            namespace: "ns",
            target: Target::Resource(pcr("mine")),
        })));
        // Ownership follows the object: a delete revokes access.
        graph.delete_pod_certificate_request("ns", "mine");
        assert_eq!(
            decide(&authz, "system:node:a", &nodes, "get", "ns", pcr("mine")),
            Decision::NoOpinion
        );
        // `create` stays rule-allowed (bound by NodeRestriction admission).
        assert_eq!(
            decide(&authz, "system:node:a", &nodes, "create", "ns", pcr("")),
            Decision::Allow
        );
        // Subresources and other verbs are never allowed.
        assert_eq!(
            decide(
                &authz,
                "system:node:b",
                &nodes,
                "get",
                "ns",
                pcr("theirs").subresource("status")
            ),
            Decision::NoOpinion
        );
        assert_eq!(
            decide(
                &authz,
                "system:node:b",
                &nodes,
                "update",
                "ns",
                pcr("theirs")
            ),
            Decision::NoOpinion
        );

        // list / watch need a field selector pinning spec.nodeName to the caller.
        let own = rk_api_authorization::FieldSelectorAttributes {
            raw_selector: "spec.nodeName=a".to_owned(),
            requirements: Vec::new(),
        };
        let other = rk_api_authorization::FieldSelectorAttributes {
            raw_selector: "spec.nodeName=b".to_owned(),
            requirements: Vec::new(),
        };
        for verb in ["list", "watch"] {
            for ns in ["ns", ""] {
                let list = |sel: Option<&rk_api_authorization::FieldSelectorAttributes>| {
                    let mut attrs = Attributes::new(AuthzRequest {
                        user: UserInfo::new("system:node:a", &nodes),
                        verb,
                        namespace: ns,
                        target: Target::Resource(pcr("")),
                    });
                    attrs.field_selector = sel;
                    attrs.field_selector_status = crate::selectors::field_selector_status(sel);
                    authz.decide(&attrs)
                };
                assert_eq!(list(Some(&own)), Decision::Allow, "{verb} {ns:?}");
                assert_eq!(list(Some(&other)), Decision::NoOpinion, "{verb} {ns:?}");
                assert_eq!(list(None), Decision::NoOpinion, "{verb} {ns:?}");
            }
        }
    }

    #[test]
    fn upsert_pod_noop_heartbeat_and_ref_updates() {
        let graph = NodeGraph::new();
        let mut p = pod("ns", "app", "node-a", "", "");
        p.spec.service_account_name = "sa-a".into();
        p.spec.image_pull_secrets = vec![rk_api_core::LocalObjectReference { name: "reg".into() }];
        p.spec.volumes.push(rk_api_core::Volume {
            name: "scratch".into(),
            volume_source: rk_api_core::VolumeSource {
                ephemeral: Some(Box::default()),
                ..rk_api_core::VolumeSource::default()
            },
        });
        graph.upsert_pod(&p);
        assert_eq!(graph.pod_count(), 1);
        assert!(graph.has_path(
            "node-a",
            GraphObject::Secret {
                namespace: "ns",
                name: "reg",
            }
        ));
        assert!(graph.has_path(
            "node-a",
            GraphObject::LivePersistentVolumeClaim {
                namespace: "ns",
                name: "app-scratch",
            }
        ));

        // Status-only heartbeat (no-op fast path) leaves all edges intact.
        p.status.phase = "Running".into();
        p.status.pod_ip = "10.0.0.5".into();
        graph.upsert_pod(&p);
        assert_eq!(graph.pod_count(), 1);
        assert!(graph.has_path(
            "node-a",
            GraphObject::LivePersistentVolumeClaim {
                namespace: "ns",
                name: "app-scratch",
            }
        ));

        // Transitioning to terminal drops live_pvcs while keeping pvcs.
        p.status.phase = "Succeeded".into();
        graph.upsert_pod(&p);
        assert!(!graph.has_path(
            "node-a",
            GraphObject::LivePersistentVolumeClaim {
                namespace: "ns",
                name: "app-scratch",
            }
        ));
        assert!(graph.has_path(
            "node-a",
            GraphObject::PersistentVolumeClaim {
                namespace: "ns",
                name: "app-scratch",
            }
        ));

        // Adding a second pod in the same namespace shares Arc<str> keys cleanly.
        let mut p2 = pod("ns", "app-2", "node-a", "", "");
        p2.spec.service_account_name = "sa-a".into();
        graph.upsert_pod(&p2);
        assert_eq!(graph.pod_count(), 2);

        graph.delete_pod("ns", "app");
        assert_eq!(graph.pod_count(), 1);
        assert!(graph.has_path(
            "node-a",
            GraphObject::ServiceAccount {
                namespace: "ns",
                name: "sa-a",
            }
        ));
        graph.delete_pod("ns", "app-2");
        assert_eq!(graph.pod_count(), 0);
        assert_eq!(graph.node_count(), 0);
    }

    // Mutation-testing survivors (cargo-mutants, .github/workflows/mutants.yml):
    // node-isolation decisions and graph bookkeeping no test pinned.

    #[test]
    fn csinodes_are_own_node_only() {
        let authz = NodeAuthorizer::new(Arc::new(NodeGraph::new()));
        let g = vec![GROUP_SYSTEM_NODES.to_owned()];
        let csi = |n| ResourceAttrs::new("storage.k8s.io", "csinodes").name(n);
        let d = |verb, n| decide(&authz, "system:node:a", &g, verb, "", csi(n));
        for verb in ["get", "update", "patch", "delete"] {
            assert_eq!(d(verb, "a"), Decision::Allow, "{verb}");
            assert_eq!(d(verb, "b"), NO, "{verb}");
        }
        // Any name on create: NodeRestriction admission pins it.
        assert_eq!(d("create", "a"), Decision::Allow);
        assert_eq!(d("create", "b"), Decision::Allow);
        for verb in ["list", "watch", "deletecollection"] {
            assert_eq!(d(verb, "a"), NO, "{verb}");
        }
        let explain = |verb, n| {
            authz.explain(&Attributes::new(AuthzRequest {
                user: UserInfo::new("system:node:a", &g),
                verb,
                namespace: "",
                target: Target::Resource(csi(n)),
            }))
        };
        assert_eq!(explain("update", "a").reason, "");
        assert_eq!(
            explain("update", "b").reason,
            "can only access CSINode with the same name as the requesting node"
        );
    }

    #[test]
    fn graph_only_mode_has_no_opinion_outside_the_graph() {
        let graph = Arc::new(NodeGraph::new());
        let full = NodeAuthorizer::new(Arc::clone(&graph));
        let only = NodeAuthorizer::new(graph).graph_only(true);
        let g = vec![GROUP_SYSTEM_NODES.to_owned()];
        let u = "system:node:a";
        let lease = || ResourceAttrs::new("coordination.k8s.io", "leases").name("a");
        let csi = || ResourceAttrs::new("storage.k8s.io", "csinodes").name("a");
        let node = || ResourceAttrs::new("", "nodes").name("a");
        let slices = || ResourceAttrs::new("discovery.k8s.io", "endpointslices");
        assert_eq!(
            decide(&full, u, &g, "update", "kube-node-lease", lease()),
            Decision::Allow
        );
        assert_eq!(decide(&full, u, &g, "update", "", csi()), Decision::Allow);
        assert_eq!(decide(&full, u, &g, "patch", "", node()), Decision::Allow);
        assert_eq!(decide(&full, u, &g, "watch", "", slices()), Decision::Allow);
        assert_eq!(
            decide(&only, u, &g, "update", "kube-node-lease", lease()),
            NO
        );
        assert_eq!(decide(&only, u, &g, "update", "", csi()), NO);
        assert_eq!(decide(&only, u, &g, "patch", "", node()), NO);
        assert_eq!(decide(&only, u, &g, "watch", "", slices()), NO);
    }

    #[test]
    fn pvc_reads_and_status_writes_follow_live_pods() {
        let graph = Arc::new(NodeGraph::new());
        let authz = NodeAuthorizer::new(Arc::clone(&graph));
        let g = vec![GROUP_SYSTEM_NODES.to_owned()];
        graph.upsert_pod(&pod("ns", "run", "a", "s", "live"));
        let mut done = pod("ns", "done", "a", "s", "old");
        done.status.phase = "Succeeded".to_owned();
        graph.upsert_pod(&done);
        let pvc = |n| ResourceAttrs::new("", "persistentvolumeclaims").name(n);
        let u = "system:node:a";
        assert_eq!(
            decide(&authz, u, &g, "get", "ns", pvc("live")),
            Decision::Allow
        );
        assert_eq!(
            decide(&authz, u, &g, "get", "ns", pvc("old")),
            Decision::Allow
        );
        assert_eq!(
            decide(&authz, "system:node:b", &g, "get", "ns", pvc("live")),
            NO
        );
        for verb in ["get", "update", "patch"] {
            let st = |n| pvc(n).subresource("status");
            assert_eq!(
                decide(&authz, u, &g, verb, "ns", st("live")),
                Decision::Allow,
                "{verb}"
            );
            assert_eq!(
                decide(&authz, u, &g, verb, "ns", st("old")),
                NO,
                "{verb}: terminal pod"
            );
            assert_eq!(
                decide(&authz, "system:node:b", &g, verb, "ns", st("live")),
                NO,
                "{verb}"
            );
        }
        for verb in ["create", "delete", "list"] {
            assert_eq!(
                decide(&authz, u, &g, verb, "ns", pvc("live").subresource("status")),
                NO,
                "{verb}"
            );
        }
        graph.delete_pod("ns", "run");
        assert_eq!(
            decide(
                &authz,
                u,
                &g,
                "update",
                "ns",
                pvc("live").subresource("status")
            ),
            NO
        );
    }

    #[test]
    fn graph_gating_covers_exactly_node_graph_requests() {
        let graph = Arc::new(NodeGraph::new());
        let full = NodeAuthorizer::new(Arc::clone(&graph));
        let only = NodeAuthorizer::new(graph).graph_only(true);
        let nodes = vec![GROUP_SYSTEM_NODES.to_owned()];
        let none: Vec<String> = Vec::new();
        let gated = |a: &NodeAuthorizer, user, groups: &[String], verb, res| {
            a.is_graph_gated(&Attributes::new(AuthzRequest {
                user: UserInfo::new(user, groups),
                verb,
                namespace: "ns",
                target: Target::Resource(res),
            }))
        };
        let n = "system:node:a";
        for r in [
            "secrets",
            "configmaps",
            "persistentvolumeclaims",
            "persistentvolumes",
            "serviceaccounts",
        ] {
            let res = || ResourceAttrs::new("", r).name("x");
            assert!(gated(&full, n, &nodes, "get", res()), "{r}");
            assert!(gated(&only, n, &nodes, "get", res()), "{r}");
            assert!(!gated(&full, "alice", &none, "get", res()), "{r}");
            assert!(
                !gated(&full, n, &none, "get", res()),
                "{r}: not in system:nodes"
            );
            assert!(
                !gated(&full, n, &nodes, "get", ResourceAttrs::new("apps", r)),
                "{r}"
            );
        }
        assert!(!gated(
            &full,
            n,
            &nodes,
            "get",
            ResourceAttrs::new("", "pods")
        ));
        let pcr = || ResourceAttrs::new("certificates.k8s.io", "podcertificaterequests").name("x");
        assert!(gated(&full, n, &nodes, "get", pcr()));
        assert!(gated(&full, n, &nodes, "delete", pcr()));
        assert!(!gated(&full, n, &nodes, "list", pcr()));
        assert!(!gated(&full, n, &nodes, "create", pcr()));
        assert!(!gated(&only, n, &nodes, "get", pcr()));
        let csr = ResourceAttrs::new("certificates.k8s.io", "certificatesigningrequests").name("x");
        assert!(!gated(&full, n, &nodes, "get", csr));
        assert!(
            !full.is_graph_gated(&Attributes::new(AuthzRequest::non_resource(
                UserInfo::new(n, &nodes),
                "get",
                "/healthz"
            )))
        );
    }

    #[test]
    fn graph_resync_and_revision_bookkeeping() {
        let graph = NodeGraph::new();
        let p1 = pod("ns", "p1", "a", "s1", "");
        let p2 = pod("ns", "p2", "b", "s2", "");
        graph.upsert_pod(&p1);
        graph.upsert_pod(&p2);
        assert_eq!(graph.pod_count(), 2);
        graph.replace_all(
            [&p2],
            [] as [&PersistentVolumeClaim; 0],
            [] as [&PersistentVolume; 0],
        );
        assert_eq!(graph.pod_count(), 1);
        assert!(
            !has_secret(&graph, "a", "ns", "s1"),
            "relist drops vanished pods"
        );
        assert!(has_secret(&graph, "b", "ns", "s2"));
        assert_eq!(graph.revision(), 0);
        graph.set_revision(7);
        graph.set_revision(5);
        assert_eq!(graph.revision(), 7, "the applied revision never regresses");
        graph.clear();
        assert_eq!(graph.revision(), 0);
        assert_eq!(graph.pod_count(), 0);
        assert!(!has_secret(&graph, "b", "ns", "s2"));
    }

    #[test]
    fn deleting_or_misnaming_the_claim_revokes_the_volume() {
        let graph = NodeGraph::new();
        let pv1 = GraphObject::PersistentVolume { name: "pv1" };
        graph.upsert_pod(&pod("ns", "p", "a", "s", "claim"));
        graph.upsert_pvc(&bound_pvc("ns", "claim", "u1", "pv1", "Bound"));
        graph.upsert_pv(&csi_pv("pv1", ("ns", "claim", "u1")));
        assert!(graph.has_path("a", pv1));
        graph.delete_pvc("ns", "claim");
        assert!(!graph.has_path("a", pv1));
        assert!(!has_secret(&graph, "a", "drivers", "node-publish"));
        graph.upsert_pvc(&bound_pvc("ns", "claim", "u1", "pv1", "Bound"));
        assert!(graph.has_path("a", pv1));
        // The claimRef must name this claim's namespace, name AND uid.
        for claim in [
            ("ns", "other", "u1"),
            ("other", "claim", "u1"),
            ("ns", "claim", "u2"),
        ] {
            graph.upsert_pv(&csi_pv("pv1", claim));
            assert!(!graph.has_path("a", pv1), "{claim:?}");
        }
    }

    #[test]
    fn env_references_grant_reads() {
        use rk_api_core::{
            ConfigMapEnvSource, Container, EnvFromSource, EnvVar, EnvVarSource,
            LocalObjectReference, SecretKeySelector,
        };
        let graph = Arc::new(NodeGraph::new());
        let authz = NodeAuthorizer::new(Arc::clone(&graph));
        let g = vec![GROUP_SYSTEM_NODES.to_owned()];
        let mut p = pod("ns", "p", "a", "vol", "");
        p.spec.init_containers.push(Container {
            env: vec![EnvVar {
                name: "X".to_owned(),
                value_from: Some(Box::new(EnvVarSource {
                    secret_key_ref: Some(Box::new(SecretKeySelector {
                        local_object_reference: LocalObjectReference {
                            name: "env-secret".to_owned(),
                        },
                        ..SecretKeySelector::default()
                    })),
                    ..EnvVarSource::default()
                })),
                ..EnvVar::default()
            }],
            env_from: vec![EnvFromSource {
                config_map_ref: Some(Box::new(ConfigMapEnvSource {
                    local_object_reference: LocalObjectReference {
                        name: "env-cm".to_owned(),
                    },
                    ..ConfigMapEnvSource::default()
                })),
                ..EnvFromSource::default()
            }],
            ..Container::default()
        });
        graph.upsert_pod(&p);
        let u = "system:node:a";
        let get = |r, n| {
            decide(
                &authz,
                u,
                &g,
                "get",
                "ns",
                ResourceAttrs::new("", r).name(n),
            )
        };
        assert_eq!(get("secrets", "env-secret"), Decision::Allow);
        assert_eq!(get("configmaps", "env-cm"), Decision::Allow);
        assert_eq!(get("secrets", "env-cm"), NO);
    }

    #[test]
    fn dra_resource_claims_graph_gated_and_resourceslices_allowed() {
        use rk_api_core::{
            PodExtendedResourceClaimStatus, PodResourceClaim, PodResourceClaimStatus,
        };
        let graph = Arc::new(NodeGraph::new());
        let authz = NodeAuthorizer::new(Arc::clone(&graph));
        let g = vec![GROUP_SYSTEM_NODES.to_owned()];
        let mut p = pod("ns", "gpu-pod", "node-a", "", "");
        p.spec.resource_claims.push(PodResourceClaim {
            name: "direct".to_owned(),
            resource_claim_name: Some("claim-direct".to_owned()),
            resource_claim_template_name: None,
        });
        p.status
            .resource_claim_statuses
            .push(PodResourceClaimStatus {
                name: "tmpl".to_owned(),
                resource_claim_name: Some("claim-from-template".to_owned()),
            });
        p.status.extended_resource_claim_status = Some(Box::new(PodExtendedResourceClaimStatus {
            resource_claim_name: "claim-extended".to_owned(),
            request_mappings: None,
        }));
        graph.upsert_pod(&p);

        let ask = |node: &str, verb: &str, ns: &str, res: ResourceAttrs<'_>| {
            decide(&authz, node, &g, verb, ns, res)
        };
        for claim in ["claim-direct", "claim-from-template", "claim-extended"] {
            assert_eq!(
                ask(
                    "system:node:node-a",
                    "get",
                    "ns",
                    ResourceAttrs::new("resource.k8s.io", "resourceclaims").name(claim)
                ),
                Decision::Allow,
                "bound node may get {claim}"
            );
            assert_eq!(
                ask(
                    "system:node:node-b",
                    "get",
                    "ns",
                    ResourceAttrs::new("resource.k8s.io", "resourceclaims").name(claim)
                ),
                NO,
                "other node denied {claim}"
            );
        }
        // List / watch / subresource denied for resourceclaims.
        assert_eq!(
            ask(
                "system:node:node-a",
                "list",
                "ns",
                ResourceAttrs::new("resource.k8s.io", "resourceclaims")
            ),
            NO
        );
        assert_eq!(
            ask(
                "system:node:node-a",
                "get",
                "ns",
                ResourceAttrs::new("resource.k8s.io", "resourceclaims")
                    .name("claim-direct")
                    .subresource("status")
            ),
            NO
        );
        // ResourceSlices are allowed by node_rules() (including deletecollection
        // for kubelet's delayed DRA plugin ResourceSlice wipe).
        for verb in ["create", "delete", "deletecollection"] {
            assert_eq!(
                ask(
                    "system:node:node-a",
                    verb,
                    "",
                    ResourceAttrs::new("resource.k8s.io", "resourceslices")
                ),
                Decision::Allow,
                "verb {verb} on resourceslices"
            );
        }
        // Deleting the pod removes the claim edges cleanly.
        graph.delete_pod("ns", "gpu-pod");
        assert_eq!(
            ask(
                "system:node:node-a",
                "get",
                "ns",
                ResourceAttrs::new("resource.k8s.io", "resourceclaims").name("claim-direct")
            ),
            NO
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn dra_graph_gating_subresource_reason_and_pod_matches_stored_edges() {
        use std::collections::BTreeMap;

        use rk_api_core::{
            ConfigMapVolumeSource, LocalObjectReference, PodExtendedResourceClaimStatus,
            PodResourceClaim,
        };

        let graph = Arc::new(NodeGraph::new());
        let authz = NodeAuthorizer::new(graph);
        let groups = vec![GROUP_SYSTEM_NODES.to_owned()];

        let make_attrs = |res: ResourceAttrs<'static>| {
            Attributes::new(AuthzRequest {
                user: UserInfo::new("system:node:node-a", &groups),
                verb: "get",
                namespace: "ns",
                target: Target::Resource(res),
            })
        };

        // is_graph_gated must gate resourceclaims and NOT resourceslices.
        assert!(authz.is_graph_gated(&make_attrs(
            ResourceAttrs::new("resource.k8s.io", "resourceclaims").name("c1")
        )));
        assert!(!authz.is_graph_gated(&make_attrs(
            ResourceAttrs::new("resource.k8s.io", "resourceslices").name("s1")
        )));

        // Subresource denial on resourceclaims must hit the explicit subresource arm.
        let sub_verdict = authz.evaluate(&make_attrs(
            ResourceAttrs::new("resource.k8s.io", "resourceclaims")
                .name("c1")
                .subresource("status"),
        ));
        assert_eq!(
            sub_verdict,
            (NO, "subresource access is not allowed for nodes")
        );

        let arc_box = |prefix: &str, count: usize| -> Box<[Arc<str>]> {
            (0..count)
                .map(|i| Arc::from(format!("{prefix}-{i}")))
                .collect::<Vec<_>>()
                .into_boxed_slice()
        };
        let empty_box = || -> Box<[Arc<str>]> { Vec::new().into_boxed_slice() };
        let plain_pod = |name: &str| Pod {
            metadata: ObjectMeta {
                namespace: "ns".to_owned(),
                name: name.to_owned(),
                ..ObjectMeta::default()
            },
            spec: PodSpec {
                node_name: "node-a".to_owned(),
                ..PodSpec::default()
            },
            ..Pod::default()
        };
        let stored_empty = || StoredPodRefs {
            node: Arc::from("node-a"),
            terminal: false,
            service_account: None,
            secrets: empty_box(),
            configmaps: empty_box(),
            pvcs: empty_box(),
            resource_claims: empty_box(),
        };

        // Base matching normal pod + StoredPodRefs.
        let mut p = plain_pod("p");
        p.spec.resource_claims.push(PodResourceClaim {
            name: "rc".to_owned(),
            resource_claim_name: Some("claim-1".to_owned()),
            resource_claim_template_name: None,
        });
        let stored_base = StoredPodRefs {
            resource_claims: vec![Arc::from("claim-1")].into_boxed_slice(),
            ..stored_empty()
        };
        assert!(pod_matches_stored(&p, &stored_base));
        let refs = pod_refs(&p).unwrap();
        assert!(refs_eq_stored(&refs, &stored_base));

        // Stored has an extra resource claim not on pod -> false.
        let pod_no_claims = plain_pod("p");
        assert!(!pod_matches_stored(&pod_no_claims, &stored_base));

        // Pod has extended_resource_claim_status not in stored -> false.
        let mut pod_ext = plain_pod("p-ext");
        pod_ext.status.extended_resource_claim_status =
            Some(Box::new(PodExtendedResourceClaimStatus {
                resource_claim_name: "claim-ext".to_owned(),
                request_mappings: None,
            }));
        assert!(!pod_matches_stored(&pod_ext, &stored_empty()));

        // Mirror pod must match only when all stored reference sets are empty.
        let mut mirror = plain_pod("mirror");
        mirror
            .metadata
            .annotations
            .get_or_insert_with(BTreeMap::new)
            .insert(MIRROR_POD_ANNOTATION.to_owned(), "hash".to_owned());
        assert!(pod_matches_stored(&mirror, &stored_empty()));
        for bad in [
            StoredPodRefs {
                secrets: vec![Arc::from("s")].into_boxed_slice(),
                ..stored_empty()
            },
            StoredPodRefs {
                configmaps: vec![Arc::from("cm")].into_boxed_slice(),
                ..stored_empty()
            },
            StoredPodRefs {
                pvcs: vec![Arc::from("pvc")].into_boxed_slice(),
                ..stored_empty()
            },
            StoredPodRefs {
                resource_claims: vec![Arc::from("rc")].into_boxed_slice(),
                ..stored_empty()
            },
        ] {
            assert!(!pod_matches_stored(&mirror, &bad));
        }

        // Exact 64-entry boundary succeeds for all four slices; 65 entries returns false
        // for each slice independently.
        let mut pod_64 = plain_pod("p64");
        for i in 0..64 {
            pod_64.spec.image_pull_secrets.push(LocalObjectReference {
                name: format!("sec-{i}"),
            });
            pod_64.spec.volumes.push(Volume {
                name: format!("cm-v-{i}"),
                volume_source: VolumeSource {
                    config_map: Some(Box::new(ConfigMapVolumeSource {
                        local_object_reference: LocalObjectReference {
                            name: format!("cm-{i}"),
                        },
                        ..ConfigMapVolumeSource::default()
                    })),
                    ..VolumeSource::default()
                },
            });
            pod_64.spec.volumes.push(Volume {
                name: format!("pvc-v-{i}"),
                volume_source: VolumeSource {
                    persistent_volume_claim: Some(Box::new(PersistentVolumeClaimVolumeSource {
                        claim_name: format!("pvc-{i}"),
                        read_only: false,
                    })),
                    ..VolumeSource::default()
                },
            });
            pod_64.spec.resource_claims.push(PodResourceClaim {
                name: format!("rc-ref-{i}"),
                resource_claim_name: Some(format!("rc-{i}")),
                resource_claim_template_name: None,
            });
        }
        let stored_64 = StoredPodRefs {
            secrets: arc_box("sec", 64),
            configmaps: arc_box("cm", 64),
            pvcs: arc_box("pvc", 64),
            resource_claims: arc_box("rc", 64),
            ..stored_empty()
        };
        assert!(pod_matches_stored(&pod_64, &stored_64));

        // Each slice independently exceeding 64 returns false even when the pod matches all 65 entries.
        let mut pod_sec65 = plain_pod("p-sec65");
        let mut pod_cm65 = plain_pod("p-cm65");
        let mut pod_pvc65 = plain_pod("p-pvc65");
        let mut pod_rc65 = plain_pod("p-rc65");
        for i in 0..65 {
            pod_sec65
                .spec
                .image_pull_secrets
                .push(LocalObjectReference {
                    name: format!("sec-{i}"),
                });
            pod_cm65.spec.volumes.push(Volume {
                name: format!("cm-v-{i}"),
                volume_source: VolumeSource {
                    config_map: Some(Box::new(ConfigMapVolumeSource {
                        local_object_reference: LocalObjectReference {
                            name: format!("cm-{i}"),
                        },
                        ..ConfigMapVolumeSource::default()
                    })),
                    ..VolumeSource::default()
                },
            });
            pod_pvc65.spec.volumes.push(Volume {
                name: format!("pvc-v-{i}"),
                volume_source: VolumeSource {
                    persistent_volume_claim: Some(Box::new(PersistentVolumeClaimVolumeSource {
                        claim_name: format!("pvc-{i}"),
                        read_only: false,
                    })),
                    ..VolumeSource::default()
                },
            });
            pod_rc65.spec.resource_claims.push(PodResourceClaim {
                name: format!("rc-ref-{i}"),
                resource_claim_name: Some(format!("rc-{i}")),
                resource_claim_template_name: None,
            });
        }
        for (pod_over, over) in [
            (
                &pod_sec65,
                StoredPodRefs {
                    secrets: arc_box("sec", 65),
                    ..stored_empty()
                },
            ),
            (
                &pod_cm65,
                StoredPodRefs {
                    configmaps: arc_box("cm", 65),
                    ..stored_empty()
                },
            ),
            (
                &pod_pvc65,
                StoredPodRefs {
                    pvcs: arc_box("pvc", 65),
                    ..stored_empty()
                },
            ),
            (
                &pod_rc65,
                StoredPodRefs {
                    resource_claims: arc_box("rc", 65),
                    ..stored_empty()
                },
            ),
        ] {
            assert!(!pod_matches_stored(pod_over, &over));
        }
    }
}
