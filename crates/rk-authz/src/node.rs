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
//!   (`spec.volumeName`) -> the PV's CSI secrets;
//! * the Pod's `ServiceAccount` (for `serviceaccounts/token`).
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
//! * `secrets`, `configmaps`, `persistentvolumeclaims`, `persistentvolumes`:
//!   named `get` (and name-scoped `list` / `watch` for Secrets / ConfigMaps)
//!   ONLY along a graph path from the node; `persistentvolumeclaims/status`
//!   `update` / `patch` likewise;
//! * `serviceaccounts/token` `create` ONLY for a ServiceAccount used by a Pod
//!   bound to the node;
//! * `coordination.k8s.io` `leases`: only `kube-node-lease/<node>`
//!   (`create` is name-less and left to `NodeRestriction`);
//! * `storage.k8s.io` `csinodes`: only `<node>`;
//! * `nodes` / `nodes/status` writes (`update`, `patch`, `delete`) only on
//!   the node's own object;
//! * everything else: upstream `NodeRules()` (pods / services / endpoints /
//!   endpointslices / nodes reads, mirror-pod create/delete, `pods/status`,
//!   `pods/eviction`, events, CSRs, …).

use std::collections::HashMap;
use std::sync::RwLock;
use std::sync::atomic::{AtomicU64, Ordering};

use rk_api_core::{Container, EnvFromSource, EnvVar, PersistentVolume, PersistentVolumeClaim, Pod};
use rk_authz_eval::{Decision, Rule, Target};
use rk_client_api::{GROUP_SYSTEM_NODES, NODE_USER_PREFIX};

use crate::sar::{Attributes, Authorizer, AuthorizerResult, RuleResolution, Subject};

/// Namespace of node heartbeat Leases.
pub const NODE_LEASE_NAMESPACE: &str = "kube-node-lease";

/// `namespace -> name -> refcount`.
type NsNames = HashMap<String, HashMap<String, u32>>;

/// Per-node reference counts.
#[derive(Debug, Default)]
struct NodeEdges {
    secrets: NsNames,
    configmaps: NsNames,
    pvcs: NsNames,
    /// PVCs referenced by non-terminal Pods (`persistentvolumeclaims/status`).
    live_pvcs: NsNames,
    service_accounts: NsNames,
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
    }
}

fn ns_contains(map: &NsNames, ns: &str, name: &str) -> bool {
    map.get(ns).is_some_and(|m| m.contains_key(name))
}

fn ns_add(map: &mut NsNames, ns: &str, names: &[String]) {
    if names.is_empty() {
        return;
    }
    let inner = map.entry(ns.to_owned()).or_default();
    for n in names {
        *inner.entry(n.clone()).or_insert(0) += 1;
    }
}

fn ns_remove(map: &mut NsNames, ns: &str, names: &[String]) {
    let Some(inner) = map.get_mut(ns) else {
        return;
    };
    for n in names {
        if let Some(c) = inner.get_mut(n.as_str()) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                inner.remove(n.as_str());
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
    /// ServiceAccount name.
    pub service_account: String,
    /// `status.phase` is `Succeeded` or `Failed`.
    pub terminal: bool,
}

fn push_unique(v: &mut Vec<String>, s: &str) {
    if !s.is_empty() && !v.iter().any(|x| x == s) {
        v.push(s.to_owned());
    }
}

fn visit_env(env: &[EnvVar], env_from: &[EnvFromSource], refs: &mut PodRefs) {
    for e in env {
        if let Some(vf) = &e.value_from {
            if let Some(r) = &vf.secret_key_ref {
                push_unique(&mut refs.secrets, &r.local_object_reference.name);
            }
            if let Some(r) = &vf.config_map_key_ref {
                push_unique(&mut refs.configmaps, &r.local_object_reference.name);
            }
        }
    }
    for ef in env_from {
        if let Some(r) = &ef.secret_ref {
            push_unique(&mut refs.secrets, &r.local_object_reference.name);
        }
        if let Some(r) = &ef.config_map_ref {
            push_unique(&mut refs.configmaps, &r.local_object_reference.name);
        }
    }
}

/// Extracts every graph-relevant reference of `pod` (`None` when unbound).
#[must_use]
pub fn pod_refs(pod: &Pod) -> Option<PodRefs> {
    let spec = &pod.spec;
    if spec.node_name.is_empty() {
        return None;
    }
    let mut refs = PodRefs {
        node: spec.node_name.clone(),
        service_account: if spec.service_account_name.is_empty() {
            "default".to_owned()
        } else {
            spec.service_account_name.clone()
        },
        terminal: matches!(pod.status.phase.as_str(), "Succeeded" | "Failed"),
        ..PodRefs::default()
    };
    for s in &spec.image_pull_secrets {
        push_unique(&mut refs.secrets, &s.name);
    }
    for vol in &spec.volumes {
        let src = &vol.volume_source;
        if let Some(s) = &src.secret {
            push_unique(&mut refs.secrets, &s.secret_name);
        }
        if let Some(cm) = &src.config_map {
            push_unique(&mut refs.configmaps, &cm.local_object_reference.name);
        }
        if let Some(csi) = &src.csi {
            if let Some(r) = &csi.node_publish_secret_ref {
                push_unique(&mut refs.secrets, &r.name);
            }
        }
        if let Some(pvc) = &src.persistent_volume_claim {
            push_unique(&mut refs.pvcs, &pvc.claim_name);
        }
        if src.ephemeral.is_some() {
            let claim = format!("{}-{}", pod.metadata.name, vol.name);
            push_unique(&mut refs.pvcs, &claim);
        }
        if let Some(proj) = &src.projected {
            for p in proj.sources.iter().flatten() {
                if let Some(s) = &p.secret {
                    push_unique(&mut refs.secrets, &s.local_object_reference.name);
                }
                if let Some(cm) = &p.config_map {
                    push_unique(&mut refs.configmaps, &cm.local_object_reference.name);
                }
            }
        }
    }
    let containers: Vec<&Container> = spec
        .init_containers
        .iter()
        .chain(spec.containers.iter().flatten())
        .collect();
    for c in containers {
        visit_env(&c.env, &c.env_from, &mut refs);
    }
    for ec in &spec.ephemeral_containers {
        let c = &ec.ephemeral_container_common;
        visit_env(&c.env, &c.env_from, &mut refs);
    }
    Some(refs)
}

#[derive(Debug, Default)]
struct GraphInner {
    /// `namespace/name` of every bound Pod -> its references.
    pods: HashMap<(String, String), PodRefs>,
    /// Node name -> reference counts.
    nodes: HashMap<String, NodeEdges>,
    /// PVC namespace -> name -> bound PV name (`spec.volumeName`).
    pvc_volume: HashMap<String, HashMap<String, String>>,
    /// PV name -> CSI secret `(namespace, name)` references.
    pv_secrets: HashMap<String, Vec<(String, String)>>,
}

impl GraphInner {
    fn add_pod_edges(&mut self, ns: &str, refs: &PodRefs) {
        let edges = self.nodes.entry(refs.node.clone()).or_default();
        edges.pods += 1;
        ns_add(&mut edges.secrets, ns, &refs.secrets);
        ns_add(&mut edges.configmaps, ns, &refs.configmaps);
        ns_add(&mut edges.pvcs, ns, &refs.pvcs);
        if !refs.terminal {
            ns_add(&mut edges.live_pvcs, ns, &refs.pvcs);
        }
        ns_add(
            &mut edges.service_accounts,
            ns,
            core::slice::from_ref(&refs.service_account),
        );
    }

    fn remove_pod_edges(&mut self, ns: &str, refs: &PodRefs) {
        let Some(edges) = self.nodes.get_mut(refs.node.as_str()) else {
            return;
        };
        edges.pods = edges.pods.saturating_sub(1);
        ns_remove(&mut edges.secrets, ns, &refs.secrets);
        ns_remove(&mut edges.configmaps, ns, &refs.configmaps);
        ns_remove(&mut edges.pvcs, ns, &refs.pvcs);
        if !refs.terminal {
            ns_remove(&mut edges.live_pvcs, ns, &refs.pvcs);
        }
        ns_remove(
            &mut edges.service_accounts,
            ns,
            core::slice::from_ref(&refs.service_account),
        );
        if edges.is_empty() {
            self.nodes.remove(refs.node.as_str());
        }
    }

    /// Some PVC of `node` is bound to PV `pv`.
    fn node_has_pv(&self, edges: &NodeEdges, pv: &str) -> bool {
        edges.pvcs.iter().any(|(ns, claims)| {
            claims.keys().any(|c| {
                self.pvc_volume
                    .get(ns.as_str())
                    .and_then(|m| m.get(c.as_str()))
                    .is_some_and(|v| v == pv)
            })
        })
    }

    /// A PV of some PVC of `node` references Secret `ns/name`.
    fn node_has_pv_secret(&self, edges: &NodeEdges, ns: &str, name: &str) -> bool {
        edges.pvcs.iter().any(|(pvc_ns, claims)| {
            claims.keys().any(|c| {
                self.pvc_volume
                    .get(pvc_ns.as_str())
                    .and_then(|m| m.get(c.as_str()))
                    .and_then(|pv| self.pv_secrets.get(pv))
                    .is_some_and(|refs| refs.iter().any(|(sn, s)| sn == ns && s == name))
            })
        })
    }
}

fn remove_pvc(map: &mut HashMap<String, HashMap<String, String>>, ns: &str, name: &str) {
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
    /// Namespaced ServiceAccount.
    ServiceAccount {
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
        let key = (ns.to_owned(), pod.metadata.name.clone());
        let refs = pod_refs(pod);
        let mut g = self.write();
        if let Some(old) = g.pods.remove(&key) {
            if refs.as_ref() == Some(&old) {
                g.pods.insert(key, old);
                return;
            }
            g.remove_pod_edges(ns, &old);
        }
        if let Some(refs) = refs {
            g.add_pod_edges(ns, &refs);
            g.pods.insert(key, refs);
        }
    }

    /// Removes the Pod `namespace/name`.
    pub fn delete_pod(&self, namespace: &str, name: &str) {
        let mut g = self.write();
        if let Some(old) = g.pods.remove(&(namespace.to_owned(), name.to_owned())) {
            g.remove_pod_edges(namespace, &old);
        }
    }

    /// Adds or replaces `pvc` (its `spec.volumeName` edge).
    pub fn upsert_pvc(&self, pvc: &PersistentVolumeClaim) {
        let (ns, name) = (pvc.metadata.namespace.as_str(), pvc.metadata.name.as_str());
        let mut g = self.write();
        if pvc.spec.volume_name.is_empty() {
            remove_pvc(&mut g.pvc_volume, ns, name);
        } else {
            g.pvc_volume
                .entry(ns.to_owned())
                .or_default()
                .insert(name.to_owned(), pvc.spec.volume_name.clone());
        }
    }

    /// Removes the PVC `namespace/name`.
    pub fn delete_pvc(&self, namespace: &str, name: &str) {
        remove_pvc(&mut self.write().pvc_volume, namespace, name);
    }

    /// Adds or replaces `pv` (its CSI secret edges).
    pub fn upsert_pv(&self, pv: &PersistentVolume) {
        let mut secrets = Vec::new();
        if let Some(csi) = &pv.spec.persistent_volume_source.csi {
            for r in [
                &csi.controller_publish_secret_ref,
                &csi.node_stage_secret_ref,
                &csi.node_publish_secret_ref,
                &csi.controller_expand_secret_ref,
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
        let mut g = self.write();
        if secrets.is_empty() {
            g.pv_secrets.remove(pv.metadata.name.as_str());
        } else {
            g.pv_secrets.insert(pv.metadata.name.clone(), secrets);
        }
    }

    /// Removes the PV `name`.
    pub fn delete_pv(&self, name: &str) {
        self.write().pv_secrets.remove(name);
    }

    /// Replaces the whole graph (initial list / relist).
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
        self.read().pods.len()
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
        Rule::new(["get"])
            .groups([""])
            .resources(["serviceaccounts"]),
        Rule::new(["create", "get", "list", "watch"])
            .groups(["certificates.k8s.io"])
            .resources(["certificatesigningrequests"]),
        Rule::new(["get", "create", "update", "patch", "delete"])
            .groups(["coordination.k8s.io"])
            .resources(["leases"]),
        Rule::new(["get"])
            .groups(["storage.k8s.io"])
            .resources(["volumeattachments"]),
        Rule::new(READ)
            .groups(["storage.k8s.io"])
            .resources(["csidrivers"]),
        Rule::new(["get", "create", "update", "patch", "delete"])
            .groups(["storage.k8s.io"])
            .resources(["csinodes"]),
        Rule::new(READ)
            .groups(["node.k8s.io"])
            .resources(["runtimeclasses"]),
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
    /// PVs, `persistentvolumeclaims/status`, `serviceaccounts/token`) and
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
            ("", "secrets" | "configmaps" | "persistentvolumeclaims" | "persistentvolumes", _) => {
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
            _ => self.rules_allow(attrs),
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

    fn read_namespaced(
        &self,
        node: &str,
        verb: &str,
        name: &str,
        namespace: &str,
        secret: bool,
    ) -> Verdict {
        if !matches!(verb, "get" | "list" | "watch") {
            return (NO, "can only read resources of this type");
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
#[allow(clippy::unwrap_used)]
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
    }

    #[test]
    fn pvc_pv_and_csi_secret_paths() {
        let graph = Arc::new(NodeGraph::new());
        graph.upsert_pod(&pod("ns", "p", "a", "s", "claim"));
        let mut pvc = PersistentVolumeClaim::default();
        pvc.metadata.namespace = "ns".to_owned();
        pvc.metadata.name = "claim".to_owned();
        pvc.spec.volume_name = "pv1".to_owned();
        graph.upsert_pvc(&pvc);
        let mut pv = PersistentVolume::default();
        pv.metadata.name = "pv1".to_owned();
        pv.spec.persistent_volume_source.csi =
            Some(Box::new(rk_api_core::CSIPersistentVolumeSource {
                node_publish_secret_ref: Some(Box::new(rk_api_core::SecretReference {
                    namespace: "drivers".to_owned(),
                    name: "creds".to_owned(),
                })),
                ..rk_api_core::CSIPersistentVolumeSource::default()
            }));
        graph.upsert_pv(&pv);
        assert!(graph.has_path("a", GraphObject::PersistentVolume { name: "pv1" }));
        assert!(!graph.has_path("b", GraphObject::PersistentVolume { name: "pv1" }));
        assert!(graph.has_path(
            "a",
            GraphObject::Secret {
                namespace: "drivers",
                name: "creds"
            }
        ));
        graph.delete_pv("pv1");
        assert!(!graph.has_path(
            "a",
            GraphObject::Secret {
                namespace: "drivers",
                name: "creds"
            }
        ));
    }

    #[test]
    fn leases_nodes_tokens_and_rules() {
        let graph = Arc::new(NodeGraph::new());
        graph.upsert_pod(&pod("ns", "p", "a", "s", ""));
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
}
