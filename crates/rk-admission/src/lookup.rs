//! Pluggable read-only [`ClusterStateLookup`] contract and deterministic
//! in-memory [`FakeClusterState`] for tests and offline evaluation.
//!
//! Tier-2 services (`rk-apiserver`) back [`ClusterStateLookup`] with
//! `rk-informer` / watch-cache snapshots so admission never performs blocking
//! storage RPCs.

use std::collections::{BTreeMap, BTreeSet};

use rk_api_core::{
    LimitRange, Namespace, Node, PersistentVolume, PersistentVolumeClaim, Pod, ServiceAccount,
    Toleration,
};
use rk_api_meta::{Quantity, Time};
use rk_api_networking::IngressClass;

/// Built-in `system-cluster-critical` `PriorityClass` name.
pub const SYSTEM_CLUSTER_CRITICAL_CLASS: &str = "system-cluster-critical";
/// Built-in `system-cluster-critical` integer priority (`2_000_000_000`).
pub const SYSTEM_CLUSTER_CRITICAL_PRIORITY: i32 = 2_000_000_000;
/// Built-in `system-node-critical` `PriorityClass` name.
pub const SYSTEM_NODE_CRITICAL_CLASS: &str = "system-node-critical";
/// Built-in `system-node-critical` integer priority (`2_000_001_000`).
pub const SYSTEM_NODE_CRITICAL_PRIORITY: i32 = 2_000_001_000;

/// Lifecycle state of a Kubernetes [`Namespace`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[repr(u8)]
pub enum NamespaceState {
    /// Namespace is active and accepts newly created content.
    Active,
    /// Namespace is terminating (`deletionTimestamp` set or `status.phase == "Terminating"`).
    Terminating,
}

const _: () = assert!(core::mem::size_of::<NamespaceState>() == 1);

impl NamespaceState {
    /// Derives [`NamespaceState`] from a live [`Namespace`] object.
    #[must_use]
    pub fn from_namespace(ns: &Namespace) -> Self {
        if ns.metadata.deletion_timestamp.is_some() || ns.status.phase == "Terminating" {
            Self::Terminating
        } else {
            Self::Active
        }
    }

    /// `true` when this namespace is [`Self::Terminating`].
    #[inline]
    #[must_use]
    pub const fn is_terminating(self) -> bool {
        matches!(self, Self::Terminating)
    }
}

/// Annotation on a `ServiceAccount` that enables mountable-secret enforcement
/// (`"kubernetes.io/enforce-mountable-secrets": "true"`).
pub const ENFORCE_MOUNTABLE_SECRETS_ANNOTATION: &str = "kubernetes.io/enforce-mountable-secrets";

/// Minimal read-only projection of a Kubernetes [`ServiceAccount`] needed by
/// the `ServiceAccount` admission plugin.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ServiceAccountInfo {
    /// `metadata.uid` of the ServiceAccount.
    pub uid: String,
    /// `automountServiceAccountToken` setting on the ServiceAccount (`None` defaults to `true`).
    pub automount_service_account_token: Option<bool>,
    /// Names of mountable `secrets` referenced by the ServiceAccount (`sa.secrets`).
    pub secrets: Vec<String>,
    /// Names of `imagePullSecrets` attached to the ServiceAccount.
    pub image_pull_secrets: Vec<String>,
    /// Whether `kubernetes.io/enforce-mountable-secrets: "true"` is set on the ServiceAccount.
    pub enforce_mountable_secrets: bool,
}

fn parse_go_bool(s: &str) -> bool {
    matches!(s, "1" | "t" | "T" | "true" | "TRUE" | "True")
}

impl ServiceAccountInfo {
    /// Creates an empty [`ServiceAccountInfo`] with optional UID.
    #[must_use]
    pub fn new(uid: impl Into<String>) -> Self {
        Self {
            uid: uid.into(),
            automount_service_account_token: None,
            secrets: Vec::new(),
            image_pull_secrets: Vec::new(),
            enforce_mountable_secrets: false,
        }
    }

    /// Extracts [`ServiceAccountInfo`] from a live [`ServiceAccount`] object.
    #[must_use]
    pub fn from_service_account(sa: &ServiceAccount) -> Self {
        let enforce_mountable_secrets = sa
            .metadata
            .annotations
            .as_ref()
            .and_then(|m| m.get(ENFORCE_MOUNTABLE_SECRETS_ANNOTATION))
            .is_some_and(|v| parse_go_bool(v));
        Self {
            uid: sa.metadata.uid.clone(),
            automount_service_account_token: sa.automount_service_account_token,
            secrets: sa.secrets.iter().map(|r| r.name.clone()).collect(),
            image_pull_secrets: sa
                .image_pull_secrets
                .iter()
                .map(|r| r.name.clone())
                .collect(),
            enforce_mountable_secrets,
        }
    }

    /// Sets `automount_service_account_token`.
    #[must_use]
    pub fn with_automount(mut self, automount: bool) -> Self {
        self.automount_service_account_token = Some(automount);
        self
    }

    /// Sets the mountable `secrets` list.
    #[must_use]
    pub fn with_secrets(mut self, secrets: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.secrets = secrets.into_iter().map(Into::into).collect();
        self
    }

    /// Sets the `image_pull_secrets` list.
    #[must_use]
    pub fn with_image_pull_secrets(
        mut self,
        secrets: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.image_pull_secrets = secrets.into_iter().map(Into::into).collect();
        self
    }

    /// Enables or disables per-ServiceAccount mountable-secrets enforcement.
    #[must_use]
    pub fn with_enforce_mountable_secrets(mut self, enforce: bool) -> Self {
        self.enforce_mountable_secrets = enforce;
        self
    }
}

/// Minimal read-only projection of a `scheduling.k8s.io/v1` `PriorityClass`
/// needed by the `Priority` admission plugin.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PriorityClassInfo {
    /// `PriorityClass.metadata.name`.
    pub name: String,
    /// Integer priority value (`PriorityClass.value`).
    pub value: i32,
    /// Whether `globalDefault: true` is set on this `PriorityClass`.
    pub global_default: bool,
    /// Optional `preemptionPolicy` (`"PreemptLowerPriority"` or `"Never"`).
    pub preemption_policy: Option<String>,
}

impl PriorityClassInfo {
    /// Constructs a [`PriorityClassInfo`] with default preemption policy (`PreemptLowerPriority`).
    #[must_use]
    pub fn new(name: impl Into<String>, value: i32) -> Self {
        Self {
            name: name.into(),
            value,
            global_default: false,
            preemption_policy: None,
        }
    }

    /// Marks this priority class as the cluster global default.
    #[must_use]
    pub fn with_global_default(mut self, global_default: bool) -> Self {
        self.global_default = global_default;
        self
    }

    /// Sets an explicit `preemptionPolicy` (`"PreemptLowerPriority"` or `"Never"`).
    #[must_use]
    pub fn with_preemption_policy(mut self, policy: impl Into<String>) -> Self {
        self.preemption_policy = Some(policy.into());
        self
    }

    /// Returns the effective preemption policy (`"PreemptLowerPriority"` when unset/empty).
    #[inline]
    #[must_use]
    pub fn effective_preemption_policy(&self) -> &str {
        match self.preemption_policy.as_deref() {
            Some(p) if !p.is_empty() => p,
            _ => "PreemptLowerPriority",
        }
    }
}

/// Annotation on an `IngressClass` marking it as the cluster default
/// (`"ingressclass.kubernetes.io/is-default-class": "true"`).
pub const ANNOTATION_IS_DEFAULT_INGRESS_CLASS: &str = "ingressclass.kubernetes.io/is-default-class";

/// Minimal read-only projection of a `networking.k8s.io/v1` `IngressClass`
/// needed by the `DefaultIngressClass` admission plugin.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct IngressClassInfo {
    /// `IngressClass.metadata.name`.
    pub name: String,
    /// `IngressClass.metadata.creationTimestamp`.
    pub creation_timestamp: Time,
    /// Whether `ingressclass.kubernetes.io/is-default-class: "true"` is set.
    pub is_default: bool,
}

impl IngressClassInfo {
    /// Constructs a non-default [`IngressClassInfo`] with a zero creation timestamp.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            creation_timestamp: Time::ZERO,
            is_default: false,
        }
    }

    /// Extracts [`IngressClassInfo`] from a live `networking.k8s.io/v1` [`IngressClass`].
    #[must_use]
    pub fn from_ingress_class(ic: &IngressClass) -> Self {
        let is_default = ic
            .metadata
            .annotations
            .as_ref()
            .and_then(|a| a.get(ANNOTATION_IS_DEFAULT_INGRESS_CLASS))
            .is_some_and(|v| v == "true");
        Self {
            name: ic.metadata.name.clone(),
            creation_timestamp: ic.metadata.creation_timestamp,
            is_default,
        }
    }

    /// Sets `creation_timestamp` for default tie-breaking (newest wins).
    #[must_use]
    pub const fn with_creation_timestamp(mut self, timestamp: Time) -> Self {
        self.creation_timestamp = timestamp;
        self
    }

    /// Marks whether this `IngressClass` carries `is-default-class: "true"`.
    #[must_use]
    pub const fn with_is_default(mut self, is_default: bool) -> Self {
        self.is_default = is_default;
        self
    }
}

/// Minimal read-only projection of a `node.k8s.io/v1` `RuntimeClass` needed by
/// the `RuntimeClass` admission plugin.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RuntimeClassInfo {
    /// `RuntimeClass.metadata.name`.
    pub name: String,
    /// `RuntimeClass.handler`.
    pub handler: String,
    /// `true` when `RuntimeClass.overhead` is present (`Some`).
    pub has_overhead: bool,
    /// `RuntimeClass.overhead.podFixed`.
    pub overhead_pod_fixed: Option<BTreeMap<String, Quantity>>,
    /// `true` when `RuntimeClass.scheduling` is present (`Some`).
    pub has_scheduling: bool,
    /// `RuntimeClass.scheduling.nodeSelector`.
    pub node_selector: Option<BTreeMap<String, String>>,
    /// `RuntimeClass.scheduling.tolerations`.
    pub tolerations: Vec<Toleration>,
}

impl RuntimeClassInfo {
    /// Constructs a [`RuntimeClassInfo`] with no overhead or scheduling rules.
    #[must_use]
    pub fn new(name: impl Into<String>, handler: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            handler: handler.into(),
            has_overhead: false,
            overhead_pod_fixed: None,
            has_scheduling: false,
            node_selector: None,
            tolerations: Vec::new(),
        }
    }

    /// Sets `overhead.podFixed`.
    #[must_use]
    pub fn with_overhead(mut self, pod_fixed: Option<BTreeMap<String, Quantity>>) -> Self {
        self.has_overhead = true;
        self.overhead_pod_fixed = pod_fixed;
        self
    }

    /// Sets `scheduling.nodeSelector` and `scheduling.tolerations`.
    #[must_use]
    pub fn with_scheduling(
        mut self,
        node_selector: Option<BTreeMap<String, String>>,
        tolerations: Vec<Toleration>,
    ) -> Self {
        self.has_scheduling = true;
        self.node_selector = node_selector;
        self.tolerations = tolerations;
        self
    }
}

/// Minimal read-only projection of a `storage.k8s.io/v1` `StorageClass` needed
/// by the `DefaultStorageClass` and `PersistentVolumeClaimResize` plugins.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct StorageClassInfo {
    /// `StorageClass.metadata.name`.
    pub name: String,
    /// `true` when annotated with `storageclass.kubernetes.io/is-default-class: "true"`
    /// (or the beta equivalent).
    pub is_default: bool,
    /// `creationTimestamp` in Unix nanoseconds (used to break ties between
    /// multiple default StorageClasses: newest first, then name ascending).
    pub creation_timestamp_nanos: i128,
    /// `StorageClass.allowVolumeExpansion == Some(true)`.
    pub allow_volume_expansion: bool,
}

impl StorageClassInfo {
    /// Constructs a [`StorageClassInfo`] with defaults (`is_default: false`,
    /// `allow_volume_expansion: false`).
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            is_default: false,
            creation_timestamp_nanos: 0,
            allow_volume_expansion: false,
        }
    }

    /// Marks this class as a default StorageClass.
    #[must_use]
    pub const fn with_default(mut self, is_default: bool) -> Self {
        self.is_default = is_default;
        self
    }

    /// Sets `creation_timestamp_nanos` for default-class tie-breaking.
    #[must_use]
    pub const fn with_creation_timestamp_nanos(mut self, nanos: i128) -> Self {
        self.creation_timestamp_nanos = nanos;
        self
    }

    /// Sets `allowVolumeExpansion`.
    #[must_use]
    pub const fn with_allow_volume_expansion(mut self, allow: bool) -> Self {
        self.allow_volume_expansion = allow;
        self
    }
}

/// Selects the default StorageClass matching upstream `util.GetDefaultClass`:
/// newest `creationTimestamp` first, then `name` ascending.
#[must_use]
pub fn select_default_storage_class<'a>(
    classes: impl IntoIterator<Item = &'a StorageClassInfo>,
) -> Option<&'a StorageClassInfo> {
    classes
        .into_iter()
        .filter(|sc| sc.is_default)
        .min_by(|a, b| {
            b.creation_timestamp_nanos
                .cmp(&a.creation_timestamp_nanos)
                .then_with(|| a.name.cmp(&b.name))
        })
}
/// Pluggable read-only cluster state lookup consumed by built-in admission plugins.
///
/// Implemented by in-memory watch-cache snapshots in Tier 2 (`rk-apiserver`)
/// and by [`FakeClusterState`] in tests.
pub trait ClusterStateLookup: Send + Sync {
    /// Looks up a namespace's lifecycle state (`None` if the namespace does not exist).
    fn get_namespace(&self, name: &str) -> Option<NamespaceState>;

    /// The `metadata.labels` of namespace `name` (`None` when absent or
    /// unknown): the `pod-security.kubernetes.io/*` policy of `PodSecurity`.
    fn get_namespace_labels(&self, _name: &str) -> Option<BTreeMap<String, String>> {
        None
    }

    /// Every Pod of `namespace` (`PodSecurity` warns about existing Pods
    /// when a namespace's `enforce` level is tightened).
    fn list_pods(&self, _namespace: &str) -> Vec<Pod> {
        Vec::new()
    }

    /// Looks up a [`ServiceAccount`] in `namespace` (`None` if absent).
    fn get_service_account(&self, namespace: &str, name: &str) -> Option<ServiceAccountInfo>;

    /// Looks up a `PriorityClass` by name (`None` if absent).
    fn get_priority_class(&self, name: &str) -> Option<PriorityClassInfo>;

    /// Returns the cluster global default `PriorityClass`, if one exists.
    ///
    /// Matching upstream Kubernetes, if multiple `PriorityClass` objects set
    /// `globalDefault: true`, implementations should return the one with the
    /// lowest integer `value`.
    fn default_priority_class(&self) -> Option<PriorityClassInfo>;

    /// Returns all [`LimitRange`] objects in `namespace`.
    fn get_limit_ranges(&self, namespace: &str) -> Vec<LimitRange>;

    /// Looks up a [`Pod`] in `(namespace, name)` (`None` if absent).
    fn get_pod(&self, _namespace: &str, _name: &str) -> Option<Pod> {
        None
    }

    /// Looks up a [`Node`] by `name` (`None` if absent).
    fn get_node(&self, _name: &str) -> Option<Node> {
        None
    }

    /// Looks up a `node.k8s.io/v1` `RuntimeClass` by `name` (`None` if absent).
    fn get_runtime_class(&self, _name: &str) -> Option<RuntimeClassInfo> {
        None
    }

    /// Looks up a `storage.k8s.io/v1` `StorageClass` by `name` (`None` if absent).
    fn get_storage_class(&self, _name: &str) -> Option<StorageClassInfo> {
        None
    }

    /// Returns the cluster's default `StorageClass`, if any (newest
    /// `creationTimestamp` first, then `name` ascending).
    fn default_storage_class(&self) -> Option<StorageClassInfo> {
        None
    }

    /// Looks up a [`PersistentVolumeClaim`] in `(namespace, name)`.
    fn get_pvc(&self, _namespace: &str, _name: &str) -> Option<PersistentVolumeClaim> {
        None
    }

    /// Looks up a [`PersistentVolume`] by `name`.
    fn get_pv(&self, _name: &str) -> Option<PersistentVolume> {
        None
    }

    /// Whether the `CSIDriver` named `driver_name` declares a
    /// `spec.tokenRequests` entry for `audience`; `None` when there is no
    /// such driver.
    fn csi_driver_has_token_audience(&self, _driver_name: &str, _audience: &str) -> Option<bool> {
        None
    }

    /// Authorizer fallback hook matching upstream `NodeRestriction`'s
    /// `request-serviceaccounts-token-audience` check for `(node_name, namespace, sa_name, audience)`.
    fn is_node_authorized_for_token_audience(
        &self,
        _node_name: &str,
        _namespace: &str,
        _sa_name: &str,
        _audience: &str,
    ) -> bool {
        false
    }

    /// Returns all `networking.k8s.io/v1` `IngressClass` objects in the cluster
    /// for the `DefaultIngressClass` admission plugin.
    fn list_ingress_classes(&self) -> Vec<IngressClassInfo> {
        Vec::new()
    }
}

/// Deterministic, `BTreeMap`-backed in-memory [`ClusterStateLookup`] for tests
/// and offline admission evaluation.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FakeClusterState {
    namespaces: BTreeMap<String, NamespaceState>,
    namespace_labels: BTreeMap<String, BTreeMap<String, String>>,
    service_accounts: BTreeMap<(String, String), ServiceAccountInfo>,
    priority_classes: BTreeMap<String, PriorityClassInfo>,
    limit_ranges: BTreeMap<String, Vec<LimitRange>>,
    pods: BTreeMap<(String, String), Pod>,
    nodes: BTreeMap<String, Node>,
    runtime_classes: BTreeMap<String, RuntimeClassInfo>,
    storage_classes: BTreeMap<String, StorageClassInfo>,
    pvcs: BTreeMap<(String, String), PersistentVolumeClaim>,
    pvs: BTreeMap<String, PersistentVolume>,
    csi_driver_token_audiences: BTreeMap<String, BTreeSet<String>>,
    authorized_node_token_audiences: BTreeSet<(String, String, String, String)>,
    ingress_classes: BTreeMap<String, IngressClassInfo>,
}

impl FakeClusterState {
    /// Creates an empty [`FakeClusterState`] with no namespaces, service accounts,
    /// priority classes, or limit ranges.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a [`FakeClusterState`] pre-seeded with the 4 standard system
    /// namespaces (`default`, `kube-system`, `kube-public`, `kube-node-lease`),
    /// each with an active `"default"` `ServiceAccount`, plus the built-in
    /// `system-cluster-critical` and `system-node-critical` `PriorityClass`es.
    #[must_use]
    pub fn with_defaults() -> Self {
        let mut state = Self::new();
        for ns in ["default", "kube-system", "kube-public", "kube-node-lease"] {
            state.add_namespace(ns, NamespaceState::Active);
            state.add_service_account(ns, "default", ServiceAccountInfo::new(format!("sa-{ns}")));
        }
        state.add_priority_class(PriorityClassInfo::new(
            SYSTEM_CLUSTER_CRITICAL_CLASS,
            SYSTEM_CLUSTER_CRITICAL_PRIORITY,
        ));
        state.add_priority_class(PriorityClassInfo::new(
            SYSTEM_NODE_CRITICAL_CLASS,
            SYSTEM_NODE_CRITICAL_PRIORITY,
        ));
        state
    }

    /// Inserts or updates a namespace's [`NamespaceState`].
    pub fn add_namespace(&mut self, name: impl Into<String>, state: NamespaceState) -> &mut Self {
        self.namespaces.insert(name.into(), state);
        self
    }

    /// Sets the `metadata.labels` of namespace `name`.
    pub fn set_namespace_labels(
        &mut self,
        name: impl Into<String>,
        labels: BTreeMap<String, String>,
    ) -> &mut Self {
        self.namespace_labels.insert(name.into(), labels);
        self
    }

    /// Removes a namespace from the state.
    pub fn remove_namespace(&mut self, name: &str) -> Option<NamespaceState> {
        self.namespaces.remove(name)
    }

    /// Inserts or updates a [`ServiceAccountInfo`] in `(namespace, name)`.
    pub fn add_service_account(
        &mut self,
        namespace: impl Into<String>,
        name: impl Into<String>,
        info: ServiceAccountInfo,
    ) -> &mut Self {
        self.service_accounts
            .insert((namespace.into(), name.into()), info);
        self
    }

    /// Removes a service account from `(namespace, name)`.
    pub fn remove_service_account(
        &mut self,
        namespace: &str,
        name: &str,
    ) -> Option<ServiceAccountInfo> {
        self.service_accounts
            .remove(&(namespace.to_owned(), name.to_owned()))
    }

    /// Inserts or updates a [`PriorityClassInfo`].
    pub fn add_priority_class(&mut self, pc: PriorityClassInfo) -> &mut Self {
        self.priority_classes.insert(pc.name.clone(), pc);
        self
    }

    /// Removes a priority class by name.
    pub fn remove_priority_class(&mut self, name: &str) -> Option<PriorityClassInfo> {
        self.priority_classes.remove(name)
    }

    /// Appends a [`LimitRange`] to `namespace`.
    pub fn add_limit_range(&mut self, namespace: impl Into<String>, lr: LimitRange) -> &mut Self {
        self.limit_ranges
            .entry(namespace.into())
            .or_default()
            .push(lr);
        self
    }

    /// Clears all [`LimitRange`]s in `namespace`.
    pub fn clear_limit_ranges(&mut self, namespace: &str) -> Option<Vec<LimitRange>> {
        self.limit_ranges.remove(namespace)
    }

    /// Inserts or updates a [`Pod`] in `(pod.metadata.namespace, pod.metadata.name)`.
    pub fn add_pod(&mut self, pod: Pod) -> &mut Self {
        self.pods.insert(
            (pod.metadata.namespace.clone(), pod.metadata.name.clone()),
            pod,
        );
        self
    }

    /// Removes a [`Pod`] from `(namespace, name)`.
    pub fn remove_pod(&mut self, namespace: &str, name: &str) -> Option<Pod> {
        self.pods.remove(&(namespace.to_owned(), name.to_owned()))
    }

    /// Inserts or updates a [`Node`] keyed by `node.metadata.name`.
    pub fn add_node(&mut self, node: Node) -> &mut Self {
        self.nodes.insert(node.metadata.name.clone(), node);
        self
    }

    /// Removes a [`Node`] by name.
    pub fn remove_node(&mut self, name: &str) -> Option<Node> {
        self.nodes.remove(name)
    }

    /// Inserts or updates a [`RuntimeClassInfo`].
    pub fn add_runtime_class(&mut self, rc: RuntimeClassInfo) -> &mut Self {
        self.runtime_classes.insert(rc.name.clone(), rc);
        self
    }

    /// Removes a [`RuntimeClassInfo`] by name.
    pub fn remove_runtime_class(&mut self, name: &str) -> Option<RuntimeClassInfo> {
        self.runtime_classes.remove(name)
    }

    /// Inserts or updates a [`StorageClassInfo`].
    pub fn add_storage_class(&mut self, sc: StorageClassInfo) -> &mut Self {
        self.storage_classes.insert(sc.name.clone(), sc);
        self
    }

    /// Removes a [`StorageClassInfo`] by name.
    pub fn remove_storage_class(&mut self, name: &str) -> Option<StorageClassInfo> {
        self.storage_classes.remove(name)
    }

    /// Inserts or updates a [`PersistentVolumeClaim`].
    pub fn add_pvc(&mut self, pvc: PersistentVolumeClaim) -> &mut Self {
        self.pvcs.insert(
            (pvc.metadata.namespace.clone(), pvc.metadata.name.clone()),
            pvc,
        );
        self
    }

    /// Inserts or updates a [`PersistentVolume`].
    pub fn add_pv(&mut self, pv: PersistentVolume) -> &mut Self {
        self.pvs.insert(pv.metadata.name.clone(), pv);
        self
    }

    /// Registers a `spec.tokenRequests` `audience` on the named `CSIDriver`.
    pub fn add_csi_driver_token_audience(
        &mut self,
        driver_name: impl Into<String>,
        audience: impl Into<String>,
    ) -> &mut Self {
        self.csi_driver_token_audiences
            .entry(driver_name.into())
            .or_default()
            .insert(audience.into());
        self
    }

    /// Authorizes `node_name` to request ServiceAccount tokens for `(namespace, sa_name, audience)`.
    pub fn authorize_node_token_audience(
        &mut self,
        node_name: impl Into<String>,
        namespace: impl Into<String>,
        sa_name: impl Into<String>,
        audience: impl Into<String>,
    ) -> &mut Self {
        self.authorized_node_token_audiences.insert((
            node_name.into(),
            namespace.into(),
            sa_name.into(),
            audience.into(),
        ));
        self
    }

    /// Inserts or updates an [`IngressClassInfo`] keyed by `ic.name`.
    pub fn add_ingress_class(&mut self, ic: IngressClassInfo) -> &mut Self {
        self.ingress_classes.insert(ic.name.clone(), ic);
        self
    }

    /// Removes an [`IngressClassInfo`] by name.
    pub fn remove_ingress_class(&mut self, name: &str) -> Option<IngressClassInfo> {
        self.ingress_classes.remove(name)
    }
}

impl ClusterStateLookup for FakeClusterState {
    fn get_namespace(&self, name: &str) -> Option<NamespaceState> {
        self.namespaces.get(name).copied()
    }

    fn get_namespace_labels(&self, name: &str) -> Option<BTreeMap<String, String>> {
        self.namespace_labels.get(name).cloned()
    }

    fn list_pods(&self, namespace: &str) -> Vec<Pod> {
        self.pods
            .iter()
            .filter(|((ns, _), _)| ns == namespace)
            .map(|(_, p)| p.clone())
            .collect()
    }

    fn get_service_account(&self, namespace: &str, name: &str) -> Option<ServiceAccountInfo> {
        self.service_accounts
            .get(&(namespace.to_owned(), name.to_owned()))
            .cloned()
    }

    fn get_priority_class(&self, name: &str) -> Option<PriorityClassInfo> {
        self.priority_classes.get(name).cloned()
    }

    fn default_priority_class(&self) -> Option<PriorityClassInfo> {
        self.priority_classes
            .values()
            .filter(|pc| pc.global_default)
            .min_by(|a, b| a.value.cmp(&b.value).then_with(|| a.name.cmp(&b.name)))
            .cloned()
    }

    fn get_limit_ranges(&self, namespace: &str) -> Vec<LimitRange> {
        self.limit_ranges
            .get(namespace)
            .cloned()
            .unwrap_or_default()
    }

    fn get_pod(&self, namespace: &str, name: &str) -> Option<Pod> {
        self.pods
            .get(&(namespace.to_owned(), name.to_owned()))
            .cloned()
    }

    fn get_node(&self, name: &str) -> Option<Node> {
        self.nodes.get(name).cloned()
    }

    fn get_runtime_class(&self, name: &str) -> Option<RuntimeClassInfo> {
        self.runtime_classes.get(name).cloned()
    }

    fn get_storage_class(&self, name: &str) -> Option<StorageClassInfo> {
        self.storage_classes.get(name).cloned()
    }

    fn default_storage_class(&self) -> Option<StorageClassInfo> {
        select_default_storage_class(self.storage_classes.values()).cloned()
    }

    fn get_pvc(&self, namespace: &str, name: &str) -> Option<PersistentVolumeClaim> {
        self.pvcs
            .get(&(namespace.to_owned(), name.to_owned()))
            .cloned()
    }

    fn get_pv(&self, name: &str) -> Option<PersistentVolume> {
        self.pvs.get(name).cloned()
    }

    fn csi_driver_has_token_audience(&self, driver_name: &str, audience: &str) -> Option<bool> {
        self.csi_driver_token_audiences
            .get(driver_name)
            .map(|auds| auds.contains(audience))
    }

    fn is_node_authorized_for_token_audience(
        &self,
        node_name: &str,
        namespace: &str,
        sa_name: &str,
        audience: &str,
    ) -> bool {
        self.authorized_node_token_audiences.contains(&(
            node_name.to_owned(),
            namespace.to_owned(),
            sa_name.to_owned(),
            audience.to_owned(),
        ))
    }

    fn list_ingress_classes(&self) -> Vec<IngressClassInfo> {
        self.ingress_classes.values().cloned().collect()
    }
}
