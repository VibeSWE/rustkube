//! Discovery-equivalent resource registry shared by the Namespace controller
//! (`NamespacedResourcesDeleter`) and the garbage collector (owner
//! `apiVersion`/`kind` → `GroupVersionResource` resolution).
//!
//! `RkClient` exposes no discovery verb, so the manager is seeded with every
//! Phase-1 built-in kind and callers (e.g. the CRD controller) register
//! additional resources at runtime via [`ResourceRegistry::register`]. A
//! simulated discovery failure ([`ResourceRegistry::set_discovery_error`])
//! surfaces as `NamespaceDeletionDiscoveryFailure` exactly like a partial
//! upstream discovery error.
//!
//! Every [`ResourceRegistry::register`] bumps a generation published on a
//! [`tokio::sync::watch`] channel ([`ResourceRegistry::subscribe`]) so the
//! garbage collector attaches a metadata monitor for kinds registered at any
//! time (upstream `GraphBuilder.syncMonitors` on discovery changes).
//!
//! Registration hooks ([`ResourceRegistry::add_register_hook`]) run
//! SYNCHRONOUSLY inside [`ResourceRegistry::register`], while the registry's
//! write lock is still held, i.e. strictly before any reader can observe the
//! new kind. The garbage collector uses this to raise its initial-sync gate
//! for the new kind before `register()` returns, so no foreground owner can
//! be finalized before the new kind's existing blockers are listed.

use std::sync::{Arc, PoisonError, RwLock};

use rk_client_api::GroupVersionResource;
use tokio::sync::watch;

/// One discoverable resource.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResourceInfo {
    /// Group/version/plural resource.
    pub gvr: GroupVersionResource,
    /// Kind served at `gvr`.
    pub kind: String,
    /// `true` for namespaced resources.
    pub namespaced: bool,
}

impl ResourceInfo {
    /// Creates a [`ResourceInfo`].
    #[must_use]
    pub fn new(group: &str, version: &str, resource: &str, kind: &str, namespaced: bool) -> Self {
        Self {
            gvr: GroupVersionResource::new(group, version, resource),
            kind: kind.to_owned(),
            namespaced,
        }
    }

    /// `apiVersion` string of this resource.
    #[must_use]
    pub fn api_version(&self) -> String {
        self.gvr.api_version()
    }
}

/// Phase-1 built-in resources: `(group, version, resource, kind, namespaced)`.
pub const BUILTIN_RESOURCES: &[(&str, &str, &str, &str, bool)] = &[
    ("", "v1", "pods", "Pod", true),
    ("", "v1", "configmaps", "ConfigMap", true),
    ("", "v1", "secrets", "Secret", true),
    ("", "v1", "services", "Service", true),
    ("", "v1", "serviceaccounts", "ServiceAccount", true),
    ("", "v1", "endpoints", "Endpoints", true),
    ("", "v1", "events", "Event", true),
    (
        "",
        "v1",
        "persistentvolumeclaims",
        "PersistentVolumeClaim",
        true,
    ),
    ("", "v1", "podtemplates", "PodTemplate", true),
    (
        "",
        "v1",
        "replicationcontrollers",
        "ReplicationController",
        true,
    ),
    ("", "v1", "resourcequotas", "ResourceQuota", true),
    ("", "v1", "limitranges", "LimitRange", true),
    ("", "v1", "namespaces", "Namespace", false),
    ("", "v1", "nodes", "Node", false),
    ("", "v1", "persistentvolumes", "PersistentVolume", false),
    ("apps", "v1", "deployments", "Deployment", true),
    ("apps", "v1", "replicasets", "ReplicaSet", true),
    ("apps", "v1", "statefulsets", "StatefulSet", true),
    ("apps", "v1", "daemonsets", "DaemonSet", true),
    (
        "apps",
        "v1",
        "controllerrevisions",
        "ControllerRevision",
        true,
    ),
    ("batch", "v1", "jobs", "Job", true),
    ("batch", "v1", "cronjobs", "CronJob", true),
    (
        "autoscaling",
        "v2",
        "horizontalpodautoscalers",
        "HorizontalPodAutoscaler",
        true,
    ),
    ("coordination.k8s.io", "v1", "leases", "Lease", true),
    (
        "discovery.k8s.io",
        "v1",
        "endpointslices",
        "EndpointSlice",
        true,
    ),
    ("events.k8s.io", "v1", "events", "Event", true),
    ("networking.k8s.io", "v1", "ingresses", "Ingress", true),
    (
        "networking.k8s.io",
        "v1",
        "networkpolicies",
        "NetworkPolicy",
        true,
    ),
    (
        "policy",
        "v1",
        "poddisruptionbudgets",
        "PodDisruptionBudget",
        true,
    ),
    ("rbac.authorization.k8s.io", "v1", "roles", "Role", true),
    (
        "rbac.authorization.k8s.io",
        "v1",
        "rolebindings",
        "RoleBinding",
        true,
    ),
    (
        "rbac.authorization.k8s.io",
        "v1",
        "clusterroles",
        "ClusterRole",
        false,
    ),
    (
        "rbac.authorization.k8s.io",
        "v1",
        "clusterrolebindings",
        "ClusterRoleBinding",
        false,
    ),
];

/// Hook invoked synchronously by [`ResourceRegistry::register`] (with the
/// registry write lock held) for every registered resource.
pub type RegisterHook = Arc<dyn Fn(&ResourceInfo) + Send + Sync>;

#[derive(Default)]
struct RegistryState {
    resources: Vec<ResourceInfo>,
    discovery_error: Option<String>,
    hooks: Vec<RegisterHook>,
}

impl core::fmt::Debug for RegistryState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RegistryState")
            .field("resources", &self.resources)
            .field("discovery_error", &self.discovery_error)
            .field("hooks", &self.hooks.len())
            .finish()
    }
}

/// Shared, cloneable resource registry.
#[derive(Clone, Debug)]
pub struct ResourceRegistry {
    state: Arc<RwLock<RegistryState>>,
    generation: Arc<watch::Sender<u64>>,
}

impl Default for ResourceRegistry {
    fn default() -> Self {
        Self {
            state: Arc::default(),
            generation: Arc::new(watch::Sender::new(0)),
        }
    }
}

impl ResourceRegistry {
    /// Empty registry.
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Registry seeded with [`BUILTIN_RESOURCES`].
    #[must_use]
    pub fn builtin() -> Self {
        let reg = Self::default();
        for &(g, v, r, k, ns) in BUILTIN_RESOURCES {
            reg.register(ResourceInfo::new(g, v, r, k, ns));
        }
        reg
    }

    /// Registers (or replaces) a resource and notifies subscribers (the
    /// garbage collector attaches a monitor for it, even while running).
    ///
    /// Every [registration hook](Self::add_register_hook) runs before this
    /// returns and before any reader can observe `info`.
    pub fn register(&self, info: ResourceInfo) {
        {
            let mut st = self.state.write().unwrap_or_else(PoisonError::into_inner);
            for hook in &st.hooks {
                hook(&info);
            }
            st.resources.retain(|r| r.gvr != info.gvr);
            st.resources.push(info);
        }
        self.generation.send_modify(|g| *g = g.wrapping_add(1));
    }

    /// Installs `hook`, run synchronously by every later
    /// [`Self::register`] (under the registry write lock, so `hook` must not
    /// call back into this registry).
    pub fn add_register_hook(&self, hook: RegisterHook) {
        self.state
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .hooks
            .push(hook);
    }

    /// Subscribes to registration changes (the value is a generation counter).
    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.generation.subscribe()
    }

    /// Every registered resource (namespaced and cluster-scoped).
    #[must_use]
    pub fn all(&self) -> Vec<ResourceInfo> {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .resources
            .clone()
    }

    /// Sets (or clears) a simulated partial discovery failure.
    pub fn set_discovery_error(&self, err: Option<String>) {
        self.state
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .discovery_error = err;
    }

    /// Current discovery failure, if any.
    #[must_use]
    pub fn discovery_error(&self) -> Option<String> {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .discovery_error
            .clone()
    }

    /// All namespaced resources (`ServerPreferredNamespacedResources`).
    #[must_use]
    pub fn namespaced(&self) -> Vec<ResourceInfo> {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .resources
            .iter()
            .filter(|r| r.namespaced)
            .cloned()
            .collect()
    }

    /// Resolves `(apiVersion, kind)` (RESTMapper equivalent).
    #[must_use]
    pub fn lookup_kind(&self, api_version: &str, kind: &str) -> Option<ResourceInfo> {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .resources
            .iter()
            .find(|r| r.kind == kind && r.gvr.api_version() == api_version)
            .cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_lookup_and_namespaced_filter() {
        let reg = ResourceRegistry::builtin();
        let rs = reg.lookup_kind("apps/v1", "ReplicaSet");
        assert!(rs.is_some_and(|r| r.gvr.resource == "replicasets" && r.namespaced));
        assert!(
            reg.lookup_kind("v1", "Namespace")
                .is_some_and(|r| !r.namespaced)
        );
        assert!(reg.lookup_kind("v2", "Pod").is_none());
        assert!(reg.namespaced().iter().all(|r| r.namespaced));
        reg.set_discovery_error(Some("boom".to_owned()));
        assert_eq!(reg.discovery_error().as_deref(), Some("boom"));
    }

    #[test]
    fn register_notifies_subscribers() {
        let reg = ResourceRegistry::empty();
        let mut rx = reg.subscribe();
        assert!(!rx.has_changed().unwrap_or(true));
        reg.register(ResourceInfo::new(
            "example.com",
            "v1",
            "widgets",
            "Widget",
            true,
        ));
        assert!(rx.has_changed().unwrap_or(false));
        assert_eq!(*rx.borrow_and_update(), 1);
        assert_eq!(reg.all().len(), 1);
    }

    #[test]
    fn register_hooks_run_before_register_returns() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let reg = ResourceRegistry::empty();
        let seen = Arc::new(AtomicUsize::new(0));
        let s2 = Arc::clone(&seen);
        reg.add_register_hook(Arc::new(move |info: &ResourceInfo| {
            assert_eq!(info.kind, "Widget");
            s2.fetch_add(1, Ordering::SeqCst);
        }));
        reg.register(ResourceInfo::new(
            "example.com",
            "v1",
            "widgets",
            "Widget",
            true,
        ));
        assert_eq!(seen.load(Ordering::SeqCst), 1);
    }
}
