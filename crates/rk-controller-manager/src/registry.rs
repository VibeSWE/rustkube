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
//!
//! The registry holds every hook WEAKLY under a unique id:
//! [`ResourceRegistry::add_register_hook`] returns a [`RegisterHookGuard`]
//! that owns it, and dropping the guard (a manager shutting down) removes
//! that id at once — even if the caller still holds a clone of the hook —
//! releasing whatever it captured (e.g. a stopped manager's
//! garbage-collector graph). Dead hooks are also pruned on every
//! registration.

use std::sync::{Arc, PoisonError, RwLock, Weak};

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
pub type RegisterHook = Arc<HookFn>;

/// The hook callable itself.
pub type HookFn = dyn Fn(&ResourceInfo) + Send + Sync;

/// Dynamic discovery lookup `(apiVersion, kind) -> Option<ResourceInfo>` used
/// as a RESTMapper fallback for custom resources served by the API server's
/// live discovery catalog (`pkg/controller/disruption/disruption.go:383`).
pub type KindLookup = Arc<dyn Fn(&str, &str) -> Option<ResourceInfo> + Send + Sync>;

/// Dynamic discovery subresource lookup checking whether a `GroupVersionResource`
/// advertises the `/scale` subresource
/// (`pkg/controller/disruption/disruption.go:411-432`).
pub type ScaleLookup = Arc<dyn Fn(&GroupVersionResource) -> Option<bool> + Send + Sync>;

#[derive(Default)]
struct RegistryState {
    resources: Vec<ResourceInfo>,
    discovery_error: Option<String>,
    /// Optional live discovery fallback for `(apiVersion, kind)` resolution.
    discovery: Option<KindLookup>,
    /// Optional live discovery check for `/scale` subresource advertisement.
    scale_lookup: Option<ScaleLookup>,
    /// `(id, hook)`; weak: owned by the [`RegisterHookGuard`] returned at
    /// installation, which removes its `id` when dropped.
    hooks: Vec<(u64, Weak<HookFn>)>,
    /// Next hook id (unique per registry).
    next_hook_id: u64,
}

impl RegistryState {
    fn prune_hooks(&mut self) {
        self.hooks.retain(|(_, h)| h.strong_count() > 0);
    }
}

/// Owns a registration hook; dropping it unregisters the hook (see
/// [`ResourceRegistry::add_register_hook`]).
#[must_use = "dropping the guard unregisters the hook immediately"]
pub struct RegisterHookGuard {
    id: u64,
    hook: Option<RegisterHook>,
    registry: Weak<RwLock<RegistryState>>,
}

impl core::fmt::Debug for RegisterHookGuard {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RegisterHookGuard").finish_non_exhaustive()
    }
}

impl Drop for RegisterHookGuard {
    fn drop(&mut self) {
        // Unregister THIS hook by id first (a caller may still hold a
        // clone of the hook `Arc`, which would keep a weak slot alive), then
        // release the hook (and everything it captured) and prune dead slots.
        if let Some(state) = self.registry.upgrade() {
            let mut st = state.write().unwrap_or_else(PoisonError::into_inner);
            st.hooks.retain(|(id, _)| *id != self.id);
            st.prune_hooks();
        }
        drop(self.hook.take());
    }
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
            st.prune_hooks();
            for hook in st.hooks.iter().filter_map(|(_, h)| h.upgrade()) {
                hook(&info);
            }
            st.resources.retain(|r| r.gvr != info.gvr);
            st.resources.push(info);
        }
        self.generation.send_modify(|g| *g = g.wrapping_add(1));
    }

    /// Installs `hook`, run synchronously by every later
    /// [`Self::register`] (under the registry write lock, so `hook` must not
    /// call back into this registry) for as long as the returned guard
    /// lives. The registry only holds the hook weakly.
    pub fn add_register_hook(&self, hook: RegisterHook) -> RegisterHookGuard {
        let mut st = self.state.write().unwrap_or_else(PoisonError::into_inner);
        st.prune_hooks();
        let id = st.next_hook_id;
        st.next_hook_id = st.next_hook_id.wrapping_add(1);
        st.hooks.push((id, Arc::downgrade(&hook)));
        RegisterHookGuard {
            id,
            hook: Some(hook),
            registry: Arc::downgrade(&self.state),
        }
    }

    /// Number of live registration hooks (dead ones are pruned first).
    #[must_use]
    pub fn register_hook_count(&self) -> usize {
        let mut st = self.state.write().unwrap_or_else(PoisonError::into_inner);
        st.prune_hooks();
        st.hooks.len()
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

    /// Attaches a live discovery fallback for `(apiVersion, kind)` resolution
    /// (e.g. backed by `rk_apiserver::ApiCatalog` so newly established CRDs
    /// resolve in the Disruption controller without restarting the manager).
    #[must_use]
    pub fn with_discovery(self, lookup: KindLookup) -> Self {
        self.state
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .discovery = Some(lookup);
        self
    }

    /// Attaches a live discovery check reporting whether a `GroupVersionResource`
    /// serves the `/scale` subresource.
    #[must_use]
    pub fn with_scale_lookup(self, lookup: ScaleLookup) -> Self {
        self.state
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .scale_lookup = Some(lookup);
        self
    }

    /// Resolves `(apiVersion, kind)` (RESTMapper equivalent), consulting the
    /// static resource list first and then any attached live discovery lookup.
    #[must_use]
    pub fn lookup_kind(&self, api_version: &str, kind: &str) -> Option<ResourceInfo> {
        let discovery = {
            let st = self.state.read().unwrap_or_else(PoisonError::into_inner);
            if let Some(found) = st
                .resources
                .iter()
                .find(|r| r.kind == kind && r.gvr.api_version() == api_version)
                .cloned()
            {
                return Some(found);
            }
            st.discovery.clone()
        };
        discovery.and_then(|f| f(api_version, kind))
    }

    /// Reports whether `gvr` advertises a `/scale` subresource in live
    /// discovery (`None` when no scale lookup is attached).
    #[must_use]
    pub fn implements_scale(&self, gvr: &GroupVersionResource) -> Option<bool> {
        let lookup = self
            .state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .scale_lookup
            .clone();
        lookup.and_then(|f| f(gvr))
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
        let _guard = reg.add_register_hook(Arc::new(move |info: &ResourceInfo| {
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

    /// R3 P2-4: dropping the guard unregisters the hook and releases what
    /// it captured; later registrations never run it.
    #[test]
    fn r3_p2_4_dropping_the_guard_unregisters_the_hook() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let reg = ResourceRegistry::empty();
        let captured = Arc::new(AtomicUsize::new(0));
        let c2 = Arc::clone(&captured);
        let guard = reg.add_register_hook(Arc::new(move |_: &ResourceInfo| {
            c2.fetch_add(1, Ordering::SeqCst);
        }));
        assert_eq!(reg.register_hook_count(), 1);
        assert_eq!(Arc::strong_count(&captured), 2);
        drop(guard);
        assert_eq!(reg.register_hook_count(), 0);
        assert_eq!(Arc::strong_count(&captured), 1, "hook state leaked");
        reg.register(ResourceInfo::new(
            "example.com",
            "v1",
            "widgets",
            "Widget",
            true,
        ));
        assert_eq!(captured.load(Ordering::SeqCst), 0);
        // A guard outliving its registry drops cleanly.
        let reg2 = ResourceRegistry::empty();
        let g2 = reg2.add_register_hook(Arc::new(|_: &ResourceInfo| {}));
        drop(reg2);
        drop(g2);
    }
    /// R4 P2-9: dropping the guard unregisters the hook even while the
    /// caller still holds a clone of the hook `Arc`.
    #[test]
    fn r4_p2_9_guard_drop_unregisters_a_still_referenced_hook() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let reg = ResourceRegistry::empty();
        let fired = Arc::new(AtomicUsize::new(0));
        let f2 = Arc::clone(&fired);
        let hook: RegisterHook = Arc::new(move |_: &ResourceInfo| {
            f2.fetch_add(1, Ordering::SeqCst);
        });
        let kept = Arc::clone(&hook);
        let other = reg.add_register_hook(Arc::new(|_: &ResourceInfo| {}));
        let guard = reg.add_register_hook(hook);
        assert_eq!(reg.register_hook_count(), 2);
        drop(guard);
        assert_eq!(reg.register_hook_count(), 1, "only the dropped hook goes");
        reg.register(ResourceInfo::new(
            "example.com",
            "v1",
            "widgets",
            "Widget",
            true,
        ));
        assert_eq!(fired.load(Ordering::SeqCst), 0, "dropped hook still fired");
        kept(&ResourceInfo::new("", "v1", "pods", "Pod", true));
        assert_eq!(fired.load(Ordering::SeqCst), 1);
        drop(other);
        assert_eq!(reg.register_hook_count(), 0);
    }
}
