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
//! A manager embedded in a real API server installs that server's discovery
//! as the AUTHORITATIVE source ([`ResourceRegistry::set_discovery_source`]):
//! [`ResourceRegistry::refresh`] then registers every served resource the
//! registry does not know yet (other built-in groups, custom resources) and
//! records a failed read as a discovery failure. The Namespace controller
//! refreshes before every deletion pass, so a namespace is never finalized
//! against a stale or incomplete inventory (upstream `discoverResourcesFn`
//! per pass); the embedder refreshes on CRD changes so the collector's
//! monitors follow them (upstream `GarbageCollector.Sync`).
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

use std::future::Future;
use std::pin::Pin;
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
    (
        "storage.k8s.io",
        "v1",
        "csistoragecapacities",
        "CSIStorageCapacity",
        true,
    ),
    (
        "storage.k8s.io",
        "v1",
        "storageclasses",
        "StorageClass",
        false,
    ),
    ("storage.k8s.io", "v1", "csidrivers", "CSIDriver", false),
    ("storage.k8s.io", "v1", "csinodes", "CSINode", false),
    (
        "storage.k8s.io",
        "v1",
        "volumeattachments",
        "VolumeAttachment",
        false,
    ),
    (
        "storage.k8s.io",
        "v1",
        "volumeattributesclasses",
        "VolumeAttributesClass",
        false,
    ),
];

/// One read of the server's discovery: every resource a controller may have
/// to list, watch or delete (all served versions), or why it is unknown.
pub type DiscoveryFuture = Pin<Box<dyn Future<Output = Result<Vec<ResourceInfo>, String>> + Send>>;

/// The authoritative discovery source of a registry (see
/// [`ResourceRegistry::set_discovery_source`]).
pub type DiscoverySource = Arc<dyn Fn() -> DiscoveryFuture + Send + Sync>;

/// Outcome of a conditional discovery poll (ETag / `304 Not Modified` aware).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DiscoveryPoll {
    /// Server confirmed the previously cached discovery inventory has not
    /// changed (e.g. HTTP `304 Not Modified` with zero body bytes).
    NotModified,
    /// Server returned a fresh discovery snapshot to reconcile.
    Modified(Vec<ResourceInfo>),
}

/// One conditional read of the server's discovery.
pub type ConditionalDiscoveryFuture =
    Pin<Box<dyn Future<Output = Result<DiscoveryPoll, String>> + Send>>;

/// Authoritative conditional discovery source supporting `304 Not Modified`
/// short-circuiting without re-parsing or re-diffing the resource inventory.
pub type ConditionalDiscoverySource =
    Arc<dyn Fn() -> ConditionalDiscoveryFuture + Send + Sync>;

/// Hook invoked synchronously by [`ResourceRegistry::register`] (with the
/// registry write lock held) for every registered resource.
pub type RegisterHook = Arc<HookFn>;

/// The hook callable itself.
pub type HookFn = dyn Fn(&ResourceInfo) + Send + Sync;

/// Internal change-hook callable invoked synchronously (under the registry
/// write lock) with `(added_entries, removed_entries)` whenever the active
/// resource inventory changes.
pub(crate) type ChangeHookFn = dyn Fn(&[(u64, ResourceInfo)], &[(u64, ResourceInfo)]) + Send + Sync;

/// Internal change hook.
pub(crate) type ChangeHook = Arc<ChangeHookFn>;

/// Dynamic discovery subresource lookup checking whether a `GroupVersionResource`
/// advertises the `/scale` subresource
/// (`pkg/controller/disruption/disruption.go:411-432`).
pub type ScaleLookup = Arc<dyn Fn(&GroupVersionResource) -> Option<bool> + Send + Sync>;

#[derive(Clone, Debug)]
struct ResourceEntry {
    id: u64,
    info: ResourceInfo,
}

enum StoredHook {
    Register(Weak<HookFn>),
    Change(Weak<ChangeHookFn>),
}

impl StoredHook {
    fn is_alive(&self) -> bool {
        match self {
            Self::Register(h) => h.strong_count() > 0,
            Self::Change(h) => h.strong_count() > 0,
        }
    }
}

#[allow(dead_code)] // Held for RAII lifetime of the registered hook Arc.
enum OwnedHook {
    Register(RegisterHook),
    Change(ChangeHook),
}

struct RegistryState {
    resources: Vec<ResourceEntry>,
    /// Next unique incarnation id for a registered resource entry.
    next_entry_id: u64,
    discovery_error: Option<String>,
    /// Authoritative discovery, when the embedder installed one.
    source: Option<ConditionalDiscoverySource>,
    /// `true` once the installed `source` has delivered at least one
    /// [`DiscoveryPoll::Modified`] snapshot.
    has_initial_snapshot: bool,
    /// Why the last [`ResourceRegistry::refresh`] could not read `source`.
    source_error: Option<String>,
    /// Optional live discovery check for `/scale` subresource advertisement.
    scale_lookup: Option<ScaleLookup>,
    /// `(id, hook)`; weak: owned by the [`RegisterHookGuard`] returned at
    /// installation, which removes its `id` when dropped.
    hooks: Vec<(u64, StoredHook)>,
    /// Next hook id (unique per registry).
    next_hook_id: u64,
}

impl Default for RegistryState {
    fn default() -> Self {
        Self {
            resources: Vec::new(),
            next_entry_id: 1,
            discovery_error: None,
            source: None,
            has_initial_snapshot: false,
            source_error: None,
            scale_lookup: None,
            hooks: Vec::new(),
            next_hook_id: 0,
        }
    }
}

impl RegistryState {
    fn alloc_entry_id(&mut self) -> u64 {
        let id = self.next_entry_id;
        self.next_entry_id = self.next_entry_id.wrapping_add(1).max(1);
        id
    }

    fn prune_hooks(&mut self) {
        self.hooks.retain(|(_, h)| h.is_alive());
    }

    fn notify_register(&self, info: &ResourceInfo) {
        for (_, h) in &self.hooks {
            if let StoredHook::Register(w) = h {
                if let Some(hook) = w.upgrade() {
                    hook(info);
                }
            }
        }
    }

    fn notify_change(&self, added: &[(u64, ResourceInfo)], removed: &[(u64, ResourceInfo)]) {
        if added.is_empty() && removed.is_empty() {
            return;
        }
        for (_, h) in &self.hooks {
            if let StoredHook::Change(w) = h {
                if let Some(hook) = w.upgrade() {
                    hook(added, removed);
                }
            }
        }
    }
}

/// Owns a registration hook; dropping it unregisters the hook (see
/// [`ResourceRegistry::add_register_hook`]).
#[must_use = "dropping the guard unregisters the hook immediately"]
pub struct RegisterHookGuard {
    id: u64,
    hook: Option<OwnedHook>,
    registry: Weak<RegistryInner>,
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
        if let Some(inner) = self.registry.upgrade() {
            let mut st = inner.state.write().unwrap_or_else(PoisonError::into_inner);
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
            .field("source", &self.source.is_some())
            .field("source_error", &self.source_error)
            .field("scale_lookup", &self.scale_lookup.is_some())
            .field("hooks", &self.hooks.len())
            .finish()
    }
}

#[derive(Debug)]
struct RegistryInner {
    state: RwLock<RegistryState>,
    generation: watch::Sender<u64>,
    /// Lock-free mirror of the registry generation, incremented synchronously
    /// under `state.write()` whenever the inventory changes.
    generation_counter: std::sync::atomic::AtomicU64,
    /// Serializes discovery source reads with registry/monitor commits in
    /// [`ResourceRegistry::refresh`] so an older in-flight discovery snapshot
    /// can never commit after a newer one and restore a retired plural.
    refresh_lock: tokio::sync::Mutex<()>,
}

impl RegistryInner {
    /// Publishes `next_gen` to [`ResourceRegistry::subscribe`] watchers.
    ///
    /// Callers bump the generation counter under `state.write()` but call
    /// this only AFTER dropping that lock: a subscriber may hold
    /// `rx.borrow()` (the watch lock) while reading the registry (the state
    /// lock), so publishing under the state lock would invert the lock order
    /// and deadlock. Out-of-order publications are harmless: the
    /// `send_if_modified` compare keeps the published value monotonic — an
    /// older generation can NEVER replace a newer one, so a watcher never
    /// sees the registry generation move backward and the newest one wins.
    fn publish_generation(&self, next_gen: u64) {
        self.generation.send_if_modified(|cur| {
            if next_gen > *cur {
                *cur = next_gen;
                true
            } else {
                false
            }
        });
    }
}

/// Shared, cloneable resource registry (single `Arc` pointer: 8 bytes).
#[derive(Clone, Debug)]
pub struct ResourceRegistry {
    inner: Arc<RegistryInner>,
}

const _: () = assert!(core::mem::size_of::<ResourceRegistry>() == 8);

impl Default for ResourceRegistry {
    fn default() -> Self {
        Self {
            inner: Arc::new(RegistryInner {
                state: RwLock::default(),
                generation: watch::Sender::new(0),
                generation_counter: std::sync::atomic::AtomicU64::new(0),
                refresh_lock: tokio::sync::Mutex::new(()),
            }),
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
        let next_gen = {
            let mut st = self
                .inner
                .state
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            st.prune_hooks();
            let existing = st
                .resources
                .iter()
                .position(|r| r.info.gvr == info.gvr)
                .map(|idx| st.resources.remove(idx));
            match existing {
                Some(prev) if prev.info == info => {
                    st.notify_register(&info);
                    st.resources.push(prev);
                }
                Some(prev) => {
                    let id = st.alloc_entry_id();
                    st.notify_register(&info);
                    st.notify_change(&[(id, info.clone())], &[(prev.id, prev.info)]);
                    st.resources.push(ResourceEntry { id, info });
                }
                None => {
                    let id = st.alloc_entry_id();
                    st.notify_register(&info);
                    st.notify_change(&[(id, info.clone())], &[]);
                    st.resources.push(ResourceEntry { id, info });
                }
            }
            self.inner
                .generation_counter
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                .wrapping_add(1)
        };
        // Published after the state write lock is dropped (lock order: never
        // the watch lock under the state lock), monotonically.
        self.inner.publish_generation(next_gen);
    }

    /// Replaces the full resource list from a served discovery snapshot,
    /// firing registration/change hooks for any newly added, changed, or
    /// removed resources and bumping the generation only when the list
    /// actually changed.
    pub fn sync_resources(&self, resources: Vec<ResourceInfo>) -> bool {
        let mut deduped: Vec<ResourceInfo> = Vec::with_capacity(resources.len());
        for info in resources {
            if let Some(pos) = deduped.iter().position(|r| r.gvr == info.gvr) {
                deduped.remove(pos);
            }
            deduped.push(info);
        }
        let next_gen = {
            let mut st = self
                .inner
                .state
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            let old_entries = core::mem::take(&mut st.resources);
            let mut kept_ids = std::collections::BTreeSet::new();
            let mut next = Vec::with_capacity(deduped.len());
            let mut added = Vec::new();
            for info in deduped {
                if let Some(existing) = old_entries.iter().find(|e| e.info == info) {
                    kept_ids.insert(existing.id);
                    next.push(existing.clone());
                } else {
                    let id = st.alloc_entry_id();
                    added.push((id, info.clone()));
                    next.push(ResourceEntry { id, info });
                }
            }
            let removed: Vec<(u64, ResourceInfo)> = old_entries
                .into_iter()
                .filter(|e| !kept_ids.contains(&e.id))
                .map(|e| (e.id, e.info))
                .collect();
            st.resources = next;
            let changed = !added.is_empty() || !removed.is_empty();
            changed.then(|| {
                st.prune_hooks();
                for (_, info) in &added {
                    st.notify_register(info);
                }
                st.notify_change(&added, &removed);
                self.inner
                    .generation_counter
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                    .wrapping_add(1)
            })
        };
        if let Some(next_gen) = next_gen {
            self.inner.publish_generation(next_gen);
            true
        } else {
            false
        }
    }

    /// Installs `hook`, run synchronously by every later
    /// [`Self::register`] (under the registry write lock, so `hook` must not
    /// call back into this registry) for as long as the returned guard
    /// lives. The registry only holds the hook weakly.
    pub fn add_register_hook(&self, hook: RegisterHook) -> RegisterHookGuard {
        let mut st = self
            .inner
            .state
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        st.prune_hooks();
        let id = st.next_hook_id;
        st.next_hook_id = st.next_hook_id.wrapping_add(1);
        st.hooks
            .push((id, StoredHook::Register(Arc::downgrade(&hook))));
        RegisterHookGuard {
            id,
            hook: Some(OwnedHook::Register(hook)),
            registry: Arc::downgrade(&self.inner),
        }
    }

    /// Installs an internal change hook run synchronously under the registry
    /// write lock with `(added, removed)` entries whenever the inventory
    /// changes.
    pub(crate) fn add_change_hook(&self, hook: ChangeHook) -> RegisterHookGuard {
        let mut st = self
            .inner
            .state
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        st.prune_hooks();
        let id = st.next_hook_id;
        st.next_hook_id = st.next_hook_id.wrapping_add(1);
        st.hooks
            .push((id, StoredHook::Change(Arc::downgrade(&hook))));
        RegisterHookGuard {
            id,
            hook: Some(OwnedHook::Change(hook)),
            registry: Arc::downgrade(&self.inner),
        }
    }

    /// Every registered resource together with its unique incarnation id.
    #[must_use]
    pub(crate) fn entries(&self) -> Vec<(u64, ResourceInfo)> {
        self.inner
            .state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .resources
            .iter()
            .map(|e| (e.id, e.info.clone()))
            .collect()
    }

    /// Number of live registration hooks (dead ones are pruned first).
    #[must_use]
    pub fn register_hook_count(&self) -> usize {
        let mut st = self
            .inner
            .state
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        st.prune_hooks();
        st.hooks.len()
    }

    /// Subscribes to registration changes (the value is a generation counter).
    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.inner.generation.subscribe()
    }

    /// Current registry generation counter (lock-free; incremented under the
    /// registry write lock on every inventory change).
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.inner
            .generation_counter
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Every registered resource (namespaced and cluster-scoped).
    #[must_use]
    pub fn all(&self) -> Vec<ResourceInfo> {
        self.inner
            .state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .resources
            .iter()
            .map(|e| e.info.clone())
            .collect()
    }

    /// Sets (or clears) a simulated partial discovery failure.
    pub fn set_discovery_error(&self, err: Option<String>) {
        self.inner
            .state
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .discovery_error = err;
    }

    /// Current discovery failure, if any: the simulated one, else the
    /// failure of the last [`Self::refresh`].
    #[must_use]
    pub fn discovery_error(&self) -> Option<String> {
        let st = self
            .inner
            .state
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        st.discovery_error
            .clone()
            .or_else(|| st.source_error.clone())
    }

    /// Installs the authoritative discovery source read by
    /// [`Self::refresh`]. Until the first successful refresh the registry
    /// reports a discovery failure: an inventory that was never read is
    /// unknown, not empty.
    pub fn set_discovery_source(&self, source: DiscoverySource) {
        self.set_conditional_discovery_source(Arc::new(move || {
            let fut = source();
            Box::pin(async move { fut.await.map(DiscoveryPoll::Modified) })
        }));
    }

    /// Installs a conditional discovery source supporting ETag /
    /// `304 Not Modified` short-circuiting (see [`DiscoveryPoll`]).
    ///
    /// Until the first [`DiscoveryPoll::Modified`] snapshot is received, the
    /// registry reports a discovery failure and refuses a premature
    /// [`DiscoveryPoll::NotModified`].
    pub fn set_conditional_discovery_source(&self, source: ConditionalDiscoverySource) {
        let mut st = self
            .inner
            .state
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        st.source = Some(source);
        st.has_initial_snapshot = false;
        st.source_error = Some("the served API resources have not been read yet".to_owned());
    }

    /// `true` once a discovery source is installed.
    #[must_use]
    pub fn has_discovery_source(&self) -> bool {
        self.inner
            .state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .source
            .is_some()
    }

    /// Re-reads the discovery source (a no-op without one) and reconciles the
    /// active registry to the returned snapshot: new or changed resources are
    /// registered (raising collector gates), unchanged resources keep their
    /// incarnation without bumping generation, and resources absent from the
    /// snapshot are removed (so retired CRDs cannot shadow replacement plurals
    /// sharing `(group, version, kind)` and obsolete monitors are retired).
    ///
    /// # Errors
    /// The source's error; it is also reported by
    /// [`Self::discovery_error`] until a later refresh succeeds.
    pub async fn refresh(&self) -> Result<(), String> {
        // Serialize discovery snapshot read + registry/monitor commit across
        // concurrent callers (CRD watcher, namespace deleter) so an older
        // in-flight snapshot can never commit after a newer one, retire a
        // replacement monitor, or restore an obsolete plural mapping.
        let _refresh_guard = self.inner.refresh_lock.lock().await;
        let source = self
            .inner
            .state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .source
            .clone();
        let Some(source) = source else {
            return Ok(());
        };
        match source().await {
            Ok(DiscoveryPoll::NotModified) => {
                let mut st = self
                    .inner
                    .state
                    .write()
                    .unwrap_or_else(PoisonError::into_inner);
                if !st.has_initial_snapshot {
                    let msg =
                        "discovery returned NotModified before initial snapshot".to_owned();
                    st.source_error = Some(msg.clone());
                    return Err(msg);
                }
                st.source_error = None;
                Ok(())
            }
            Ok(DiscoveryPoll::Modified(served)) => {
                // Deduplicate by GVR (last wins) so each served endpoint appears once.
                let mut deduped: Vec<ResourceInfo> = Vec::with_capacity(served.len());
                for info in served {
                    if let Some(pos) = deduped.iter().position(|r| r.gvr == info.gvr) {
                        deduped.remove(pos);
                    }
                    deduped.push(info);
                }
                let next_gen = {
                    let mut st = self
                        .inner
                        .state
                        .write()
                        .unwrap_or_else(PoisonError::into_inner);
                    let old_entries = core::mem::take(&mut st.resources);
                    let mut kept_ids = std::collections::BTreeSet::new();
                    let mut next = Vec::with_capacity(deduped.len());
                    let mut added = Vec::new();
                    for info in deduped {
                        if let Some(existing) = old_entries.iter().find(|e| e.info == info) {
                            kept_ids.insert(existing.id);
                            next.push(existing.clone());
                        } else {
                            let id = st.alloc_entry_id();
                            added.push((id, info.clone()));
                            next.push(ResourceEntry { id, info });
                        }
                    }
                    let removed: Vec<(u64, ResourceInfo)> = old_entries
                        .into_iter()
                        .filter(|e| !kept_ids.contains(&e.id))
                        .map(|e| (e.id, e.info))
                        .collect();
                    st.resources = next;
                    st.has_initial_snapshot = true;
                    st.source_error = None;
                    let changed = !added.is_empty() || !removed.is_empty();
                    changed.then(|| {
                        st.prune_hooks();
                        for (_, info) in &added {
                            st.notify_register(info);
                        }
                        st.notify_change(&added, &removed);
                        self.inner
                            .generation_counter
                            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                            .wrapping_add(1)
                    })
                };
                // After dropping the state write lock (see `register`).
                if let Some(next_gen) = next_gen {
                    self.inner.publish_generation(next_gen);
                }
                Ok(())
            }
            Err(e) => {
                self.inner
                    .state
                    .write()
                    .unwrap_or_else(PoisonError::into_inner)
                    .source_error = Some(e.clone());
                Err(e)
            }
        }
    }

    /// All namespaced resources (`ServerPreferredNamespacedResources`).
    #[must_use]
    pub fn namespaced(&self) -> Vec<ResourceInfo> {
        self.inner
            .state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .resources
            .iter()
            .filter(|r| r.info.namespaced)
            .map(|r| r.info.clone())
            .collect()
    }

    /// Installs a live discovery check reporting whether a `GroupVersionResource`
    /// serves the `/scale` subresource.
    pub fn set_scale_lookup(&self, lookup: ScaleLookup) {
        self.inner
            .state
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .scale_lookup = Some(lookup);
    }

    /// Builder form of [`Self::set_scale_lookup`].
    #[must_use]
    pub fn with_scale_lookup(self, lookup: ScaleLookup) -> Self {
        self.set_scale_lookup(lookup);
        self
    }

    /// Resolves `(apiVersion, kind)` (RESTMapper equivalent).
    #[must_use]
    pub fn lookup_kind(&self, api_version: &str, kind: &str) -> Option<ResourceInfo> {
        self.inner
            .state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .resources
            .iter()
            .find(|r| r.info.kind == kind && r.info.gvr.api_version() == api_version)
            .map(|r| r.info.clone())
    }

    /// Reports whether `gvr` advertises a `/scale` subresource in live
    /// discovery (`None` when no scale lookup is attached).
    #[must_use]
    pub fn implements_scale(&self, gvr: &GroupVersionResource) -> Option<bool> {
        let lookup = self
            .inner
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

    /// The discovery source is authoritative: unread means unknown (a
    /// discovery failure), a read registers only what is new, a failed read
    /// is reported until the next good one.
    #[tokio::test]
    async fn refresh_registers_new_resources_and_reports_failures() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let reg = ResourceRegistry::builtin();
        assert!(!reg.has_discovery_source());
        assert_eq!(reg.refresh().await, Ok(()));
        assert_eq!(reg.discovery_error(), None);

        let calls = Arc::new(AtomicUsize::new(0));
        let c2 = Arc::clone(&calls);
        reg.set_discovery_source(Arc::new(move || {
            let n = c2.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                match n {
                    1 => Err("apiextensions.k8s.io/v1: not loaded".to_owned()),
                    _ => Ok(vec![
                        ResourceInfo::new("", "v1", "pods", "Pod", true),
                        ResourceInfo::new("example.com", "v1", "widgets", "Widget", true),
                    ]),
                }
            })
        }));
        assert!(reg.has_discovery_source());
        assert!(reg.discovery_error().is_some(), "unread is unknown");
        let mut rx = reg.subscribe();
        rx.borrow_and_update();

        assert_eq!(reg.refresh().await, Ok(()));
        assert_eq!(reg.discovery_error(), None);
        assert!(reg.lookup_kind("example.com/v1", "Widget").is_some());
        // Resources absent from the authoritative snapshot are retired.
        assert!(reg.lookup_kind("apps/v1", "ReplicaSet").is_none());
        assert!(rx.has_changed().unwrap_or(false));
        let generation = *rx.borrow_and_update();

        assert!(reg.refresh().await.is_err());
        assert_eq!(
            reg.discovery_error().as_deref(),
            Some("apiextensions.k8s.io/v1: not loaded")
        );
        assert!(reg.lookup_kind("example.com/v1", "Widget").is_some());

        // An unchanged surface registers nothing (no collector gate).
        assert_eq!(reg.refresh().await, Ok(()));
        assert_eq!(reg.discovery_error(), None);
        assert_eq!(*rx.borrow_and_update(), generation);
        // The simulated failure still wins.
        reg.set_discovery_error(Some("boom".to_owned()));
        assert_eq!(reg.discovery_error().as_deref(), Some("boom"));
    }

    /// R5 served P2-1: watch generations are published monotonically — a
    /// stale publication never moves the watched value backward, and
    /// concurrent `register` calls always leave the watched generation equal
    /// to the counter (never an older value).
    #[test]
    fn r5_served_p2_1_watch_generation_is_monotonic() {
        let reg = ResourceRegistry::empty();
        reg.inner.publish_generation(5);
        reg.inner.publish_generation(3);
        assert_eq!(*reg.subscribe().borrow(), 5, "stale publication ignored");
        reg.inner.publish_generation(6);
        assert_eq!(*reg.subscribe().borrow(), 6);

        let reg = ResourceRegistry::empty();
        let rx = reg.subscribe();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let observer = {
            let (mut rx, seen, stop) = (
                rx.clone(),
                std::sync::Arc::clone(&seen),
                std::sync::Arc::clone(&stop),
            );
            std::thread::spawn(move || {
                while !stop.load(std::sync::atomic::Ordering::SeqCst) {
                    let v = *rx.borrow_and_update();
                    seen.lock().unwrap().push(v);
                }
            })
        };
        std::thread::scope(|s| {
            for t in 0..8 {
                let reg = reg.clone();
                s.spawn(move || {
                    for i in 0..200 {
                        reg.register(ResourceInfo::new(
                            "example.com",
                            "v1",
                            &format!("r{t}x{i}"),
                            "R",
                            true,
                        ));
                    }
                });
            }
        });
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        observer.join().unwrap();
        let seen = seen.lock().unwrap();
        assert!(
            seen.windows(2).all(|w| w[0] <= w[1]),
            "watched generation moved backward"
        );
        assert_eq!(reg.generation(), 1600);
        assert_eq!(
            *rx.borrow(),
            reg.generation(),
            "final publication is the newest"
        );
    }

    /// R6 served P2: no lock-order inversion between the watch lock and the
    /// registry state lock. A subscriber holds `rx.borrow()` while reading
    /// `registry.all()`; concurrent `register()` / `refresh()` publish only
    /// after dropping the state write lock, so neither side deadlocks and
    /// the watched generation stays monotonic.
    #[test]
    fn r6_served_p2_publication_has_no_lock_order_inversion() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::mpsc;
        use std::time::Duration;

        let reg = ResourceRegistry::empty();
        let n = Arc::new(AtomicUsize::new(0));
        let n2 = Arc::clone(&n);
        reg.set_discovery_source(Arc::new(move || {
            // Every snapshot differs, so every refresh publishes.
            let i = n2.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                Ok::<_, String>(vec![ResourceInfo::new(
                    "example.com",
                    "v1",
                    &format!("s{i}"),
                    "S",
                    true,
                )])
            })
        }));
        let (done_tx, done_rx) = mpsc::sync_channel::<Vec<u64>>(1);
        let worker = {
            let reg = reg.clone();
            std::thread::spawn(move || {
                let rx = reg.subscribe();
                let mut seen = Vec::new();
                for i in 0..50 {
                    let borrowed = rx.borrow();
                    seen.push(*borrowed);
                    // Writer publishes while the watch lock is held here.
                    let writer = {
                        let reg = reg.clone();
                        std::thread::spawn(move || {
                            if i % 2 == 0 {
                                reg.register(ResourceInfo::new(
                                    "example.com",
                                    "v1",
                                    &format!("w{i}"),
                                    "W",
                                    true,
                                ));
                            } else {
                                let rt = tokio::runtime::Builder::new_current_thread()
                                    .build()
                                    .unwrap();
                                rt.block_on(reg.refresh()).unwrap();
                            }
                        })
                    };
                    // Let the writer reach its state write lock / publication.
                    std::thread::sleep(Duration::from_millis(20));
                    let _all = reg.all();
                    drop(borrowed);
                    writer.join().unwrap();
                    seen.push(*rx.borrow());
                }
                seen
            })
        };
        std::thread::spawn(move || {
            let _sent = done_tx.send(worker.join().unwrap());
        });
        let seen = done_rx
            .recv_timeout(Duration::from_secs(30))
            .expect("deadlock: rx.borrow() + registry.all() vs register()/refresh()");
        assert!(
            seen.windows(2).all(|w| w[0] <= w[1]),
            "watched generation moved backward: {seen:?}"
        );
        assert_eq!(seen.last().copied(), Some(reg.generation()));
        assert_eq!(reg.generation(), 50);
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

    /// P0-1: replacing a retired CRD (plural A) with a new CRD sharing
    /// `(group, version, kind)` (plural B) removes plural A from the registry,
    /// so `lookup_kind` resolves plural B instead of hitting the retired
    /// endpoint, and synchronously notifies the change hook with both removal
    /// and addition.
    #[tokio::test]
    async fn refresh_reconciles_retired_crd_plural_for_same_gvk() {
        use std::sync::Mutex;
        let phase = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let p2 = Arc::clone(&phase);
        let reg = ResourceRegistry::empty();
        reg.set_discovery_source(Arc::new(move || {
            let step = p2.load(std::sync::atomic::Ordering::SeqCst);
            Box::pin(async move {
                match step {
                    0 => Ok(vec![
                        ResourceInfo::new("", "v1", "configmaps", "ConfigMap", true),
                        ResourceInfo::new("example.com", "v1", "widgetas", "Widget", true),
                    ]),
                    1 => Ok(vec![ResourceInfo::new(
                        "",
                        "v1",
                        "configmaps",
                        "ConfigMap",
                        true,
                    )]),
                    _ => Ok(vec![
                        ResourceInfo::new("", "v1", "configmaps", "ConfigMap", true),
                        ResourceInfo::new("example.com", "v1", "widgetbs", "Widget", true),
                    ]),
                }
            })
        }));

        type ChangeLog = Vec<(Vec<String>, Vec<String>)>;
        let events: Arc<Mutex<ChangeLog>> = Arc::default();
        let ev2 = Arc::clone(&events);
        let _guard = reg.add_change_hook(Arc::new(move |added, removed| {
            ev2.lock().unwrap().push((
                added.iter().map(|(_, i)| i.gvr.resource.clone()).collect(),
                removed
                    .iter()
                    .map(|(_, i)| i.gvr.resource.clone())
                    .collect(),
            ));
        }));

        reg.refresh().await.unwrap();
        assert_eq!(
            reg.lookup_kind("example.com/v1", "Widget")
                .map(|r| r.gvr.resource),
            Some("widgetas".to_owned())
        );

        // Delete CRD v1 (plural A).
        phase.store(1, std::sync::atomic::Ordering::SeqCst);
        reg.refresh().await.unwrap();
        assert!(reg.lookup_kind("example.com/v1", "Widget").is_none());

        // Establish CRD v2 (same GVK, plural B).
        phase.store(2, std::sync::atomic::Ordering::SeqCst);
        reg.refresh().await.unwrap();
        assert_eq!(
            reg.lookup_kind("example.com/v1", "Widget")
                .map(|r| r.gvr.resource),
            Some("widgetbs".to_owned())
        );
        assert_eq!(
            reg.all()
                .iter()
                .filter(|r| r.kind == "Widget")
                .map(|r| r.gvr.resource.as_str())
                .collect::<Vec<_>>(),
            vec!["widgetbs"]
        );

        let log = events.lock().unwrap();
        assert_eq!(log.len(), 3, "{log:?}");
        assert_eq!(log[1], (vec![], vec!["widgetas".to_owned()]));
        assert_eq!(log[2], (vec!["widgetbs".to_owned()], vec![]));
    }

    /// R4 P0-1: concurrent `refresh()` calls (e.g. CRD watcher racing namespace
    /// deleter) are serialized across discovery read + registry commit so an
    /// older in-flight snapshot can never commit after a newer one, retire the
    /// replacement plural, or reinstall the obsolete plural.
    #[tokio::test]
    async fn concurrent_refresh_cannot_restore_retired_plural() {
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::sync::Notify;

        let catalog_phase = Arc::new(AtomicUsize::new(0));
        let call_num = Arc::new(AtomicUsize::new(0));
        let slow_entered = Arc::new(Notify::new());
        let slow_release = Arc::new(Notify::new());

        let reg = ResourceRegistry::empty();
        {
            let catalog_phase = Arc::clone(&catalog_phase);
            let call_num = Arc::clone(&call_num);
            let slow_entered = Arc::clone(&slow_entered);
            let slow_release = Arc::clone(&slow_release);
            reg.set_discovery_source(Arc::new(move || {
                let n = call_num.fetch_add(1, Ordering::SeqCst);
                let phase = catalog_phase.load(Ordering::SeqCst);
                let slow_entered = Arc::clone(&slow_entered);
                let slow_release = Arc::clone(&slow_release);
                Box::pin(async move {
                    if n == 1 {
                        // Simulate a slow discovery read that captured the
                        // obsolete plural (`widgetas`) before CRD replacement.
                        slow_entered.notify_one();
                        slow_release.notified().await;
                    }
                    let plural = if phase == 0 { "widgetas" } else { "widgetbs" };
                    Ok(vec![
                        ResourceInfo::new("", "v1", "configmaps", "ConfigMap", true),
                        ResourceInfo::new("example.com", "v1", plural, "Widget", true),
                    ])
                })
            }));
        }

        type ChangeLog = Vec<(Vec<String>, Vec<String>)>;
        let events: Arc<Mutex<ChangeLog>> = Arc::default();
        let ev2 = Arc::clone(&events);
        let _guard = reg.add_change_hook(Arc::new(move |added, removed| {
            ev2.lock().unwrap().push((
                added.iter().map(|(_, i)| i.gvr.resource.clone()).collect(),
                removed
                    .iter()
                    .map(|(_, i)| i.gvr.resource.clone())
                    .collect(),
            ));
        }));

        // Initial refresh establishes plural A (`widgetas`).
        reg.refresh().await.unwrap();
        assert_eq!(
            reg.lookup_kind("example.com/v1", "Widget")
                .map(|r| r.gvr.resource),
            Some("widgetas".to_owned())
        );

        // Start Refresh 1 (paused mid-read with the old plural `widgetas`).
        let r1_reg = reg.clone();
        let r1 = tokio::spawn(async move { r1_reg.refresh().await });
        slow_entered.notified().await;

        // CRD is now replaced on the server with plural B (`widgetbs`), and
        // Refresh 2 starts concurrently.
        catalog_phase.store(1, Ordering::SeqCst);
        let r2_reg = reg.clone();
        let r2 = tokio::spawn(async move { r2_reg.refresh().await });

        // Give Refresh 2 ample time to race past Refresh 1 if unserialized.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        // Release Refresh 1 and wait for both refreshes to finish.
        slow_release.notify_one();
        r1.await.unwrap().unwrap();
        r2.await.unwrap().unwrap();

        // Final registry state MUST hold the replacement plural `widgetbs`,
        // never restored to obsolete `widgetas`.
        assert_eq!(
            reg.lookup_kind("example.com/v1", "Widget")
                .map(|r| r.gvr.resource),
            Some("widgetbs".to_owned())
        );
        let log = events.lock().unwrap();
        assert!(
            !log.iter()
                .any(|(_, removed)| removed.iter().any(|r| r == "widgetbs")),
            "replacement plural widgetbs must never be retired by an older refresh: {log:?}"
        );
    }

    #[tokio::test]
    async fn conditional_discovery_short_circuits_not_modified_and_guards_initial_snapshot() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let step = Arc::new(AtomicUsize::new(0));
        let s2 = Arc::clone(&step);
        let reg = ResourceRegistry::empty();
        reg.set_conditional_discovery_source(Arc::new(move || {
            let n = s2.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                match n {
                    0 | 2 | 4 => Ok(DiscoveryPoll::NotModified),
                    1 => Ok(DiscoveryPoll::Modified(vec![
                        ResourceInfo::new("", "v1", "pods", "Pod", true),
                        ResourceInfo::new("example.com", "v1", "widgets", "Widget", true),
                    ])),
                    3 => Err("temporary discovery failure".to_owned()),
                    _ => Ok(DiscoveryPoll::Modified(vec![ResourceInfo::new(
                        "", "v1", "pods", "Pod", true,
                    )])),
                }
            })
        }));

        // Premature NotModified before initial snapshot must fail closed.
        assert!(reg.refresh().await.is_err());
        assert!(reg.discovery_error().is_some());

        // First Modified snapshot populates the registry and bumps generation.
        reg.refresh().await.unwrap();
        assert_eq!(reg.discovery_error(), None);
        assert!(reg.lookup_kind("example.com/v1", "Widget").is_some());
        let gen1 = reg.generation();

        // Subsequent NotModified succeeds without bumping generation or losing state.
        reg.refresh().await.unwrap();
        assert_eq!(reg.generation(), gen1);
        assert!(reg.lookup_kind("example.com/v1", "Widget").is_some());

        // Error surfaces discovery_error(); recovery via NotModified clears it.
        assert!(reg.refresh().await.is_err());
        assert!(reg.discovery_error().is_some());
        reg.refresh().await.unwrap();
        assert_eq!(reg.discovery_error(), None);
        assert_eq!(reg.generation(), gen1);

        // Next Modified retires removed CRD and bumps generation.
        reg.refresh().await.unwrap();
        assert!(reg.lookup_kind("example.com/v1", "Widget").is_none());
        assert!(reg.generation() > gen1);
    }
}
