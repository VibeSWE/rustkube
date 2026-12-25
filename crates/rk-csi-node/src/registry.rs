//! Thread-safe registry of CSI drivers registered on this node, plus the
//! `CSINode` driver-info builder.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use rk_api_meta::meta_v1::{ObjectMeta, TypeMeta};
use rk_api_storage::{CSINode, CSINodeDriver, CSINodeSpec, VolumeNodeResources};
use tokio::sync::{broadcast, watch};

use crate::client::CsiNodeClient;
use crate::csi::{NodeGetCapabilitiesResponse, NodeRpcType};

/// Bit set of advertised `NodeServiceCapability.RPC` types.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct NodeCapabilities(u8);

impl NodeCapabilities {
    /// No capabilities.
    pub const NONE: Self = Self(0);
    /// `STAGE_UNSTAGE_VOLUME`.
    pub const STAGE_UNSTAGE_VOLUME: Self = Self(1 << 0);
    /// `GET_VOLUME_STATS`.
    pub const GET_VOLUME_STATS: Self = Self(1 << 1);
    /// `EXPAND_VOLUME`.
    pub const EXPAND_VOLUME: Self = Self(1 << 2);
    /// `VOLUME_CONDITION`.
    pub const VOLUME_CONDITION: Self = Self(1 << 3);
    /// `SINGLE_NODE_MULTI_WRITER`.
    pub const SINGLE_NODE_MULTI_WRITER: Self = Self(1 << 4);
    /// `VOLUME_MOUNT_GROUP`.
    pub const VOLUME_MOUNT_GROUP: Self = Self(1 << 5);

    /// Bit for one RPC type (`NONE` for `Unknown`).
    #[must_use]
    pub fn from_rpc(kind: NodeRpcType) -> Self {
        match kind {
            NodeRpcType::Unknown => Self::NONE,
            NodeRpcType::StageUnstageVolume => Self::STAGE_UNSTAGE_VOLUME,
            NodeRpcType::GetVolumeStats => Self::GET_VOLUME_STATS,
            NodeRpcType::ExpandVolume => Self::EXPAND_VOLUME,
            NodeRpcType::VolumeCondition => Self::VOLUME_CONDITION,
            NodeRpcType::SingleNodeMultiWriter => Self::SINGLE_NODE_MULTI_WRITER,
            NodeRpcType::VolumeMountGroup => Self::VOLUME_MOUNT_GROUP,
        }
    }

    /// Collects a `NodeGetCapabilities` response.
    #[must_use]
    pub fn from_response(resp: &NodeGetCapabilitiesResponse) -> Self {
        resp.capabilities
            .iter()
            .filter_map(|c| c.rpc.as_ref())
            .fold(Self::NONE, |acc, rpc| {
                acc.union(Self::from_rpc(NodeRpcType::from_i32(rpc.r#type)))
            })
    }

    /// Set union.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether every bit of `other` is set.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// Raw bits.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }
}

/// A CSI driver that completed the kubelet registration handshake.
#[derive(Clone, Debug)]
pub struct RegisteredCsiDriver {
    /// Driver name (`PluginInfo.name`).
    pub name: String,
    /// CSI service endpoint.
    pub endpoint: PathBuf,
    /// Registration socket in `plugins_registry` that announced the driver.
    pub registration_socket: PathBuf,
    /// Advertised `supported_versions`.
    pub supported_versions: Vec<String>,
    /// `GetPluginInfo.vendor_version` (empty if unavailable).
    pub vendor_version: String,
    /// `NodeGetInfo.node_id`.
    pub node_id: String,
    /// `NodeGetInfo.max_volumes_per_node` (`None` = unlimited).
    pub max_volumes_per_node: Option<i64>,
    /// `NodeGetInfo.accessible_topology.segments`.
    pub topology: BTreeMap<String, String>,
    /// `NodeGetCapabilities`.
    pub capabilities: NodeCapabilities,
    /// The driver's `GetInfo.endpoint` used the upstream `/var/lib/kubelet`
    /// path layout (external CSI driver pods run with that legacy hostPath
    /// layout translated to this server's kubelet root). Volume manager node
    /// requests must present target/staging paths in that same namespace.
    pub legacy_kubelet_paths: bool,
    /// Connected client.
    pub client: CsiNodeClient,
}

impl RegisteredCsiDriver {
    /// Whether the driver requires `NodeStageVolume` before publish.
    #[must_use]
    pub fn requires_stage(&self) -> bool {
        self.capabilities
            .contains(NodeCapabilities::STAGE_UNSTAGE_VOLUME)
    }

    /// `CSINode.spec.drivers[]` entry (upstream `nodeInfoManager.InstallCSIDriver`).
    #[must_use]
    pub fn to_csi_node_driver(&self) -> CSINodeDriver {
        let topology_keys = if self.topology.is_empty() {
            None
        } else {
            Some(self.topology.keys().cloned().collect())
        };
        let allocatable = self.max_volumes_per_node.filter(|&n| n > 0).map(|n| {
            Box::new(VolumeNodeResources {
                count: Some(i32::try_from(n).unwrap_or(i32::MAX)),
            })
        });
        CSINodeDriver {
            name: self.name.clone(),
            node_id: self.node_id.clone(),
            topology_keys,
            allocatable,
        }
    }
}

/// Registry change notification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegistryEvent {
    /// A driver was registered (or re-registered from a new socket).
    Registered(String),
    /// A driver was removed.
    Deregistered(String),
    /// A registered driver's mutable metadata (its `max_volumes_per_node`)
    /// was refreshed in place.
    Updated(String),
}

#[derive(Debug)]
struct RegistryInner {
    drivers: RwLock<BTreeMap<String, Arc<RegisteredCsiDriver>>>,
    events: broadcast::Sender<RegistryEvent>,
    generation: watch::Sender<u64>,
    /// Whether the watcher's initial scan completed (see
    /// [`CsiPluginRegistry::mark_initial_scan_complete`]).
    initial_scan: watch::Sender<bool>,
    /// F-321 r9 (D4): every name registered or unregistered before the
    /// initial scan completed ([`RegistrySnapshot::resolved`]); updated
    /// with the drivers' write lock held (lock order: drivers, then this),
    /// cleared when the scan completes.
    resolved: Mutex<BTreeSet<String>>,
}

/// The registry as one consumer pass plans from ([`CsiPluginRegistry::snapshot`]).
#[derive(Clone, Debug, Default)]
pub struct RegistrySnapshot {
    /// [`CsiPluginRegistry::generation`] of this state.
    pub generation: u64,
    /// The registered drivers.
    pub drivers: BTreeMap<String, Arc<RegisteredCsiDriver>>,
    /// Before the initial scan completed: every name this process
    /// registered or unregistered (a failed registration after the plugin
    /// was identified included, [`CsiPluginRegistry::deregister`]), the
    /// names whose stale publication a consumer may remove although the
    /// scan is not complete (F-321 r9, D4). Empty once it completed.
    pub resolved: BTreeSet<String>,
}

/// Shared `driver_name -> RegisteredCsiDriver` map. Cheap to clone.
#[derive(Clone, Debug)]
pub struct CsiPluginRegistry {
    inner: Arc<RegistryInner>,
}

impl Default for CsiPluginRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl CsiPluginRegistry {
    /// An empty registry.
    #[must_use]
    pub fn new() -> Self {
        let (events, _) = broadcast::channel(64);
        let (generation, _) = watch::channel(0);
        let (initial_scan, _) = watch::channel(false);
        Self {
            inner: Arc::new(RegistryInner {
                drivers: RwLock::new(BTreeMap::new()),
                events,
                generation,
                initial_scan,
                resolved: Mutex::new(BTreeSet::new()),
            }),
        }
    }

    /// Bumps the generation; called with the drivers' write lock held, so
    /// [`Self::snapshot`] never pairs a map with another generation.
    fn bump_locked(&self) {
        self.inner
            .generation
            .send_modify(|g| *g = g.wrapping_add(1));
    }

    /// Records `name` as resolved before the initial scan (D4); called
    /// with the drivers' write lock held.
    fn note_locked(&self, name: &str) {
        if !*self.inner.initial_scan.borrow() {
            self.inner
                .resolved
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(name.to_owned());
        }
    }

    fn emit(&self, event: RegistryEvent) {
        // No subscribers is fine.
        let _receivers = self.inner.events.send(event);
    }

    /// Inserts (or replaces) a driver; returns the replaced entry.
    pub fn register(&self, driver: RegisteredCsiDriver) -> Option<Arc<RegisteredCsiDriver>> {
        self.register_arc(Arc::new(driver))
    }

    /// [`Self::register`] of an already shared entry (e.g. a validated
    /// candidate).
    pub fn register_arc(
        &self,
        driver: Arc<RegisteredCsiDriver>,
    ) -> Option<Arc<RegisteredCsiDriver>> {
        let name = driver.name.clone();
        let old = {
            let mut map = self
                .inner
                .drivers
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            let old = map.insert(name.clone(), driver);
            self.note_locked(&name);
            self.bump_locked();
            old
        };
        self.emit(RegistryEvent::Registered(name));
        old
    }

    /// Removes `name`. When `socket` is given, only removes it if it was
    /// registered through that registration socket (a newer registration from
    /// another socket wins). Returns whether an entry was removed.
    ///
    /// Without `socket` this is the kubelet's `unregisterDriver(name)`
    /// (F-321 r9): the name is dropped whatever registered it, and the
    /// change is announced (generation bump + [`RegistryEvent::Deregistered`])
    /// even when nothing was registered, recording the name as resolved
    /// before the initial scan ([`RegistrySnapshot::resolved`]), so a
    /// consumer withdraws a stale publication of a driver whose
    /// registration failed after it was identified.
    pub fn deregister(&self, name: &str, socket: Option<&Path>) -> bool {
        let (removed, announce) = {
            let mut map = self
                .inner
                .drivers
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            let matches = map
                .get(name)
                .is_some_and(|d| socket.is_none_or(|s| d.registration_socket == s));
            let removed = matches && map.remove(name).is_some();
            let announce = removed || socket.is_none();
            if announce {
                self.note_locked(name);
                self.bump_locked();
            }
            (removed, announce)
        };
        if announce {
            self.emit(RegistryEvent::Deregistered(name.to_owned()));
        }
        removed
    }

    /// Refreshes `driver`'s `NodeGetInfo.max_volumes_per_node` in place,
    /// bumping the generation and announcing [`RegistryEvent::Updated`] so
    /// consumers republish `CSINode.spec.drivers[].allocatable.count`.
    /// Returns `false` when `driver` is not registered.
    pub fn update_max_volumes_per_node(
        &self,
        driver: &str,
        max_volumes_per_node: Option<i64>,
    ) -> bool {
        {
            let mut map = self
                .inner
                .drivers
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            let Some(current) = map.get(driver).cloned() else {
                return false;
            };
            if current.max_volumes_per_node == max_volumes_per_node {
                return false;
            }
            let mut next = (*current).clone();
            next.max_volumes_per_node = max_volumes_per_node;
            map.insert(driver.to_owned(), Arc::new(next));
            self.bump_locked();
        }
        self.emit(RegistryEvent::Updated(driver.to_owned()));
        true
    }

    /// Looks up a driver.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<Arc<RegisteredCsiDriver>> {
        self.inner
            .drivers
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(name)
            .cloned()
    }

    /// The registered drivers and resolved names with the
    /// [`Self::generation`] they belong to, read under one lock (a consumer
    /// planning from them can tell whether they are still current).
    #[must_use]
    pub fn snapshot(&self) -> RegistrySnapshot {
        let map = self
            .inner
            .drivers
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        let resolved = self
            .inner
            .resolved
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        RegistrySnapshot {
            generation: *self.inner.generation.borrow(),
            drivers: map.clone(),
            resolved,
        }
    }

    /// Registered driver names (sorted).
    #[must_use]
    pub fn names(&self) -> Vec<String> {
        self.inner
            .drivers
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .keys()
            .cloned()
            .collect()
    }

    /// Number of registered drivers.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner
            .drivers
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Whether no driver is registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Subscribes to registry changes.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<RegistryEvent> {
        self.inner.events.subscribe()
    }

    /// Counter bumped by every change (registration, deregistration).
    #[must_use]
    pub fn generation(&self) -> u64 {
        *self.inner.generation.borrow()
    }

    /// Records that the plugin watcher completed its initial scan: every
    /// registration socket present at start-up got its first handshake
    /// (and registration hook) attempt, and registrations of a previous
    /// instance whose socket is gone were dropped. From then on the
    /// registry is the complete set of live drivers (consumers may remove
    /// what it no longer lists). Idempotent; never reset.
    ///
    /// This fence gates only that pruning of names the registry does not
    /// list (F-321 r8/r9, D4): a consumer still removes what this process
    /// itself resolved and no longer lists (a refused or deregistered
    /// driver, [`RegistrySnapshot::resolved`]) before it, as on the
    /// upstream kubelet; the resolved names are dropped here.
    pub fn mark_initial_scan_complete(&self) {
        let _map = self
            .inner
            .drivers
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        self.inner.initial_scan.send_replace(true);
        self.inner
            .resolved
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    /// Whether [`Self::mark_initial_scan_complete`] was called.
    #[must_use]
    pub fn initial_scan_complete(&self) -> bool {
        *self.inner.initial_scan.borrow()
    }

    /// Waits until [`Self::mark_initial_scan_complete`] is called.
    pub async fn wait_initial_scan(&self) {
        let mut rx = self.inner.initial_scan.subscribe();
        // The sender lives in `self`, so this only ends once marked.
        let _marked = rx.wait_for(|done| *done).await;
    }

    /// Waits until `name` is registered (`None` on timeout).
    pub async fn wait_for_driver(
        &self,
        name: &str,
        timeout: Duration,
    ) -> Option<Arc<RegisteredCsiDriver>> {
        let mut rx = self.inner.generation.subscribe();
        let wait = async {
            loop {
                if let Some(d) = self.get(name) {
                    return Some(d);
                }
                if rx.changed().await.is_err() {
                    return None;
                }
            }
        };
        tokio::time::timeout(timeout, wait).await.ok().flatten()
    }

    /// Waits until `name` is no longer registered (`false` on timeout).
    pub async fn wait_for_driver_removed(&self, name: &str, timeout: Duration) -> bool {
        let mut rx = self.inner.generation.subscribe();
        let wait = async {
            loop {
                if self.get(name).is_none() {
                    return true;
                }
                if rx.changed().await.is_err() {
                    return false;
                }
            }
        };
        tokio::time::timeout(timeout, wait).await.unwrap_or(false)
    }

    /// `CSINode.spec.drivers` for every registered driver (name order).
    #[must_use]
    pub fn csi_node_drivers(&self) -> Vec<CSINodeDriver> {
        self.inner
            .drivers
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .map(|d| d.to_csi_node_driver())
            .collect()
    }

    /// The desired `CSINode` object for `node_name` (name == node name; the
    /// caller adds the `Node` owner reference with the node's UID).
    #[must_use]
    pub fn build_csi_node(&self, node_name: &str) -> CSINode {
        CSINode {
            type_meta: TypeMeta {
                kind: "CSINode".to_owned(),
                api_version: "storage.k8s.io/v1".to_owned(),
            },
            metadata: ObjectMeta {
                name: node_name.to_owned(),
                ..ObjectMeta::default()
            },
            spec: CSINodeSpec {
                drivers: Some(self.csi_node_drivers()),
                ..CSINodeSpec::default()
            },
            ..CSINode::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::csi::NodeServiceCapability;

    fn driver(name: &str, socket: &str) -> RegisteredCsiDriver {
        RegisteredCsiDriver {
            name: name.to_owned(),
            endpoint: PathBuf::from("/csi.sock"),
            registration_socket: PathBuf::from(socket),
            supported_versions: vec!["1.0.0".into()],
            vendor_version: String::new(),
            node_id: "node-1".into(),
            max_volumes_per_node: Some(16),
            topology: BTreeMap::from([("topology.kubernetes.io/zone".into(), "z1".into())]),
            capabilities: NodeCapabilities::STAGE_UNSTAGE_VOLUME,
            legacy_kubelet_paths: false,
            client: CsiNodeClient::new("/csi.sock", Duration::from_secs(1)),
        }
    }

    #[test]
    fn capabilities_from_response() {
        let resp = NodeGetCapabilitiesResponse {
            capabilities: vec![
                NodeServiceCapability::rpc(NodeRpcType::StageUnstageVolume),
                NodeServiceCapability::rpc(NodeRpcType::VolumeMountGroup),
                NodeServiceCapability { rpc: None },
            ],
        };
        let caps = NodeCapabilities::from_response(&resp);
        assert!(caps.contains(NodeCapabilities::STAGE_UNSTAGE_VOLUME));
        assert!(caps.contains(NodeCapabilities::VOLUME_MOUNT_GROUP));
        assert!(!caps.contains(NodeCapabilities::EXPAND_VOLUME));
    }

    #[test]
    fn register_deregister_and_csinode() {
        let reg = CsiPluginRegistry::new();
        assert!(reg.register(driver("b.csi", "/r/b.sock")).is_none());
        assert!(reg.register(driver("a.csi", "/r/a.sock")).is_none());
        assert_eq!(reg.names(), ["a.csi", "b.csi"]);
        let node = reg.build_csi_node("node-1");
        assert_eq!(node.metadata.name, "node-1");
        let drivers = node.spec.drivers.unwrap();
        assert_eq!(drivers.len(), 2);
        assert_eq!(drivers[0].name, "a.csi");
        assert_eq!(
            drivers[0].topology_keys.as_deref(),
            Some(&["topology.kubernetes.io/zone".to_owned()][..])
        );
        assert_eq!(drivers[0].allocatable.as_ref().unwrap().count, Some(16));
        // Wrong socket does not remove a re-registered driver.
        assert!(!reg.deregister("a.csi", Some(Path::new("/r/other.sock"))));
        assert!(reg.deregister("a.csi", Some(Path::new("/r/a.sock"))));
        assert!(!reg.deregister("a.csi", None));
        assert_eq!(reg.len(), 1);
    }

    #[test]
    fn update_max_volumes_swaps_entry_bumps_generation_and_emits_updated() {
        let reg = CsiPluginRegistry::new();
        let mut events = reg.subscribe();
        assert!(!reg.update_max_volumes_per_node("missing.csi", Some(8)));
        reg.register(driver("a.csi", "/r/a.sock"));
        assert!(events.try_recv().is_ok());
        let g = reg.generation();
        assert!(reg.update_max_volumes_per_node("a.csi", Some(8)));
        assert_eq!(reg.generation(), g + 1);
        assert_eq!(reg.get("a.csi").unwrap().max_volumes_per_node, Some(8));
        assert_eq!(
            reg.csi_node_drivers()[0]
                .allocatable
                .as_ref()
                .and_then(|a| a.count),
            Some(8)
        );
        assert_eq!(
            events.try_recv().unwrap(),
            RegistryEvent::Updated("a.csi".into())
        );
        // Setting the same value is a no-op.
        assert!(!reg.update_max_volumes_per_node("a.csi", Some(8)));
        assert_eq!(reg.generation(), g + 1);
        // Zero / negative is published as unlimited (`None`).
        assert!(reg.update_max_volumes_per_node("a.csi", None));
        assert_eq!(reg.get("a.csi").unwrap().max_volumes_per_node, None);
        assert!(reg.csi_node_drivers()[0].allocatable.is_none());
        assert!(reg.deregister("a.csi", None));
        assert!(!reg.update_max_volumes_per_node("a.csi", Some(1)));
    }

    /// F-321 r9 (D4): before the initial scan the registry records every
    /// name registered or unregistered, an unregistration of a name that
    /// was never registered included (announced like any change); the
    /// record is dropped once the scan completes.
    #[test]
    fn resolved_names_until_the_initial_scan() {
        let reg = CsiPluginRegistry::new();
        let mut events = reg.subscribe();
        reg.register(driver("a.csi", "/r/a.sock"));
        let g = reg.generation();
        assert!(!reg.deregister("x.csi", None), "nothing registered");
        assert_eq!(reg.generation(), g + 1, "announced");
        assert_eq!(
            events.try_recv().unwrap(),
            RegistryEvent::Registered("a.csi".into())
        );
        assert_eq!(
            events.try_recv().unwrap(),
            RegistryEvent::Deregistered("x.csi".into())
        );
        assert!(!reg.deregister("y.csi", Some(Path::new("/r/y.sock"))));
        assert_eq!(reg.generation(), g + 1, "a socket-scoped miss is no change");
        let snap = reg.snapshot();
        assert_eq!(snap.generation, g + 1);
        assert_eq!(snap.drivers.keys().collect::<Vec<_>>(), ["a.csi"]);
        assert_eq!(snap.resolved.iter().collect::<Vec<_>>(), ["a.csi", "x.csi"]);
        reg.mark_initial_scan_complete();
        assert!(reg.snapshot().resolved.is_empty());
        reg.register(driver("b.csi", "/r/b.sock"));
        assert!(!reg.deregister("z.csi", None));
        assert!(reg.snapshot().resolved.is_empty(), "never past the scan");
    }

    #[tokio::test]
    async fn generation_and_initial_scan_fence() {
        let reg = CsiPluginRegistry::new();
        let g0 = reg.generation();
        let a = reg.register(driver("a.csi", "/r/a.sock"));
        assert!(a.is_none());
        assert_eq!(reg.generation(), g0 + 1);
        assert!(reg.deregister("a.csi", None));
        assert_eq!(reg.generation(), g0 + 2);
        assert!(!reg.initial_scan_complete());
        let waiter = tokio::spawn({
            let reg = reg.clone();
            async move { reg.wait_initial_scan().await }
        });
        tokio::task::yield_now().await;
        assert!(!waiter.is_finished());
        reg.mark_initial_scan_complete();
        tokio::time::timeout(Duration::from_secs(5), waiter)
            .await
            .expect("woken")
            .expect("joined");
        assert!(reg.initial_scan_complete());
        reg.mark_initial_scan_complete();
        reg.wait_initial_scan().await;
    }
}
