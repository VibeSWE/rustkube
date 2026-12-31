//! The kubelet's device-plugin registry: one entry per extended resource,
//! owned by the newest connected registration of its plugin.
//!
//! * Registrations are numbered in arrival order (`generation`). A session
//!   that connects [`activate`](DeviceRegistry::activate)s its resource
//!   unless a newer registration already owns it; the older owner's session
//!   sees the owner change on its receiver and ends (a plugin restart).
//!   Updates from a non-owner are ignored, so a stale session can never
//!   overwrite the current device list.
//! * [`disconnect`](DeviceRegistry::disconnect) keeps the devices listed
//!   (node capacity) but none allocatable; [`sweep_expired`](DeviceRegistry::sweep_expired)
//!   removes a resource disconnected for longer than the grace (upstream
//!   `endpointStopGracePeriod`), unless a re-registration reconnected it.
//! * A plugin that stops answering its liveness probe is unresponsive
//!   ([`set_responsive`](DeviceRegistry::set_responsive)): capacity kept,
//!   nothing allocatable, until it answers again.
//!
//! In memory only; rebuilt from the plugins' re-registrations after a restart.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use rk_csi_node::grpc::UdsChannel;
use tokio::sync::{broadcast, watch};
use tokio::time::Instant;

use crate::api::{DevicePluginOptions, HEALTHY, ListAndWatchResponse};

/// Observable registry activity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DevicePluginEvent {
    /// A plugin's session is connected (first or replacing registration).
    Registered {
        /// Resource name.
        resource: String,
        /// Plugin socket.
        endpoint: PathBuf,
    },
    /// A registration was refused, or its plugin could not be reached.
    Rejected {
        /// Resource name as requested.
        resource: String,
        /// Reason.
        error: String,
    },
    /// The plugin's `ListAndWatch` stream ended; the grace period started.
    Disconnected {
        /// Resource name.
        resource: String,
        /// Reason.
        error: String,
    },
    /// The grace period passed without a new registration.
    Removed {
        /// Resource name.
        resource: String,
    },
}

/// One device as last listed by its plugin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceState {
    /// `health == "Healthy"`.
    pub healthy: bool,
    /// NUMA nodes from the device's topology.
    pub numa_nodes: Vec<i64>,
}

/// A registered resource.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResourceView {
    /// Extended resource name.
    pub name: String,
    /// Plugin socket.
    pub endpoint: PathBuf,
    /// The plugin's `GetDevicePluginOptions`.
    pub options: DevicePluginOptions,
    /// The `ListAndWatch` stream is open.
    pub connected: bool,
    /// The last liveness probe succeeded.
    pub responsive: bool,
    /// Device id → state.
    pub devices: BTreeMap<String, DeviceState>,
}

impl ResourceView {
    /// Whether new allocations may use this resource.
    #[must_use]
    pub fn usable(&self) -> bool {
        self.connected && self.responsive
    }

    /// Node capacity: every listed device.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.devices.len()
    }

    /// Node allocatable: healthy devices of a usable plugin.
    #[must_use]
    pub fn allocatable(&self) -> usize {
        if self.usable() {
            self.healthy_ids().count()
        } else {
            0
        }
    }

    /// Healthy device ids, in id order.
    pub fn healthy_ids(&self) -> impl Iterator<Item = &str> {
        self.devices
            .iter()
            .filter(|(_, d)| d.healthy)
            .map(|(id, _)| id.as_str())
    }

    /// The other listed device ids, in id order.
    pub fn unhealthy_ids(&self) -> impl Iterator<Item = &str> {
        self.devices
            .iter()
            .filter(|(_, d)| !d.healthy)
            .map(|(id, _)| id.as_str())
    }
}

struct Resource {
    /// Registration (generation) that owns the resource.
    owner: u64,
    owner_tx: watch::Sender<u64>,
    view: ResourceView,
    channel: Arc<UdsChannel>,
    disconnected_at: Option<Instant>,
}

/// The registry (see the module docs).
pub struct DeviceRegistry {
    state: Mutex<BTreeMap<String, Resource>>,
    max_resources: usize,
    changes: watch::Sender<u64>,
    events: broadcast::Sender<DevicePluginEvent>,
}

impl std::fmt::Debug for DeviceRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceRegistry")
            .field("resources", &self.lock().len())
            .finish_non_exhaustive()
    }
}

impl DeviceRegistry {
    /// An empty registry tracking at most `max_resources` resources.
    #[must_use]
    pub fn new(max_resources: usize) -> Self {
        Self {
            state: Mutex::new(BTreeMap::new()),
            max_resources,
            changes: watch::channel(0).0,
            events: broadcast::channel(256).0,
        }
    }

    fn lock(&self) -> MutexGuard<'_, BTreeMap<String, Resource>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn changed(&self) {
        self.changes.send_modify(|v| *v = v.wrapping_add(1));
    }

    /// Publishes an event (no subscriber is fine).
    pub fn emit(&self, event: DevicePluginEvent) {
        self.events.send(event).ok();
    }

    /// Whether one more resource (other than `resource`) may be registered.
    #[must_use]
    pub fn has_room_for(&self, resource: &str) -> bool {
        let st = self.lock();
        st.contains_key(resource) || st.len() < self.max_resources
    }

    /// Makes registration `generation` the connected owner of `resource`
    /// unless a newer registration already owns it (`None`, as when the
    /// registry is full). The returned receiver changes when another
    /// registration takes over or the resource is removed.
    pub fn activate(
        &self,
        resource: &str,
        generation: u64,
        endpoint: &Path,
        options: DevicePluginOptions,
        channel: &Arc<UdsChannel>,
    ) -> Option<watch::Receiver<u64>> {
        let mut st = self.lock();
        let rx = if let Some(r) = st.get_mut(resource) {
            if r.owner > generation {
                return None;
            }
            r.owner = generation;
            r.owner_tx.send_replace(generation);
            r.view.endpoint = endpoint.to_path_buf();
            r.view.options = options;
            r.view.connected = true;
            r.view.responsive = true;
            r.channel = Arc::clone(channel);
            r.disconnected_at = None;
            r.owner_tx.subscribe()
        } else {
            if st.len() >= self.max_resources {
                drop(st);
                let error = format!("more than {} device-plugin resources", self.max_resources);
                self.emit(DevicePluginEvent::Rejected {
                    resource: resource.to_owned(),
                    error,
                });
                return None;
            }
            let (owner_tx, rx) = watch::channel(generation);
            let view = ResourceView {
                name: resource.to_owned(),
                endpoint: endpoint.to_path_buf(),
                options,
                connected: true,
                responsive: true,
                devices: BTreeMap::new(),
            };
            let channel = Arc::clone(channel);
            let disconnected_at = None;
            let entry = Resource {
                owner: generation,
                owner_tx,
                view,
                channel,
                disconnected_at,
            };
            st.insert(resource.to_owned(), entry);
            rx
        };
        drop(st);
        self.changed();
        Some(rx)
    }

    /// Applies a full `ListAndWatch` device list from the owning session.
    pub fn update(&self, resource: &str, generation: u64, resp: &ListAndWatchResponse) {
        let mut st = self.lock();
        let Some(r) = st.get_mut(resource).filter(|r| r.owner == generation) else {
            return;
        };
        r.view.devices = resp
            .devices
            .iter()
            .map(|d| {
                let numa_nodes = d
                    .topology
                    .as_ref()
                    .map(|t| t.nodes.iter().map(|n| n.id).collect())
                    .unwrap_or_default();
                let healthy = d.health == HEALTHY;
                (
                    d.id.clone(),
                    DeviceState {
                        healthy,
                        numa_nodes,
                    },
                )
            })
            .collect();
        drop(st);
        self.changed();
    }

    /// Records the owning session's liveness probe result.
    pub fn set_responsive(&self, resource: &str, generation: u64, responsive: bool) {
        let mut st = self.lock();
        let Some(r) = st.get_mut(resource).filter(|r| r.owner == generation) else {
            return;
        };
        if r.view.responsive == responsive {
            return;
        }
        r.view.responsive = responsive;
        drop(st);
        self.changed();
    }

    /// The owning session's stream ended: starts the grace period.
    pub fn disconnect(&self, resource: &str, generation: u64, error: String) {
        let mut st = self.lock();
        let Some(r) = st.get_mut(resource).filter(|r| r.owner == generation) else {
            return;
        };
        r.view.connected = false;
        r.disconnected_at = Some(Instant::now());
        drop(st);
        self.changed();
        self.emit(DevicePluginEvent::Disconnected {
            resource: resource.to_owned(),
            error,
        });
    }

    /// Registration `generation` was withdrawn: ends its session as
    /// [`Self::disconnect`] does, whether or not the plugin still answers.
    pub fn release(&self, resource: &str, generation: u64, error: String) {
        self.disconnect(resource, generation, error);
        let mut st = self.lock();
        if let Some(r) = st.get_mut(resource).filter(|r| r.owner == generation) {
            // No generation is 0: the session no longer owns the resource.
            r.owner = 0;
            r.owner_tx.send_replace(0);
        }
    }

    /// Removes the resources disconnected for at least `grace`.
    pub fn sweep_expired(&self, grace: Duration) {
        let now = Instant::now();
        let gone: Vec<String> = {
            let mut st = self.lock();
            let gone: Vec<String> = st
                .iter()
                .filter(|(_, r)| {
                    r.disconnected_at
                        .is_some_and(|t| now.duration_since(t) >= grace)
                })
                .map(|(name, _)| name.clone())
                .collect();
            for name in &gone {
                st.remove(name);
            }
            gone
        };
        if gone.is_empty() {
            return;
        }
        self.changed();
        for resource in gone {
            self.emit(DevicePluginEvent::Removed { resource });
        }
    }

    /// Every registered resource, by name.
    #[must_use]
    pub fn resources(&self) -> Vec<ResourceView> {
        self.lock().values().map(|r| r.view.clone()).collect()
    }

    /// One resource.
    #[must_use]
    pub fn resource(&self, name: &str) -> Option<ResourceView> {
        self.lock().get(name).map(|r| r.view.clone())
    }

    /// The connection to `name`'s plugin (for `Allocate` and friends).
    #[must_use]
    pub fn channel(&self, name: &str) -> Option<Arc<UdsChannel>> {
        self.lock().get(name).map(|r| Arc::clone(&r.channel))
    }

    /// Bumped on every change (node status refresh).
    #[must_use]
    pub fn changes(&self) -> watch::Receiver<u64> {
        self.changes.subscribe()
    }

    /// Registry events.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<DevicePluginEvent> {
        self.events.subscribe()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::api::{Device, NumaNode, TopologyInfo, UNHEALTHY};

    const RES: &str = "example.com/dev";

    fn list(devs: &[(&str, bool)]) -> ListAndWatchResponse {
        let devices = devs
            .iter()
            .map(|&(id, ok)| Device {
                id: id.into(),
                health: if ok { HEALTHY } else { UNHEALTHY }.into(),
                topology: Some(TopologyInfo {
                    nodes: vec![NumaNode { id: 1 }],
                }),
            })
            .collect();
        ListAndWatchResponse { devices }
    }

    fn activate(r: &DeviceRegistry, generation: u64, sock: &str) -> Option<watch::Receiver<u64>> {
        let ch = UdsChannel::new(sock);
        r.activate(
            RES,
            generation,
            Path::new(sock),
            DevicePluginOptions::default(),
            &ch,
        )
    }

    #[test]
    fn allocatable_needs_a_connected_responsive_plugin() {
        let r = DeviceRegistry::new(8);
        let _owner = activate(&r, 1, "/p.sock").unwrap();
        r.update(RES, 1, &list(&[("d0", true), ("d1", false)]));
        let v = r.resource(RES).unwrap();
        assert_eq!((v.capacity(), v.allocatable()), (2, 1));
        assert_eq!(v.devices["d0"].numa_nodes, [1]);
        r.set_responsive(RES, 1, false);
        assert_eq!(r.resource(RES).unwrap().allocatable(), 0);
        r.set_responsive(RES, 1, true);
        r.disconnect(RES, 1, "gone".into());
        let v = r.resource(RES).unwrap();
        assert_eq!((v.connected, v.capacity(), v.allocatable()), (false, 2, 0));
    }

    #[test]
    fn a_newer_registration_owns_the_resource_and_stale_sessions_are_ignored() {
        let r = DeviceRegistry::new(8);
        let mut old = activate(&r, 1, "/a.sock").unwrap();
        r.update(RES, 1, &list(&[("a0", true)]));
        let _new = activate(&r, 2, "/b.sock").unwrap();
        assert!(old.has_changed().unwrap());
        assert_eq!(*old.borrow_and_update(), 2);
        // The older session can no longer touch the entry ...
        r.update(RES, 1, &list(&[("stale", true)]));
        r.disconnect(RES, 1, "old stream ended".into());
        r.set_responsive(RES, 1, false);
        let v = r.resource(RES).unwrap();
        assert!(
            v.connected && v.responsive && v.devices.contains_key("a0"),
            "{v:?}"
        );
        assert_eq!(v.endpoint, Path::new("/b.sock"));
        // ... and a slow older dial never takes it back.
        assert!(activate(&r, 1, "/a.sock").is_none());
        r.update(RES, 2, &list(&[("b0", true)]));
        assert_eq!(
            r.resource(RES).unwrap().healthy_ids().collect::<Vec<_>>(),
            ["b0"]
        );
    }

    #[test]
    fn the_grace_removes_only_long_disconnected_resources() {
        let r = DeviceRegistry::new(8);
        let mut events = r.subscribe();
        let _owner = activate(&r, 1, "/p.sock").unwrap();
        r.sweep_expired(Duration::ZERO);
        assert!(r.resource(RES).is_some(), "connected: never swept");
        r.disconnect(RES, 1, "eof".into());
        r.sweep_expired(Duration::from_secs(3600));
        assert!(r.resource(RES).is_some(), "within the grace");
        // Reconnected within the grace: kept.
        let _again = activate(&r, 2, "/p.sock").unwrap();
        r.sweep_expired(Duration::ZERO);
        assert!(r.resource(RES).is_some_and(|v| v.connected));
        r.disconnect(RES, 2, "eof".into());
        r.sweep_expired(Duration::ZERO);
        assert!(r.resource(RES).is_none());
        let mut seen = Vec::new();
        while let Ok(e) = events.try_recv() {
            seen.push(e);
        }
        assert_eq!(
            seen.last(),
            Some(&DevicePluginEvent::Removed {
                resource: RES.into()
            })
        );
    }

    #[test]
    fn the_registry_is_bounded() {
        let r = DeviceRegistry::new(1);
        let _a = activate(&r, 1, "/p.sock").unwrap();
        assert!(r.has_room_for(RES));
        assert!(!r.has_room_for("example.com/other"));
        let ch = UdsChannel::new("/q.sock");
        let other = r.activate(
            "example.com/other",
            2,
            Path::new("/q.sock"),
            DevicePluginOptions::default(),
            &ch,
        );
        assert!(other.is_none());
        assert_eq!(r.resources().len(), 1);
    }
}
