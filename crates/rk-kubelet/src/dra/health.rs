//! Health of DRA devices as reported by their drivers (KEP-4680, upstream
//! `pkg/kubelet/cm/dra/healthinfo.go` and `HandleWatchResourcesStream`).
//!
//! One task per registered plugin that serves `DRAResourceHealth` follows its
//! `NodeWatchResources` stream into the [`HealthCache`] and wakes the workers
//! of the pods using a device whose health changed. A device is `Unknown` until
//! it is reported, once its report is older than its timeout, and after its
//! driver's stream ended. The cache is not checkpointed: after a kubelet
//! restart the drivers register again and report afresh.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_csi_node::dra_health::{DeviceHealth, DraHealthVersion, HEALTH_HEALTHY, HEALTH_UNHEALTHY};
use rk_csi_node::grpc::Streaming;
use rk_csi_node::{Code, RegisteredDraPlugin};
use tokio::sync::broadcast::error::RecvError;
use tokio::time::Instant;

use super::{DraManager, lock};

/// Upstream `DefaultHealthTimeout`.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
/// Upstream `maxDevicesPerDriver`: a driver cannot grow the cache without bound.
const MAX_DEVICES_PER_DRIVER: usize = 16_384;
/// Upstream `ResourceHealthMessageMaxLength`.
const MAX_MESSAGE_LEN: usize = 1024;
/// Upstream pause between attempts to open a driver's stream.
const RECONNECT_DELAY: Duration = Duration::from_secs(5);
/// How often a followed driver's devices are checked for outdated reports.
const EXPIRY_CHECK: Duration = Duration::from_secs(5);

/// `(pool, device)` within a driver.
type DeviceKey = (String, String);

/// Wakes the workers of the given pod UIDs.
pub(crate) type WakePods = Arc<dyn Fn(&[String]) + Send + Sync>;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Report {
    health: &'static str,
    message: Option<String>,
    timeout: Duration,
    at: Instant,
    /// The stream that delivered it: a plugin instance going away never
    /// clears what its replacement already reported.
    stream: u64,
}

impl Report {
    fn new(d: DeviceHealth, at: Instant, stream: u64) -> (DeviceKey, Self) {
        let id = d.device.unwrap_or_default();
        let timeout = match u64::try_from(d.health_check_timeout_seconds) {
            Ok(secs) if secs > 0 => Duration::from_secs(secs),
            _ => DEFAULT_TIMEOUT,
        };
        let report = Self {
            health: match d.health {
                HEALTH_HEALTHY => "Healthy",
                HEALTH_UNHEALTHY => "Unhealthy",
                _ => "Unknown",
            },
            message: Some(truncate(d.message)).filter(|m| !m.is_empty()),
            timeout,
            at,
            stream,
        };
        ((id.pool_name, id.device_name), report)
    }

    fn expired(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.at) > self.timeout
    }

    fn reads_like(&self, other: &Self) -> bool {
        self.health == other.health && self.message == other.message
    }
}

/// Upstream `truncateHealthMessage`, never splitting a character.
fn truncate(mut message: String) -> String {
    if message.len() > MAX_MESSAGE_LEN {
        let mut end = MAX_MESSAGE_LEN - 3;
        while !message.is_char_boundary(end) {
            end -= 1;
        }
        message.truncate(end);
        message.push_str("...");
    }
    message
}

/// Latest reports by driver.
#[derive(Debug, Default)]
pub(super) struct HealthCache {
    drivers: BTreeMap<String, BTreeMap<DeviceKey, Report>>,
}

impl HealthCache {
    /// Records one message of `stream` and returns the devices that now read
    /// differently. Devices beyond the cap are ignored, known ones never are.
    fn update(
        &mut self,
        driver: &str,
        stream: u64,
        devices: Vec<DeviceHealth>,
        now: Instant,
    ) -> BTreeSet<DeviceKey> {
        let known = self.drivers.entry(driver.to_owned()).or_default();
        let mut changed = BTreeSet::new();
        for d in devices {
            let (key, report) = Report::new(d, now, stream);
            let old = known.get(&key);
            if old.is_none() && known.len() >= MAX_DEVICES_PER_DRIVER {
                continue;
            }
            if old.is_none_or(|o| o.expired(now) || !o.reads_like(&report)) {
                changed.insert(key.clone());
            }
            known.insert(key, report);
        }
        changed
    }

    /// Drops what `outdated` selects and returns those devices.
    fn forget(&mut self, driver: &str, outdated: impl Fn(&Report) -> bool) -> BTreeSet<DeviceKey> {
        let Some(known) = self.drivers.get_mut(driver) else {
            return BTreeSet::new();
        };
        let mut gone = BTreeSet::new();
        known.retain(|key, report| {
            let drop = outdated(report);
            if drop {
                gone.insert(key.clone());
            }
            !drop
        });
        if known.is_empty() {
            self.drivers.remove(driver);
        }
        gone
    }

    fn read(&self, driver: &str, key: &DeviceKey, now: Instant) -> (&'static str, Option<String>) {
        match self.drivers.get(driver).and_then(|d| d.get(key)) {
            Some(r) if !r.expired(now) => (r.health, r.message.clone()),
            _ => ("Unknown", None),
        }
    }
}

impl DraManager {
    /// `allocatedResourcesStatus` of `container` (upstream
    /// `UpdateAllocatedResourcesStatus`): one entry per claim it uses, listing
    /// the prepared devices of that claim.
    pub(crate) fn resource_health(
        &self,
        pod: &v1::Pod,
        container: &v1::Container,
    ) -> Vec<v1::ResourceStatus> {
        let claims = container.resources.claims.as_deref().unwrap_or(&[]);
        if claims.is_empty() {
            return Vec::new();
        }
        let now = Instant::now();
        let st = lock(&self.state);
        let cache = lock(&self.health);
        let Some(slots) = st.pod_claims.get(&pod.metadata.uid) else {
            return Vec::new();
        };
        let mut out: Vec<v1::ResourceStatus> = Vec::with_capacity(claims.len());
        for c in claims {
            let Some(claim) = slots.get(&c.name).and_then(|uid| st.claims.get(uid)) else {
                continue;
            };
            let name = if c.request.is_empty() {
                format!("claim:{}", c.name)
            } else {
                format!("claim:{}/{}", c.name, c.request)
            };
            // Upstream `BaseRequestRef`: devices name the request without
            // the chosen subrequest.
            let request = c.request.split('/').next().unwrap_or_default();
            let mut resources: Vec<v1::ResourceHealth> = Vec::new();
            for (driver, dev) in claim.devices() {
                let serves = request.is_empty()
                    || dev.request_names.is_empty()
                    || dev.request_names.iter().any(|r| r == request);
                if !serves {
                    continue;
                }
                let resource_id =
                    dev.cdi_device_ids.first().cloned().unwrap_or_else(|| {
                        format!("{driver}/{}/{}", dev.pool_name, dev.device_name)
                    });
                if resources.iter().any(|r| r.resource_id == resource_id) {
                    continue;
                }
                let key = (dev.pool_name.clone(), dev.device_name.clone());
                let (health, message) = cache.read(driver, &key, now);
                resources.push(v1::ResourceHealth {
                    resource_id,
                    health: health.to_owned(),
                    message,
                });
            }
            if !resources.is_empty() && out.iter().all(|s| s.name != name) {
                resources.sort_by(|a, b| a.resource_id.cmp(&b.resource_id));
                out.push(v1::ResourceStatus { name, resources });
            }
        }
        // A stable order: the same health never looks like a new status.
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    /// The pods using one of `devices` of `driver`.
    fn pods_using(&self, driver: &str, devices: &BTreeSet<DeviceKey>) -> Vec<String> {
        let st = lock(&self.state);
        let pods: BTreeSet<&String> = st
            .claims
            .values()
            .filter(|c| {
                let prepared = c.drivers.get(driver).and_then(|d| d.devices.as_ref());
                prepared
                    .into_iter()
                    .flatten()
                    .any(|d| devices.contains(&(d.pool_name.clone(), d.device_name.clone())))
            })
            .flat_map(|c| &c.pods)
            .collect();
        pods.into_iter().cloned().collect()
    }

    /// Follows the health stream of every registered driver that has one and
    /// calls `wake` with the pods whose status changes.
    pub(crate) fn spawn_health_monitor(
        &self,
        wake: WakePods,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> tokio::task::JoinHandle<()> {
        let mgr = self.clone();
        tokio::spawn(async move {
            let mut events = mgr.registry.subscribe();
            let mut watches: BTreeMap<PathBuf, Watch> = BTreeMap::new();
            let mut next_stream = 0u64;
            loop {
                let plugins = mgr.registry.plugins();
                watches.retain(|_, w| plugins.iter().any(|p| Arc::ptr_eq(p, &w.plugin)));
                for plugin in plugins {
                    let Some(version) = DraHealthVersion::pick(&plugin.supported_versions) else {
                        continue;
                    };
                    if watches.contains_key(&plugin.registration_socket) {
                        continue;
                    }
                    next_stream += 1;
                    let follower = Follower {
                        mgr: mgr.clone(),
                        wake: Arc::clone(&wake),
                        plugin: Arc::clone(&plugin),
                        stream: next_stream,
                    };
                    let watch = Watch {
                        plugin: Arc::clone(&plugin),
                        // PERF-ALLOW(spawn-in-loop): one long-lived task per registered driver.
                        task: tokio::spawn(follower.run(version)),
                    };
                    watches.insert(plugin.registration_socket.clone(), watch);
                }
                tokio::select! {
                    event = events.recv() => {
                        if matches!(event, Err(RecvError::Closed)) {
                            return;
                        }
                    }
                    _ = shutdown.changed() => return,
                }
            }
        })
    }
}

/// A plugin's follower task; dropping it cancels the stream.
struct Watch {
    plugin: Arc<RegisteredDraPlugin>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Watch {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Follower {
    mgr: DraManager,
    wake: WakePods,
    plugin: Arc<RegisteredDraPlugin>,
    stream: u64,
}

impl Follower {
    async fn run(self, version: DraHealthVersion) {
        loop {
            let ended = match self.plugin.client.node_watch_resources(version).await {
                Ok(stream) => self.follow(stream).await,
                Err(status) => Some(status.code()),
            };
            // A driver that gains support registers again.
            if ended == Some(Code::Unimplemented) {
                return;
            }
            tokio::time::sleep(RECONNECT_DELAY).await;
        }
    }

    /// Reads one stream to its end (`None`: closed with `OK`).
    async fn follow(
        &self,
        mut stream: Streaming<rk_csi_node::dra_health::NodeWatchResourcesResponse>,
    ) -> Option<Code> {
        let _clear = ClearOnEnd(self);
        let mut expiry = tokio::time::interval(EXPIRY_CHECK);
        expiry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                message = stream.message() => match message {
                    Ok(Some(report)) => {
                        let changed = self.cache().update(
                            &self.plugin.name,
                            self.stream,
                            report.devices,
                            Instant::now(),
                        );
                        self.notify(&changed);
                    }
                    Ok(None) => return None,
                    Err(status) => return Some(status.code()),
                },
                _ = expiry.tick() => {
                    let now = Instant::now();
                    self.forget(|r| r.expired(now));
                }
            }
        }
    }

    fn cache(&self) -> std::sync::MutexGuard<'_, HealthCache> {
        lock(&self.mgr.health)
    }

    fn forget(&self, outdated: impl Fn(&Report) -> bool) {
        let gone = self.cache().forget(&self.plugin.name, outdated);
        self.notify(&gone);
    }

    fn notify(&self, changed: &BTreeSet<DeviceKey>) {
        if changed.is_empty() {
            return;
        }
        let pods = self.mgr.pods_using(&self.plugin.name, changed);
        if !pods.is_empty() {
            (self.wake)(&pods);
        }
    }
}

/// The devices of a stream that ended, was cancelled or lost its driver are
/// `Unknown`.
struct ClearOnEnd<'a>(&'a Follower);

impl Drop for ClearOnEnd<'_> {
    fn drop(&mut self) {
        let stream = self.0.stream;
        self.0.forget(|r| r.stream == stream);
    }
}

#[cfg(test)]
mod tests {
    use rk_csi_node::dra_health::DeviceIdentifier;

    use super::*;

    fn device(name: &str, health: i32, message: &str) -> DeviceHealth {
        DeviceHealth {
            device: Some(DeviceIdentifier {
                pool_name: "p".to_owned(),
                device_name: name.to_owned(),
            }),
            health,
            message: message.to_owned(),
            ..DeviceHealth::default()
        }
    }

    fn key(name: &str) -> DeviceKey {
        ("p".to_owned(), name.to_owned())
    }

    #[test]
    fn reports_change_expire_and_belong_to_their_stream() {
        let t0 = Instant::now();
        let secs = |n| t0 + Duration::from_secs(n);
        let mut c = HealthCache::default();
        let only = |name: &str| BTreeSet::from([key(name)]);
        assert_eq!(c.read("d", &key("a"), t0), ("Unknown", None));

        let hot = || device("a", HEALTH_UNHEALTHY, "hot");
        assert_eq!(c.update("d", 1, vec![hot()], t0), only("a"));
        let read = ("Unhealthy", Some("hot".to_owned()));
        assert_eq!(c.read("d", &key("a"), t0), read);
        // The same report again only extends its validity.
        assert!(c.update("d", 1, vec![hot()], secs(20)).is_empty());
        assert_eq!(c.read("d", &key("a"), secs(50)), read);
        assert_eq!(c.read("d", &key("a"), secs(51)), ("Unknown", None));
        // A new message alone is a change.
        let cold = device("a", HEALTH_UNHEALTHY, "cold");
        assert_eq!(c.update("d", 1, vec![cold], secs(21)), only("a"));

        // The driver's own timeout wins over the default.
        let mut quick = device("b", HEALTH_HEALTHY, "");
        quick.health_check_timeout_seconds = 5;
        c.update("d", 1, vec![quick], secs(21));
        assert_eq!(c.read("d", &key("b"), secs(26)), ("Healthy", None));
        let now = secs(27);
        assert_eq!(c.forget("d", |r| r.expired(now)), only("b"));

        // A replacement plugin reported `a`: the old stream's end keeps it.
        c.update("d", 2, vec![hot()], now);
        assert!(c.forget("d", |r| r.stream == 1).is_empty());
        assert_eq!(c.forget("d", |r| r.stream == 2), only("a"));
        assert_eq!(c.read("d", &key("a"), now), ("Unknown", None));
    }

    #[test]
    fn a_driver_cannot_grow_the_cache_without_bound() {
        let now = Instant::now();
        let mut c = HealthCache::default();
        let many = (0..MAX_DEVICES_PER_DRIVER + 5)
            .map(|i| device(&i.to_string(), HEALTH_HEALTHY, ""))
            .collect();
        assert_eq!(c.update("d", 1, many, now).len(), MAX_DEVICES_PER_DRIVER);
        // Known devices are still updated.
        let sick = device("0", HEALTH_UNHEALTHY, "");
        assert_eq!(c.update("d", 1, vec![sick], now).len(), 1);
    }

    #[test]
    fn long_messages_are_cut_between_characters() {
        assert_eq!(truncate("x".repeat(1024)).len(), 1024);
        let cut = truncate("x".repeat(1025));
        assert_eq!(cut, format!("{}...", "x".repeat(1021)));
        // The 1021st byte is inside a two-byte character.
        let cut = truncate("\u{b0}".repeat(600));
        assert_eq!(cut, format!("{}...", "\u{b0}".repeat(510)));
    }
}
