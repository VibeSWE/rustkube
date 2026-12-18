//! `MutableCSINodeAllocatableCount` (KEP-...): refresh a registered CSI
//! driver's `NodeGetInfo.max_volumes_per_node` from
//! `CSIDriver.spec.nodeAllocatableUpdatePeriodSeconds` and republish it into
//! `CSINode.spec.drivers[].allocatable.count`.
//!
//! The node identity may list / watch `storage.k8s.io/v1` `CSIDriver`s
//! (upstream Node authorizer `READ` grant). A CSIDriver watch keeps the
//! configured periods current; each registered driver whose CSIDriver sets
//! a period `>= 10s` gets a periodic timer that calls `NodeGetInfo` with a
//! bounded timeout and updates the registry in place
//! ([`CsiPluginRegistry::update_max_volumes_per_node`]), which wakes the
//! reconcile loop so `plan_csi_drivers` updates the `CSINode` entry.
//! Removing the CSIDriver, clearing the period or deregistering the driver
//! cancels its timer; [`AllocatableRefresh::request`] triggers an immediate
//! refresh (the kubelet calls it when a `VolumeAttachment` hits
//! `RESOURCE_EXHAUSTED`).

use std::collections::{BTreeMap, BTreeSet};
use std::future::pending;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rk_api_storage::CSIDriver;
use rk_client_api::{
    ClientWatchEvent, ListOptions, NamespaceScope, RequestContext, RkClient, WatchOptions,
    WatchStream,
};
use rk_controller_manager::Kube;
use rk_csi_node::{CsiPluginRegistry, RegisteredCsiDriver};
use tokio::sync::broadcast;

use crate::log;

/// Minimum `CSIDriver.spec.nodeAllocatableUpdatePeriodSeconds` accepted by
/// `rk-api-storage` validation.
pub(crate) const MIN_UPDATE_PERIOD_SECS: i64 = 10;

/// Shared trigger + observed-period state between the reconcile loop, the
/// CSIDriver watch and the kubelet's immediate-refresh requests.
#[derive(Clone)]
pub struct AllocatableRefresh {
    inner: Arc<RefreshInner>,
}

struct RefreshInner {
    /// Driver name -> configured period seconds (`None`: refresh disabled).
    periods: Mutex<BTreeMap<String, Option<i64>>>,
    /// Drivers requested for an immediate refresh.
    requested: Mutex<BTreeSet<String>>,
    /// Whether every driver with a configured period was requested.
    refresh_all: AtomicBool,
    wake: tokio::sync::Notify,
}

impl core::fmt::Debug for AllocatableRefresh {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AllocatableRefresh").finish_non_exhaustive()
    }
}

impl Default for AllocatableRefresh {
    fn default() -> Self {
        Self::new()
    }
}

impl AllocatableRefresh {
    /// New, empty refresh state.
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Arc::new(RefreshInner {
                periods: Mutex::new(BTreeMap::new()),
                requested: Mutex::new(BTreeSet::new()),
                refresh_all: AtomicBool::new(false),
                wake: tokio::sync::Notify::new(),
            }),
        }
    }

    /// Requests an immediate `NodeGetInfo` refresh of `driver` (or of every
    /// driver with a configured update period when `None`).
    pub fn request(&self, driver: Option<&str>) {
        match driver {
            Some(name) if !name.is_empty() => {
                self.inner
                    .requested
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(name.to_owned());
            }
            _ => self.inner.refresh_all.store(true, Ordering::SeqCst),
        }
        self.inner.wake.notify_one();
    }

    fn period_of(&self, driver: &str) -> Option<i64> {
        self.inner
            .periods
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(driver)
            .copied()
            .flatten()
    }

    /// Test-only view of the period the CSIDriver watch has observed.
    #[cfg(test)]
    pub(crate) fn observed_period(&self, driver: &str) -> Option<i64> {
        self.period_of(driver)
    }

    fn set_periods(&self, periods: BTreeMap<String, Option<i64>>) {
        *self
            .inner
            .periods
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = periods;
        self.inner.wake.notify_one();
    }

    fn take_requests(&self) -> (bool, BTreeSet<String>) {
        let all = self.inner.refresh_all.swap(false, Ordering::SeqCst);
        let requested = core::mem::take(
            &mut *self
                .inner
                .requested
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        );
        (all, requested)
    }

    async fn wait(&self) {
        self.inner.wake.notified().await;
    }
}

fn period_seconds(spec: &CSIDriver) -> Option<i64> {
    spec.spec
        .node_allocatable_update_period_seconds
        .filter(|&p| p >= MIN_UPDATE_PERIOD_SECS)
}

/// Keeps [`AllocatableRefresh`]'s observed CSIDriver periods in sync via a
/// list + watch loop. Never returns; aborted with the sync loop.
pub(crate) async fn watch_csi_drivers<C>(
    client: C,
    ctx: RequestContext,
    refresh: AllocatableRefresh,
    call_timeout: Duration,
    resync: Duration,
) where
    C: RkClient + Clone + Send + Sync + 'static,
{
    // 12 × 10 s default resync = 120 s (2× the server's 60 s bookmark interval),
    // so quiet clusters stay connected on bookmarks instead of re-listing every 30 s.
    const WATCH_IDLE_RESYNCS: u32 = 12;
    const WATCH_LIFETIME: Duration = Duration::from_secs(300);
    const RETRY_INITIAL: Duration = Duration::from_secs(1);
    let idle = resync * WATCH_IDLE_RESYNCS;
    let retry_initial = RETRY_INITIAL.min(resync.max(Duration::from_millis(1)));
    let mut retry = retry_initial;
    // Confirmed revision watermark: populated ONLY from a successful `LIST` or
    // a `Bookmark` event (never from individual object events, which can sit
    // mid-batch while `WatchCursor::rev_has_more()` is true). `None` forces a
    // full authoritative `LIST` before opening a watch.
    let mut confirmed_rv: Option<String> = None;
    loop {
        if confirmed_rv.is_none() {
            let list_opts = ListOptions::default();
            let list =
                client.list_typed::<Kube<CSIDriver>>(&ctx, NamespaceScope::Cluster, &list_opts);
            match tokio::time::timeout(call_timeout, list).await {
                Ok(Ok(list)) if !list.metadata.resource_version.is_empty() => {
                    confirmed_rv = Some(list.metadata.resource_version);
                    let periods = list
                        .items
                        .into_iter()
                        .map(|d| (d.0.metadata.name.clone(), period_seconds(&d.0)))
                        .collect();
                    refresh.set_periods(periods);
                }
                _ => {
                    // Never open an incremental watch without an authoritative
                    // baseline `LIST` (otherwise a driver deleted while
                    // disconnected could stay cached indefinitely).
                    tokio::time::sleep(retry).await;
                    retry = (retry * 2).min(resync);
                    continue;
                }
            }
        }
        let Some(rv) = confirmed_rv.as_deref() else {
            continue;
        };
        let watch_opts = WatchOptions::from_resource_version(rv);
        let watch =
            client.watch_typed::<Kube<CSIDriver>>(&ctx, NamespaceScope::Cluster, &watch_opts);
        match tokio::time::timeout(call_timeout, watch).await {
            Ok(Ok(mut stream)) => {
                retry = retry_initial;
                let end = tokio::time::Instant::now() + WATCH_LIFETIME;
                loop {
                    let until = end.min(tokio::time::Instant::now() + idle);
                    match tokio::time::timeout_at(until, stream.next_event()).await {
                        Ok(Some(Ok(ClientWatchEvent::Bookmark {
                            resource_version, ..
                        }))) => {
                            if !resource_version.is_empty() {
                                confirmed_rv = Some(resource_version);
                            }
                        }
                        Ok(Some(Ok(ClientWatchEvent::Error(_)) | Err(_))) => {
                            confirmed_rv = None;
                            break;
                        }
                        Ok(Some(Ok(event))) => {
                            if let Some(obj) = event.object() {
                                let name = obj.0.metadata.name.clone();
                                let mut periods = refresh
                                    .inner
                                    .periods
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner);
                                if matches!(event, ClientWatchEvent::Deleted(_)) {
                                    periods.remove(&name);
                                } else {
                                    periods.insert(name, period_seconds(&obj.0));
                                }
                                drop(periods);
                                refresh.inner.wake.notify_one();
                            }
                        }
                        Ok(None) | Err(_) => break,
                    }
                }
            }
            Ok(Err(e)) if e.is_gone() => confirmed_rv = None,
            Ok(Err(_)) | Err(_) => {}
        }
        tokio::time::sleep(retry).await;
        retry = (retry * 2).min(resync);
    }
}

struct Schedule {
    period: Duration,
    next: tokio::time::Instant,
}

/// Periodic `NodeGetInfo` refresh loop. Never returns; aborted with the
/// sync loop.
pub(crate) async fn refresh_loop(
    registry: CsiPluginRegistry,
    refresh: AllocatableRefresh,
    call_timeout: Duration,
    tick_override: Option<Duration>,
) {
    let mut registry_events = registry.subscribe();
    let mut schedules: BTreeMap<String, Schedule> = BTreeMap::new();
    loop {
        let now = tokio::time::Instant::now();
        let drivers: BTreeMap<String, Arc<RegisteredCsiDriver>> = registry.snapshot().drivers;
        schedules.retain(|name, _| drivers.contains_key(name));
        for name in drivers.keys() {
            let desired = refresh
                .period_of(name)
                .and_then(|secs| u64::try_from(secs).ok())
                .map(|secs| tick_override.unwrap_or_else(|| Duration::from_secs(secs)));
            match (desired, schedules.get_mut(name)) {
                (Some(period), Some(s)) if s.period == period => {}
                (Some(period), Some(s)) => {
                    s.period = period;
                    s.next = now + period;
                }
                (Some(period), None) => {
                    schedules.insert(
                        name.clone(),
                        Schedule {
                            period,
                            next: now + period,
                        },
                    );
                }
                (None, Some(_)) => {
                    schedules.remove(name);
                }
                (None, None) => {}
            }
        }
        let (all, requested) = refresh.take_requests();
        if all {
            for schedule in schedules.values_mut() {
                schedule.next = now;
            }
        } else {
            for name in requested {
                if let Some(schedule) = schedules.get_mut(&name) {
                    schedule.next = now;
                }
            }
        }
        let due: Vec<String> = schedules
            .iter()
            .filter(|(_, s)| s.next <= now)
            .map(|(name, _)| name.clone())
            .collect();
        for name in due {
            let Some(driver) = registry.get(&name) else {
                schedules.remove(&name);
                continue;
            };
            let Some(period) = schedules.get(&name).map(|s| s.period) else {
                continue;
            };
            let result = tokio::time::timeout(call_timeout, driver.client.node_get_info()).await;
            match result {
                Ok(Ok(info)) => {
                    let max = (info.max_volumes_per_node > 0).then_some(info.max_volumes_per_node);
                    let changed = registry.update_max_volumes_per_node(&name, max);
                    if changed {
                        log::info(
                            "csi-node-sync",
                            "allocatable_refresh",
                            format!(
                                "node={} driver={} max_volumes_per_node={:?}",
                                log::quote_value(&driver.node_id),
                                log::quote_value(&name),
                                max
                            ),
                        );
                    }
                }
                Ok(Err(e)) => log_allocatable_failure(&name, e.message()),
                Err(_) => log_allocatable_failure(&name, "NodeGetInfo timed out"),
            }
            let next = tokio::time::Instant::now() + period;
            if let Some(schedule) = schedules.get_mut(&name) {
                schedule.next = next;
            }
        }
        let next_deadline = schedules.values().map(|s| s.next).min();
        let sleep = async {
            match next_deadline {
                Some(deadline) => tokio::time::sleep_until(deadline).await,
                None => pending::<()>().await,
            }
        };
        tokio::select! {
            () = sleep => {}
            () = refresh.wait() => {}
            event = registry_events.recv() => {
                if matches!(event, Err(broadcast::error::RecvError::Closed)) {
                    return;
                }
            }
        }
    }
}

fn log_allocatable_failure(driver: &str, error: &str) {
    log::warn(
        "csi-node-sync",
        "allocatable_refresh_failed",
        format!(
            "driver={} error={}",
            log::quote_value(driver),
            log::quote_value(error)
        ),
    );
}

#[cfg(test)]
#[path = "allocatable_watch_tests.rs"]
mod watch_tests;
