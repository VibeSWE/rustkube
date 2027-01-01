//! Clean-idle heartbeat and grace-timer fast paths for [`NodeLifecycleController`].

use core::time::Duration;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};

use rk_api_coordination::Lease;
use rk_client_api::RkClient;
use rk_controller_runtime::WriteSink;
use rk_informer::ObjectKey;

use super::{CLUSTER_MONITOR_KEY, Health, LeaseGate, NodeLifecycleController};

/// Updates `Health.probe` in place for a steady-state forward `Modified`
/// `kube-node-lease` renewal while the cluster is clean-idle, avoiding a full
/// `sync_cluster` enqueue every 10 s.
pub(super) fn try_fast_lease_heartbeat(
    lease: &Lease,
    clock: &rk_controller_runtime::RuntimeClock,
    clean_idle: &AtomicBool,
    lease_gate: &Mutex<Option<LeaseGate>>,
    was_all_fully_disrupted: &Mutex<bool>,
    health: &Mutex<HashMap<String, Health>>,
) -> bool {
    if !clean_idle.load(Ordering::Acquire)
        || lease_gate
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
        || *was_all_fully_disrupted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    {
        return false;
    }
    let Some(r) = lease.spec.renew_time else {
        return false;
    };
    let mut h = health.lock().unwrap_or_else(PoisonError::into_inner);
    let Some(entry) = h.get_mut(&lease.metadata.name) else {
        return false;
    };
    if entry.status != "True" || !entry.renew.is_none_or(|old| old < r) {
        return false;
    }
    entry.probe = clock.now_monotonic();
    entry.carried = Duration::ZERO;
    entry.renew = Some(r);
    true
}

impl<C, S> NodeLifecycleController<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    /// If the cluster remained clean-idle since the last `sync_cluster` and
    /// every tracked healthy node is still strictly within its grace period
    /// (because Lease renewals advanced `Health.probe` in place), re-arms the
    /// grace timer directly for the earliest remaining window without running
    /// `sync_cluster`. Returns `false` if any node's grace expired or state
    /// changed, so the caller enqueues `CLUSTER_MONITOR_KEY` immediately.
    pub(super) fn try_rearm_healthy_idle(&self) -> bool {
        if !self.clean_idle.load(Ordering::Acquire) {
            return false;
        }
        if self
            .lease_gate
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
        {
            return false;
        }
        if *self
            .was_all_fully_disrupted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
        {
            return false;
        }
        let now = self.ctx.clock.now_monotonic();
        let min_remaining = {
            let health = self.health.lock().unwrap_or_else(PoisonError::into_inner);
            if health.is_empty() {
                return false;
            }
            let mut min_rem: Option<Duration> = None;
            for entry in health.values() {
                if entry.status != "True" {
                    return false;
                }
                let since = now
                    .saturating_duration_since(entry.probe)
                    .saturating_add(entry.carried);
                if since >= entry.grace {
                    return false;
                }
                let rem = entry.grace.saturating_sub(since);
                min_rem = Some(min_rem.map_or(rem, |m| m.min(rem)));
            }
            min_rem
        };
        if !self.clean_idle.load(Ordering::Acquire) {
            return false;
        }
        if let Some(rem) = min_remaining {
            self.timer
                .schedule_after(ObjectKey::cluster(CLUSTER_MONITOR_KEY), rem);
            return true;
        }
        false
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use std::sync::Arc;

    use rk_api_coordination::Lease;
    use rk_api_core::{Node, NodeCondition};
    use rk_api_meta::{MicroTime, Time};
    use rk_client_api::mock::{MockClient, MockWatchStream};
    use rk_client_api::{
        ClientWatchEvent, ContentFormat, GroupVersionResource, NamespaceScope, ObjectRef,
        RawObject, RequestContext,
    };
    use rk_controller_runtime::{
        ControllerConfig, LiveWriteSink, ManualRuntimeClock, RuntimeClock,
    };
    use rk_informer::{InformerConfig, SharedInformerFactory, ShutdownController};

    use super::*;
    use crate::resource::Kube;
    use crate::util::ControllerContext;
    use crate::workloads::nodelifecycle::{
        NODE_LEASE_NAMESPACE, NodeLifecycleConfig, NodeLifecycleInformers, NodeObj, PodObj,
    };

    fn make_lease_raw(rv: &str, secs: i64) -> RawObject {
        let mut l = Lease::default();
        l.metadata.name = "node-1".to_owned();
        l.metadata.namespace = NODE_LEASE_NAMESPACE.to_owned();
        l.metadata.uid = "uid-lease-1".to_owned();
        l.metadata.resource_version = rv.to_owned();
        l.spec.renew_time = Some(MicroTime::from_unix(secs, 0));
        let body = crate::resource::encode_message(&l, ContentFormat::Json).unwrap();
        RawObject::from_body(body).with_resource_version(rv)
    }

    #[tokio::test]
    async fn healthy_lease_renewals_update_probe_without_rerunning_sync_cluster() {
        let client = MockClient::default();
        let clock = ManualRuntimeClock::with_offsets(Duration::ZERO, 1_000);
        let rt_clock = RuntimeClock::Manual(Arc::clone(&clock));

        let mut n = Node::default();
        n.metadata.name = "node-1".to_owned();
        n.metadata.uid = "uid-node-1".to_owned();
        n.metadata.resource_version = "1".to_owned();
        n.status.conditions.push(NodeCondition {
            type_: "Ready".to_owned(),
            status: "True".to_owned(),
            last_heartbeat_time: Time::from_unix_seconds(1_000),
            ..NodeCondition::default()
        });
        let node_ref = ObjectRef::cluster(GroupVersionResource::new("", "v1", "nodes"), "node-1");
        let node_body = crate::resource::encode_message(&n, ContentFormat::Json).unwrap();
        client
            .seed_object(
                &node_ref,
                RawObject::from_body(node_body).with_resource_version("1"),
            )
            .unwrap();

        let lease_ref = ObjectRef::namespaced(
            GroupVersionResource::new("coordination.k8s.io", "v1", "leases"),
            NODE_LEASE_NAMESPACE,
            "node-1",
        );
        client
            .seed_object(&lease_ref, make_lease_raw("2", 1_000))
            .unwrap();

        let (_node_wh, node_ws) = MockWatchStream::pair();
        let (_pod_wh, pod_ws) = MockWatchStream::pair();
        let (lease_wh, lease_ws) = MockWatchStream::pair();
        client.enqueue_watch(node_ws);
        client.enqueue_watch(pod_ws);
        // MockClient assigns streams in request order, but the factory starts
        // informers concurrently. Give the Lease informer its own watch queue.
        let lease_client = MockClient::default();
        lease_client
            .seed_object(&lease_ref, make_lease_raw("2", 1_000))
            .unwrap();
        lease_client.enqueue_watch(lease_ws);
        let lease_factory = SharedInformerFactory::new(lease_client);

        let factory = SharedInformerFactory::new(client.clone());
        let inf = NodeLifecycleInformers {
            nodes: factory.informer::<NodeObj>().unwrap(),
            pods: factory.informer::<PodObj>().unwrap(),
            leases: lease_factory
                .informer_with::<Kube<Lease>>(
                    InformerConfig::default()
                        .with_scope(NamespaceScope::namespaced(NODE_LEASE_NAMESPACE.to_owned())),
                )
                .unwrap(),
        };
        let sink = LiveWriteSink::new(client.clone());
        let ctx = ControllerContext::new(client.clone(), sink, RequestContext::default(), rt_clock);
        let cfg = NodeLifecycleConfig {
            grace_period: Duration::from_secs(40),
            ..NodeLifecycleConfig::default()
        };
        let ctrl = NodeLifecycleController::new(ctx, &inf, cfg)
            .into_controller(ControllerConfig::default(), &inf)
            .unwrap();
        let inf_handle = factory.start().unwrap();
        let lease_handle = lease_factory.start().unwrap();
        let stop = ShutdownController::new();
        let run_ctrl = Arc::clone(&ctrl);
        let sig = stop.signal();
        let task = tokio::spawn(async move { run_ctrl.run(sig).await });

        let wait_until = tokio::time::Instant::now() + Duration::from_secs(5);
        while !ctrl.reconciler().clean_idle.load(Ordering::Acquire) {
            assert!(tokio::time::Instant::now() < wait_until);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let baseline_runs = ctrl.reconciler().sync_cluster_runs.load(Ordering::Relaxed);
        assert!(baseline_runs >= 1);

        for (i, rv) in [(10_u64, "3"), (20, "4"), (30, "5")] {
            clock.advance(Duration::from_secs(10));
            let raw = make_lease_raw(rv, 1_000 + i64::try_from(i).unwrap());
            client.seed_object(&lease_ref, raw.clone()).unwrap();
            assert!(lease_wh.push_event(ClientWatchEvent::Modified(raw)));
            // The manual clock must not outrun the asynchronous watch handler.
            let expected = MicroTime::from_unix(1_000 + i64::try_from(i).unwrap(), 0);
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    let observed = ctrl
                        .reconciler()
                        .health
                        .lock()
                        .unwrap()
                        .get("node-1")
                        .and_then(|entry| entry.renew);
                    if observed == Some(expected) {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("lease renewal was not observed");
        }
        // Cross initial 40s timer (t=50s, 20s after last renewal at t=30s): re-arms in place.
        clock.advance(Duration::from_secs(20));
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(
            ctrl.reconciler().sync_cluster_runs.load(Ordering::Relaxed),
            baseline_runs
        );
        // Stop renewing: t=69s (39s since t=30s) still idle, t=70s (40s) fires sync_cluster.
        clock.advance(Duration::from_secs(19));
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(
            ctrl.reconciler().sync_cluster_runs.load(Ordering::Relaxed),
            baseline_runs
        );
        clock.advance(Duration::from_secs(1));
        let expire_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while ctrl.reconciler().sync_cluster_runs.load(Ordering::Relaxed) <= baseline_runs {
            assert!(tokio::time::Instant::now() < expire_deadline);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        stop.shutdown();
        drop(task.await);
        inf_handle.shutdown_and_join().await;
        lease_handle.shutdown_and_join().await;
    }
}
