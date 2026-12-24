//! `SchedulerEvaluationCompleted` / `DeferredPodResize` (upstream v1.38
//! `InPlacePodVerticalScalingSchedulerPreemption`): the scheduler reports on
//! the pod that it could not make room for a deferred resize and leaves the
//! pod alone from then on. The kubelet takes that condition away, so that the
//! scheduler tries again, once the resize is no longer `Deferred` or the
//! kubelet evaluated it again and still found no room.

use std::sync::PoisonError;

use rk_api_core::core_v1 as v1;
use rk_client_api::RkClient;

use super::{StatusManager, status_by_kubelet_equal};
use crate::allocation::REASON_DEFERRED;

pub(super) fn is_evaluation(c: &v1::PodCondition) -> bool {
    c.type_ == "SchedulerEvaluationCompleted" && c.reason == "DeferredPodResize"
}

/// Whether the resize of the pod with this (kubelet's own) status is
/// `Deferred`: only then a scheduler result about it holds.
pub(super) fn resize_deferred(local: &v1::PodStatus) -> bool {
    let conditions = &local.conditions;
    conditions
        .iter()
        .any(|c| c.type_ == "PodResizePending" && c.reason == REASON_DEFERRED)
}

/// [`status_by_kubelet_equal`] of what is in the API: it also differs when
/// it still has a scheduler result the kubelet has to take away.
pub(super) fn api_equal(api: &v1::PodStatus, local: &v1::PodStatus, owns_dt: bool) -> bool {
    (resize_deferred(local) || !api.conditions.iter().any(is_evaluation))
        && status_by_kubelet_equal(api, local, owns_dt)
}

impl<C: RkClient> StatusManager<C> {
    /// Upstream `ClearSchedulerEvaluationCompletedCondition`: the kubelet
    /// evaluated the deferred resize of `uid` again. The next delivery (now
    /// due) removes the scheduler's result, if there is one.
    pub(crate) fn clear_scheduler_evaluation(&self, uid: &str) {
        {
            let mut local = self.local.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(e) = local.get_mut(uid).filter(|e| !e.gone) else {
                return;
            };
            let evaluated = self
                .foreign
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(uid)
                .is_some_and(|snap| {
                    let mut conditions = snap.conditions.iter();
                    conditions.any(|c| is_evaluation(c) && c.status == "True")
                });
            if !evaluated {
                return;
            }
            e.drop_evaluation = true;
            e.reconcile = true;
            e.failures = 0;
            e.retry_at = None;
        }
        // The shortcut for an unchanged status must not skip the delivery.
        self.last
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(uid.to_owned(), None);
        self.publish_wake.notify_one();
    }

    /// Removes the scheduler's result from `next`, the status of `uid` about
    /// to be written. `true` when a re-evaluation asked for it
    /// ([`Self::evaluation_dropped`] once written).
    pub(super) fn drop_evaluation(&self, uid: &str, next: &mut v1::PodStatus) -> bool {
        let asked = self
            .local
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(uid)
            .is_some_and(|e| e.drop_evaluation);
        if asked || !resize_deferred(next) {
            next.conditions.retain(|c| !is_evaluation(c));
        }
        asked
    }

    /// The status without the scheduler's result is in the API.
    pub(super) fn evaluation_dropped(&self, uid: &str) {
        let mut local = self.local.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(e) = local.get_mut(uid) {
            e.drop_evaluation = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rk_client_api::RequestContext;

    use super::*;
    use crate::api::{PodObj, Typed};
    use crate::fake::FakeApiServer;

    fn condition(ty: &str, reason: &str, generation: i64) -> v1::PodCondition {
        v1::PodCondition {
            type_: ty.to_owned(),
            status: "True".to_owned(),
            reason: reason.to_owned(),
            observed_generation: generation,
            ..v1::PodCondition::default()
        }
    }

    fn evaluated(pod: &v1::Pod) -> bool {
        pod.status.conditions.iter().any(is_evaluation)
    }

    struct Fixture {
        api: FakeApiServer,
        sm: StatusManager<FakeApiServer>,
        uid: String,
    }

    impl Fixture {
        /// A running pod with a deferred resize, delivered.
        async fn deferred() -> Self {
            let api = FakeApiServer::new(Arc::new(crate::clock::SystemClock));
            let mut p = v1::Pod::default();
            p.metadata.name = "p".to_owned();
            p.metadata.namespace = "default".to_owned();
            p.spec.node_name = "n1".to_owned();
            p.spec.containers = Some(vec![v1::Container {
                name: "c".to_owned(),
                ..v1::Container::default()
            }]);
            let live = api.create(&p).unwrap();
            let ctx = RequestContext::new(rk_client_api::Identity::node("n1").unwrap());
            let sm = StatusManager::new(Arc::new(api.clone()), ctx);
            let uid = live.metadata.uid.clone();
            let f = Self { api, sm, uid };
            f.report(vec![condition("PodResizePending", REASON_DEFERRED, 2)])
                .await;
            f
        }

        fn live(&self) -> Arc<PodObj> {
            Arc::new(Typed(self.api.get::<v1::Pod>("default", "p").unwrap()))
        }

        /// The kubelet computes a status with `conditions` and delivers it.
        async fn report(&self, conditions: Vec<v1::PodCondition>) {
            let status = v1::PodStatus {
                phase: "Running".to_owned(),
                conditions,
                ..v1::PodStatus::default()
            };
            self.sm.set_pod_status(&self.live(), &status, false);
            Box::pin(self.sm.publish(&self.uid)).await.unwrap();
        }

        /// The scheduler reports that it found no room.
        fn evaluate(&self) {
            let mut p = self.live().0.clone();
            p.status.conditions.push(condition(
                "SchedulerEvaluationCompleted",
                "DeferredPodResize",
                0,
            ));
            self.sm
                .observe_api(&self.api.force_update_status(&p).unwrap());
        }
    }

    /// Upstream `TestClearSchedulerEvaluationCompletedCondition`: the result
    /// stays while the resize is deferred, goes when the kubelet evaluated it
    /// again, and a later result is kept again.
    #[tokio::test]
    async fn a_reevaluation_removes_the_scheduler_result_once() {
        let f = Box::pin(Fixture::deferred()).await;
        f.sm.clear_scheduler_evaluation(&f.uid);
        assert!(f.sm.delivered(&f.uid), "nothing to remove yet");

        f.evaluate();
        Box::pin(f.sm.publish(&f.uid)).await.unwrap();
        assert!(evaluated(&f.live()), "still deferred");

        f.sm.clear_scheduler_evaluation(&f.uid);
        assert!(!f.sm.delivered(&f.uid));
        Box::pin(f.sm.publish(&f.uid)).await.unwrap();
        let live = f.live();
        assert!(!evaluated(&live));
        assert!(resize_deferred(&live.status), "only that condition");
        f.sm.observe_api(&live);
        assert!(f.sm.delivered(&f.uid));

        f.evaluate();
        Box::pin(f.sm.publish(&f.uid)).await.unwrap();
        assert!(evaluated(&f.live()), "one removal per evaluation");
    }

    /// Upstream `TestMergePodStatus` "SchedulerEvaluationCompleted": without
    /// a deferred resize the result goes with the status that says so, and
    /// one written later is drift.
    #[tokio::test]
    async fn the_scheduler_result_goes_with_the_deferred_resize() {
        let f = Box::pin(Fixture::deferred()).await;
        f.evaluate();
        f.report(vec![condition("PodResizeInProgress", "", 2)])
            .await;
        assert!(!evaluated(&f.live()), "accepted");

        f.evaluate();
        assert!(!f.sm.delivered(&f.uid), "late scheduler write is drift");
        Box::pin(f.sm.publish(&f.uid)).await.unwrap();
        assert!(!evaluated(&f.live()));
        f.sm.observe_api(&f.live());
        assert!(f.sm.delivered(&f.uid), "and settles");
    }

    /// Upstream v1.38 `isPodStatusByKubeletEqual`: another generation of the
    /// same condition is a new status.
    #[test]
    fn the_condition_generation_is_compared() {
        let status = |generation| v1::PodStatus {
            conditions: vec![condition("PodResizeInProgress", "", generation)],
            ..v1::PodStatus::default()
        };
        assert!(status_by_kubelet_equal(&status(2), &status(2), false));
        assert!(!status_by_kubelet_equal(&status(2), &status(3), false));
    }
}
