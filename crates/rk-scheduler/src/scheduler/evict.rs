//! Victim eviction of `DefaultPreemption` (upstream `prepareCandidate`),
//! shared by pending pods and deferred resizes.

use std::time::SystemTime;

use rk_api_core::core_v1::Pod;
use rk_api_meta::Preconditions;
use rk_client_api::{
    DeleteOptions, GetOptions, NamespaceScope, ObjectRef, PatchBody, PatchOptions, RequestContext,
    ResourceObject, RkClient, Subresource,
};
use rk_scheduler_core::VictimPod;

use super::{NomineeRef, PreemptBasis, PreemptionResult, event_suffix, scheduling_equal};
use crate::objects::PodObject;
use crate::report::{
    EventRecorder, EventType, REASON_PREEMPTED, clear_nominated_node_patch,
    disruption_target_patch, pod_event,
};
use crate::translate::{is_gated, is_terminal, resize_awaits_evaluation};

/// Attempts per victim write that keeps answering `409 Conflict`.
const VICTIM_EVICT_ATTEMPTS: usize = 3;

/// Outcome of evicting one preemption victim.
enum VictimEvict {
    /// Deleted by this call.
    Deleted,
    /// Already gone (`404`, replaced UID, or already terminating).
    AlreadyGone,
    /// Preemptor became stale/cancelled before the DELETE was issued.
    Cancelled,
}

/// A preemptor as its victims were selected for it.
#[derive(Copy, Clone)]
pub(super) enum Preemptor<'a> {
    /// A pending pod.
    Pending {
        /// The pod the cycle saw.
        pod: &'a Pod,
        /// Its UID.
        uid: &'a str,
        /// The rest of what the decision depends on.
        basis: &'a PreemptBasis,
    },
    /// A bound pod whose resize the kubelet deferred.
    Resize(&'a Pod),
}

impl Preemptor<'_> {
    const fn pod(&self) -> &Pod {
        match self {
            Self::Pending { pod, .. } | Self::Resize(pod) => pod,
        }
    }

    /// `true` while `cur`, a later observation, still is the preemptor the
    /// victims were selected for.
    ///
    /// A pending pod has to be the same UID, unassigned, ungated, neither
    /// terminating nor terminal, [`scheduling_equal`] to the pod the victims
    /// were computed for and still holding the nomination and effective
    /// requests they were computed with ([`PreemptBasis::still_holds`]). A
    /// resize has to be the same generation of the same UID and still to
    /// await its evaluation.
    pub(super) fn holds(&self, cur: &Pod) -> bool {
        if cur.metadata.deletion_timestamp.is_some() || is_terminal(cur) {
            return false;
        }
        match *self {
            Self::Pending { pod, uid, basis } => {
                cur.metadata.uid == uid
                    && cur.spec.node_name.is_empty()
                    && !is_gated(cur)
                    && scheduling_equal(cur, pod)
                    && basis.still_holds(cur)
            }
            Self::Resize(pod) => {
                cur.metadata.uid == pod.metadata.uid
                    && cur.metadata.generation == pod.metadata.generation
                    && resize_awaits_evaluation(cur)
            }
        }
    }
}

/// What [`Evictor::evict_all`] did.
pub(super) struct Evictions {
    /// Keys of the victims evicted (deleted, or already gone).
    pub(super) keys: Vec<String>,
    /// Why it stopped before the last victim.
    pub(super) stopped: Option<PreemptionResult>,
}

/// The API side of evicting victims.
pub(super) struct Evictor<'a, C> {
    pub(super) client: &'a C,
    pub(super) ctx: &'a RequestContext,
    pub(super) component: &'a str,
    pub(super) events: &'a EventRecorder,
}

impl<C: RkClient> Evictor<'_, C> {
    /// Evicts `victims` from `node` one after the other and records a
    /// `Preempted` Event for each one deleted. Stops at the first failure,
    /// and as soon as `live` or the API say that `preemptor` does not need
    /// the room any more.
    pub(super) async fn evict_all(
        &self,
        victims: &[VictimPod],
        node: &str,
        preemptor: Preemptor<'_>,
        live: &impl Fn() -> bool,
    ) -> Evictions {
        let mut keys = Vec::with_capacity(victims.len());
        for v in victims {
            match self.evict(v, preemptor, live).await {
                Ok(VictimEvict::Cancelled) => {
                    return Evictions {
                        keys,
                        stopped: Some(PreemptionResult::Cancelled),
                    };
                }
                Ok(evict) => {
                    keys.push(v.key.to_string());
                    if matches!(evict, VictimEvict::Deleted) {
                        self.record_preempted(v, preemptor.pod(), node);
                    }
                }
                Err(m) => {
                    let m = format!("preempting victim {}: {m}", v.key);
                    return Evictions {
                        keys,
                        stopped: Some(PreemptionResult::Failed(m)),
                    };
                }
            }
        }
        Evictions {
            keys,
            stopped: None,
        }
    }

    fn record_preempted(&self, v: &VictimPod, preemptor: &Pod, node: &str) {
        let mut vpod = Pod::default();
        vpod.metadata.namespace.clone_from(&v.namespace);
        vpod.metadata.name.clone_from(&v.name);
        vpod.metadata.uid = v.uid.to_string();
        let m = &preemptor.metadata;
        self.events.record(pod_event(
            &vpod,
            self.component,
            EventType::Normal,
            REASON_PREEMPTED,
            "Preempting",
            &format!("Preempted by {}/{} on node {node}", m.namespace, m.name),
            event_suffix(),
        ));
    }

    /// Clears `status.nominatedNodeName` of `nominees` (UID +
    /// resourceVersion preconditions, best effort).
    pub(super) async fn clear_nominees(&self, nominees: &[NomineeRef]) {
        for n in nominees {
            let target = ObjectRef::namespaced(PodObject::gvr(), &n.namespace, &n.name);
            let body = clear_nominated_node_patch(&n.uid, &n.resource_version);
            drop(
                self.client
                    .patch_subresource(
                        self.ctx,
                        &target,
                        &Subresource::Status,
                        PatchBody::strategic_merge_patch(body),
                        &PatchOptions::default(),
                    )
                    .await,
            );
        }
    }

    /// Verifies after a `409 Conflict` whether victim `v` is confirmed absent,
    /// replaced (different UID), or already terminating (`deletionTimestamp`
    /// set). Returns `Ok(true)` if already gone/terminating, `Ok(false)` if
    /// the original UID is still active, or `Err(msg)` if the verification
    /// `GET` failed.
    async fn victim_already_gone(&self, v: &VictimPod) -> Result<bool, String> {
        match self.get_pod(&v.namespace, &v.name).await {
            Ok(Some(cur)) => {
                let gone = (!v.uid.is_empty() && cur.metadata.uid != *v.uid)
                    || cur.metadata.deletion_timestamp.is_some();
                Ok(gone)
            }
            Ok(None) => Ok(true),
            Err(m) => Err(format!("verifying victim after conflict: {m}")),
        }
    }

    /// Verifies the preemptor against the **live API** (not the informer,
    /// whose watch may lag a committed competing bind or another scheduler's
    /// nomination): `Ok(true)` only while it still [`holds`](Preemptor::holds).
    async fn preemptor_live_in_api(&self, preemptor: Preemptor<'_>) -> Result<bool, String> {
        let m = &preemptor.pod().metadata;
        match self.get_pod(&m.namespace, &m.name).await {
            Ok(cur) => Ok(cur.is_some_and(|cur| preemptor.holds(&cur))),
            Err(m) => Err(format!("verifying preemptor before victim deletion: {m}")),
        }
    }

    /// The live pod (`None`: not found).
    async fn get_pod(&self, namespace: &str, name: &str) -> Result<Option<Pod>, String> {
        let opts = GetOptions::default();
        let ns = NamespaceScope::namespaced(namespace);
        match self
            .client
            .get_typed::<PodObject>(self.ctx, ns, name, &opts)
            .await
        {
            Ok(cur) => Ok(Some(cur.0)),
            Err(e) if e.is_not_found() => Ok(None),
            Err(e) => Err(e.message().to_owned()),
        }
    }

    /// Evicts one preemption victim: `DisruptionTarget=True` status condition,
    /// revalidates the preemptor, then a graceful delete, both with a UID
    /// precondition. A `409 Conflict` is verified via `GET` and retried when
    /// the original victim UID is still active (never counted as evicted
    /// without issuing `DELETE`).
    ///
    /// Immediately before every `DELETE` the preemptor is also re-read from
    /// the live API ([`Self::preemptor_live_in_api`]): a competing bind that
    /// already committed — or a changed nomination / scheduling input — while
    /// its watch event is still delayed (the lister and the cancellation token
    /// both still look live) cancels the eviction instead of deleting a victim
    /// nobody needs evicted any more.
    async fn evict(
        &self,
        v: &VictimPod,
        preemptor: Preemptor<'_>,
        preemptor_live: &impl Fn() -> bool,
    ) -> Result<VictimEvict, String> {
        let target = ObjectRef::namespaced(PodObject::gvr(), &v.namespace, &v.name);
        let mut patched = false;
        let mut last_patch_err = String::new();
        for _ in 0..VICTIM_EVICT_ATTEMPTS {
            if !preemptor_live() {
                return Ok(VictimEvict::Cancelled);
            }
            let body = disruption_target_patch(&v.uid, self.component, SystemTime::now());
            match self
                .client
                .patch_subresource(
                    self.ctx,
                    &target,
                    &Subresource::Status,
                    PatchBody::strategic_merge_patch(body),
                    &PatchOptions::default(),
                )
                .await
            {
                Ok(_) => {
                    patched = true;
                    break;
                }
                Err(e) if e.is_not_found() => return Ok(VictimEvict::AlreadyGone),
                Err(e) if e.is_conflict() => {
                    if self.victim_already_gone(v).await? {
                        return Ok(VictimEvict::AlreadyGone);
                    }
                    last_patch_err = format!("setting DisruptionTarget: {}", e.message());
                }
                Err(e) => return Err(format!("setting DisruptionTarget: {}", e.message())),
            }
        }
        if !patched {
            return Err(last_patch_err);
        }
        let mut opts = DeleteOptions::default();
        if !v.uid.is_empty() {
            opts.preconditions = Some(Box::new(Preconditions {
                uid: Some(v.uid.to_string()),
                resource_version: None,
            }));
        }
        let mut last_del_err = String::new();
        for _ in 0..VICTIM_EVICT_ATTEMPTS {
            if !preemptor_live() || !self.preemptor_live_in_api(preemptor).await? {
                return Ok(VictimEvict::Cancelled);
            }
            match self.client.delete(self.ctx, &target, &opts).await {
                Ok(_) => return Ok(VictimEvict::Deleted),
                Err(e) if e.is_not_found() => return Ok(VictimEvict::AlreadyGone),
                Err(e) if e.is_conflict() => {
                    if self.victim_already_gone(v).await? {
                        return Ok(VictimEvict::AlreadyGone);
                    }
                    last_del_err = format!("deleting: {}", e.message());
                }
                Err(e) => return Err(format!("deleting: {}", e.message())),
            }
        }
        Err(last_del_err)
    }
}
