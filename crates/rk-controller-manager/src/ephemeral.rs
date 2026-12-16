//! Ephemeral volume controller (upstream
//! `pkg/controller/volume/ephemeral/controller.go`, v1.37.3).
//!
//! For every pod volume with `ephemeral.volumeClaimTemplate`, creates the
//! `PersistentVolumeClaim` `<pod>-<volume>` in the pod's namespace from the
//! template (its labels, annotations and spec), owned by the pod
//! (`controller: true`, `blockOwnerDeletion: true`) so the garbage collector
//! removes it with the pod.
//!
//! * A pod already being deleted is ignored (upstream `syncHandler`).
//! * An existing claim of that name that the pod does not control
//!   ([`rk_volume_binding::claim_is_for_pod`], upstream `VolumeIsForPod`) is
//!   a conflict: a `Warning` `FailedBinding` event on the pod and a retry
//!   (the pod cannot start until the claim is removed).
//! * A failed create emits the same event and retries.
//! * Pods are queued on add / update when they carry an ephemeral volume;
//!   deleting a claim requeues every pod whose ephemeral claim has that name
//!   (upstream `onPVCDelete` through the pod-by-claim index).

use std::sync::Arc;

use rk_api_core::{PersistentVolumeClaim, Pod, Volume};
use rk_client_api::{CreateOptions, RkClient};
use rk_controller_runtime::{
    Controller, ControllerConfig, ControllerError, ReconcileAction, ReconcileContext, Reconciler,
    WriteSink,
};
use rk_informer::{IndexDef, InformerEvent, Lister, ObjectKey, SharedIndexInformer};
use rk_volume_binding::{claim_is_for_pod, pod_claim_names};

use crate::resource::Kube;
use crate::util::{ControllerContext, new_controller_ref, object_ref};

type PodObj = Kube<Pod>;
type PvcObj = Kube<PersistentVolumeClaim>;

/// Upstream controller name (event source component).
pub const CONTROLLER_NAME: &str = "ephemeral-volume-controller";
/// Upstream `events.FailedBinding`.
pub const REASON_FAILED_BINDING: &str = "FailedBinding";
/// Pod index: `<namespace>/<claim>` of every generic ephemeral claim.
pub const POD_EPHEMERAL_CLAIM_INDEX: &str = "rk-ephemeral-claim";

/// `ephemeral.VolumeClaimName`: `<pod>-<volume>`.
#[must_use]
pub fn volume_claim_name(pod: &Pod, vol: &Volume) -> String {
    format!("{}-{}", pod.metadata.name, vol.name)
}

/// `true` when the pod has at least one generic ephemeral volume.
#[must_use]
pub fn has_ephemeral_volume(pod: &Pod) -> bool {
    pod.spec
        .volumes
        .iter()
        .any(|v| v.volume_source.ephemeral.is_some())
}

/// The claim upstream `handleVolume` creates for `vol` (`None` when the
/// volume is not a generic ephemeral volume with a claim template).
#[must_use]
pub fn claim_for(pod: &Pod, vol: &Volume) -> Option<PersistentVolumeClaim> {
    let template = vol
        .volume_source
        .ephemeral
        .as_deref()?
        .volume_claim_template
        .as_deref()?;
    let mut pvc = PersistentVolumeClaim::default();
    pvc.metadata.name = volume_claim_name(pod, vol);
    pvc.metadata.namespace.clone_from(&pod.metadata.namespace);
    pvc.metadata.owner_references = vec![new_controller_ref(pod)];
    pvc.metadata.labels.clone_from(&template.metadata.labels);
    pvc.metadata
        .annotations
        .clone_from(&template.metadata.annotations);
    pvc.spec.clone_from(&template.spec);
    Some(pvc)
}

/// Ephemeral volume reconciler (keyed by pod).
pub struct EphemeralVolumeController<C, S> {
    ctx: ControllerContext<C, S>,
    pods: Lister<PodObj>,
    pvcs: Lister<PvcObj>,
}

impl<C, S> core::fmt::Debug for EphemeralVolumeController<C, S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EphemeralVolumeController")
            .finish_non_exhaustive()
    }
}

impl<C, S> EphemeralVolumeController<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    /// Creates the reconciler over the shared Pod and PVC caches.
    #[must_use]
    pub fn new(
        ctx: ControllerContext<C, S>,
        pods: &SharedIndexInformer<PodObj>,
        pvcs: &SharedIndexInformer<PvcObj>,
    ) -> Self {
        Self {
            ctx,
            pods: pods.lister(),
            pvcs: pvcs.lister(),
        }
    }

    /// Builds the informer-wired [`Controller`].
    pub fn into_controller(
        self,
        config: ControllerConfig,
        pods: &SharedIndexInformer<PodObj>,
        pvcs: &SharedIndexInformer<PvcObj>,
    ) -> Result<Controller<ObjectKey, Self>, ControllerError> {
        // A shared informer may already carry the index (another manager
        // term); otherwise a claim deletion falls back to a full scan.
        let indexed = IndexDef::new(POD_EPHEMERAL_CLAIM_INDEX, |p: &PodObj, out| {
            for c in pod_claim_names(p).into_iter().filter(|c| c.ephemeral) {
                out.push(format!("{}/{}", p.metadata.namespace, c.claim));
            }
        })
        .is_ok_and(|def| {
            pods.add_index(def).is_ok()
                || pods
                    .lister()
                    .by_index(POD_EPHEMERAL_CLAIM_INDEX, "")
                    .is_ok()
        });
        let pod_lister = pods.lister();
        let ctrl = Controller::new(self, config)?;
        ctrl.watch_informer(pods, |ev: &InformerEvent<PodObj>| match ev {
            InformerEvent::Deleted(_) => None,
            ev => {
                let p = ev.object();
                (p.metadata.deletion_timestamp.is_none() && has_ephemeral_volume(p))
                    .then(|| ObjectKey::namespaced(&p.metadata.namespace, &p.metadata.name))
            }
        });
        ctrl.watch_informer_many(pvcs, move |ev: &InformerEvent<PvcObj>| {
            let InformerEvent::Deleted(pvc) = ev else {
                return Vec::new();
            };
            let (ns, name) = (&pvc.metadata.namespace, &pvc.metadata.name);
            let pods = if indexed {
                pod_lister
                    .by_index(POD_EPHEMERAL_CLAIM_INDEX, &format!("{ns}/{name}"))
                    .unwrap_or_default()
            } else {
                pod_lister
                    .list_all()
                    .into_iter()
                    .filter(|p| {
                        p.metadata.namespace == *ns
                            && pod_claim_names(p)
                                .iter()
                                .any(|c| c.ephemeral && c.claim == *name)
                    })
                    .collect()
            };
            pods.iter()
                .map(|p| ObjectKey::namespaced(&p.metadata.namespace, &p.metadata.name))
                .collect()
        });
        Ok(ctrl)
    }

    /// Upstream `syncHandler`.
    async fn sync(&self, ns: &str, name: &str) -> Result<ReconcileAction, ControllerError> {
        let Some(pod) = self.pods.get(ns, name) else {
            return Ok(ReconcileAction::Done);
        };
        if pod.metadata.deletion_timestamp.is_some() {
            return Ok(ReconcileAction::Done);
        }
        for vol in &pod.spec.volumes {
            if let Err(msg) = self.handle_volume(&pod, vol).await {
                self.ctx.emit_event(
                    CONTROLLER_NAME,
                    object_ref::<Pod>(&pod),
                    "Warning",
                    REASON_FAILED_BINDING,
                    format!("ephemeral volume {}: {msg}", vol.name),
                );
                return Err(ControllerError::reconcile(format!(
                    "pod {ns}/{name}, ephemeral volume {}: {msg}",
                    vol.name
                )));
            }
        }
        Ok(ReconcileAction::Done)
    }

    /// Upstream `handleVolume`.
    async fn handle_volume(&self, pod: &Arc<PodObj>, vol: &Volume) -> Result<(), String> {
        let Some(claim) = claim_for(pod, vol) else {
            return Ok(());
        };
        let ns = &pod.metadata.namespace;
        if let Some(existing) = self.pvcs.get(ns, &claim.metadata.name) {
            if claim_is_for_pod(pod, &existing) {
                return Ok(());
            }
            return Err(format!(
                "PVC {ns}/{} was not created for pod {ns}/{} (pod is not owner)",
                claim.metadata.name, pod.metadata.name
            ));
        }
        let name = claim.metadata.name.clone();
        self.ctx
            .sink
            .create_typed(
                &self.ctx.request,
                &Kube::new(claim),
                &CreateOptions::default(),
            )
            .await
            .map(drop)
            .map_err(|e| format!("create PVC {name}: {e}"))
    }
}

impl<C, S> Reconciler<ObjectKey> for EphemeralVolumeController<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    async fn reconcile(
        &self,
        key: ObjectKey,
        _ctx: &ReconcileContext,
    ) -> Result<ReconcileAction, ControllerError> {
        self.sync(key.namespace(), key.name()).await
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use std::collections::BTreeMap;

    use rk_api_core::{EphemeralVolumeSource, PersistentVolumeClaimTemplate, VolumeSource};

    use super::*;

    fn eph_volume(name: &str, template: bool) -> Volume {
        let mut t = PersistentVolumeClaimTemplate::default();
        t.metadata.labels = Some(BTreeMap::from([("app".to_owned(), "db".to_owned())]));
        t.metadata.annotations = Some(BTreeMap::from([("a".to_owned(), "b".to_owned())]));
        t.spec.storage_class_name = Some("fast".to_owned());
        Volume {
            name: name.to_owned(),
            volume_source: VolumeSource {
                ephemeral: Some(Box::new(EphemeralVolumeSource {
                    volume_claim_template: template.then(|| Box::new(t)),
                })),
                ..VolumeSource::default()
            },
        }
    }

    fn pod(vols: Vec<Volume>) -> Pod {
        let mut p = Pod::default();
        p.metadata.name = "foo".to_owned();
        p.metadata.namespace = "my-namespace".to_owned();
        p.metadata.uid = "uid-foo".to_owned();
        p.spec.volumes = vols;
        p
    }

    /// Ported from upstream `TestSyncHandler` "create" / "no-such-pod"
    /// expectations: the generated claim's name, owner and template copy.
    #[test]
    fn claim_is_generated_from_the_template_and_owned_by_the_pod() {
        let p = pod(vec![eph_volume("my-volume", true)]);
        let pvc = claim_for(&p, &p.spec.volumes[0]).unwrap();
        assert_eq!(pvc.metadata.name, "foo-my-volume");
        assert_eq!(pvc.metadata.namespace, "my-namespace");
        let owner = &pvc.metadata.owner_references[0];
        assert_eq!(
            (owner.kind.as_str(), owner.name.as_str(), owner.uid.as_str()),
            ("Pod", "foo", "uid-foo")
        );
        assert_eq!(owner.controller, Some(true));
        assert_eq!(owner.block_owner_deletion, Some(true));
        assert_eq!(pvc.metadata.label("app"), Some("db"));
        assert_eq!(
            pvc.metadata.annotations.as_ref().unwrap().get("a").unwrap(),
            "b"
        );
        assert_eq!(pvc.spec.storage_class_name.as_deref(), Some("fast"));
        assert!(claim_is_for_pod(&p, &pvc));
        // A foreign claim of the same name is a conflict (upstream
        // "create-with-conflict").
        let mut foreign = pvc;
        foreign.metadata.owner_references[0].uid = "someone-else".to_owned();
        assert!(!claim_is_for_pod(&p, &foreign));
    }

    #[test]
    fn non_ephemeral_or_templateless_volumes_create_nothing() {
        let plain = Volume {
            name: "plain".to_owned(),
            ..Volume::default()
        };
        let p = pod(vec![plain.clone(), eph_volume("no-template", false)]);
        assert!(claim_for(&p, &plain).is_none());
        assert!(claim_for(&p, &p.spec.volumes[1]).is_none());
        assert!(has_ephemeral_volume(&p));
        assert!(!has_ephemeral_volume(&pod(vec![plain])));
    }
}
