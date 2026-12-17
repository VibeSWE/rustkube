//! Volume expand controller (`persistentvolume-expander`; upstream
//! `pkg/controller/volume/expand/expand_controller.go`, v1.37.3).
//!
//! Upstream KCM no longer expands any volume itself: every expandable
//! in-tree plugin is CSI-migrated, and CSI volumes are expanded by the
//! driver's resizer (the `external-resizer` side-car, or the server's
//! in-process one for the built-in driver), which matches
//! `pv.spec.csi.driver` directly. What remains is `syncHandler`'s hand-off:
//!
//! * a claim is queued when it is added `Bound`, and on update only when its
//!   `spec.resources.requests.storage` or `status.capacity.storage` changed
//!   while `Bound` (upstream `UpdateFunc` / `enqueuePVC`);
//! * the sync re-reads the bound PV **live** (upstream `getPersistentVolume`
//!   uses the client, not the lister) and fails (retried) unless its
//!   `claimRef` names the claim's namespace and UID;
//! * nothing happens unless the request exceeds the status capacity;
//! * a PV of a CSI-migrated in-tree plugin ([`migrated_csi_driver`]) gets a
//!   `Normal` `ExternalExpanding` Event ("CSI migration enabled for …") and
//!   the claim is annotated [`ANN_STORAGE_RESIZER`] with the CSI driver name
//!   (upstream `util.SetClaimResizer`), so that driver's resizer picks it up;
//! * any other PV (CSI or a non-expandable in-tree source) only gets the
//!   `Normal` `ExternalExpanding` Event "waiting for an external controller
//!   to expand this PVC" and is not requeued.
//!
//! Upstream writes the annotation through a `pvc/status` patch; this
//! controller writes it with an `update` of the claim carrying the cached
//! `resourceVersion` (same result, a concurrent writer is never clobbered:
//! a conflict requeues the claim through the rate limiter, so it converges
//! even when the conflicting write was metadata-only and queued nothing).

use std::cmp::Ordering;
use std::collections::BTreeMap;

use rk_api_core::{PersistentVolume, PersistentVolumeClaim};
use rk_api_meta::Quantity;
use rk_client_api::{GetOptions, NamespaceScope, RkClient, UpdateOptions};
use rk_controller_runtime::{
    Controller, ControllerConfig, ControllerError, ReconcileAction, ReconcileContext, Reconciler,
    WriteSink,
};
use rk_informer::{InformerEvent, Lister, ObjectKey, SharedIndexInformer};
use rk_volume_binding::{ANN_PRE_RESIZE_CAPACITY, annotation, remove_annotation};

use super::{PvObj, PvcObj};
use crate::resource::Kube;
use crate::util::{ControllerContext, is_conflict, is_not_found, object_ref};

/// Upstream controller name.
pub const CONTROLLER_NAME: &str = "persistentvolume-expander-controller";
/// Claim annotation naming the resizer that must expand it (upstream
/// `volumetypes.VolumeResizerKey`).
pub const ANN_STORAGE_RESIZER: &str = "volume.kubernetes.io/storage-resizer";
/// Event reason (upstream `events.ExternalExpanding`).
pub const REASON_EXTERNAL_EXPANDING: &str = "ExternalExpanding";
/// Event message for a volume left to an external resizer.
pub const MSG_WAITING_EXTERNAL: &str = "waiting for an external controller to expand this PVC";
const CLAIM_BOUND: &str = "Bound";
const STORAGE: &str = "storage";

/// The `(in-tree plugin, CSI driver)` names of a PV whose in-tree source is
/// CSI-migrated in v1.37 (upstream `csi-translation-lib` plus
/// `IsMigrationEnabledForPlugin`: every migration gate is locked on).
#[must_use]
pub fn migrated_csi_driver(pv: &PersistentVolume) -> Option<(&'static str, &'static str)> {
    let s = &pv.spec.persistent_volume_source;
    if s.aws_elastic_block_store.is_some() {
        Some(("kubernetes.io/aws-ebs", "ebs.csi.aws.com"))
    } else if s.gce_persistent_disk.is_some() {
        Some(("kubernetes.io/gce-pd", "pd.csi.storage.gke.io"))
    } else if s.azure_disk.is_some() {
        Some(("kubernetes.io/azure-disk", "disk.csi.azure.com"))
    } else if s.azure_file.is_some() {
        Some(("kubernetes.io/azure-file", "file.csi.azure.com"))
    } else if s.cinder.is_some() {
        Some(("kubernetes.io/cinder", "cinder.csi.openstack.org"))
    } else if s.vsphere_volume.is_some() {
        Some(("kubernetes.io/vsphere-volume", "csi.vsphere.vmware.com"))
    } else if s.portworx_volume.is_some() {
        Some(("kubernetes.io/portworx-volume", "pxd.portworx.com"))
    } else {
        None
    }
}

fn request(pvc: &PersistentVolumeClaim) -> Quantity {
    pvc.spec
        .resources
        .requests
        .as_ref()
        .and_then(|r| r.get(STORAGE))
        .cloned()
        .unwrap_or_default()
}

fn capacity(pvc: &PersistentVolumeClaim) -> Quantity {
    pvc.status
        .capacity
        .as_ref()
        .and_then(|c| c.get(STORAGE))
        .cloned()
        .unwrap_or_default()
}

fn pv_capacity(pv: &PersistentVolume) -> Quantity {
    pv.spec
        .capacity
        .as_ref()
        .and_then(|c| c.get(STORAGE))
        .cloned()
        .unwrap_or_default()
}

/// Upstream `isNodeExpandComplete` (csi-resizer) plus the request check: the
/// claim's recorded `status.capacity.storage` is at least both its own
/// request and the PV's capacity, so no node filesystem resize remains due.
#[must_use]
pub fn is_node_expand_complete(pvc: &PersistentVolumeClaim, pv: &PersistentVolume) -> bool {
    let pvc_cap = capacity(pvc);
    pvc_cap.cmp(&request(pvc)) != Ordering::Less && pvc_cap.cmp(&pv_capacity(pv)) != Ordering::Less
}

/// Upstream `UpdateFunc`: a `Bound` claim whose storage request or status
/// capacity changed.
#[must_use]
pub fn update_needs_sync(old: &PersistentVolumeClaim, new: &PersistentVolumeClaim) -> bool {
    new.status.phase == CLAIM_BOUND
        && (request(old).cmp(&request(new)) != Ordering::Equal
            || capacity(old).cmp(&capacity(new)) != Ordering::Equal)
}

/// Upstream `pvcRequestSize.Cmp(pvcStatusSize) > 0`.
#[must_use]
pub fn wants_expansion(pvc: &PersistentVolumeClaim) -> bool {
    request(pvc) > capacity(pvc)
}

/// Upstream's bound check: the PV's `claimRef` names the claim's namespace
/// and UID.
#[must_use]
pub fn pv_bound_to(pv: &PersistentVolume, pvc: &PersistentVolumeClaim) -> bool {
    pv.spec
        .claim_ref
        .as_ref()
        .is_some_and(|r| r.namespace == pvc.metadata.namespace && r.uid == pvc.metadata.uid)
}

/// Hands claim expansion to the volume's resizer.
pub struct ExpandController<C, S> {
    ctx: ControllerContext<C, S>,
    pvcs: Lister<PvcObj>,
}

impl<C, S> core::fmt::Debug for ExpandController<C, S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ExpandController").finish_non_exhaustive()
    }
}

impl<C, S> ExpandController<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    /// Creates the controller over the shared claim cache.
    #[must_use]
    pub fn new(ctx: ControllerContext<C, S>, pvcs: &SharedIndexInformer<PvcObj>) -> Self {
        Self {
            ctx,
            pvcs: pvcs.lister(),
        }
    }

    /// Wires claim adds and size-relevant updates.
    ///
    /// # Errors
    /// Propagates [`Controller::new`] errors.
    pub fn into_controller(
        self,
        config: ControllerConfig,
        pvcs: &SharedIndexInformer<PvcObj>,
    ) -> Result<Controller<ObjectKey, Self>, ControllerError> {
        let ctrl = Controller::new(self, config)?;
        ctrl.watch_informer(pvcs, |ev: &InformerEvent<PvcObj>| {
            let pvc = match ev {
                InformerEvent::Added(p) | InformerEvent::Resync(p) => {
                    (p.status.phase == CLAIM_BOUND).then_some(p)
                }
                InformerEvent::Modified { old, new } => update_needs_sync(old, new).then_some(new),
                InformerEvent::Deleted(_) => None,
            }?;
            Some(ObjectKey::namespaced(
                &pvc.metadata.namespace,
                &pvc.metadata.name,
            ))
        });
        Ok(ctrl)
    }

    async fn sync(&self, ns: &str, name: &str) -> Result<ReconcileAction, ControllerError> {
        let Some(pvc) = self.pvcs.get(ns, name) else {
            return Ok(ReconcileAction::Done);
        };
        let volume = &pvc.spec.volume_name;
        if volume.is_empty() {
            return Ok(ReconcileAction::Done);
        }
        let pv = match self
            .ctx
            .client
            .get_typed::<PvObj>(
                &self.ctx.request,
                NamespaceScope::Cluster,
                volume,
                &GetOptions::default(),
            )
            .await
        {
            Ok(pv) => pv.0,
            Err(e) => {
                return Err(ControllerError::reconcile(format!(
                    "get persistentvolume {volume} of claim {ns}/{name}: {e}"
                )));
            }
        };
        if !pv_bound_to(&pv, &pvc) {
            return Err(ControllerError::reconcile(format!(
                "persistent Volume is not bound to PVC being updated : {ns}/{name}"
            )));
        }
        if is_node_expand_complete(&pvc, &pv)
            && annotation(&pv.metadata, ANN_PRE_RESIZE_CAPACITY).is_some()
        {
            self.clear_pre_resize_annotation(&pv, ns, name).await?;
        }
        if !wants_expansion(&pvc) {
            return Ok(ReconcileAction::Done);
        }
        let involved = object_ref(&pvc.0);
        let Some((plugin, driver)) = migrated_csi_driver(&pv) else {
            self.ctx.emit_event(
                CONTROLLER_NAME,
                involved,
                "Normal",
                REASON_EXTERNAL_EXPANDING,
                MSG_WAITING_EXTERNAL.to_owned(),
            );
            return Ok(ReconcileAction::Done);
        };
        self.ctx.emit_event(
            CONTROLLER_NAME,
            involved,
            "Normal",
            REASON_EXTERNAL_EXPANDING,
            format!(
                "CSI migration enabled for {plugin}; waiting for external resizer to expand the pvc"
            ),
        );
        self.set_resizer(&pvc.0, driver).await
    }

    /// Removes [`ANN_PRE_RESIZE_CAPACITY`] from `pv` once node expansion is
    /// complete (upstream csi-resizer `deletePreResizeCapAnnotation`).
    /// Re-reads the live PV and retries on a resourceVersion conflict.
    async fn clear_pre_resize_annotation(
        &self,
        pv: &PersistentVolume,
        ns: &str,
        name: &str,
    ) -> Result<(), ControllerError> {
        const MAX_ATTEMPTS: usize = 4;
        let pv_name = pv.metadata.name.as_str();
        let mut current = pv.clone();
        for _ in 0..MAX_ATTEMPTS {
            if annotation(&current.metadata, ANN_PRE_RESIZE_CAPACITY).is_none() {
                return Ok(());
            }
            let mut next = current.clone();
            remove_annotation(&mut next.metadata, ANN_PRE_RESIZE_CAPACITY);
            match self
                .ctx
                .sink
                .update_typed(
                    &self.ctx.request,
                    &Kube::new(next),
                    &UpdateOptions::default(),
                )
                .await
            {
                Ok(_) => return Ok(()),
                Err(e) if is_not_found(&e) => return Ok(()),
                Err(e) if is_conflict(&e) => {
                    match self
                        .ctx
                        .client
                        .get_typed::<PvObj>(
                            &self.ctx.request,
                            NamespaceScope::Cluster,
                            pv_name,
                            &GetOptions::default(),
                        )
                        .await
                    {
                        Ok(live) => current = live.0,
                        Err(get_err) if get_err.is_not_found() => return Ok(()),
                        Err(get_err) => {
                            return Err(ControllerError::reconcile(format!(
                                "get persistentvolume {pv_name} while removing {ANN_PRE_RESIZE_CAPACITY} of claim {ns}/{name}: {get_err}"
                            )));
                        }
                    }
                }
                Err(e) => {
                    return Err(ControllerError::reconcile(format!(
                        "remove {ANN_PRE_RESIZE_CAPACITY} from persistentvolume {pv_name} of claim {ns}/{name}: {e}"
                    )));
                }
            }
        }
        Err(ControllerError::reconcile(format!(
            "removing {ANN_PRE_RESIZE_CAPACITY} from persistentvolume {pv_name} of claim {ns}/{name} kept conflicting after {MAX_ATTEMPTS} attempts"
        )))
    }

    /// Upstream `util.SetClaimResizer`: no write when already set.
    async fn set_resizer(
        &self,
        pvc: &PersistentVolumeClaim,
        driver: &str,
    ) -> Result<ReconcileAction, ControllerError> {
        let ann = pvc.metadata.annotations.as_ref();
        if ann
            .and_then(|a| a.get(ANN_STORAGE_RESIZER))
            .map(String::as_str)
            == Some(driver)
        {
            return Ok(ReconcileAction::Done);
        }
        let mut next = pvc.clone();
        next.metadata
            .annotations
            .get_or_insert_with(BTreeMap::new)
            .insert(ANN_STORAGE_RESIZER.to_owned(), driver.to_owned());
        match self
            .ctx
            .sink
            .update_typed(
                &self.ctx.request,
                &Kube::new(next),
                &UpdateOptions::default(),
            )
            .await
        {
            Ok(_) => Ok(ReconcileAction::Done),
            // Gone: nothing left to hand over.
            Err(e) if is_not_found(&e) => Ok(ReconcileAction::Done),
            // Changed since the cached read. The update predicate only
            // queues size changes, so a metadata-only write would never
            // requeue the claim: retry the sync through the rate limiter
            // (upstream re-queues a failed sync), against the newer cache.
            Err(e) if is_conflict(&e) => Ok(ReconcileAction::Requeue),
            Err(e) => Err(ControllerError::reconcile(format!(
                "set resizer of claim {}/{}: {e}",
                pvc.metadata.namespace, pvc.metadata.name
            ))),
        }
    }
}

impl<C, S> Reconciler<ObjectKey> for ExpandController<C, S>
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
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use rk_api_core::{
        AWSElasticBlockStoreVolumeSource, CSIPersistentVolumeSource, ObjectReference,
        PersistentVolumeSource, PortworxVolumeSource,
    };

    fn claim(phase: &str, req: &str, cap: Option<&str>) -> PersistentVolumeClaim {
        let mut p = PersistentVolumeClaim::default();
        p.metadata.namespace = "ns".to_owned();
        p.metadata.name = "data".to_owned();
        p.metadata.uid = "claim-uid".to_owned();
        p.status.phase = phase.to_owned();
        p.spec.resources.requests = Some(BTreeMap::from([(
            STORAGE.to_owned(),
            Quantity::parse(req).unwrap(),
        )]));
        p.status.capacity =
            cap.map(|c| BTreeMap::from([(STORAGE.to_owned(), Quantity::parse(c).unwrap())]));
        p
    }

    #[test]
    fn expansion_is_wanted_only_above_status_capacity() {
        for (req, cap, want) in [
            ("2Gi", Some("1Gi"), true),
            ("1Gi", Some("1Gi"), false),
            ("1024Mi", Some("1Gi"), false),
            ("1Gi", Some("2Gi"), false),
            ("1Gi", None, true),
            ("1073741825", Some("1Gi"), true),
        ] {
            assert_eq!(
                wants_expansion(&claim("Bound", req, cap)),
                want,
                "{req} vs {cap:?}"
            );
        }
    }

    #[test]
    fn updates_queue_only_size_changes_of_bound_claims() {
        let base = claim("Bound", "1Gi", Some("1Gi"));
        assert!(update_needs_sync(
            &base,
            &claim("Bound", "2Gi", Some("1Gi"))
        ));
        assert!(update_needs_sync(
            &base,
            &claim("Bound", "1Gi", Some("2Gi"))
        ));
        assert!(!update_needs_sync(
            &base,
            &claim("Bound", "1024Mi", Some("1Gi"))
        ));
        assert!(!update_needs_sync(
            &base,
            &claim("Pending", "2Gi", Some("1Gi"))
        ));
        let mut relabelled = base.clone();
        relabelled
            .metadata
            .labels
            .get_or_insert_with(BTreeMap::new)
            .insert("a".to_owned(), "b".to_owned());
        assert!(!update_needs_sync(&base, &relabelled));
    }

    #[test]
    fn claim_ref_must_carry_namespace_and_uid() {
        let pvc = claim("Bound", "2Gi", Some("1Gi"));
        let mut pv = PersistentVolume::default();
        assert!(!pv_bound_to(&pv, &pvc), "no claimRef");
        let r = |ns: &str, uid: &str| {
            Some(Box::new(ObjectReference {
                namespace: ns.to_owned(),
                name: "data".to_owned(),
                uid: uid.to_owned(),
                ..ObjectReference::default()
            }))
        };
        pv.spec.claim_ref = r("ns", "claim-uid");
        assert!(pv_bound_to(&pv, &pvc));
        pv.spec.claim_ref = r("other", "claim-uid");
        assert!(!pv_bound_to(&pv, &pvc), "namespace");
        pv.spec.claim_ref = r("ns", "recreated-uid");
        assert!(!pv_bound_to(&pv, &pvc), "uid");
    }

    #[test]
    fn node_expand_is_complete_against_both_request_and_pv_capacity() {
        let pv = |cap: &str| {
            let mut pv = PersistentVolume::default();
            pv.spec.capacity = Some(BTreeMap::from([(
                STORAGE.to_owned(),
                Quantity::parse(cap).unwrap(),
            )]));
            pv
        };
        let pv_2g = pv("2Gi");
        let pv_3g = pv("3Gi");
        for (pvc, pv, want) in [
            (claim("Bound", "2Gi", Some("2Gi")), &pv_2g, true),
            (claim("Bound", "2Gi", Some("3Gi")), &pv_2g, true),
            (claim("Bound", "3Gi", Some("2Gi")), &pv_2g, false),
            (claim("Bound", "2Gi", Some("1Gi")), &pv_2g, false),
            (claim("Bound", "2Gi", Some("3Gi")), &pv_3g, true),
            (claim("Bound", "2Gi", Some("2Gi")), &pv_3g, false),
            (claim("Bound", "2Gi", None), &pv_2g, false),
        ] {
            assert_eq!(
                is_node_expand_complete(&pvc, pv),
                want,
                "req/cap vs pv {}",
                pv.spec
                    .capacity
                    .as_ref()
                    .and_then(|c| c.get(STORAGE))
                    .map_or("none", Quantity::as_str)
            );
        }
    }

    #[test]
    fn only_migrated_in_tree_sources_name_a_csi_resizer() {
        let pv = |src: PersistentVolumeSource| {
            let mut pv = PersistentVolume::default();
            pv.spec.persistent_volume_source = src;
            pv
        };
        let ebs = pv(PersistentVolumeSource {
            aws_elastic_block_store: Some(Box::new(AWSElasticBlockStoreVolumeSource::default())),
            ..PersistentVolumeSource::default()
        });
        assert_eq!(
            migrated_csi_driver(&ebs),
            Some(("kubernetes.io/aws-ebs", "ebs.csi.aws.com"))
        );
        let pxd = pv(PersistentVolumeSource {
            portworx_volume: Some(Box::new(PortworxVolumeSource::default())),
            ..PersistentVolumeSource::default()
        });
        assert_eq!(
            migrated_csi_driver(&pxd).map(|m| m.1),
            Some("pxd.portworx.com")
        );
        let csi = pv(PersistentVolumeSource {
            csi: Some(Box::new(CSIPersistentVolumeSource {
                driver: "local.csi.rustkube.io".to_owned(),
                ..CSIPersistentVolumeSource::default()
            })),
            ..PersistentVolumeSource::default()
        });
        assert_eq!(migrated_csi_driver(&csi), None);
        assert_eq!(migrated_csi_driver(&PersistentVolume::default()), None);
    }
}
