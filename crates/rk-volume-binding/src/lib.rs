//! # `rk-volume-binding` — shared VolumeBinding library (Track 09 §5)
//!
//! Pure, zero-async, zero-I/O port of the Kubernetes v1.37 volume-binding
//! logic shared by the scheduler's `VolumeBinding` / `NodeVolumeLimits`
//! plugins (`rk-scheduler`) and the control-plane PV/PVC binder and
//! attach/detach controllers (`rk-controller-manager::storage`):
//!
//! * [`claims`]: storage-class / capacity / access-mode / volume-mode /
//!   `VolumeAttributesClass` helpers, pod claim enumeration (including generic
//!   ephemeral volumes), bidirectional bind object construction.
//! * [`topology`]: `NodeSelector` (PV `nodeAffinity`) and
//!   `TopologySelectorTerm` (`StorageClass.allowedTopologies`) matching.
//! * [`matching`]: upstream `FindMatchingVolume` (smallest sufficient PV,
//!   `claimRef` pre-binding, selector, class, node affinity) and the PV
//!   controller's access-mode-indexed `findBestMatchForClaim`.
//! * [`assume`]: the scheduler's `AssumeCache` (in-flight assumed PV / PVC
//!   versions that never regress behind informer updates).
//! * [`binder`]: the scheduler-side [`binder::VolumeBinder`] — PreFilter claim
//!   classification, per-node Filter (`FindPodVolumes`), CSI
//!   `allocatable.count` limits, Score, Reserve / Unreserve
//!   (`AssumePodVolumes` / `RevertAssumedPodVolumes`) and the PreBind
//!   completion check (`checkBindings`).
//! * [`attach`]: `VolumeAttachment` naming (`csi-<sha256>`), unique volume
//!   names and `CSIDriver.attachRequired`.
//!
//! Every quantity comparison is exact (`i128` nano-units), never floating
//! point and never a lossy `Value()` rounding.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]
#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap,
    )
)]

pub mod assume;
pub mod attach;
pub mod binder;
pub mod claims;
pub mod consts;
pub mod matching;
pub mod topology;

pub use assume::{AssumeCache, AssumeOwner};
pub use attach::{
    ISCSI_VOLUME_PREFIX, attach_required, csi_unique_volume_name, iscsi_unique_volume_name,
    single_node_volume, volume_attachment_name,
};
pub use binder::{
    BindPlan, BindingCheck, BoundClaim, ConflictReasons, NodeView, PlannedBinding,
    PlannedProvision, PodClaims, PodVolumes, PreFilterError, ProvisionLatch, StaticBinding,
    VolumeBinder, VolumeLimitKey, VolumeLimitViolation, check_bound_claim, check_provisioned_claim,
    check_static_binding, pvc_key,
};
pub use claims::{
    PodClaimName, access_modes_satisfied, annotation, attributes_class_matches,
    bind_claim_to_volume, bind_volume_to_claim, claim_class, claim_is_for_pod, claim_reference,
    claim_request_nanos, claim_wants_default_class, default_storage_class, has_annotation,
    has_finalizer, is_claim_fully_bound, is_default_storage_class, is_delay_binding_mode,
    is_volume_bound_to_claim, pod_claim_names, pod_is_terminal, pod_references_claim,
    pv_capacity_nanos, pv_class, remove_annotation, set_annotation, volume_mode_mismatch,
};
pub use consts::*;
pub use matching::{
    MatchNode, claim_has_data_source, find_best_match_for_claim, find_matching_volume,
};
pub use topology::{node_selector_matches, pv_node_affinity_matches, topology_terms_match};
