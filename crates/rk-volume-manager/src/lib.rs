//! # `rk-volume-manager` — kubelet volume manager (Track 09 §2.1)
//!
//! A per-volume actor DSW/ASW reconciler:
//!
//! * [`DesiredStateOfWorld`] is fed by the kubelet's pod sources
//!   ([`VolumeManager::add_pod`] / [`VolumeManager::remove_pod`]) with
//!   resolved [`VolumeSpec`]s (`emptyDir`, `hostPath`, `configMap`, `secret`,
//!   `downwardAPI`, `projected`, inline CSI and PVC-bound CSI volumes;
//!   [`classify_core_volume`] maps `v1.Volume`s and rejects unsupported
//!   types explicitly).
//! * [`ActualStateOfWorld`] tracks global stage state
//!   ([`GlobalMountState`]) and per-pod publications ([`PodMountState`]);
//!   [`MountState`] is the combined per-(pod, volume) view
//!   (`Unmounted → Staging → Staged → Publishing → Published →
//!   Unpublishing → Unstaging → TornDown`).
//! * [`VolumeManager`] runs exactly one actor per [`UniqueVolumeName`], so
//!   operations on one volume are serialized by construction while
//!   independent volumes progress concurrently. Stage precedes publish
//!   (`STAGE_UNSTAGE_VOLUME`), every pod is unpublished before the last
//!   consumer unstages, failures back off exponentially and retry
//!   idempotently, and [`VolumeManager::is_pod_unmounted`] blocks pod
//!   deletion until teardown (including the last-consumer unstage and the
//!   pod volume directories) has completed.
//! * Crash safety: `vol_data.json` intent journals ([`VolData`]) written
//!   before every CSI RPC plus `/proc/self/mountinfo` ([`MountTable`]) let
//!   [`VolumeManager::reconstruct`] resume a crash between `NodeStageVolume`
//!   and `NodePublishVolume` (or mid-teardown) without re-staging, leaking
//!   or prematurely unmounting anything.
//! * CSI drivers are reached through the [`VolumeBackend`] trait;
//!   [`CsiRegistryBackend`] is the production implementation over
//!   `rk-csi-node`'s plugin registry. Built-in volumes go through
//!   `rk-projected` / `rk-mount` fd-only primitives.

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![deny(clippy::indexing_slicing)]
#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap,
    )
)]

mod backend;
mod csi_block;
mod error;
mod fsops;
mod journal;
mod manager;
mod mountinfo;
mod observe;
mod paths;
mod reconstruct;
mod stage_policy;
mod state;
mod types;

pub use backend::{CsiOperation, CsiRegistryBackend, VolumeBackend};
pub use error::{Error, ErrorKind, Result, redacted_status};
pub use fsops::MemoryBacking;
pub use journal::{DurableDirs, JournalState, SyncRecord, SyncTrace, VolData};
pub use manager::{VolumeManager, VolumeManagerConfig};
pub use mountinfo::{MountEntry, MountInfoSource, MountTable, ProcSelfMountInfo};
pub use paths::{
    CSI_GLOBAL_MOUNT_DIR, CSI_MOUNT_DIR, KubeletPaths, VOL_DATA_FILE, VOL_DATA_TMP_FILE,
    sha256_hex, validate_component,
};
pub use reconstruct::{ReconstructionReport, RecoveredVolume};
pub use state::{
    ActualPodMount, ActualStateOfWorld, ActualVolume, CsiIdentity, DesiredMount,
    DesiredStateOfWorld, DesiredVolume, GlobalMountState, PodMountState, VolumePluginCounts,
    VolumeStatus,
};
pub use types::{
    CoreVolume, CsiVolumeSpec, FsGroupChangePolicy, FsGroupPolicy, MountState, NodeExpansion,
    PayloadSpec, PodUid, PodVolume, PodVolumes, RuntimeUse, UniqueVolumeName, VolumePlugin,
    VolumeSpec, classify_core_volume,
};
