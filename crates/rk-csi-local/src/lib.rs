//! # `rk-csi-local` — built-in `local.csi.rustkube.io` CSI v1 driver (Track 09 §2.5)
//!
//! A node-local CSI driver (Identity + Controller + Node services) that is
//! linked into the kubelet and plugs into both node seams:
//!
//! * **in-process**: [`LocalDriver`] implements
//!   `rk_volume_manager::VolumeBackend`; [`HybridBackend`] routes the
//!   built-in driver in-process and every other driver through
//!   `rk-csi-node`'s registry (zero gRPC, zero helper pods);
//! * **out-of-process / UDS**: [`serve`] exposes the same driver on a CSI
//!   socket with `rk-csi-node`'s HTTP/2 gRPC server plus a kubelet
//!   plugin-registration socket, so `PluginWatcher` + `CsiNodeClient` (or
//!   CSI sidecars / `csi-sanity`) use it like any third-party driver.
//!
//! ## Storage
//!
//! * **btrfs** (storage root on btrfs and `btrfs-progs` usable): each volume
//!   is a subvolume with a qgroup `max_rfer` limit equal to the requested
//!   capacity (kernel-enforced, `EDQUOT`); `ControllerExpandVolume` raises
//!   the limit online; snapshots are `btrfs subvolume snapshot -r` and
//!   restores are writable snapshots of them (O(1) CoW). An unprivileged
//!   driver keeps subvolumes/snapshots but reports quotas as advisory.
//! * **XFS** uses directory volumes with kernel project quotas when
//!   `RK_LOCAL_CSI_XFS_MOUNT` names a dedicated XFS mount containing the
//!   storage root. Mount it with `prjquota,inode32`, reserve project IDs for
//!   the driver and install `xfsprogs`. Restores use the portable copy path.
//! * **portable** fallback (any filesystem, e.g. ext4 CI hosts): volumes are
//!   directories, capacity is recorded and overuse is reported through
//!   `VolumeCondition`; snapshots / restores are `FICLONE` reflink trees
//!   (byte copies only where reflinks are unsupported and the fallback is
//!   enabled). Copy-on-write isolation holds in every mode.
//!
//! btrfs management (subvolume create / snapshot, qgroups, properties) is
//! reached through the `btrfs` CLI behind [`CommandRunner`];
//! [`testing::FakeBtrfs`] simulates it for exact-argv / error / state
//! machine tests on every host. Subvolume identity (`uuid` /
//! `parent_uuid`) is read with the unprivileged, fd-pinned
//! `BTRFS_IOC_GET_SUBVOL_INFO` ioctl in `btrfs_ioctl` — the crate's only
//! `unsafe` (`unsafe_code = "deny"` at package level, every other module
//! `#![forbid(unsafe_code)]`).
//!
//! ## `rancher.io/local-path` compatibility
//!
//! Existing `local-path-provisioner` PV directories
//! (`<base>/<pv-name>_<ns>_<pvc-name>`) are **adopted in place**: the
//! volume record stores the directory's `(st_dev, st_ino)` and every
//! publication resolves to that same inode — no data is copied or moved.
//! Adoption happens via [`local_path::migrate_pv`] (static PV migration),
//! `CreateVolume` with `--extra-create-metadata` PVC parameters, a node
//! call carrying the migrated `volume_context`, or the start-up scan. All
//! paths are confined beneath the configured roots with
//! `openat2(RESOLVE_BENEATH)` + `O_NOFOLLOW` (no `..`, no symlink escape).
//!
//! ## Crash safety and concurrency
//!
//! Intent records (`Creating` / `Deleting`) are persisted before storage is
//! touched; [`LocalDriver::open`] rolls back half-created volumes, finishes
//! half-deleted ones, re-verifies adopted identities and re-applies quota
//! limits ([`RecoveryReport`]). Concurrent operations on the same volume,
//! snapshot or target path get `ABORTED` (retried by the CO); independent
//! ones run in parallel.

#![deny(unsafe_code)]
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

mod backend;
mod block;
pub use block::enabled as block_enabled;
pub mod btrfs;
pub mod btrfs_ioctl;
pub mod confine;
mod controller;
mod driver;
mod error;
pub mod local_path;
mod mountinfo;
mod node;
pub mod proto;
pub mod publish;
pub mod recovery;
mod service;
pub mod stamp;
pub mod state;
pub mod storage;
pub mod testing;
mod xfs;

pub use backend::HybridBackend;
pub use btrfs::{Btrfs, CmdOutput, CommandRunner, SubvolumeInfo, SystemRunner};
pub use confine::InodeId;
pub use controller::volume_capability_error;
pub use driver::{
    AdoptedDeletePolicy, DEFAULT_KUBELET_ROOT, DEFAULT_MAX_BLOCKING_OPS, DRIVER_NAME, LocalDriver,
    LocalDriverConfig, RecoveryReport, TOPOLOGY_KEY,
};
pub use publish::{PublishMode, TargetMountState};
pub use recovery::{
    AdoptedPublicationOutsideRoot, AdoptedRecordState, adopted_publications_at_storage_root,
    adopted_publications_outside_enabled_roots,
    check_no_adopted_publications_outside_enabled_roots, check_upgrade_ready,
    clear_stale_publication, format_adopted_publications_refusal,
};
pub use service::{ControllerClient, RegistrationService, ServedDriver, serve, serve_snapshotter};
pub use state::{
    Origin, Phase, PublicationKind, PublicationRecord, RetainedRecord, SnapshotRecord, SourceRef,
    VolumeRecord,
};
pub use storage::{BackendKind, BackendSelection, CloneMethod, QuotaMode};

// The error type stays one pointer and the records stay compact (template 3).
const _: () = assert!(core::mem::size_of::<rk_csi_node::Status>() <= 24);
const _: () = assert!(core::mem::size_of::<Result<(), rk_csi_node::Status>>() <= 24);
const _: () = assert!(core::mem::size_of::<InodeId>() == 16);
