//! # `rk-projected` — atomic `..data` volumes, `emptyDir` and `hostPath`
//! (Track 09 §2.4)
//!
//! * [`AtomicWriter`]: one unified, fd-only writer for `Secret`,
//!   `ConfigMap`, `downwardAPI`, bound `serviceAccountToken` and `projected`
//!   volumes using Kubernetes' exact `..YYYY_MM_DD_HH_MM_SS.<rand>` generation
//!   directory + atomic `renameat("..data_tmp", "..data")` symlink swap, with
//!   orphan-generation sweeping for crash recovery. `subPath` mounts into an
//!   old generation keep their pinned inode.
//! * Payload builders ([`configmap_payload`], [`secret_payload`],
//!   [`downward_api_payload`], [`token_payload`], [`projected_payload`]) with
//!   upstream per-item `path` / `mode` validation.
//! * [`TokenRotator`]: proactive bound-token rotation at
//!   `min(80% TTL, 24h)`.
//! * [`setup_empty_dir`] / [`setup_memory_backed_dir`]: disk or size-capped
//!   `noswap` `tmpfs` (zero plaintext Secret/token bytes on NVMe).
//! * [`prepare_host_path`]: `hostPath` type checks returning a pinned fd.
//!
//! All filesystem mutation goes through `rk-mount`'s fd-only primitives;
//! this crate is `#![forbid(unsafe_code)]`.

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

mod emptydir;
mod error;
mod hostpath;
mod payload;
mod sources;
mod token;
#[cfg(target_os = "linux")]
mod writer;

pub use emptydir::{
    EMPTY_DIR_MODE, EMPTY_DIR_TMPFS_MODE, EmptyDirMedium, empty_dir_mode, validate_volume_name,
};
#[cfg(target_os = "linux")]
pub use emptydir::{
    EmptyDirVolume, resize_memory_empty_dir, setup_empty_dir, setup_memory_backed_dir,
    setup_resizable_empty_dir, setup_volume_dir,
};
pub use error::{Error, Result};
pub use hostpath::{HOST_PATH_DIR_MODE, HOST_PATH_FILE_MODE, HostPathType, validate_host_path};
#[cfg(target_os = "linux")]
pub use hostpath::{host_path_mount_attrs, prepare_host_path};
pub use payload::{
    FileProjection, MAX_FILE_NAME_LENGTH, MAX_MODE, MAX_PATH_DEPTH, MAX_PATH_LENGTH, Payload,
    clean_item_path, top_level, validate_item_path, validate_mode, validate_payload,
};
pub use sources::{
    ClusterTrustBundleProjection, ConfigMapData, ConfigMapProjection, DEFAULT_MODE,
    DEFAULT_TOKEN_EXPIRATION_SECONDS, DownwardApiField, DownwardApiItem, KeyToPath,
    MAX_TOKEN_EXPIRATION_SECONDS, MIN_TOKEN_EXPIRATION_SECONDS, PodCertificateProjection,
    PodMetadata, ProjectedPayload, ProjectionSource, SecretData, SecretProjection,
    ServiceAccountTokenProjection, TOKEN_OWNER_MODE, cluster_trust_bundle_payload,
    configmap_payload, deduplicate_pem_certificates, downward_api_payload, format_map, go_quote,
    pod_certificate_payload, projected_payload, secret_payload, token_file_mode, token_payload,
};
#[cfg(target_os = "linux")]
pub use token::TokenRotator;
pub use token::{MAX_REFRESH_INTERVAL_SECONDS, TokenLifetime, unix_seconds};
#[cfg(target_os = "linux")]
pub use writer::{
    AtomicWriter, DATA_DIR_NAME, NEW_DATA_DIR_NAME, SweepReport, WriteOutcome, is_generation_name,
    utc_timestamp,
};
