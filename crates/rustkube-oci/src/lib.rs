//! # `rustkube-oci` — Streaming OCI Distribution v1.1 Pull, Content Store & OverlayFS Rootfs
//!
//! Tier-1 Phase-1 node implementing ADR-007 §2.3 (`docs/architecture/07-kubelet-and-container-runtime.md`):
//!
//! * **Strict OCI Image Reference Parser ([`ImageReference`]):** Docker Hub shorthand
//!   normalization (`nginx` -> `registry-1.docker.io/library/nginx:latest`), explicit
//!   `registry[:port]`, tag + optional SHA-256 digest pinning, and strict path/injection rejection.
//! * **Registry Auth ([`AuthStore`], [`parse_www_authenticate`], [`TokenCache`]):**
//!   Kubernetes `imagePullSecrets` (`.dockerconfigjson` with path-scoped longest-prefix
//!   matching, OAuth `identitytoken` refresh grants, and legacy `.dockercfg`),
//!   multi-scheme `WWW-Authenticate: Bearer` / `Basic` challenge parsing, clamped
//!   `MAX_TOKEN_TTL` lifetimes, and bounded `(registry, credential-fingerprint, challenge)`-scoped
//!   token caching.
//! * **Streaming OCI Distribution v1.1 Client ([`RegistryClient`]):** Bare `hyper` 1.x +
//!   `rustls` (`ring` + `webpki-roots`), cross-origin CDN redirect `Authorization` header
//!   stripping, HTTPS->HTTP redirect downgrade refusal, challenge origin binding & HTTPS
//!   token realm enforcement, idle + total body read timeouts, multi-arch Image Index /
//!   Docker Manifest List selection, and constant-memory streaming blob downloads with
//!   on-the-fly SHA-256 verification.
//! * **Singleflight Deduplication ([`Singleflight`], [`ImagePuller`]):** Concurrent pulls
//!   for the same image or shared layer digest share one in-flight request via bounded
//!   `tokio::sync::watch` channels, cleanly waking all waiters, re-electing a new leader
//!   on cancellation, and verifying single-manifest target platform compliance.
//! * **Content-Addressed Store ([`ImageStore`]):** `0o700` store directories, atomic
//!   `tmp/` (`getrandom` nonces) + `fsync` + `rename` commits under `blobs/sha256/`,
//!   generation-coupled `layers/sha256/<hex>/{rootfs,meta.json}` bundles, and platform-keyed
//!   `manifests/` records with RAII cleanup guards. Layer trees are made durable per the
//!   store-classified [`LayerDurability`]: one `syncfs(2)` per layer on an fd pinned before
//!   unpack (`SyncFs`: ext4/XFS/btrfs/tmpfs on Linux `>= 5.8`), else per-file `sync_data` +
//!   per-directory `fsync` (`PerFile`: overlayfs, NFS, FUSE, unknown, older kernels).
//! * **Security-Hardened Layer Unpacker ([`unpack_layer_file`], [`unpack_layer_file_staged`]):** Pure-Rust `#![forbid(unsafe_code)]`
//!   streaming `.tar` / `.tar+gzip` / multi-frame `.tar+zstd` unpacker verifying uncompressed
//!   `diff_id` SHA-256, rejecting `..`, leading `/`, NUL, symlink escapes, hardlink escapes,
//!   and forbidden `trusted.overlay.*`/`user.overlay.*` tar xattrs; FD-pinning FIFOs with
//!   zero path-based metadata syscalls; enforcing OCI v1.1.1 same-layer whiteout semantics;
//!   and preserving POSIX mode (including SUID/SGID/sticky & `0o444`/`0o555`), `uid`/`gid`,
//!   timestamps, `user.*` xattrs (applied while writable), and `security.capability` /
//!   `security.selinux` strictly AFTER `chown`/`chmod`.
//! * **OverlayFS Rootfs Mounter ([`mount_overlayfs`], [`MountedRootfs`]):** Option injection
//!   validation, optional [`MountFlags`], canonical absolute mountpoints (`chdir`-safe `Drop`),
//!   `rustix::mount::mount`/`unmount` (`MNT_DETACH` fallback), and RAII unmount guard.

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

pub mod auth;
pub mod digest;
pub mod error;
pub mod manifest;
pub mod overlay;
pub mod pull;
pub mod reference;
pub mod registry;
pub mod store;
pub mod unpack;

pub use auth::{
    AuthChallenge, AuthStore, BearerChallenge, CredentialSource, DEFAULT_TOKEN_TTL_SECS,
    MAX_TOKEN_TTL, MAX_TOKEN_TTL_SECS, PullAuthOutcome, RegistryCredentials, TokenCache,
    TokenResponse, normalize_auth_registry_key, normalize_auth_scope_key, parse_www_authenticate,
    parse_www_authenticate_all, select_www_authenticate_challenge,
};
pub use digest::{Digest, SHA256_BYTES, SHA256_HEX_LEN, SHA256_PREFIX, Sha256Hasher};
pub use error::{Error, ErrorKind, Result};
pub use manifest::{
    ContainerConfig, Descriptor, ImageConfig, ImageIndex, ImageManifest, LayerCompression,
    MANIFEST_ACCEPT_HEADER, MAX_MANIFEST_LAYERS, MEDIA_TYPE_DOCKER_CONFIG_V1,
    MEDIA_TYPE_DOCKER_LAYER_TAR, MEDIA_TYPE_DOCKER_LAYER_TAR_GZIP,
    MEDIA_TYPE_DOCKER_MANIFEST_LIST_V2, MEDIA_TYPE_DOCKER_MANIFEST_V2, MEDIA_TYPE_OCI_CONFIG_V1,
    MEDIA_TYPE_OCI_INDEX_V1, MEDIA_TYPE_OCI_LAYER_TAR, MEDIA_TYPE_OCI_LAYER_TAR_GZIP,
    MEDIA_TYPE_OCI_LAYER_TAR_ZSTD, MEDIA_TYPE_OCI_MANIFEST_V1, ManifestDocument, Platform, RootFs,
    layer_compression_from_media_type, parse_image_config, parse_manifest_document,
};
pub use overlay::{
    MountFlags, MountedRootfs, OverlayMountOptions, build_overlay_options, mount_image_rootfs,
    mount_image_rootfs_with_options, mount_overlayfs, mount_overlayfs_with_options,
    unmount_overlayfs, validate_overlay_path,
};
pub use pull::{DEFAULT_MAX_CONCURRENT_LAYERS, ImagePuller, Singleflight, platform_record_key};
pub use reference::{
    DEFAULT_TAG, DOCKER_HUB_DEFAULT_NAMESPACE, DOCKER_HUB_REGISTRY, ImageReference,
    is_docker_hub_alias,
};
pub use registry::{
    DEFAULT_CONNECT_TIMEOUT, DEFAULT_MAX_CONFIG_BYTES, DEFAULT_MAX_LAYER_BYTES,
    DEFAULT_MAX_MANIFEST_BYTES, DEFAULT_MAX_REDIRECTS, DEFAULT_MAX_RETRIES,
    DEFAULT_MAX_TRANSFER_TIMEOUT, DEFAULT_REQUEST_TIMEOUT, DEFAULT_RETRY_BASE_DELAY,
    DEFAULT_RETRY_MAX_DELAY, FetchedManifest, RegistryClient, RegistryConfig,
};
pub use store::{
    BLOB_DIFF_LINK_VERSION, BTRFS_SUPER_MAGIC, EXT4_SUPER_MAGIC, GcLockGuard, ImageStore,
    LayerCommitHook, LayerCommitOp, LayerDurability, LayerMeta, LayerSyncCounts,
    MANIFEST_RECORD_VERSION, OVERLAYFS_SUPER_MAGIC, PullPin, PulledImage,
    SYNCFS_FS_MAGIC_ALLOWLIST, SYNCFS_MIN_KERNEL, StoredManifestRecord, TMPFS_MAGIC, TempDirGuard,
    TempFileGuard, VerifiedLayerDescriptor, XFS_SUPER_MAGIC, classify_layer_durability,
};
pub use unpack::{
    AbsoluteTarPathPolicy, DEFAULT_MAX_DEFERRED_DIRS, DEFAULT_MAX_IMAGE_UNPACKED_BYTES,
    DEFAULT_MAX_UNPACKED_BYTES, NormalizedTarPath, OVERLAY_OPAQUE_XATTR, PAX_XATTR_PREFIX,
    PaxOverrides, UnpackOptions, UnpackPrivilegeMode, UnpackStats, WHITEOUT_OPAQUE_MARKER,
    WHITEOUT_PREFIX, normalize_tar_path, parse_pax_records, read_xattr, unpack_layer_file,
    unpack_layer_file_staged, unpack_tar_reader,
};
