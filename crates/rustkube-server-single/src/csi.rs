//! Node CSI wiring: the built-in `local.csi.rustkube.io` driver
//! ([`rk_csi_local`]) served in-process through [`HybridBackend`] (every
//! other CSI driver keeps going through `rk-csi-node`'s plugin registry)
//! behind `rk-volume-manager` (global stage, per-pod publish, last-consumer
//! unstage, crash-safe journals), exposed to the kubelet as its
//! [`CsiVolumeHost`] for `persistentVolumeClaim` volumes bound to CSI PVs.
//!
//! Layout: driver state / provisioned volumes under
//! `<data-dir>/csi-local`; CSI stage and publish targets under
//! `<kubelet-root>/csi` (the driver's only allowed target root), separate
//! from the kubelet's own `pods/` tree.
//!
//! External CSI drivers installed on the node (a `node-driver-registrar`
//! dropping its registration socket into `<kubelet-root>/plugins_registry`)
//! are discovered by an `rk-csi-node` [`PluginWatcher`] feeding the same
//! [`CsiPluginRegistry`] that [`HybridBackend`] routes every non-built-in
//! driver through; the watcher lives and stops with [`NodeCsi`]. Started
//! with an API client ([`NodeCsi::start_with_driver_synced`], what the
//! server does), every registered external driver is also published into
//! the node's `CSINode` (and removed again on deregistration) by
//! [`crate::csi_node_sync`] before the registration is acknowledged.
//!
//! Unprivileged start-up keeps working: the driver falls back to the
//! portable backend (no btrfs) and symlink publications (no
//! `CAP_SYS_ADMIN`); if it cannot start at all, CSI volumes fail their
//! setup with the start-up reason while every other volume type works.
//!
//! F-321 A2-1: the external-driver half (watcher, registry backend,
//! `CSINode` / `Node` publication) never depends on the built-in driver.
//! With `--no-local-csi` or a built-in driver that failed to open, the
//! synced hosts ([`node_csi_host_synced`] for the server's kubelet,
//! [`node_csi_host_node_client`] for a joined worker) still run [`NodeCsi`]
//! for external drivers; only built-in volumes fail, with the reason.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use rk_csi_local::{
    AdoptedDeletePolicy, HybridBackend, LocalDriver, LocalDriverConfig, PublicationKind,
    PublishMode,
};
use rk_csi_node::csi::{
    AccessModeKind, NodeExpandVolumeRequest, NodePublishVolumeRequest, NodeStageVolumeRequest,
    NodeUnpublishVolumeRequest, NodeUnstageVolumeRequest,
};
use rk_csi_node::{
    Code, CsiPluginRegistry, NodeCapabilities, PluginWatcher, PluginWatcherConfig,
    PluginWatcherHandle, RegistrationHook, Status,
};
use rk_kubelet::error::{Error, ErrorKind};
use rk_kubelet::volumes::{
    CsiExpandOutcome, CsiVolume, CsiVolumeHost, FinalExpandError, LOCAL_VOLUME_FS_GROUP_POLICY,
    RuntimeUse,
};
use rk_store_api::KvStore;
use rk_volume_manager::RuntimeUse as VmRuntimeUse;
use rk_volume_manager::{
    CsiOperation, CsiRegistryBackend, CsiVolumeSpec, FsGroupChangePolicy, FsGroupPolicy,
    MountInfoSource, MountTable, NodeExpansion, PodUid, PodVolumes, ProcSelfMountInfo,
    UniqueVolumeName, VolumeBackend, VolumeManager, VolumeManagerConfig, VolumeSpec,
};
use tokio::task::JoinHandle;

use crate::audit::AuditingLoopback;
use crate::csi_gate::{ApiResolver, Gate, GatedBackend, OpResolver};
use crate::csi_node_sync::BuiltinDriverState;
use crate::csi_node_sync::reconcile::CsiNodeSync;

/// How long one publish / unpublish waits before the kubelet retries.
pub const CSI_OPERATION_TIMEOUT: Duration = Duration::from_secs(60);

/// Pace of the background recovery pass once startup recovery is done
/// (reservations follow the volume manager, [`NodeCsi::start_inner`]).
const RECOVERY_SYNC: Duration = Duration::from_secs(1);
/// First retry delay of a failed startup recovery (doubling to
/// [`RECOVERY_RETRY_MAX`]).
const RECOVERY_RETRY_MIN: Duration = Duration::from_secs(1);
/// Longest retry delay of a failed startup recovery.
const RECOVERY_RETRY_MAX: Duration = Duration::from_secs(30);

/// Default K3s `local-path-provisioner` storage root guarded by [`LocalCsi::open`].
///
/// Adopting an existing K3s local-path storage tree is not supported yet:
/// opening the built-in local CSI driver alongside an unmigrated K3s storage
/// directory risks publishing or deleting volume data that a K3s installation
/// on the same host still owns. Until a dedicated opt-in migration design
/// replaces this guard, [`LocalCsi::open`] fails closed whenever this path
/// exists in any form.
pub const K3S_LOCAL_PATH_STORAGE_ROOT: &str = "/var/lib/rancher/k3s/storage";

/// The CSI root beneath the kubelet root (`<kubelet-root>/csi`).
#[must_use]
pub fn csi_root(kubelet_root: &Path) -> PathBuf {
    kubelet_root.join("csi")
}

/// The kubelet plugin registration directory
/// (`<kubelet-root>/plugins_registry`) watched for external CSI drivers.
#[must_use]
pub fn plugins_registry_dir(kubelet_root: &Path) -> PathBuf {
    kubelet_root.join("plugins_registry")
}

/// Default K3s `local-path-provisioner` storage root on Linux hosts.
///
/// NEVER added to [`LocalDriverConfig::local_path_roots`] unless the operator
/// explicitly opts in via `--adopt-k3s-local-path`
/// ([`crate::ServerConfig::adopt_k3s_local_path`]).
pub const K3S_LOCAL_PATH_ROOT: &str = "/var/lib/rancher/k3s/storage";

/// Driver configuration of the node: storage under `<data-dir>/csi-local`
/// (confined to `data_dir` without following symlinks), targets confined to
/// `csi_root`, `adopted_delete_policy = Retain`, and K3s local-path adoption
/// disabled by default.
///
/// The per-data-dir `<data-dir>/local-path-provisioner` root stays included
/// (when present as a real, non-symlink, readable directory) because
/// `<data-dir>` is private to this RustKube server instance rather than a
/// shared host K3s path: directories only appear there when explicitly placed
/// under this server's own state directory, and publishing any adopted
/// directory still requires an explicit per-volume ownership handoff
/// (`local.csi.rustkube.io/ownership-handoff=true` PV annotation or
/// [`LocalDriver::handoff_adopted_volume`]).
///
/// `/var/lib/rancher/k3s/storage` is NEVER included here; use
/// [`local_driver_config_for`] with `adopt_k3s_local_path = true`
/// (`--adopt-k3s-local-path`) to opt in explicitly.
#[must_use]
pub fn local_driver_config(data_dir: &Path, node_name: &str, csi_root: &Path) -> LocalDriverConfig {
    local_driver_config_with_options(
        data_dir,
        node_name,
        csi_root,
        false,
        Path::new(K3S_LOCAL_PATH_ROOT),
    )
}

/// Resolves a possibly relative `--data-dir` against the current working
/// directory and strips benign `.` components (without following symlinks or
/// rewriting `..`, which `ConfinedRoot` rejects fail-closed).
fn resolve_abs_data_dir(data_dir: &Path) -> io::Result<PathBuf> {
    let joined = if data_dir.is_absolute() {
        data_dir.to_path_buf()
    } else {
        std::env::current_dir()?.join(data_dir)
    };
    let mut clean = PathBuf::new();
    for c in joined.components() {
        if !matches!(c, std::path::Component::CurDir) {
            clean.push(c.as_os_str());
        }
    }
    Ok(clean)
}

/// [`local_driver_config`] driven by `config` (honors
/// [`crate::ServerConfig::adopt_k3s_local_path`]).
#[must_use]
pub fn local_driver_config_for(config: &crate::ServerConfig, csi_root: &Path) -> LocalDriverConfig {
    let data_dir =
        resolve_abs_data_dir(&config.data_dir).unwrap_or_else(|_| config.data_dir.clone());
    local_driver_config_with_options(
        &data_dir,
        &config.node_name,
        csi_root,
        config.adopt_k3s_local_path,
        &config.k3s_storage_root,
    )
}

/// Read-only preflight query returning every blocking adopted local-path
/// publication under `<data-dir>/csi-local/state` whose root is not enabled
/// (or whose volume record is quarantined or missing).
///
/// Mutates nothing: no unmount, no delete, no record rewrite, no directory
/// creation. Returns an empty list when `--disable-agent` or `--no-local-csi`
/// is set or when no CSI state exists yet.
///
/// # Errors
/// [`crate::ServerError`] (`Config`) on unreadable, symlinked, or corrupt CSI
/// state, or if a relative `--data-dir` cannot be resolved against the working
/// directory.
pub fn run_csi_preflight(
    config: &crate::ServerConfig,
) -> Result<Vec<rk_csi_local::AdoptedPublicationOutsideRoot>, crate::ServerError> {
    if config.disable_agent || !config.local_csi {
        return Ok(Vec::new());
    }
    let data_dir = resolve_abs_data_dir(&config.data_dir).map_err(|e| {
        crate::ServerError::new(
            crate::ErrorKind::Config,
            format!("resolve --data-dir {}: {e}", config.data_dir.display()),
        )
    })?;
    run_node_csi_preflight(
        &data_dir,
        &config.node_name,
        config.adopt_k3s_local_path,
        &config.k3s_storage_root,
    )
    .map_err(|e| crate::ServerError::new(crate::ErrorKind::Config, e))
}

/// RC16FA-09-B: the node-level part of [`run_csi_preflight`] (`data_dir`
/// already absolute), shared with a joined worker: the same driver
/// configuration [`LocalCsi::open_node`] would open, queried read-only.
///
/// # Errors
/// Unreadable, symlinked or corrupt CSI state.
pub fn run_node_csi_preflight(
    data_dir: &Path,
    node_name: &str,
    adopt_k3s_local_path: bool,
    k3s_root: &Path,
) -> Result<Vec<rk_csi_local::AdoptedPublicationOutsideRoot>, String> {
    let root = csi_root(&data_dir.join("kubelet"));
    let driver_cfg = local_driver_config_with_options(
        data_dir,
        node_name,
        &root,
        adopt_k3s_local_path,
        k3s_root,
    );
    rk_csi_local::recovery::adopted_publications_at_storage_root(
        &driver_cfg.storage_root,
        driver_cfg.storage_base.as_deref(),
        &driver_cfg.local_path_roots,
    )
    .map_err(|e| e.message().to_owned())
}

/// RC16FA-09-B: [`check_startup_csi_preflight`] for a node that opens its
/// built-in driver with [`LocalCsi::open_node`] (a joined worker): run
/// before its runtime or kubelet starts, it refuses (with the drain and
/// offline recovery instructions) while `<data_dir>/csi-local/state` still
/// records a writable publication or stage of an adopted volume whose
/// local-path root this start would not enable, so a restart can never
/// forget a live mount. Read-only; a fresh node passes.
///
/// # Errors
/// The refusal, or why the state could not be read.
pub fn check_node_csi_preflight(
    data_dir: &Path,
    node_name: &str,
    adopt_k3s_local_path: bool,
    k3s_root: &Path,
) -> Result<(), String> {
    let abs = resolve_abs_data_dir(data_dir)
        .map_err(|e| format!("resolve --data-dir {}: {e}", data_dir.display()))?;
    let active = run_node_csi_preflight(&abs, node_name, adopt_k3s_local_path, k3s_root)?;
    if active.is_empty() {
        return Ok(());
    }
    Err(rk_csi_local::format_adopted_publications_refusal(
        &active,
        Some(&abs),
    ))
}

/// RC16FA-09-B: every publication or stage recorded under
/// `<data_dir>/csi-local/state` (read only; a fresh node has none).
///
/// # Errors
/// An unresolvable `data_dir`, or unreadable, symlinked or corrupt state.
pub fn recorded_csi_publications(
    data_dir: &Path,
) -> Result<Vec<rk_csi_local::PublicationRecord>, String> {
    let abs = resolve_abs_data_dir(data_dir)
        .map_err(|e| format!("resolve --data-dir {}: {e}", data_dir.display()))?;
    let state = abs.join("csi-local").join("state");
    rk_csi_local::state::read_publications(&state)
        .map_err(|e| format!("read {}: {}", state.display(), e.message()))
}

/// RC16FA-09-B: refuses a node start on which no built-in driver will serve
/// `<data_dir>/csi-local/state` (`no_driver` says why: `--no-local-csi`, or
/// the CSI host failed to start) while that state still records any
/// publication or stage: nothing on this start could unpublish them, so the
/// kubelet would report the volumes unused and could tear their pods down
/// over live mounts. Every local root counts as disabled. Read only.
///
/// # Errors
/// The refusal, with drain and offline recovery instructions, or why the
/// state could not be read.
pub fn check_no_driver_csi_preflight(data_dir: &Path, no_driver: &str) -> Result<(), String> {
    let pubs = recorded_csi_publications(data_dir)?;
    let Some(first) = pubs.first() else {
        return Ok(());
    };
    let list: Vec<String> = pubs
        .iter()
        .map(|p| {
            let kind = match p.kind {
                rk_csi_local::PublicationKind::Stage => "stage",
                rk_csi_local::PublicationKind::Publish => "publish",
            };
            format!(
                "volume {} {kind} {} (source {})",
                p.volume_id,
                p.target.display(),
                p.source.display()
            )
        })
        .collect();
    Err(format!(
        "startup blocked: {no_driver}, so no {} driver will serve {}, which still records {} \
         CSI publication(s)/stage(s): {}; nothing on this start could unpublish them: drain \
         those consumers first (delete their pods while the node still runs with its driver, \
         or restart it with the built-in driver available so it unpublishes them), then \
         restart; if the node rebooted or a target is already gone, verify every consumer is \
         stopped across all mount namespaces while the node is stopped and run: \
         `rustkube-server-single csi-clear-stale-publication --data-dir {} --volume {} \
         --target {} --confirm-consumers-stopped`",
        rk_csi_local::DRIVER_NAME,
        data_dir.join("csi-local").join("state").display(),
        pubs.len(),
        list.join("; "),
        data_dir.display(),
        first.volume_id,
        first.target.display()
    ))
}

/// Read-only startup preflight run before PKI, store, runtime, or kubelet
/// initialization: fails closed when `<data-dir>/csi-local/state` still holds
/// a recorded writable publication or stage for an adopted
/// `rancher.io/local-path` volume whose local-path root is no longer enabled
/// (or whose volume record is quarantined or missing).
///
/// Skipped when `--disable-agent` is set (a control-plane-only voter runs no
/// kubelet). With `--no-local-csi` (RC16FA-09-B-R10-SERVER) no built-in
/// driver will serve the state, so every recorded publication or stage (or
/// unreadable state) refuses the start ([`check_no_driver_csi_preflight`]),
/// as on a joined worker; a clean node starts with external CSI drivers.
/// Accepts relative `--data-dir` paths.
///
/// Mutates nothing: no unmount, no delete, no record rewrite. A missing
/// `csi-local` or `state` directory (fresh node) passes.
///
/// # Errors
/// [`crate::ServerError`] (`Config`) naming every blocking volume id, its
/// source path, and every recorded publication/stage target with drain and
/// offline recovery instructions, or reporting an unreadable/symlinked state
/// directory.
pub fn check_startup_csi_preflight(config: &crate::ServerConfig) -> Result<(), crate::ServerError> {
    if config.disable_agent {
        return Ok(());
    }
    if !config.local_csi {
        return check_no_driver_csi_preflight(&config.data_dir, "--no-local-csi is set")
            .map_err(preflight_blocked);
    }
    let data_dir = resolve_abs_data_dir(&config.data_dir).map_err(|e| {
        crate::ServerError::new(
            crate::ErrorKind::Config,
            format!("resolve --data-dir {}: {e}", config.data_dir.display()),
        )
    })?;
    let active = run_csi_preflight(config)?;
    if active.is_empty() {
        return Ok(());
    }
    let msg = rk_csi_local::format_adopted_publications_refusal(&active, Some(&data_dir));
    crate::log::error(
        "csi-local",
        "startup_preflight_blocked",
        format!("error={}", crate::log::quote_value(&msg)),
    );
    Err(crate::ServerError::new(crate::ErrorKind::Config, msg))
}

/// Logs and wraps a startup CSI refusal.
fn preflight_blocked(msg: String) -> crate::ServerError {
    crate::log::error(
        "csi-local",
        "startup_preflight_blocked",
        format!("error={}", crate::log::quote_value(&msg)),
    );
    crate::ServerError::new(crate::ErrorKind::Config, msg)
}

/// RC16FA-09-B-R10-SERVER: refuses the start of a server whose kubelet
/// runs on this node (not `--disable-agent`) when its built-in driver failed
/// to open while `<data-dir>/csi-local/state` records any publication or
/// stage (or cannot be read): nothing on this start could unpublish them,
/// and the kubelet would report the volumes unused and could tear their
/// pods down over live mounts. A clean node starts, built-in volumes held
/// with the reason and external CSI drivers running (F-321 A2-1).
///
/// # Errors
/// [`crate::ServerError`] (`Config`) with the refusal, drain and offline
/// recovery steps.
pub fn check_failed_local_csi(
    config: &crate::ServerConfig,
    local: &LocalCsi,
) -> Result<(), crate::ServerError> {
    if config.disable_agent {
        return Ok(());
    }
    let Some(why) = local.failure_reason() else {
        return Ok(());
    };
    check_no_driver_csi_preflight(
        &config.data_dir,
        &format!("the built-in CSI driver failed to open ({why})"),
    )
    .map_err(preflight_blocked)
}

/// Acquires the same non-blocking exclusive `flock` a running server holds on
/// `<data-dir>/store/wal` so offline CSI maintenance never races a live server.
fn lock_stopped_server_wal(data_dir: &Path) -> Result<Option<std::fs::File>, crate::ServerError> {
    let wal = data_dir.join("store").join("wal");
    let file = match std::fs::File::open(&wal) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(crate::ServerError::new(
                crate::ErrorKind::Config,
                format!("open {} to confirm server is stopped: {e}", wal.display()),
            ));
        }
    };
    match rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(Some(file)),
        Err(rustix::io::Errno::WOULDBLOCK) => Err(crate::ServerError::new(
            crate::ErrorKind::Config,
            format!(
                "{} is locked by a running server; stop rustkube-server-single before running \
                 csi-clear-stale-publication",
                wal.display()
            ),
        )),
        Err(e) => Err(crate::ServerError::new(
            crate::ErrorKind::Config,
            format!("lock {} to confirm server is stopped: {e}", wal.display()),
        )),
    }
}

/// Offline operator recovery (`rustkube-server-single csi-clear-stale-publication`):
/// after verifying the server is stopped and the operator explicitly confirmed
/// all consumers are stopped (`confirm_consumers_stopped == true`), clears ONLY
/// the single named stale publication `(volume_id, target)` from
/// `<data-dir>/csi-local/state/publications.json`, preserving all other
/// publication records, all volume/quarantine records, and all source data.
///
/// # Errors
/// [`crate::ServerError`] (`Config`) when confirmation is missing, the server
/// is still running, the target still appears live on disk, or the entry is
/// not found.
pub fn clear_stale_csi_publication(
    data_dir: &Path,
    volume_id: &str,
    target: &Path,
    confirm_consumers_stopped: bool,
) -> Result<(rk_csi_local::PublicationRecord, usize), crate::ServerError> {
    if !confirm_consumers_stopped {
        return Err(crate::ServerError::new(
            crate::ErrorKind::Config,
            "refusing to clear stale publication without --confirm-consumers-stopped: \
             verify that all consumers across every mount namespace are stopped while the \
             server is stopped, then re-run with --confirm-consumers-stopped",
        ));
    }
    let abs_data_dir = resolve_abs_data_dir(data_dir).map_err(|e| {
        crate::ServerError::new(
            crate::ErrorKind::Config,
            format!("resolve --data-dir {}: {e}", data_dir.display()),
        )
    })?;
    let _wal_lock = lock_stopped_server_wal(&abs_data_dir)?;
    let storage_root = abs_data_dir.join("csi-local");
    rk_csi_local::clear_stale_publication(&storage_root, Some(&abs_data_dir), volume_id, target)
        .map_err(|e| crate::ServerError::new(crate::ErrorKind::Config, e.message().to_owned()))
}

/// Internal builder and test seam for [`local_driver_config_for`], allowing an
/// injected stand-in K3s storage root without ever touching
/// `/var/lib/rancher/k3s/storage`.
#[must_use]
fn local_driver_config_with_options(
    data_dir: &Path,
    node_name: &str,
    csi_root: &Path,
    adopt_k3s_local_path: bool,
    k3s_root: &Path,
) -> LocalDriverConfig {
    let mut c = LocalDriverConfig::new(node_name, data_dir.join("csi-local"));
    c.storage_base = Some(data_dir.to_path_buf());
    c.allowed_target_roots = vec![csi_root.to_path_buf()];
    // Explicit defense-in-depth: server-single NEVER defaults to Delete on
    // adopted directories.
    c.adopted_delete_policy = AdoptedDeletePolicy::Retain;
    // Start empty: never inherit global host roots like `/opt/local-path-provisioner`.
    // Only the per-data-dir `local-path-provisioner` directory (private to this
    // RustKube server instance) is checked by default; the host K3s root is
    // added strictly when `--adopt-k3s-local-path` is opted into.
    c.local_path_roots.clear();
    c.local_path_roots
        .push(data_dir.join("local-path-provisioner"));
    if adopt_k3s_local_path {
        let k3s = k3s_root.to_path_buf();
        if !c.local_path_roots.contains(&k3s) {
            c.local_path_roots.push(k3s);
        }
    }
    c.local_path_roots.retain(|p| {
        std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
            && std::fs::read_dir(p).is_ok()
    });
    c.adopt_local_path_on_start = !c.local_path_roots.is_empty();
    c
}

/// Fail-closed pre-flight guard for [`LocalCsi::open`]: refuses to start the
/// built-in local CSI driver when an existing K3s local-path storage root is
/// present on the host in any form (directory, symlink, or file) or cannot be
/// verified absent.
///
/// Uses [`std::fs::symlink_metadata`] so symlinks (including dangling ones)
/// are detected without following them and nothing under `k3s_root`, the
/// server data directory, or `<data-dir>/csi-local` is read, created,
/// chmodded, or modified. A later opt-in migration design will replace this
/// guard.
fn check_k3s_storage_root_absent(k3s_root: &Path) -> Result<(), Arc<str>> {
    match std::fs::symlink_metadata(k3s_root) {
        Ok(_) => Err(Arc::from(format!(
            "refusing to start local CSI: K3s local-path storage exists at {}; \
             adopting it is not supported yet. Run this host with --no-local-csi, \
             or remove the K3s storage after migrating it.",
            k3s_root.display()
        ))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(Arc::from(format!(
            "refusing to start local CSI: could not verify K3s local-path storage at {} ({e}); \
             adopting it is not supported yet. Run this host with --no-local-csi, \
             or remove the K3s storage after migrating it.",
            k3s_root.display()
        ))),
    }
}

/// The node's built-in driver, opened **once** per server process and
/// shared by the node CSI stack ([`NodeCsi`]) and the in-process
/// provisioner ([`crate::csi_provisioner`]): two driver instances over one
/// storage root would each keep their own in-memory volume tables.
#[derive(Clone)]
pub enum LocalCsi {
    /// `--no-local-csi`.
    Disabled,
    /// The opened driver.
    Ready(LocalDriver),
    /// Why the driver could not be opened (CSI volumes then fail their setup
    /// with this reason; nothing is provisioned).
    Failed(Arc<str>),
}

impl core::fmt::Debug for LocalCsi {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Disabled => f.write_str("LocalCsi::Disabled"),
            Self::Ready(d) => f.debug_tuple("LocalCsi::Ready").field(&d.name()).finish(),
            Self::Failed(why) => f.debug_tuple("LocalCsi::Failed").field(why).finish(),
        }
    }
}

impl LocalCsi {
    /// Opens the driver of `config` (crash recovery included) under
    /// `<data-dir>/csi-local`, targets confined to `<kubelet-root>/csi`.
    ///
    /// Before opening [`LocalDriver`], unless `config.adopt_k3s_local_path` is
    /// enabled, checks `config.k3s_storage_root`
    /// ([`K3S_LOCAL_PATH_STORAGE_ROOT`] in production) with
    /// [`std::fs::symlink_metadata`]. If that path exists in any form
    /// (directory, symlink, or file) or cannot be verified absent, returns
    /// [`Self::Failed`] without running crash recovery or touching driver
    /// state. `--no-local-csi` and `--disable-agent` return [`Self::Disabled`]
    /// without checking the path.
    ///
    /// Loudly logs which local-path roots (if any) are configured for adoption
    /// and which volume ids were adopted at startup.
    #[must_use]
    pub fn open(config: &crate::ServerConfig) -> Self {
        Self::open_with_k3s_root(config, &config.k3s_storage_root)
    }

    /// Test seam for [`Self::open`] with an injected stand-in K3s root path.
    #[must_use]
    fn open_with_k3s_root(config: &crate::ServerConfig, k3s_root: &Path) -> Self {
        if !config.local_csi || config.disable_agent {
            return Self::Disabled;
        }
        Self::open_node(
            &config.data_dir,
            &config.node_name,
            config.adopt_k3s_local_path,
            k3s_root,
        )
    }

    /// RC16FA-09 / RC16FC-01: the node-level part of [`Self::open`], shared
    /// with a joined worker (`rustkube agent`): the same K3s storage-root
    /// guard (refused unless `adopt_k3s_local_path`), the same Retain-only
    /// adoption policy, driver state under `<data_dir>/csi-local` and targets
    /// confined to `<data_dir>/kubelet/csi`.
    #[must_use]
    pub fn open_node(
        data_dir: &Path,
        node_name: &str,
        adopt_k3s_local_path: bool,
        k3s_root: &Path,
    ) -> Self {
        if !adopt_k3s_local_path {
            match check_k3s_storage_root_absent(k3s_root) {
                Ok(()) => {}
                Err(why) => return Self::Failed(why),
            }
        }
        let abs_data_dir = match resolve_abs_data_dir(data_dir) {
            Ok(d) => d,
            Err(e) => {
                return Self::Failed(Arc::from(format!(
                    "resolve --data-dir {}: {e}",
                    data_dir.display()
                )));
            }
        };
        let kubelet_root = abs_data_dir.join("kubelet");
        let root = csi_root(&kubelet_root);
        let cfg = local_driver_config_with_options(
            &abs_data_dir,
            node_name,
            &root,
            adopt_k3s_local_path,
            k3s_root,
        );
        let configured_roots: Vec<String> = cfg
            .local_path_roots
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        let delete_policy = cfg.adopted_delete_policy;
        match LocalDriver::open(cfg) {
            Ok(d) => {
                let adopted = &d.recovery_report().adopted;
                if !configured_roots.is_empty() {
                    crate::log::warn(
                        "csi-local",
                        "local_path_roots_adopted",
                        format!(
                            "adopt_k3s_local_path={} roots={} adopted_count={} adopted={} delete_policy={delete_policy:?}",
                            adopt_k3s_local_path,
                            crate::log::quote_value(&configured_roots.join(",")),
                            adopted.len(),
                            crate::log::quote_value(&adopted.join(",")),
                        ),
                    );
                } else if adopt_k3s_local_path {
                    crate::log::warn(
                        "csi-local",
                        "local_path_roots_adopted",
                        format!(
                            "adopt_k3s_local_path=true roots=\"\" adopted_count=0 \
                             delete_policy={delete_policy:?} \
                             note=\"requested root missing or unreadable\""
                        ),
                    );
                } else {
                    crate::log::info(
                        "csi-local",
                        "local_path_roots_none",
                        format!("adopt_k3s_local_path=false delete_policy={delete_policy:?}"),
                    );
                }
                Self::Ready(d)
            }
            Err(e) => Self::Failed(Arc::from(format!(
                "open {}: {e}",
                rk_csi_local::DRIVER_NAME
            ))),
        }
    }

    /// The opened driver.
    #[must_use]
    pub const fn driver(&self) -> Option<&LocalDriver> {
        match self {
            Self::Ready(d) => Some(d),
            Self::Disabled | Self::Failed(_) => None,
        }
    }

    /// The startup refusal or open failure reason when [`Self::Failed`].
    #[must_use]
    pub fn failure_reason(&self) -> Option<&str> {
        match self {
            Self::Failed(why) => Some(why),
            Self::Disabled | Self::Ready(_) => None,
        }
    }
}

type Backend = GatedBackend<NodeBackend>;

/// The node's ungated volume backend: the built-in driver in-process next
/// to the registry of external drivers ([`HybridBackend`]) or, when the
/// built-in driver is disabled or failed to open (F-321 A2-1), the registry
/// alone, built-in volumes failing (`UNAVAILABLE`) with the reason; never
/// an acknowledged unpublish or unstage of a built-in volume.
enum NodeBackend {
    Hybrid(HybridBackend<CsiRegistryBackend>),
    External {
        registry: CsiRegistryBackend,
        builtin: Arc<str>,
    },
}

impl NodeBackend {
    fn new(local: &LocalCsi, registry: &CsiPluginRegistry, csi_root: &Path) -> Self {
        let fallback = CsiRegistryBackend::new(registry.clone()).with_legacy_kubelet_root(csi_root);
        match (local, builtin_unavailable_reason(local)) {
            (LocalCsi::Ready(driver), _) => {
                Self::Hybrid(HybridBackend::new(driver.clone(), fallback))
            }
            (LocalCsi::Failed(_) | LocalCsi::Disabled, why) => Self::External {
                registry: fallback,
                builtin: why.unwrap_or_else(|| Arc::from("it is not open")),
            },
        }
    }

    /// `Err` for a built-in volume without the built-in driver.
    fn refuse_builtin(&self, driver: &str) -> Result<(), Status> {
        match self {
            Self::External { builtin, .. } if driver == rk_csi_local::DRIVER_NAME => {
                Err(builtin_unavailable(builtin))
            }
            Self::Hybrid(_) | Self::External { .. } => Ok(()),
        }
    }
}

/// Why the built-in driver is not available (`None`: it is open).
fn builtin_unavailable_reason(local: &LocalCsi) -> Option<Arc<str>> {
    match local {
        LocalCsi::Ready(_) => None,
        LocalCsi::Failed(why) => Some(Arc::clone(why)),
        LocalCsi::Disabled => Some(Arc::from("it is disabled (--no-local-csi)")),
    }
}

#[cold]
#[inline(never)]
fn builtin_unavailable(why: &str) -> Status {
    Status::new(
        Code::Unavailable,
        format!("{} is unavailable: {why}", rk_csi_local::DRIVER_NAME),
    )
}

/// Every [`VolumeBackend`] method, default ones included, is forwarded to
/// the arm's backend (`refresh_spec`, `publication_link`): an arm never
/// silently falls back to a trait default its backend overrides.
impl VolumeBackend for NodeBackend {
    async fn node_capabilities(&self, driver: &str) -> Result<NodeCapabilities, Status> {
        self.refuse_builtin(driver)?;
        match self {
            Self::Hybrid(h) => h.node_capabilities(driver).await,
            Self::External { registry, .. } => registry.node_capabilities(driver).await,
        }
    }

    async fn refresh_spec(
        &self,
        op: CsiOperation,
        spec: &CsiVolumeSpec,
    ) -> Result<Option<CsiVolumeSpec>, Status> {
        match self {
            Self::Hybrid(h) => h.refresh_spec(op, spec).await,
            Self::External { registry, .. } => registry.refresh_spec(op, spec).await,
        }
    }

    fn publication_link(&self, driver: &str, volume_id: &str, target: &Path) -> Option<PathBuf> {
        match self {
            Self::Hybrid(h) => h.publication_link(driver, volume_id, target),
            Self::External { registry, .. } => registry.publication_link(driver, volume_id, target),
        }
    }

    fn allows_directory_publication(&self, driver: &str) -> bool {
        match self {
            Self::Hybrid(h) => h.allows_directory_publication(driver),
            Self::External { registry, .. } => registry.allows_directory_publication(driver),
        }
    }

    async fn node_stage_volume(
        &self,
        driver: &str,
        req: NodeStageVolumeRequest,
    ) -> Result<(), Status> {
        self.refuse_builtin(driver)?;
        match self {
            Self::Hybrid(h) => h.node_stage_volume(driver, req).await,
            Self::External { registry, .. } => registry.node_stage_volume(driver, req).await,
        }
    }

    async fn node_unstage_volume(
        &self,
        driver: &str,
        req: NodeUnstageVolumeRequest,
    ) -> Result<(), Status> {
        self.refuse_builtin(driver)?;
        match self {
            Self::Hybrid(h) => h.node_unstage_volume(driver, req).await,
            Self::External { registry, .. } => registry.node_unstage_volume(driver, req).await,
        }
    }

    async fn node_publish_volume(
        &self,
        driver: &str,
        req: NodePublishVolumeRequest,
    ) -> Result<(), Status> {
        self.refuse_builtin(driver)?;
        match self {
            Self::Hybrid(h) => h.node_publish_volume(driver, req).await,
            Self::External { registry, .. } => registry.node_publish_volume(driver, req).await,
        }
    }

    async fn node_unpublish_volume(
        &self,
        driver: &str,
        req: NodeUnpublishVolumeRequest,
    ) -> Result<(), Status> {
        self.refuse_builtin(driver)?;
        match self {
            Self::Hybrid(h) => h.node_unpublish_volume(driver, req).await,
            Self::External { registry, .. } => registry.node_unpublish_volume(driver, req).await,
        }
    }

    async fn node_expand_volume(
        &self,
        driver: &str,
        req: NodeExpandVolumeRequest,
    ) -> Result<i64, Status> {
        self.refuse_builtin(driver)?;
        match self {
            Self::Hybrid(h) => h.node_expand_volume(driver, req).await,
            Self::External { registry, .. } => registry.node_expand_volume(driver, req).await,
        }
    }
}

/// Extra mount points merged into the volume manager's mount table:
/// test drivers that cannot mount unprivileged report what they "mounted"
/// here, so restart / reboot semantics are exercised through the shipped
/// stack. Never set in production.
#[doc(hidden)]
pub type ExtraMountPoints = Arc<dyn Fn() -> Vec<PathBuf> + Send + Sync>;

/// Mount table of the volume manager: the kernel's (external drivers'
/// real mounts and the built-in driver's binds), plus the built-in
/// driver's symlink publications (which are not kernel mounts).
struct NodeMounts(Option<LocalDriver>, Option<ExtraMountPoints>);

impl MountInfoSource for NodeMounts {
    fn snapshot(&self) -> io::Result<MountTable> {
        let mut table = ProcSelfMountInfo.snapshot()?;
        if let Some(d) = self
            .0
            .as_ref()
            .filter(|d| d.publish_mode() == PublishMode::Symlink)
        {
            table = table.with_link_points(d.publications());
        }
        if let Some(extra) = &self.1 {
            table = table.with_mount_points(extra());
        }
        Ok(table)
    }
}

/// A spawned background task, aborted when dropped.
#[derive(Debug)]
struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Optional parts of a node CSI stack (`NodeCsi::start_inner`).
#[derive(Default)]
struct Wiring {
    /// `CSINode` publication of registered drivers.
    hook: Option<Arc<dyn RegistrationHook>>,
    /// Operation-time re-derivation through the API ([`crate::csi_gate`]).
    resolver: Option<Arc<dyn OpResolver>>,
    /// Test-only extra mount points ([`ExtraMountPoints`]).
    extra: Option<ExtraMountPoints>,
}

/// Startup recovery of the node CSI stack ([`NodeCsi::ensure_reconstructed`]).
#[derive(Debug, Default)]
struct Recovery {
    /// The volume manager's actual state was rebuilt from the journals and
    /// the mount table, and the recovered identities reserved.
    reconstructed: bool,
}

/// The node's CSI stack (see the module docs).
pub struct NodeCsi {
    /// The built-in driver (`None`: disabled or failed to open; external
    /// drivers still work).
    driver: Option<LocalDriver>,
    /// Why built-in volumes fail at once when [`Self::driver`] is `None`.
    builtin_why: Option<Arc<str>>,
    manager: Arc<VolumeManager<Backend>>,
    /// External drivers' registrations (fed by `watcher`).
    registry: CsiPluginRegistry,
    /// The running plugin watcher (taken by [`Self::shutdown`]).
    watcher: Mutex<Option<PluginWatcherHandle>>,
    /// The `CSINode` convergence loop, when started with a client (taken
    /// by [`Self::shutdown`]).
    csi_node_sync: Mutex<Option<AbortOnDrop>>,
    /// Immediate `NodeGetInfo` refresh trigger into `csi_node_sync`.
    allocatable_refresh: Mutex<Option<crate::csi_node_sync::allocatable::AllocatableRefresh>>,
    plugins_dir: PathBuf,
    runtime: tokio::runtime::Handle,
    root: PathBuf,
    /// Pods published through `manager` by this process.
    known: Mutex<BTreeSet<String>>,
    /// Startup recovery progress (done before the first publish or
    /// teardown, see [`Self::ensure_reconstructed`], and by the background
    /// recovery task).
    recovery: Arc<tokio::sync::Mutex<Recovery>>,
    /// The background recovery task (with an API client only; taken by
    /// [`Self::shutdown`]).
    recovery_task: Mutex<Option<AbortOnDrop>>,
    /// Operation-time re-validation of PV publications
    /// ([`crate::csi_gate`]).
    gate: Arc<Gate>,
    /// `<pod uid>/<volume>` already warned by
    /// [`warn_shared_fs_group_conflicts`] (once per publication, not per
    /// periodic refresh).
    fs_group_warned: Mutex<BTreeSet<String>>,
    timeout: Duration,
    /// Flipped to `true` by [`Self::shutdown`] so any in-flight blocking wait
    /// (`publish`, `unpublish`, `expand`, `ensure_reconstructed`) cancels
    /// promptly instead of hanging until [`Self::timeout`].
    shutdown: tokio::sync::watch::Sender<bool>,
}

impl core::fmt::Debug for NodeCsi {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NodeCsi")
            .field("driver", &self.driver.as_ref().map(LocalDriver::name))
            .field("root", &self.root)
            .field("plugins_dir", &self.plugins_dir)
            .finish_non_exhaustive()
    }
}

#[cold]
#[inline(never)]
fn vol_err(what: &str, e: impl core::fmt::Display) -> Error {
    Error::new(ErrorKind::Volume, format!("{what}: {e}"))
}

fn access_mode(modes: &[String], read_only: bool) -> AccessModeKind {
    match modes.first().map(String::as_str) {
        Some("ReadWriteOncePod") => AccessModeKind::SingleNodeSingleWriter,
        Some("ReadOnlyMany") => AccessModeKind::MultiNodeReaderOnly,
        Some("ReadWriteMany") => AccessModeKind::MultiNodeMultiWriter,
        _ if read_only => AccessModeKind::SingleNodeReaderOnly,
        _ => AccessModeKind::SingleNodeWriter,
    }
}

/// Maps a `NodeExpandVolume` result onto the kubelet's
/// [`CsiExpandOutcome`] (upstream `csiDriverClient.NodeExpandVolume`
/// `isFinalError`, `inUseError`, `isInfeasibleError`): `CANCELLED`,
/// `DEADLINE_EXCEEDED`, `UNAVAILABLE`, `RESOURCE_EXHAUSTED`, `ABORTED` and
/// non-RPC failures (volume not published yet, start-up) are retryable
/// `Err`s; every other gRPC code is final.
///
/// # Errors
/// [`ErrorKind::Volume`] for the retryable failures.
pub fn expand_outcome(
    result: rk_volume_manager::Result<NodeExpansion>,
) -> Result<CsiExpandOutcome, Error> {
    let e = match result {
        Ok(NodeExpansion::Expanded { .. }) => return Ok(CsiExpandOutcome::Expanded),
        Ok(NodeExpansion::NotSupported) => return Ok(CsiExpandOutcome::NotSupported),
        Err(e) => e,
    };
    let Some(code) = e.grpc_status().map(rk_csi_node::Status::code) else {
        return Err(vol_err("NodeExpandVolume", e));
    };
    let class = match code {
        Code::Cancelled
        | Code::DeadlineExceeded
        | Code::Unavailable
        | Code::ResourceExhausted
        | Code::Aborted => return Err(vol_err("NodeExpandVolume", e)),
        Code::FailedPrecondition => FinalExpandError::FailedPrecondition,
        Code::InvalidArgument | Code::OutOfRange | Code::NotFound => FinalExpandError::Infeasible,
        _ => FinalExpandError::Other,
    };
    Ok(CsiExpandOutcome::Failed {
        class,
        message: e.detail().to_owned(),
    })
}

/// `CSIDriver.spec.fsGroupPolicy` (upstream default
/// `ReadWriteOnceWithFSType` when empty or unknown), or the adopted
/// `local` PV's [`LOCAL_VOLUME_FS_GROUP_POLICY`].
pub(crate) fn fs_group_policy(policy: &str) -> FsGroupPolicy {
    match policy {
        "None" => FsGroupPolicy::None,
        "File" => FsGroupPolicy::File,
        LOCAL_VOLUME_FS_GROUP_POLICY => FsGroupPolicy::LocalVolume,
        _ => FsGroupPolicy::ReadWriteOnceWithFsType,
    }
}

/// Upstream `hasReadWriteOnce` over the PV's whole `accessModes` list.
pub(crate) fn has_read_write_once(modes: &[String]) -> bool {
    modes
        .iter()
        .any(|m| m == "ReadWriteOnce" || m == "ReadWriteOncePod")
}

/// `securityContext.fsGroupChangePolicy` (`Always` when empty or unknown).
fn fs_group_change_policy(policy: &str) -> FsGroupChangePolicy {
    if policy == "OnRootMismatch" {
        FsGroupChangePolicy::OnRootMismatch
    } else {
        FsGroupChangePolicy::Always
    }
}

/// The `rk-volume-manager` spec of a kubelet [`CsiVolume`]: raw block mode
/// (a `Block` capability, never a filesystem `Mount`) and the driver's
/// `fsGroupPolicy` carry through to `NodeStageVolume` /
/// `NodePublishVolume`; `ReadWriteOnceWithFSType` eligibility uses the
/// PV's whole `accessModes` list. Node secrets are not part of the spec:
/// [`crate::csi_gate`] resolves them right before each RPC.
#[must_use]
pub fn volume_spec(v: &CsiVolume) -> VolumeSpec {
    VolumeSpec::Csi(Box::new(CsiVolumeSpec {
        driver: v.driver.clone(),
        volume_handle: v.volume_handle.clone(),
        pv_name: (!v.pv_name.is_empty()).then(|| v.pv_name.clone()),
        pv_uid: (!v.pv_uid.is_empty()).then(|| v.pv_uid.clone()),
        read_only: v.read_only,
        fs_type: v.fs_type.clone(),
        mount_flags: v.mount_options.clone(),
        block: v.block,
        // Upstream inline ephemeral CSI volumes always request
        // `SINGLE_NODE_WRITER` capability and carry `readonly` separately.
        access_mode: Some(if v.ephemeral {
            AccessModeKind::SingleNodeWriter
        } else {
            access_mode(&v.access_modes, v.read_only)
        }),
        volume_attributes: v.volume_attributes.clone(),
        publish_attributes: v.publish_attributes.clone(),
        publish_context: v.publish_context.clone(),
        publish_secrets: v.publish_secrets.clone(),
        fs_group_policy: fs_group_policy(&v.fs_group_policy),
        pv_access_modes_rwo: Some(has_read_write_once(&v.access_modes)),
        ephemeral: v.ephemeral,
        requires_republish: v.requires_republish,
        republish_generation: v.republish_generation,
        ..CsiVolumeSpec::default()
    }))
}

/// The `rk-volume-manager` pod of `volumes` (all of pod `uid`): the pod's
/// `fsGroup` / `fsGroupChangePolicy` the kubelet planned into every volume.
fn pod_volumes(uid: &PodUid, pod_uid: &str, volumes: &[(&str, &CsiVolume)]) -> PodVolumes {
    let mut pod = volumes
        .iter()
        .fold(PodVolumes::new(uid.clone(), "", pod_uid), |p, (name, v)| {
            p.with_volume(name, volume_spec(v))
        });
    if let Some((_, v)) = volumes.first() {
        pod.fs_group = v.fs_group;
        pod.fs_group_change_policy = fs_group_change_policy(&v.fs_group_change_policy);
        pod.runtime_use = match v.runtime_use {
            RuntimeUse::Unknown => VmRuntimeUse::Unknown,
            RuntimeUse::InUse => VmRuntimeUse::InUse,
            RuntimeUse::NotInUse => VmRuntimeUse::NotInUse,
        };
    }
    pod
}

/// The one-time part of the node CSI stack's recovery (see
/// [`NodeCsi::ensure_reconstructed`]): reconstruction and reservation of
/// the recovered identities, then the reservations follow the volume
/// manager. It never lists the node's pods: the departed-consumer
/// reconciliation is the background task's alone and runs without the
/// recovery lock, so a slow or failing list never delays a publish,
/// teardown or refresh (rc17 audit2 RC16FC-05-rate).
///
/// `retry_incomplete` (the background task only): a pass whose scan was
/// incomplete (an unreadable journal or directory) is run again, adding
/// what it finds; the in-use report keeps every earlier volume until one
/// completes ([`VolumeManager::reconstruction_synced`], rc17 audit2 r10
/// (A), RC16FC-05-R9-01).
///
/// # Errors
/// The mount table could not be read (retried by the next pass).
async fn recover(
    manager: &VolumeManager<Backend>,
    gate: &Gate,
    rec: &mut Recovery,
    retry_incomplete: bool,
) -> Result<(), Error> {
    let incomplete = retry_incomplete && manager.reconstruction_synced().is_err();
    if !rec.reconstructed || incomplete {
        let scan = gate.scanning();
        let report = manager
            .reconstruct()
            .await
            .map_err(|e| vol_err("CSI volume reconstruction", e))?;
        gate.merge(&report.volumes, manager.reconstruction_synced().is_err());
        drop(scan);
        crate::log::info(
            "csi",
            "volumes_reconstructed",
            format!(
                "staged={} uncertain_stages={} recovered={} uncertain_publications={} \
                 leaked_mounts={} unresolved_mounts={} reserved={} unrecorded_stages={} \
                 upgraded_records={}",
                report.staged,
                report.uncertain_stages,
                report.published,
                report.uncertain_publications,
                report.leaked_mounts.len(),
                report.unresolved_mounts.len(),
                report.volumes.len(),
                report.unrecorded_stages.len(),
                report.upgraded_records.len(),
            ),
        );
        for dir in &report.upgraded_records {
            crate::log::info("csi", "legacy_record_upgraded", dir.display().to_string());
        }
        for dir in &report.foreign_records {
            // rc17 audit2 r10 (E): held whole (never published, unstaged or
            // removed); the volume's status and every pod waiting on it
            // carry the operator hint.
            crate::log::warn("csi", "foreign_record_held", dir.display().to_string());
        }
        for dir in &report.unrecorded_stages {
            // Held (never unstaged or removed) until a registration of the
            // same driver and volume handle hash adopts it.
            crate::log::warn("csi", "unrecorded_stage_held", dir.display().to_string());
        }
        rec.reconstructed = true;
    }
    let rescanned = manager.take_rescanned_volumes();
    if !rescanned.is_empty() {
        let scan = gate.scanning();
        gate.merge(&rescanned, manager.reconstruction_synced().is_err());
        drop(scan);
    }
    gate.reconcile(None, || manager.csi_holders());
    Ok(())
}

/// The server path's synced desired state (see
/// [`NodeCsi::ensure_reconstructed`]): one completed population pass over
/// a complete list of this node's pods, resolved to every volume handle
/// they name ([`OpResolver::wanted_handles`], rc17 audit2 r9 R9-2), then
/// every reconstructed stage nobody publishes, wants or names is confirmed
/// unowned ([`VolumeManager::confirm_unowned_stages`], rc17 audit2 r8 S1:
/// stage owners are derived from pod journals and the desired state,
/// never from a journaled list), and the desired-state population
/// completes once that is safe ([`VolumeManager::complete_population`],
/// rc17 audit2 PR52-A2-07-R2-01: a synced scan, every reconstructed
/// publication's pod added again or removed, no ownerless stage still
/// wanted); `false` while the pass cannot complete (retried, nothing
/// confirmed). Without an API client nothing is confirmed: such a stage
/// stays staged and reported until the kubelet wants it again.
async fn reconcile_departed(manager: &VolumeManager<Backend>, gate: &Gate) -> bool {
    let Some(resolver) = gate.resolver() else {
        return true;
    };
    // rc17 audit2 r10 (B), RC16FC-05-R9-04: an unverified journaled PV is
    // verified again on every pass.
    gate.reverify(None).await;
    let candidates = manager.unowned_stage_candidates();
    let wanted = match resolver.wanted_handles_with_uids(&candidates).await {
        Ok(wanted) => gate.filter_wanted_for_unstage(wanted),
        Err(why) => {
            crate::log::warn("csi", "consumer_reconcile_deferred", why);
            return false;
        }
    };
    let confirmed = manager.confirm_unowned_stages(&wanted);
    if !confirmed.is_empty() {
        crate::log::info(
            "csi",
            "unowned_stages_confirmed",
            confirmed
                .iter()
                .map(|(driver, handle)| format!("{driver}^{handle}"))
                .collect::<Vec<_>>()
                .join(","),
        );
    }
    // Pending (`Err`) is retried by the next pass; reconstructed volumes
    // stay held meanwhile.
    if matches!(manager.complete_population(&wanted), Ok(true)) {
        crate::log::info("csi", "desired_state_populated", String::new());
    }
    true
}

/// The background recovery task (every host, rc17 audit2
/// F-325-R10-RECOVERY): recovers right away (no publish or teardown needs
/// to come first; until it completed `volumesInUse` keeps its stored list,
/// [`VolumeManager::reconstruction_synced`]), retries a failed or
/// incomplete pass with back-off, and with an API client reconciles
/// departed stage consumers against the node's pods on every pass,
/// level-triggered: also whenever
/// the volume manager signals that an ownerless reconstructed stage lost
/// its last desire (rc17 audit2 RC16FC-05-D-reconcile). The list runs
/// without the recovery lock (RC16FC-05-rate); the reservations keep
/// following the volume manager, so a stage only departed pods pinned is
/// unstaged and its reservation released without any caller (rc17 audit2
/// RC16FC-05-D).
async fn run_recovery(
    manager: Weak<VolumeManager<Backend>>,
    gate: Arc<Gate>,
    recovery: Arc<tokio::sync::Mutex<Recovery>>,
) {
    let mut retry = RECOVERY_RETRY_MIN;
    let mut signal = match manager.upgrade() {
        Some(m) => m.reconcile_signal(),
        None => return,
    };
    loop {
        let Some(m) = manager.upgrade() else {
            return;
        };
        let reserved = {
            let mut rec = recovery.lock().await;
            match Box::pin(recover(&m, &gate, &mut rec, true)).await {
                Ok(()) => true,
                Err(e) => {
                    crate::log::warn("csi", "recovery_deferred", e.to_string());
                    false
                }
            }
        };
        drop(signal.borrow_and_update());
        // An incomplete scan may still be missing a publication. Even
        // a stage with no known consumer must wait for the clean rescan
        // before this host confirms it unowned (PR52-A2-N1-R2).
        let done =
            reserved && m.reconstruction_synced().is_ok() && reconcile_departed(&m, &gate).await;
        if done {
            let _rec = recovery.lock().await;
            gate.reconcile(None, || m.csi_holders());
        }
        drop(m);
        let pause = if done {
            retry = RECOVERY_RETRY_MIN;
            RECOVERY_SYNC
        } else {
            let p = retry;
            retry = retry.saturating_mul(2).min(RECOVERY_RETRY_MAX);
            p
        };
        tokio::select! {
            () = tokio::time::sleep(pause) => {}
            changed = signal.changed() => {
                if changed.is_err() {
                    return;
                }
            }
        }
    }
}

impl NodeCsi {
    /// Opens the driver (crash recovery included), starts the volume
    /// manager over `csi_root` and the plugin watcher over `plugins_dir`
    /// (created if missing). Must run inside a Tokio runtime.
    ///
    /// # Errors
    /// Driver initialization, registration-directory or volume-manager
    /// start-up failures.
    pub fn start(
        config: LocalDriverConfig,
        csi_root: &Path,
        plugins_dir: &Path,
        node_name: &str,
    ) -> Result<Self, String> {
        for dir in [csi_root, plugins_dir] {
            std::fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
        }
        let driver = LocalDriver::open(config)
            .map_err(|e| format!("open {}: {e}", rk_csi_local::DRIVER_NAME))?;
        Self::start_with_driver(driver, csi_root, plugins_dir, node_name)
    }

    /// [`Self::start`] over an already opened (shared) driver.
    ///
    /// # Errors
    /// Registration-directory or volume-manager start-up failures.
    pub fn start_with_driver(
        driver: LocalDriver,
        csi_root: &Path,
        plugins_dir: &Path,
        node_name: &str,
    ) -> Result<Self, String> {
        Self::start_inner(
            &LocalCsi::Ready(driver),
            csi_root,
            plugins_dir,
            node_name,
            CsiPluginRegistry::new(),
            Wiring::default(),
        )
    }

    /// [`Self::start_with_driver`] that also publishes registered external
    /// drivers into `CSINode/<node_name>` through the server's loopback (as
    /// `system:node:<node_name>`, see [`crate::csi_node_sync`]): a driver is
    /// acknowledged to its `node-driver-registrar` only once published, and
    /// removed again when it deregisters.
    ///
    /// # Errors
    /// Registration-directory or volume-manager start-up failures, or an
    /// invalid node name.
    pub fn start_with_driver_synced<S>(
        driver: LocalDriver,
        csi_root: &Path,
        plugins_dir: &Path,
        node_name: &str,
        loopback: AuditingLoopback<S>,
    ) -> Result<Self, String>
    where
        S: KvStore + 'static,
        S::Watch: 'static,
    {
        Self::start_with_driver_synced_mounts(
            driver,
            csi_root,
            plugins_dir,
            node_name,
            loopback,
            None,
        )
    }

    /// [`Self::start_with_driver_synced`] whose mount table also lists
    /// `extra` (tests only, see [`ExtraMountPoints`]).
    ///
    /// # Errors
    /// As [`Self::start_with_driver_synced`].
    #[doc(hidden)]
    pub fn start_with_driver_synced_mounts<S>(
        driver: LocalDriver,
        csi_root: &Path,
        plugins_dir: &Path,
        node_name: &str,
        loopback: AuditingLoopback<S>,
        extra: Option<ExtraMountPoints>,
    ) -> Result<Self, String>
    where
        S: KvStore + 'static,
        S::Watch: 'static,
    {
        Self::start_local_synced_mounts(
            &LocalCsi::Ready(driver),
            csi_root,
            plugins_dir,
            node_name,
            loopback,
            extra,
        )
    }

    /// [`Self::start_with_driver_synced`] for any built-in driver state:
    /// with [`LocalCsi::Disabled`] / [`LocalCsi::Failed`], external drivers
    /// are still watched, published and served (F-321 A2-1); built-in
    /// volumes fail with the reason.
    ///
    /// # Errors
    /// Registration-directory or volume-manager start-up failures, or an
    /// invalid node name.
    pub fn start_local_synced<S>(
        local: &LocalCsi,
        csi_root: &Path,
        plugins_dir: &Path,
        node_name: &str,
        loopback: AuditingLoopback<S>,
    ) -> Result<Self, String>
    where
        S: KvStore + 'static,
        S::Watch: 'static,
    {
        Self::start_local_synced_mounts(local, csi_root, plugins_dir, node_name, loopback, None)
    }

    fn start_local_synced_mounts<S>(
        local: &LocalCsi,
        csi_root: &Path,
        plugins_dir: &Path,
        node_name: &str,
        loopback: AuditingLoopback<S>,
        extra: Option<ExtraMountPoints>,
    ) -> Result<Self, String>
    where
        S: KvStore + 'static,
        S::Watch: 'static,
    {
        let registry = CsiPluginRegistry::new();
        let resolver: Arc<dyn OpResolver> =
            Arc::new(ApiResolver::new(loopback.clone(), node_name)?);
        let sync = CsiNodeSync::for_loopback(loopback, node_name, registry.clone())?;
        Self::start_synced(
            local,
            csi_root,
            plugins_dir,
            node_name,
            registry,
            sync,
            Wiring {
                hook: None,
                resolver: Some(resolver),
                extra,
            },
        )
    }

    /// RC16FA-09 / RC16FC-01: [`Self::start_with_driver_synced`] for a joined
    /// worker, publishing external drivers into `CSINode/<node_name>`
    /// through the agent's own API client (see
    /// [`CsiNodeSync::for_node_client`]).
    ///
    /// # Errors
    /// Registration-directory or volume-manager start-up failures, or an
    /// invalid node name.
    pub fn start_with_driver_node_client<C>(
        driver: LocalDriver,
        csi_root: &Path,
        plugins_dir: &Path,
        node_name: &str,
        client: C,
    ) -> Result<Self, String>
    where
        C: rk_client_api::RkClient + Clone + Send + Sync + 'static,
    {
        Self::start_local_node_client(
            &LocalCsi::Ready(driver),
            csi_root,
            plugins_dir,
            node_name,
            client,
        )
    }

    /// [`Self::start_with_driver_node_client`] for any built-in driver
    /// state (see [`Self::start_local_synced`]).
    ///
    /// # Errors
    /// Registration-directory or volume-manager start-up failures, or an
    /// invalid node name.
    pub fn start_local_node_client<C>(
        local: &LocalCsi,
        csi_root: &Path,
        plugins_dir: &Path,
        node_name: &str,
        client: C,
    ) -> Result<Self, String>
    where
        C: rk_client_api::RkClient + Clone + Send + Sync + 'static,
    {
        let registry = CsiPluginRegistry::new();
        // The same operation-time re-validation as the server's kubelet
        // (`crate::csi_gate`), through the agent's own node client.
        let resolver: Arc<dyn OpResolver> = Arc::new(ApiResolver::new(client.clone(), node_name)?);
        let sync = CsiNodeSync::for_node_client(client, node_name, registry.clone())?;
        Self::start_synced(
            local,
            csi_root,
            plugins_dir,
            node_name,
            registry,
            sync,
            Wiring {
                hook: None,
                resolver: Some(resolver),
                extra: None,
            },
        )
    }

    fn start_synced<C>(
        local: &LocalCsi,
        csi_root: &Path,
        plugins_dir: &Path,
        node_name: &str,
        registry: CsiPluginRegistry,
        sync: CsiNodeSync<C>,
        wiring: Wiring,
    ) -> Result<Self, String>
    where
        C: rk_client_api::RkClient + Clone + Send + Sync + 'static,
    {
        // RC16FC-01-B: the node itself reconciles the built-in driver's
        // `CSINode` entry to its state, independently of any provisioner:
        // published when ready, removed when disabled or failed to open.
        let sync = sync.with_builtin_driver(if local.driver().is_some() {
            BuiltinDriverState::Ready
        } else {
            BuiltinDriverState::Unavailable
        });
        let refresh = sync.allocatable_refresh();
        let csi = Self::start_inner(
            local,
            csi_root,
            plugins_dir,
            node_name,
            registry,
            Wiring {
                hook: Some(sync.hook()),
                ..wiring
            },
        )?;
        *csi.allocatable_refresh
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(refresh);
        let task = csi.runtime.spawn(sync.run());
        *csi.csi_node_sync
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(AbortOnDrop(task));
        Ok(csi)
    }

    fn start_inner(
        local: &LocalCsi,
        csi_root: &Path,
        plugins_dir: &Path,
        node_name: &str,
        registry: CsiPluginRegistry,
        wiring: Wiring,
    ) -> Result<Self, String> {
        let Wiring {
            hook,
            resolver,
            extra,
        } = wiring;
        let runtime = tokio::runtime::Handle::try_current()
            .map_err(|e| format!("the CSI volume manager needs a Tokio runtime: {e}"))?;
        // `pods` and `plugins/kubernetes.io/csi` are the upstream kubelet
        // layout mount points external CSI driver pods bind (their legacy
        // `/var/lib/kubelet/...` hostPaths are mapped under `<root>/csi`);
        // `type: Directory` hostPaths require them to exist before first use.
        for dir in [
            csi_root.to_path_buf(),
            csi_root.join("pods"),
            csi_root.join("plugins/kubernetes.io/csi"),
            plugins_dir.to_path_buf(),
        ] {
            std::fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
        }
        let gate = Arc::new(Gate::new(resolver));
        let driver = local.driver().cloned();
        let backend = GatedBackend::new(
            NodeBackend::new(local, &registry, csi_root),
            Arc::clone(&gate),
        );
        let manager = Arc::new(
            VolumeManager::new(
                VolumeManagerConfig::new(csi_root, node_name),
                backend,
                Arc::new(NodeMounts(driver.clone(), extra)),
            )
            .map_err(|e| format!("start the CSI volume manager: {e}"))?,
        );
        let recovery = Arc::new(tokio::sync::Mutex::new(Recovery::default()));
        // rc17 audit2 F-325-R10-RECOVERY: every host recovers at start (a
        // joined worker or an external-only node included, with or without
        // an API client), before it reports volumes in use or tears a pod
        // down: a restart never forgets a live external stage or
        // publication.
        let recovery_task = Some(AbortOnDrop(runtime.spawn(Box::pin(run_recovery(
            Arc::downgrade(&manager),
            Arc::clone(&gate),
            Arc::clone(&recovery),
        )))));
        let watcher = {
            let _entered = runtime.enter();
            let w = PluginWatcher::new(PluginWatcherConfig::new(plugins_dir), registry.clone());
            match hook {
                Some(hook) => w.with_registration_hook(hook),
                None => w,
            }
            .spawn()
        };
        let (shutdown, _) = tokio::sync::watch::channel(false);
        Ok(Self {
            root: manager.paths().root().to_path_buf(),
            driver,
            builtin_why: builtin_unavailable_reason(local),
            manager,
            registry,
            watcher: Mutex::new(Some(watcher)),
            csi_node_sync: Mutex::new(None),
            allocatable_refresh: Mutex::new(None),
            plugins_dir: plugins_dir.to_path_buf(),
            runtime,
            known: Mutex::new(BTreeSet::new()),
            recovery,
            recovery_task: Mutex::new(recovery_task),
            gate,
            fs_group_warned: Mutex::new(BTreeSet::new()),
            timeout: CSI_OPERATION_TIMEOUT,
            shutdown,
        })
    }

    /// The built-in driver (`None`: disabled or failed to open).
    #[must_use]
    pub fn driver(&self) -> Option<&LocalDriver> {
        self.driver.as_ref()
    }

    /// The registry of external CSI drivers discovered by the watcher (the
    /// one [`HybridBackend`] routes non-built-in drivers through).
    #[must_use]
    pub fn plugin_registry(&self) -> &CsiPluginRegistry {
        &self.registry
    }

    /// The watched kubelet plugin registration directory.
    #[must_use]
    pub fn plugins_dir(&self) -> &Path {
        &self.plugins_dir
    }

    /// The (canonical) CSI root.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Overrides the per-operation timeout.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Whether registered external drivers are published into `CSINode`
    /// ([`Self::start_with_driver_synced`], until [`Self::shutdown`]).
    #[must_use]
    pub fn syncs_csi_node(&self) -> bool {
        self.csi_node_sync
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    }

    /// Stops the plugin watcher (no further registrations), the `CSINode`
    /// sync and the volume manager's actors, and cancels any in-flight
    /// blocking CSI waits. Idempotent.
    pub fn shutdown(&self) {
        let _sent = self.shutdown.send(true).is_err();
        drop(
            self.csi_node_sync
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take(),
        );
        drop(
            self.recovery_task
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take(),
        );
        let watcher = self
            .watcher
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(w) = watcher {
            // Graceful stop on the runtime; dropping the handle (if the
            // runtime is gone) aborts the task instead.
            drop(self.runtime.spawn(w.shutdown()));
        }
        self.manager.shutdown();
    }

    /// Runs `fut` on the CSI runtime, cancelling promptly when [`Self::shutdown`]
    /// is signalled (`None` on shutdown).
    fn block_on_cancellable<T>(&self, fut: impl core::future::Future<Output = T>) -> Option<T> {
        let mut stop = self.shutdown.subscribe();
        if *stop.borrow() {
            return None;
        }
        self.runtime.block_on(async move {
            tokio::select! {
                biased;
                _ = stop.changed() => None,
                out = fut => Some(out),
            }
        })
    }

    fn known(&self) -> std::sync::MutexGuard<'_, BTreeSet<String>> {
        self.known.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Rebuilds the volume manager's actual state from the pod / global
    /// journals and the live mount table once, before the first publish or
    /// teardown, or right at start-up by the background recovery task with
    /// an API client (upstream kubelet volume reconstruction):
    ///
    /// * a publication still mounted after a server restart is *recovered*:
    ///   published again (idempotent; the driver verifies the target is its
    ///   own publication of the volume, with the current secrets and
    ///   publish context) before it counts as mounted, never re-owned; one
    ///   lost to a reboot is re-published;
    /// * every recovered PV-backed identity is reserved for the pods holding
    ///   it before any new registration is accepted
    ///   ([`crate::csi_gate::Gate::reserve`]); a reservation then follows
    ///   the volume manager: a pod leaves it once its own teardown of that
    ///   volume succeeded, and it goes once the volume is unstaged and
    ///   cleaned up ([`crate::csi_gate::Gate::reconcile`]);
    /// * stage owners are derived (rc17 audit2 r8 S1): a stage belongs to
    ///   the pods whose journals reference it and to its desired pods. A
    ///   complete list of this node's pods from the API is the server's
    ///   synced desired state: a reconstructed stage nobody publishes or
    ///   wants is then confirmed unowned
    ///   ([`VolumeManager::confirm_unowned_stages`]) and unstaged behind a
    ///   matching global record. Departed pods that still hold a
    ///   publication are torn down by the kubelet's orphan sweep (API and
    ///   runtime inventory). An API failure retries the reconciliation
    ///   (the background task on its own, with back-off).
    ///
    /// Reconstructed publications are only torn down once the kubelet
    /// removes their pod ([`VolumeManager::remove_pod`]), never because a
    /// pod was not re-added (yet).
    ///
    /// # Errors
    /// The mount table could not be read (retried by the next call).
    fn ensure_reconstructed(&self) -> Result<(), Error> {
        self.block_on_cancellable(async {
            let mut rec = self.recovery.lock().await;
            Box::pin(recover(&self.manager, &self.gate, &mut rec, false)).await
        })
        .ok_or_else(|| vol_err("CSI volume reconstruction", "CSI host shutting down"))?
    }

    fn retire(&self, pod_uid: &str) {
        let Some(_registration) = self.block_on_cancellable(self.recovery.lock()) else {
            return;
        };
        self.gate
            .reconcile(Some(pod_uid), || self.manager.csi_holders());
    }

    /// Fails at once (with the reason, retried by the pod worker) when a
    /// built-in volume is asked for without the built-in driver, rather than
    /// letting the volume manager retry until its timeout.
    fn refuse_builtin(&self, driver: &str) -> Result<(), Error> {
        match &self.builtin_why {
            Some(why) if driver == rk_csi_local::DRIVER_NAME => Err(Error::new(
                ErrorKind::Volume,
                format!(
                    "CSI volumes of {} are unavailable on this node: {why}",
                    rk_csi_local::DRIVER_NAME
                ),
            )),
            Some(_) | None => Ok(()),
        }
    }
    /// Feeds what the built-in driver still has published for the pod
    /// (e.g. a publication whose pod journal did not survive a restart)
    /// into the volume manager and waits for its teardown there, then
    /// removes the pod's now-empty CSI directories. Never recursive: a
    /// directory that is not empty (still mounted) is left alone.
    ///
    /// rc17 audit2 r10 (C), RC16FC-05-R9-06: one teardown path. Nothing is
    /// unpublished or unstaged here: the manager unpublishes through its
    /// journaled operation, and a stage goes only by the manager's synced,
    /// journaled unstage ([`VolumeManager::adopt_orphan_publication`]).
    fn sweep(&self, pod_uid: &str) -> Result<(), Error> {
        let pod_dir = self.root.join("pods").join(pod_uid);
        let uid = PodUid::new(pod_uid).map_err(|e| vol_err("pod uid", e))?;
        // Without the built-in driver (F-321 A2-1) there are no built-in
        // records to feed; the pod directory check below still holds the
        // teardown over whatever state is left.
        let mut fed = false;
        if let Some(driver) = &self.driver {
            for p in driver
                .publication_records()
                .iter()
                .filter(|p| p.kind == PublicationKind::Publish && p.target.starts_with(&pod_dir))
            {
                let dir_name = p
                    .target
                    .parent()
                    .and_then(Path::file_name)
                    .and_then(std::ffi::OsStr::to_str)
                    .unwrap_or_default();
                if dir_name.is_empty()
                    || !self.manager.adopt_orphan_publication(
                        &uid,
                        driver.name(),
                        &p.volume_id,
                        dir_name,
                    )
                {
                    return Err(vol_err(
                        "CSI teardown",
                        format!(
                            "{} is held: the volume manager cannot take over its publication",
                            p.target.display()
                        ),
                    ));
                }
                fed = true;
            }
        }
        if fed {
            let torn = self
                .block_on_cancellable(
                    self.manager
                        .wait_for_pod_volumes_torn_down(&uid, self.timeout),
                )
                .unwrap_or(false);
            if !torn {
                return Err(vol_err(
                    "CSI teardown",
                    format!("volumes of pod {pod_uid} are not torn down yet"),
                ));
            }
            self.retire(pod_uid);
        }
        remove_empty_pod_dirs(&pod_dir);
        // rc17 audit2 F-325-R10-RECOVERY: whatever the sweep could not
        // remove (a journal the volume manager did not tear down, a mount
        // beneath it, an unreadable entry) holds the teardown.
        match std::fs::symlink_metadata(&pod_dir) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Ok(_) => Err(vol_err(
                "CSI teardown",
                format!(
                    "{} is held: CSI volume state is left there",
                    pod_dir.display()
                ),
            )),
            Err(e) => Err(vol_err(
                "CSI teardown",
                format!("{}: {e}", pod_dir.display()),
            )),
        }
    }
}

/// The `(driver, handle, PV)` of `volumes`' PV-backed entries: a
/// registration first re-verifies a matching unverified reservation (rc17
/// audit2 r10 (B), RC16FC-05-R9-04).
fn reverify_keys(volumes: &[(&str, &CsiVolume)]) -> Vec<(String, String, String)> {
    volumes
        .iter()
        .filter(|(_, v)| !v.pv_name.is_empty())
        .map(|(_, v)| (v.driver.clone(), v.volume_handle.clone(), v.pv_name.clone()))
        .collect()
}

/// Removes the emptied `<pod>/volumes/<plugin>/<name>/mount` directories
/// and their emptied parents, never recursively (a still-mounted target
/// keeps its directory and every parent). A journal (`vol_data.json`) is
/// never removed here (rc17 audit2 F-325-R10-RECOVERY: only the volume
/// manager's teardown, after its unpublish, removes one; an external
/// driver's journal is never unlinked over its mount); a leftover temp
/// journal goes only once the mount directory is gone and no journal is
/// left.
fn remove_empty_pod_dirs(pod_dir: &Path) {
    let volumes = pod_dir.join("volumes");
    if let Ok(plugins) = std::fs::read_dir(&volumes) {
        for plugin in plugins.flatten() {
            if let Ok(vols) = std::fs::read_dir(plugin.path()) {
                for v in vols.flatten() {
                    let v = v.path();
                    let mount = v.join(rk_volume_manager::CSI_MOUNT_DIR);
                    std::fs::remove_dir(&mount).ok();
                    let journal = v.join(rk_volume_manager::VOL_DATA_FILE);
                    let gone = |p: &Path| matches!(std::fs::symlink_metadata(p), Err(e) if e.kind() == io::ErrorKind::NotFound);
                    if gone(&mount) && gone(&journal) {
                        std::fs::remove_file(v.join(rk_volume_manager::VOL_DATA_TMP_FILE)).ok();
                    }
                    std::fs::remove_dir(&v).ok();
                }
            }
            std::fs::remove_dir(plugin.path()).ok();
        }
    }
    std::fs::remove_dir(&volumes).ok();
    std::fs::remove_dir(pod_dir).ok();
}

impl CsiVolumeHost for NodeCsi {
    fn request_allocatable_refresh(&self, driver: Option<&str>) {
        if let Some(refresh) = self
            .allocatable_refresh
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
        {
            refresh.request(driver);
        }
    }

    fn publish(
        &self,
        pod_uid: &str,
        volumes: &[(&str, &CsiVolume)],
    ) -> Result<BTreeMap<String, PathBuf>, Error> {
        Ok(self
            .publish_pinned(pod_uid, volumes)?
            .into_iter()
            .map(|(name, (path, _))| (name, path))
            .collect())
    }

    fn publish_pinned(
        &self,
        pod_uid: &str,
        volumes: &[(&str, &CsiVolume)],
    ) -> Result<BTreeMap<String, (PathBuf, std::os::fd::OwnedFd)>, Error> {
        let uid = PodUid::new(pod_uid).map_err(|e| vol_err("pod uid", e))?;
        for (_, v) in volumes {
            self.refuse_builtin(&v.driver)?;
        }
        self.ensure_reconstructed()?;
        let pod = pod_volumes(&uid, pod_uid, volumes);
        let held: BTreeSet<String> = volumes
            .iter()
            .filter(|(_, v)| v.refresh_held)
            .map(|(name, _)| (*name).to_owned())
            .collect();
        self.block_on_cancellable(self.gate.reverify(Some(reverify_keys(volumes).as_slice())))
            .ok_or_else(|| vol_err("mount CSI volumes", "CSI host shutting down"))?;
        // Serialize the admission and manager update with recovery, never
        // the wait for a driver or the preceding API lookup.
        let registration = self
            .block_on_cancellable(self.recovery.lock())
            .ok_or_else(|| vol_err("mount CSI volumes", "CSI host shutting down"))?;
        // Upstream `operation_generator.go`: a `ReadWriteOncePod` volume
        // (the PV's sole access mode) already mounted for another pod on
        // this node is refused before NodePublishVolume, with the exact
        // FailedMount cause upstream emits.
        for (name, v) in volumes {
            let rwop = !v.ephemeral
                && v.access_modes.len() == 1
                && v.access_modes
                    .first()
                    .is_some_and(|m| m == "ReadWriteOncePod");
            if rwop
                && self
                    .manager
                    .csi_volume_published_elsewhere(&v.driver, &v.volume_handle, &uid)
            {
                return Err(Error::new(
                    ErrorKind::Volume,
                    format!(
                        "volume \"{name}\": volume uses the ReadWriteOncePod access mode and \
                         is already in use by another pod"
                    ),
                ));
            }
        }
        let previous = self
            .gate
            .register(pod_uid, volumes)
            .map_err(|e| vol_err("CSI volumes", e))?;
        if let Err(e) = self.manager.add_pod_with_holds(&pod, &held) {
            self.gate.restore(pod_uid, previous);
            return Err(vol_err("CSI volumes", e));
        }
        self.gate.accepted(pod_uid);
        self.known().insert(pod_uid.to_owned());
        drop(registration);
        self.block_on_cancellable(
            self.manager
                .wait_for_pod_volumes_mounted(&uid, self.timeout),
        )
        .ok_or_else(|| vol_err("mount CSI volumes", "CSI host shutting down"))?
        .map_err(|e| vol_err("mount CSI volumes", e))?;
        // Only verified publication roots are handed out, as the
        // descriptor that was verified (rc17 audit2 RC16FC-05-J, r7 R2): a
        // target whose publication was lost is set up again first, and the
        // kubelet keeps the root it already pinned meanwhile.
        let _handoff = self
            .block_on_cancellable(self.recovery.lock())
            .ok_or_else(|| vol_err("CSI handoff", "CSI host shutting down"))?;
        for (_, v) in volumes {
            self.gate
                .check_conflict(
                    &v.driver,
                    &v.volume_handle,
                    crate::csi_gate::GateOp::Publish,
                )
                .map_err(|e| vol_err("CSI handoff", e))?;
        }
        let pinned: BTreeMap<String, (PathBuf, std::os::fd::OwnedFd)> = volumes
            .iter()
            .map(|(name, _)| {
                self.manager
                    .pin_published(&uid, name)
                    .map(|p| ((*name).to_owned(), p))
                    .map_err(|e| vol_err("CSI volume", e))
            })
            .collect::<Result<_, _>>()?;
        let paths: BTreeMap<String, PathBuf> = pinned
            .iter()
            .map(|(name, (path, _))| (name.clone(), path.clone()))
            .collect();
        warn_shared_fs_group_conflicts(&self.fs_group_warned, pod_uid, volumes, &paths);
        Ok(pinned)
    }

    fn unpublish(&self, pod_uid: &str) -> Result<(), Error> {
        let uid = PodUid::new(pod_uid).map_err(|e| vol_err("pod uid", e))?;
        self.ensure_reconstructed()?;
        // Also a pod known only from reconstruction (published before a
        // restart, never re-added): the manager releases it now.
        if self.known().contains(pod_uid) || self.manager.pod_has_actual_volumes(&uid) {
            self.manager.remove_pod(&uid);
            let torn = self
                .block_on_cancellable(
                    self.manager
                        .wait_for_pod_volumes_torn_down(&uid, self.timeout),
                )
                .unwrap_or(false);
            if !torn {
                return Err(vol_err(
                    "CSI teardown",
                    format!("volumes of pod {pod_uid} are not torn down yet"),
                ));
            }
            self.known().remove(pod_uid);
        }
        // The pod is released after its own teardown; a stage it used stays
        // reserved for its PV until the stage itself is gone (r9 R9-1).
        self.retire(pod_uid);
        let prefix = format!("{pod_uid}/");
        self.fs_group_warned
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|k| !k.starts_with(&prefix));
        self.sweep(pod_uid)
    }

    fn expand(
        &self,
        pod_uid: &str,
        volume_name: &str,
        required_bytes: i64,
        secrets: &BTreeMap<String, String>,
    ) -> Result<CsiExpandOutcome, Error> {
        let uid = PodUid::new(pod_uid).map_err(|e| vol_err("pod uid", e))?;
        // Upstream `csiTimeout` bounds the RPC (the driver keeps its own
        // per-RPC deadline underneath).
        let expanded = self
            .block_on_cancellable(tokio::time::timeout(
                self.timeout,
                self.manager
                    .expand_pod_volume(&uid, volume_name, required_bytes, secrets.clone()),
            ))
            .ok_or_else(|| vol_err("NodeExpandVolume", "CSI host shutting down"))?;
        match expanded {
            Ok(result) => expand_outcome(result),
            Err(_elapsed) => Err(vol_err(
                "NodeExpandVolume",
                format!(
                    "volume {volume_name:?} of pod {pod_uid} did not expand within {:?}",
                    self.timeout
                ),
            )),
        }
    }

    fn expand_supported(&self, pod_uid: &str, volume_name: &str) -> Result<bool, Error> {
        let uid = PodUid::new(pod_uid).map_err(|e| vol_err("pod uid", e))?;
        let supported = self
            .block_on_cancellable(tokio::time::timeout(
                self.timeout,
                self.manager.node_expand_supported(&uid, volume_name),
            ))
            .ok_or_else(|| vol_err("NodeGetCapabilities", "CSI host shutting down"))?;
        match supported {
            Ok(result) => result.map_err(|e| vol_err("NodeGetCapabilities", e)),
            Err(_elapsed) => Err(vol_err(
                "NodeGetCapabilities",
                format!("driver of volume {volume_name:?} of pod {pod_uid} did not answer"),
            )),
        }
    }

    fn has_publication(&self, pod_uid: &str, volume_name: &str, volume: &CsiVolume) -> bool {
        let Ok(uid) = PodUid::new(pod_uid) else {
            return false;
        };
        if self.ensure_reconstructed().is_err() {
            return false;
        }
        // The publication's directory (a PV-backed one: the PV's name).
        let spec = volume_spec(volume);
        self.manager.has_csi_publication(
            &uid,
            &volume.driver,
            &volume.volume_handle,
            spec.dir_name(volume_name),
            volume.ephemeral,
        )
    }

    fn publication_intact(&self, pod_uid: &str, volume_name: &str, volume: &CsiVolume) -> bool {
        // has_publication includes recovered targets. Only a verified live
        // root may bypass setup. pin_published also queues repair on loss.
        self.has_publication(pod_uid, volume_name, volume)
            && PodUid::new(pod_uid)
                .is_ok_and(|uid| self.manager.pin_published(&uid, volume_name).is_ok())
    }

    fn refresh(&self, pod_uid: &str, volumes: &[(&str, &CsiVolume)]) -> Result<(), Error> {
        let uid = PodUid::new(pod_uid).map_err(|e| vol_err("pod uid", e))?;
        self.ensure_reconstructed()?;
        let held: BTreeSet<String> = volumes
            .iter()
            .filter(|(_, v)| v.refresh_held)
            .map(|(name, _)| (*name).to_owned())
            .collect();
        if !held.is_empty() {
            self.manager.hold_pod_targets(&uid, &held);
        }
        // Existing healthy publications only: nothing new is published here,
        // and refresh-held targets stay pinned without republishing.
        let existing: Vec<(&str, &CsiVolume)> = volumes
            .iter()
            .filter(|(name, v)| !v.refresh_held && self.has_publication(pod_uid, name, v))
            .copied()
            .collect();
        if existing.is_empty() {
            return Ok(());
        }
        let pod = pod_volumes(&uid, pod_uid, &existing);
        let _registration = self
            .block_on_cancellable(self.recovery.lock())
            .ok_or_else(|| vol_err("CSI volumes", "CSI host shutting down"))?;
        let previous = self
            .gate
            .register_more(pod_uid, &existing)
            .map_err(|e| vol_err("CSI volumes", e))?;
        if let Err(e) = self.manager.update_pod_volumes_with_holds(&pod, &held) {
            self.gate.restore(pod_uid, previous);
            return Err(vol_err("CSI volumes", e));
        }
        self.gate.accepted(pod_uid);
        self.known().insert(pod_uid.to_owned());
        // The republishes run in the background (a failure keeps the
        // mount and is retried per target); nothing else of the pod moved.
        Ok(())
    }

    fn hold_targets(&self, pod_uid: &str, volumes: &BTreeSet<String>) {
        if volumes.is_empty() {
            return;
        }
        let Ok(uid) = PodUid::new(pod_uid) else {
            return;
        };
        self.manager.hold_pod_targets(&uid, volumes);
    }

    fn volumes_in_use(&self) -> Vec<String> {
        let mut out: BTreeSet<String> = self.manager.csi_volumes_in_use().into_iter().collect();
        if let Some(driver) = &self.driver {
            let drv = driver.name();
            for p in driver.publication_records() {
                out.insert(UniqueVolumeName::csi(drv, &p.volume_id).as_str().to_owned());
            }
        }
        out.into_iter().collect()
    }

    fn volumes_in_use_synced(&self) -> std::result::Result<(), String> {
        self.manager.reconstruction_synced()
    }

    fn retain_unrecorded(&self, stored: &[String], out: &mut Vec<String>) {
        self.manager.retain_unrecorded(stored, out);
    }

    fn mark_volumes_reported_in_use(&self, names: &[String]) {
        self.manager.mark_volumes_reported_in_use(names);
    }

    fn pod_uids_with_state(&self) -> Result<Vec<String>, Error> {
        csi_pod_uids(&self.root)
    }

    fn shutdown(&self) {
        NodeCsi::shutdown(self);
    }
}

/// Upstream `local` `WarnAlreadyMountedVolume`: a pod joining an adopted
/// `local` volume that another pod already uses keeps the volume's
/// ownership (never re-walked while shared); a different requested
/// `fsGroup` is logged, since the volume may not be shareable.
fn warn_shared_fs_group_conflicts(
    warned: &Mutex<BTreeSet<String>>,
    pod_uid: &str,
    volumes: &[(&str, &CsiVolume)],
    paths: &BTreeMap<String, PathBuf>,
) {
    use std::os::unix::fs::MetadataExt as _;
    for (name, v) in volumes {
        let Some(want) = v.fs_group else {
            continue;
        };
        if v.fs_group_policy != LOCAL_VOLUME_FS_GROUP_POLICY || v.read_only || v.block {
            continue;
        }
        let Some(have) = paths
            .get(*name)
            .and_then(|p| std::fs::metadata(p).ok())
            .map(|m| m.gid())
        else {
            continue;
        };
        if have == want {
            continue;
        }
        let first = warned
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(format!("{pod_uid}/{name}"));
        if first {
            crate::log::warn(
                "csi",
                "fs_group_already_mounted",
                format!(
                    "pod={pod_uid} volume={} pv={} requested_fs_group={want} volume_gid={have} \
                     note=\"the volume is in use by another pod and keeps its ownership; it may \
                     not be shareable\"",
                    crate::log::quote_value(name),
                    crate::log::quote_value(&v.pv_name),
                ),
            );
        }
    }
}

/// UIDs of the pods with a directory under `<csi_root>/pods` (rc17 audit2
/// PR52-A2-07-R2-02): the CSI state the kubelet's orphan sweep must keep
/// tearing down. A missing directory is no pods; any other error is
/// propagated (the sweep stays pending).
fn csi_pod_uids(csi_root: &Path) -> Result<Vec<String>, Error> {
    let dir = csi_root.join("pods");
    let rd = match std::fs::read_dir(&dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(vol_err(&format!("list {}", dir.display()), e)),
    };
    let mut out = Vec::new();
    for entry in rd {
        let entry = entry.map_err(|e| vol_err(&format!("list {}", dir.display()), e))?;
        if let Ok(name) = entry.file_name().into_string() {
            if !name.starts_with('.') {
                out.push(name);
            }
        }
    }
    Ok(out)
}

/// Whether `<csi_root>` still holds CSI volume state: a pod directory or a
/// global (stage) record of any driver (`Err` when that cannot be read).
fn has_csi_state(csi_root: &Path) -> Result<bool, Error> {
    if !csi_pod_uids(csi_root)?.is_empty() {
        return Ok(true);
    }
    let plugins = rk_volume_manager::KubeletPaths::new(csi_root.to_path_buf()).csi_plugins_dir();
    match std::fs::read_dir(&plugins) {
        Ok(mut rd) => rd
            .next()
            .transpose()
            .map(|e| e.is_some())
            .map_err(|e| vol_err(&format!("list {}", plugins.display()), e)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(vol_err(&format!("list {}", plugins.display()), e)),
    }
}

/// Stand-in host when the node CSI stack could not start: CSI volumes fail
/// with the start-up reason (retried by the pod worker).
///
/// rc17 audit2 PR52-A2-07-R2-02: nothing CSI is acknowledged as torn down
/// while it cannot be. Over a CSI root ([`Self::over`]), a pod with CSI
/// state left there (or an unreadable one) fails its teardown, stays an
/// orphan candidate ([`CsiVolumeHost::pod_uids_with_state`]) until a
/// healthy start tears it down, and `volumesInUse` keeps its stored list
/// ([`CsiVolumeHost::volumes_in_use_synced`]) while any CSI state is left.
#[derive(Debug)]
pub struct UnavailableCsi {
    why: String,
    root: Option<PathBuf>,
}

impl UnavailableCsi {
    /// A stand-in with no CSI state to keep (no CSI root).
    #[must_use]
    pub fn new(why: impl Into<String>) -> Self {
        Self {
            why: why.into(),
            root: None,
        }
    }

    /// A stand-in over `csi_root`, whose surviving CSI state it keeps.
    #[must_use]
    pub fn over(why: impl Into<String>, csi_root: &Path) -> Self {
        Self {
            why: why.into(),
            root: Some(csi_root.to_path_buf()),
        }
    }

    /// Why the node CSI stack did not start.
    #[must_use]
    pub fn reason(&self) -> &str {
        &self.why
    }

    fn down(&self, what: &str) -> Error {
        Error::new(
            ErrorKind::Volume,
            format!("{what}: the node CSI stack failed to start: {}", self.why),
        )
    }
}

impl CsiVolumeHost for UnavailableCsi {
    fn publish(
        &self,
        _pod_uid: &str,
        volumes: &[(&str, &CsiVolume)],
    ) -> Result<BTreeMap<String, PathBuf>, Error> {
        let drivers: Vec<&str> = volumes.iter().map(|(_, v)| v.driver.as_str()).collect();
        Err(self.down(&format!("CSI volumes ({drivers:?}) are unavailable")))
    }

    fn unpublish(&self, pod_uid: &str) -> Result<(), Error> {
        let Some(root) = &self.root else {
            return Ok(());
        };
        PodUid::new(pod_uid).map_err(|e| vol_err("pod uid", e))?;
        let dir = root.join("pods").join(pod_uid);
        match std::fs::symlink_metadata(&dir) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Ok(_) => Err(self.down(&format!(
                "the CSI volumes of pod {pod_uid} are kept until it starts ({})",
                dir.display()
            ))),
            Err(e) => Err(self.down(&format!(
                "the CSI state of pod {pod_uid} cannot be read ({}: {e})",
                dir.display()
            ))),
        }
    }

    fn volumes_in_use_synced(&self) -> std::result::Result<(), String> {
        match &self.root {
            None => Ok(()),
            Some(root) => match has_csi_state(root) {
                Ok(false) => Ok(()),
                Ok(true) => Err(self
                    .down("CSI volumes in use are unknown")
                    .detail()
                    .to_owned()),
                Err(e) => Err(self.down(e.detail()).detail().to_owned()),
            },
        }
    }

    fn pod_uids_with_state(&self) -> Result<Vec<String>, Error> {
        self.root
            .as_deref()
            .map_or_else(|| Ok(Vec::new()), csi_pod_uids)
    }

    fn expand_supported(&self, _pod_uid: &str, _volume_name: &str) -> Result<bool, Error> {
        // Unknown, not "unsupported": a recovery-mode claim must not be
        // marked failed while the node CSI stack is down.
        Err(self.down("volume expansion support is unknown"))
    }
}

/// The kubelet's CSI host for `data_dir` / `kubelet_root`: [`NodeCsi`], or
/// [`UnavailableCsi`] carrying why it could not start.
#[must_use]
pub fn node_csi_host(
    data_dir: &Path,
    kubelet_root: &Path,
    node_name: &str,
) -> (Arc<dyn CsiVolumeHost>, Option<Arc<NodeCsi>>) {
    let root = csi_root(kubelet_root);
    let config = local_driver_config(data_dir, node_name, &root);
    node_csi_host_from_driver_config(config, kubelet_root, node_name)
}

/// [`node_csi_host`] honoring `server_cfg` (including
/// [`crate::ServerConfig::adopt_k3s_local_path`]).
#[must_use]
pub fn node_csi_host_for(
    server_cfg: &crate::ServerConfig,
    kubelet_root: &Path,
) -> (Arc<dyn CsiVolumeHost>, Option<Arc<NodeCsi>>) {
    let root = csi_root(kubelet_root);
    let config = local_driver_config_for(server_cfg, &root);
    node_csi_host_from_driver_config(config, kubelet_root, &server_cfg.node_name)
}

fn node_csi_host_from_driver_config(
    config: LocalDriverConfig,
    kubelet_root: &Path,
    node_name: &str,
) -> (Arc<dyn CsiVolumeHost>, Option<Arc<NodeCsi>>) {
    let root = csi_root(kubelet_root);
    match NodeCsi::start(
        config,
        &root,
        &plugins_registry_dir(kubelet_root),
        node_name,
    ) {
        Ok(csi) => {
            let csi = Arc::new(csi);
            (Arc::clone(&csi) as Arc<dyn CsiVolumeHost>, Some(csi))
        }
        Err(why) => (Arc::new(UnavailableCsi::over(why, &root)), None),
    }
}

/// [`node_csi_host_with`] that also publishes external drivers into the
/// node's `CSINode` through the server's `loopback`
/// ([`NodeCsi::start_local_synced`]); what the server's production
/// kubelets use. External drivers work whatever the built-in driver's
/// state (`--no-local-csi`, failed to open: built-in volumes then fail
/// with the reason).
#[must_use]
pub fn node_csi_host_synced<S>(
    local: &LocalCsi,
    kubelet_root: &Path,
    node_name: &str,
    loopback: AuditingLoopback<S>,
) -> (Arc<dyn CsiVolumeHost>, Option<Arc<NodeCsi>>)
where
    S: KvStore + 'static,
    S::Watch: 'static,
{
    // F-321 A2-1: external drivers never depend on the built-in driver.
    let started = NodeCsi::start_local_synced(
        local,
        &csi_root(kubelet_root),
        &plugins_registry_dir(kubelet_root),
        node_name,
        loopback,
    );
    match started {
        Ok(csi) => {
            let csi = Arc::new(csi);
            (Arc::clone(&csi) as Arc<dyn CsiVolumeHost>, Some(csi))
        }
        Err(why) => (
            Arc::new(UnavailableCsi::over(why, &csi_root(kubelet_root))),
            None,
        ),
    }
}

/// RC16FA-09-B-R10-SERVER: the CSI host of a server's own `rt` / `cri`
/// kubelet ([`node_csi_host_synced`]), refusing instead of falling back to
/// [`UnavailableCsi`] when the host cannot start while
/// `<data_dir>/csi-local/state` records any publication or stage, or cannot
/// be read ([`check_no_driver_csi_preflight`]). On a clean node the stand-in
/// holds CSI volumes with the reason.
///
/// # Errors
/// The refusal, with drain and offline recovery steps.
pub fn node_kubelet_csi_host_synced<S>(
    local: &LocalCsi,
    kubelet_root: &Path,
    data_dir: &Path,
    node_name: &str,
    loopback: AuditingLoopback<S>,
) -> Result<Arc<dyn CsiVolumeHost>, String>
where
    S: KvStore + 'static,
    S::Watch: 'static,
{
    let why = match NodeCsi::start_local_synced(
        local,
        &csi_root(kubelet_root),
        &plugins_registry_dir(kubelet_root),
        node_name,
        loopback,
    ) {
        Ok(csi) => return Ok(Arc::new(csi)),
        Err(why) => why,
    };
    check_no_driver_csi_preflight(
        data_dir,
        &format!("the node CSI host failed to start ({why})"),
    )?;
    crate::log::warn(
        "csi-local",
        "csi_host_unavailable",
        format!(
            "node={} csi_volumes=held reason={}",
            crate::log::quote_value(node_name),
            crate::log::quote_value(&why)
        ),
    );
    Ok(Arc::new(UnavailableCsi::over(why, &csi_root(kubelet_root))))
}

/// RC16FA-09 / RC16FC-01: the CSI volume host of a joined worker
/// (`rustkube agent`), the same stack the server's own kubelet gets
/// ([`node_csi_host_synced`]): the node's built-in driver opened by
/// [`LocalCsi::open_node`], external drivers through the plugin registry,
/// and `CSINode` publication through the agent's own API client. A built-in
/// driver that is disabled or could not open fails built-in volumes with
/// that reason (never set up some other way); external drivers still work
/// (F-321 A2-1).
#[must_use]
pub fn node_csi_host_node_client<C>(
    local: &LocalCsi,
    kubelet_root: &Path,
    node_name: &str,
    client: C,
) -> (Arc<dyn CsiVolumeHost>, Option<Arc<NodeCsi>>)
where
    C: rk_client_api::RkClient + Clone + Send + Sync + 'static,
{
    match start_node_csi_node_client(local, kubelet_root, node_name, client) {
        Ok(csi) => (Arc::clone(&csi) as Arc<dyn CsiVolumeHost>, Some(csi)),
        Err(why) => (
            Arc::new(UnavailableCsi::over(why, &csi_root(kubelet_root))),
            None,
        ),
    }
}

/// [`node_csi_host_node_client`] reporting why the CSI host could not start
/// (RC16FA-09-B: a worker must not fall back to [`UnavailableCsi`] while
/// publications are recorded; see [`check_no_driver_csi_preflight`]).
///
/// # Errors
/// Why the CSI volume manager or plugin registry could not start; a failed
/// or disabled built-in driver only holds the built-in volumes (F-321 A2-1).
pub fn start_node_csi_node_client<C>(
    local: &LocalCsi,
    kubelet_root: &Path,
    node_name: &str,
    client: C,
) -> Result<Arc<NodeCsi>, String>
where
    C: rk_client_api::RkClient + Clone + Send + Sync + 'static,
{
    // F-321 A2-1: external drivers never depend on the built-in driver.
    NodeCsi::start_local_node_client(
        local,
        &csi_root(kubelet_root),
        &plugins_registry_dir(kubelet_root),
        node_name,
        client,
    )
    .map(Arc::new)
}

/// [`node_csi_host`] over the server's shared [`LocalCsi`] driver (never a
/// second driver instance on the same storage root).
#[must_use]
pub fn node_csi_host_with(
    local: &LocalCsi,
    kubelet_root: &Path,
    node_name: &str,
) -> (Arc<dyn CsiVolumeHost>, Option<Arc<NodeCsi>>) {
    let started = match local {
        LocalCsi::Ready(driver) => NodeCsi::start_with_driver(
            driver.clone(),
            &csi_root(kubelet_root),
            &plugins_registry_dir(kubelet_root),
            node_name,
        ),
        LocalCsi::Failed(why) => Err(why.to_string()),
        LocalCsi::Disabled => Err(format!("{} is disabled", rk_csi_local::DRIVER_NAME)),
    };
    match started {
        Ok(csi) => {
            let csi = Arc::new(csi);
            (Arc::clone(&csi) as Arc<dyn CsiVolumeHost>, Some(csi))
        }
        Err(why) => (
            Arc::new(UnavailableCsi::over(why, &csi_root(kubelet_root))),
            None,
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::MetadataExt;

    use rk_csi_local::DRIVER_NAME;
    use rk_csi_local::proto::CreateVolumeRequest;
    use rk_csi_node::csi::{CapacityRange, VolumeCapability};
    use rk_kubelet::volumes::{HostVolumeManager, VolumeKind, VolumeManager, VolumePlan};

    use super::*;

    /// A mock driver config that creates and (re)mounts its targets like a
    /// real driver.
    fn real_targets(name: &str) -> rk_csi_node::mock::MockCsiConfig {
        let mut cfg = rk_csi_node::mock::MockCsiConfig::new(name);
        cfg.real_targets = true;
        cfg
    }

    /// [`node_csi_host`] whose mount table also lists `mirror`'s mount
    /// points: the mock external drivers below cannot mount unprivileged,
    /// so they report their targets through the mirror, and the verified
    /// handle check ([`CsiVolumeHost::publish`]) sees them as mounts.
    fn node_csi_host_mirrored(
        data_dir: &Path,
        kubelet_root: &Path,
        node_name: &str,
        mirror: &rk_csi_node::mock::MountMirror,
    ) -> (Arc<dyn CsiVolumeHost>, Arc<NodeCsi>) {
        let root = csi_root(kubelet_root);
        let driver = LocalDriver::open(local_driver_config(data_dir, node_name, &root))
            .expect("open the built-in driver");
        let mirror = mirror.clone();
        let extra: ExtraMountPoints = Arc::new(move || mirror.mount_points().into_iter().collect());
        let csi = Arc::new(
            NodeCsi::start_inner(
                &LocalCsi::Ready(driver),
                &root,
                &plugins_registry_dir(kubelet_root),
                node_name,
                CsiPluginRegistry::new(),
                Wiring {
                    extra: Some(extra),
                    ..Wiring::default()
                },
            )
            .expect("the node CSI stack starts"),
        );
        (Arc::clone(&csi) as Arc<dyn CsiVolumeHost>, csi)
    }

    fn ino(p: &Path) -> (u64, u64) {
        let md = std::fs::metadata(p).expect("stat");
        (md.dev(), md.ino())
    }

    fn csi_plan(handle: &str) -> Vec<VolumePlan> {
        vec![VolumePlan {
            name: "data".to_owned(),
            kind: VolumeKind::Csi(Box::new(CsiVolume {
                pv_name: handle.to_owned(),
                driver: DRIVER_NAME.to_owned(),
                volume_handle: handle.to_owned(),
                access_modes: vec!["ReadWriteOnce".to_owned()],
                ..CsiVolume::default()
            })),
        }]
    }

    /// RC16FC-05-C: default (`ReadWriteOnceWithFSType`) ownership follows
    /// the PV's whole `accessModes` list, never its order.
    #[test]
    fn rwo_with_fs_type_ownership_ignores_access_mode_order() {
        let gid = |modes: &[&str], fs_type: &str, read_only: bool| {
            let v = CsiVolume {
                pv_name: "pv".to_owned(),
                driver: "d".to_owned(),
                volume_handle: "h".to_owned(),
                fs_type: fs_type.to_owned(),
                read_only,
                access_modes: modes.iter().map(|m| (*m).to_owned()).collect(),
                ..CsiVolume::default()
            };
            match volume_spec(&v) {
                VolumeSpec::Csi(c) => c.local_fs_group(Some(7), false),
                other => panic!("not CSI: {other:?}"),
            }
        };
        assert_eq!(
            gid(&["ReadWriteMany", "ReadWriteOnce"], "ext4", false),
            Some(7)
        );
        assert_eq!(
            gid(&["ReadWriteOnce", "ReadWriteMany"], "ext4", false),
            Some(7)
        );
        assert_eq!(gid(&["ReadWriteMany"], "ext4", false), None, "RWX alone");
        assert_eq!(
            gid(&["ReadOnlyMany", "ReadWriteOncePod"], "ext4", false),
            Some(7)
        );
        assert_eq!(gid(&["ReadWriteOnce"], "", false), None, "empty fsType");
        assert_eq!(gid(&["ReadWriteOnce"], "ext4", true), None, "read-only");
        assert_eq!(gid(&[], "ext4", false), None, "no access modes");
    }

    async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
        tokio::task::spawn_blocking(f).await.expect("blocking task")
    }

    // The driver drops its in-memory publication while NodeUnstageVolume
    // still owns the volume operation. Wait until the manager has observed
    // its completion before issuing DeleteVolume or starting another setup.
    async fn wait_until_unpublished(csi: &NodeCsi) {
        let driver = csi.driver().expect("built-in driver");
        for _ in 0..400 {
            if driver.publications().is_empty() && csi.manager.csi_volumes_in_use().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(driver.publications().is_empty());
        assert!(csi.manager.csi_volumes_in_use().is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn local_csi_driver_is_recognized_and_wired_into_the_kubelet() {
        let tmp = tempfile::tempdir().expect("tmp");
        let data = tmp.path().join("data");
        let kubelet = data.join("kubelet");
        // `build_rt_volume_manager` wires the CSI host by default (and not
        // with `--no-local-csi`).
        let mut cfg = crate::ServerConfig::new(&data);
        assert!(crate::build_rt_volume_manager(&cfg).has_csi());
        cfg.local_csi = false;
        assert!(!crate::build_rt_volume_manager(&cfg).has_csi());

        let (host, csi) = node_csi_host(&data, &kubelet, "node-a");
        let csi = csi.expect("the node CSI stack starts unprivileged");
        assert_eq!(csi.driver().expect("built-in driver").name(), DRIVER_NAME);
        assert_eq!(
            csi.driver()
                .expect("built-in driver")
                .config()
                .allowed_target_roots,
            [csi_root(&kubelet)]
        );
        let vol = csi
            .driver()
            .expect("built-in driver")
            .create_volume(&CreateVolumeRequest {
                name: "pvc-smoke".to_owned(),
                capacity_range: Some(CapacityRange {
                    required_bytes: 1 << 20,
                    limit_bytes: 0,
                }),
                volume_capabilities: vec![VolumeCapability::mount(
                    "",
                    Vec::new(),
                    AccessModeKind::SingleNodeWriter,
                )],
                ..CreateVolumeRequest::default()
            })
            .expect("CreateVolume");
        assert_eq!(vol.volume.expect("volume").volume_id, "pvc-smoke");
        let vol_dir = csi
            .driver()
            .expect("built-in driver")
            .volume("pvc-smoke")
            .expect("record")
            .path;

        // The kubelet's volume manager publishes the PVC-bound CSI volume
        // through the built-in driver: same inode, no copy.
        let mgr = Arc::new(HostVolumeManager::new(&kubelet, false).with_csi(host));
        let m = Arc::clone(&mgr);
        let vols = blocking(move || m.setup("uid-1", &csi_plan("pvc-smoke")))
            .await
            .expect("setup");
        let path = vols.paths.get("data").cloned().expect("path");
        assert!(path.starts_with(csi.root()), "{}", path.display());
        assert_eq!(ino(&path), ino(&vol_dir));
        std::fs::write(path.join("hello"), b"from the pod").expect("write");
        assert!(
            !csi.driver()
                .expect("built-in driver")
                .publications()
                .is_empty()
        );
        // DeleteVolume is refused while the pod uses it.
        let del = rk_csi_local::proto::DeleteVolumeRequest {
            volume_id: "pvc-smoke".to_owned(),
            ..Default::default()
        };
        assert!(
            csi.driver()
                .expect("built-in driver")
                .delete_volume(&del)
                .is_err()
        );

        let m = Arc::clone(&mgr);
        blocking(move || m.teardown("uid-1"))
            .await
            .expect("teardown");
        // The pod is released after its own unpublish; its stage is
        // unstaged independently right after (rc17 audit2 r9 R9-1).
        wait_until_unpublished(&csi).await;
        assert_eq!(
            std::fs::read(vol_dir.join("hello")).expect("data kept"),
            b"from the pod"
        );
        assert!(!kubelet.join("pods/uid-1").exists());
        assert!(!csi.root().join("pods/uid-1").exists());

        // A publication left by an earlier process (unknown to this volume
        // manager) is still torn down for its pod.
        let m = Arc::clone(&mgr);
        blocking(move || m.setup("uid-2", &csi_plan("pvc-smoke")))
            .await
            .expect("setup 2");
        csi.shutdown();
        drop(mgr);
        let (host2, csi2) = node_csi_host(&data, &kubelet, "node-a");
        let csi2 = csi2.expect("restart");
        assert!(
            !csi2
                .driver()
                .expect("built-in driver")
                .publications()
                .is_empty()
        );
        let mgr2 = Arc::new(HostVolumeManager::new(&kubelet, false).with_csi(host2));
        let m = Arc::clone(&mgr2);
        blocking(move || m.teardown("uid-2"))
            .await
            .expect("teardown after restart");
        // The orphan teardown released uid-2 with its publication; the
        // stage it recovered is unstaged only behind a synced pod list (rc17
        // audit2 r8 S1), which the server's recovery pass takes with an API
        // client (none here): given directly.
        assert!(
            !csi2
                .manager
                .confirm_unowned_stages(&BTreeSet::new())
                .is_empty()
        );
        wait_until_unpublished(&csi2).await;
        assert!(!csi2.root().join("pods/uid-2").exists());
        csi2.driver()
            .expect("built-in driver")
            .delete_volume(&del)
            .expect("DeleteVolume once unpublished");
        assert!(!vol_dir.exists());
        csi2.shutdown();
    }

    /// [RC16FC-05-R9-06] rc17 audit2 r10 (C): one teardown path. A
    /// built-in publication whose pod journal did not survive the restart
    /// (both driver records and the global record kept) is fed into the
    /// volume manager, which unpublishes it through its journaled
    /// operation; the stage is never unstaged by the sweep: it stays until
    /// the synced pod list confirms it unowned, and an assigned successor's
    /// pass (it names the volume) keeps it even then.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn r10_an_orphan_publication_is_torn_down_only_through_the_manager() {
        use rk_csi_local::PublicationKind;
        let tmp = tempfile::tempdir().expect("tmp");
        let data = tmp.path().join("data");
        let kubelet = data.join("kubelet");
        let (host, csi) = node_csi_host(&data, &kubelet, "node-a");
        let csi = csi.expect("the node CSI stack starts unprivileged");
        csi.driver()
            .expect("built-in driver")
            .create_volume(&CreateVolumeRequest {
                name: "pvc-orph".to_owned(),
                capacity_range: Some(CapacityRange {
                    required_bytes: 1 << 20,
                    limit_bytes: 0,
                }),
                volume_capabilities: vec![VolumeCapability::mount(
                    "",
                    Vec::new(),
                    AccessModeKind::SingleNodeWriter,
                )],
                ..CreateVolumeRequest::default()
            })
            .expect("CreateVolume");
        let mgr = Arc::new(HostVolumeManager::new(&kubelet, false).with_csi(host));
        let m = Arc::clone(&mgr);
        blocking(move || m.setup("uid-2", &csi_plan("pvc-orph")))
            .await
            .expect("setup");
        csi.shutdown();
        drop(mgr);
        let journals: Vec<PathBuf> = walk(&csi.root().join("pods/uid-2"))
            .into_iter()
            .filter(|f| f.ends_with("vol_data.json"))
            .collect();
        assert_eq!(journals.len(), 1, "{journals:?}");
        std::fs::remove_file(&journals[0]).expect("remove the pod journal");
        let kinds = |c: &NodeCsi| -> (usize, usize) {
            let r = c.driver().expect("built-in driver").publication_records();
            (
                r.iter()
                    .filter(|p| p.kind == PublicationKind::Publish)
                    .count(),
                r.iter()
                    .filter(|p| p.kind == PublicationKind::Stage)
                    .count(),
            )
        };
        assert_eq!(kinds(&csi), (1, 1));

        let (host2, csi2) = node_csi_host(&data, &kubelet, "node-a");
        let csi2 = csi2.expect("restart");
        let mgr2 = Arc::new(HostVolumeManager::new(&kubelet, false).with_csi(host2));
        let m = Arc::clone(&mgr2);
        blocking(move || m.teardown("uid-2"))
            .await
            .expect("teardown after restart");
        assert_eq!(
            kinds(&csi2),
            (0, 1),
            "the orphan's teardown unstaged the stage before the synced pod list confirmed it"
        );
        let global = rk_volume_manager::KubeletPaths::new(csi2.root().to_path_buf())
            .csi_global_dir(DRIVER_NAME, "pvc-orph");
        assert!(
            rk_volume_manager::VolData::load(&global)
                .expect("record")
                .is_some(),
            "the stage's record is kept"
        );
        // An assigned successor's pass names the volume: still kept.
        let wanted = BTreeSet::from([("pvc-orph".to_owned(), "pvc-orph".to_owned())]);
        assert!(csi2.manager.confirm_unowned_stages(&wanted).is_empty());
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(kinds(&csi2), (0, 1), "unstaged while a successor wants it");
        // A later pass without it releases the stage.
        assert!(
            !csi2
                .manager
                .confirm_unowned_stages(&BTreeSet::new())
                .is_empty()
        );
        for _ in 0..400 {
            if kinds(&csi2) == (0, 0) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(kinds(&csi2), (0, 0));
        csi2.shutdown();
    }

    /// [PR52-A2-07-R2-02] rc17 audit2 pr52-fixes-r2: after a restart the
    /// node CSI stack cannot start (the built-in driver failed to open).
    /// The stand-in host keeps a pod's surviving CSI publication pending
    /// instead of acknowledging its teardown; the pod stays an orphan
    /// candidate although the kubelet has no directory for it, and
    /// `volumesInUse` keeps its stored list. A pod without CSI state is not
    /// held. A healthy restart then tears it down (`NodeUnpublishVolume`)
    /// and the pod leaves the inventory.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn pr52_a2_07_r2_02_a_failed_csi_start_keeps_teardown_pending_and_the_orphan_listed() {
        use rk_csi_local::PublicationKind;
        let tmp = tempfile::tempdir().expect("tmp");
        let data = tmp.path().join("data");
        let kubelet = data.join("kubelet");
        let (host, csi) = node_csi_host(&data, &kubelet, "node-a");
        let csi = csi.expect("the node CSI stack starts unprivileged");
        csi.driver()
            .expect("built-in driver")
            .create_volume(&CreateVolumeRequest {
                name: "pvc-down".to_owned(),
                capacity_range: Some(CapacityRange {
                    required_bytes: 1 << 20,
                    limit_bytes: 0,
                }),
                volume_capabilities: vec![VolumeCapability::mount(
                    "",
                    Vec::new(),
                    AccessModeKind::SingleNodeWriter,
                )],
                ..CreateVolumeRequest::default()
            })
            .expect("CreateVolume");
        let mgr = Arc::new(HostVolumeManager::new(&kubelet, false).with_csi(host));
        let m = Arc::clone(&mgr);
        blocking(move || m.setup("uid-down", &csi_plan("pvc-down")))
            .await
            .expect("setup");
        csi.shutdown();
        drop(mgr);
        let publishes = |c: &NodeCsi| {
            c.driver()
                .expect("built-in driver")
                .publication_records()
                .iter()
                .filter(|p| p.kind == PublicationKind::Publish)
                .count()
        };
        assert_eq!(publishes(&csi), 1);
        drop(csi);
        // The kubelet's own directory of the pod is gone (an earlier
        // teardown removed it); only the CSI state survives.
        if let Err(e) = std::fs::remove_dir_all(kubelet.join("pods/uid-down")) {
            assert_eq!(e.kind(), io::ErrorKind::NotFound, "remove: {e}");
        }
        let listed = |m: &HostVolumeManager| {
            m.list_pods()
                .expect("inventory")
                .contains(&"uid-down".to_owned())
        };

        let (down, started) = node_csi_host_with(
            &LocalCsi::Failed(Arc::from("storage root unusable")),
            &kubelet,
            "node-a",
        );
        assert!(started.is_none());
        let mgr2 = Arc::new(HostVolumeManager::new(&kubelet, false).with_csi(down));
        let m = Arc::clone(&mgr2);
        let e = blocking(move || m.teardown("uid-down"))
            .await
            .expect_err("teardown stays pending while the node CSI stack cannot start");
        assert!(e.detail().contains("storage root unusable"), "{e}");
        assert!(listed(&mgr2), "the CSI-only pod stays an orphan candidate");
        assert!(
            mgr2.volumes_in_use_synced().is_err(),
            "volumesInUse keeps its stored list"
        );
        let m = Arc::clone(&mgr2);
        blocking(move || m.teardown("uid-other"))
            .await
            .expect("a pod without CSI state is not held");
        drop(mgr2);

        let (host3, csi3) = node_csi_host(&data, &kubelet, "node-a");
        let csi3 = csi3.expect("a healthy restart");
        let mgr3 = Arc::new(HostVolumeManager::new(&kubelet, false).with_csi(host3));
        assert!(listed(&mgr3), "the orphan is still discoverable");
        let m = Arc::clone(&mgr3);
        blocking(move || m.teardown("uid-down"))
            .await
            .expect("teardown after a healthy restart");
        assert_eq!(publishes(&csi3), 0, "NodeUnpublishVolume ran");
        assert!(!listed(&mgr3), "a torn-down pod leaves the inventory");
        csi3.shutdown();
    }

    /// Polls `cond` every 25 ms for up to 10 s; its last answer.
    async fn poll_until(mut cond: impl FnMut() -> bool) -> bool {
        for _ in 0..400 {
            if cond() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        cond()
    }

    /// Every file under `dir` (recursively).
    fn walk(dir: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let mut stack = vec![dir.to_path_buf()];
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
                let p = e.path();
                if p.is_dir() && !p.is_symlink() {
                    stack.push(p);
                } else {
                    out.push(p);
                }
            }
        }
        out
    }

    /// ReadWriteOncePod: a second pod on the same node is refused before
    /// NodePublishVolume with upstream's exact FailedMount cause.
    async fn assert_rwop_publish_conflict(mgr: &Arc<HostVolumeManager>, driver: &str) {
        let rwop = vec![VolumePlan {
            name: "rwop".to_owned(),
            kind: VolumeKind::Csi(Box::new(CsiVolume {
                pv_name: "pv-rwop".to_owned(),
                driver: driver.to_owned(),
                volume_handle: "ext-vol-rwop".to_owned(),
                access_modes: vec!["ReadWriteOncePod".to_owned()],
                ..CsiVolume::default()
            })),
        }];
        let m = Arc::clone(mgr);
        let rwop1 = rwop.clone();
        blocking(move || m.setup("uid-rwop-1", &rwop1))
            .await
            .expect("first RWOP pod publishes");
        let m = Arc::clone(mgr);
        let rwop2 = rwop.clone();
        let err = blocking(move || m.setup("uid-rwop-2", &rwop2))
            .await
            .expect_err("second pod must be refused");
        assert!(
            err.detail().contains(
                "volume uses the ReadWriteOncePod access mode and is already in use by another pod"
            ),
            "{err}"
        );
        let m = Arc::clone(mgr);
        blocking(move || m.teardown("uid-rwop-1"))
            .await
            .expect("teardown rwop");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn external_csi_plugins_are_discovered_and_routed_through_node_csi() {
        use rk_csi_node::mock::{MockCsiDriver, MockRegistrar, MountEvent};
        const EXT: &str = "ext.csi.example.com";
        let tmp = tempfile::tempdir().expect("tmp");
        let data = tmp.path().join("data");
        let kubelet = data.join("kubelet");
        let mirror = rk_csi_node::mock::MountMirror::new();
        let (host, csi) = node_csi_host_mirrored(&data, &kubelet, "node-a", &mirror);
        let reg_dir = plugins_registry_dir(&kubelet);
        assert_eq!(csi.plugins_dir(), reg_dir);
        assert!(reg_dir.is_dir(), "the registration directory is created");
        assert!(csi.plugin_registry().get(EXT).is_none());

        // A third-party driver installs itself on the node: its CSI socket
        // plus a `node-driver-registrar` socket in plugins_registry.
        let ext_dir = tmp.path().join("plugins").join(EXT);
        std::fs::create_dir_all(&ext_dir).expect("plugin dir");
        let endpoint = ext_dir.join("csi.sock");
        let driver = MockCsiDriver::new(real_targets(EXT));
        // Like a real driver, `NodePublishVolume` materializes the target
        // (here a plain directory standing in for the driver's mount).
        let mirrored = mirror.clone();
        driver.set_mount_hook(move |ev| {
            mirrored.apply(ev);
            match ev {
                MountEvent::Published { path, .. } => {
                    std::fs::create_dir_all(path).expect("create target");
                }
                MountEvent::Unpublished { path, .. } => {
                    drop(std::fs::remove_dir(path));
                }
                MountEvent::Staged { .. } | MountEvent::Unstaged { .. } => {}
            }
        });
        let _csi_srv = driver.serve(&endpoint).expect("serve CSI");
        let registrar = MockRegistrar::csi(EXT, &endpoint);
        let _reg_srv = registrar
            .serve(&reg_dir.join(format!("{EXT}-reg.sock")))
            .expect("serve registration");
        assert!(
            csi.plugin_registry()
                .wait_for_driver(EXT, Duration::from_secs(20))
                .await
                .is_some(),
            "the watcher registers the external driver"
        );
        let status = registrar
            .wait_for_status(Duration::from_secs(10))
            .await
            .expect("NotifyRegistrationStatus");
        assert!(status.plugin_registered, "{status:?}");

        // A pod volume of the external driver is routed by `HybridBackend`
        // to it (not to the built-in driver).
        let plan = vec![VolumePlan {
            name: "ext".to_owned(),
            kind: VolumeKind::Csi(Box::new(CsiVolume {
                pv_name: "pv-ext".to_owned(),
                driver: EXT.to_owned(),
                volume_handle: "ext-vol-1".to_owned(),
                access_modes: vec!["ReadWriteOnce".to_owned()],
                ..CsiVolume::default()
            })),
        }];
        let mgr = Arc::new(HostVolumeManager::new(&kubelet, false).with_csi(host));
        let m = Arc::clone(&mgr);
        let vols = blocking(move || m.setup("uid-ext", &plan))
            .await
            .expect("setup through the external driver");
        let path = vols.paths.get("ext").cloned().expect("path");
        assert!(path.starts_with(csi.root()), "{}", path.display());
        assert_eq!(
            driver
                .published()
                .get(path.to_string_lossy().as_ref())
                .map(String::as_str),
            Some("ext-vol-1"),
            "NodePublishVolume reached the external driver"
        );
        assert!(
            csi.driver()
                .expect("built-in driver")
                .publications()
                .is_empty(),
            "the built-in driver was not involved"
        );
        let m = Arc::clone(&mgr);
        blocking(move || m.teardown("uid-ext"))
            .await
            .expect("teardown");
        assert!(driver.published().is_empty());
        assert_rwop_publish_conflict(&mgr, EXT).await;
        // Shutdown stops the watcher with the stack: a driver installed
        // afterwards is no longer registered.
        csi.shutdown();
        tokio::time::sleep(Duration::from_millis(200)).await;
        let late = MockRegistrar::csi("late.csi.example.com", &endpoint);
        let _late_srv = late
            .serve(&reg_dir.join("late.csi.example.com-reg.sock"))
            .expect("serve late registration");
        assert!(
            csi.plugin_registry()
                .wait_for_driver("late.csi.example.com", Duration::from_millis(1500))
                .await
                .is_none(),
            "a stopped watcher registers nothing"
        );
    }

    /// [F-325-R10-RECOVERY] rc17 audit2 F-321 r10: an external driver's
    /// stage and publication survive a restart of the node CSI stack with no
    /// teardown (a joined worker or an external-only node restarting while
    /// its pod was deleted), and no new setup follows. The fresh host
    /// recovers them from the journals and the mount table before anything
    /// else: `volumesInUse` lists the volume once the pass completed; the
    /// pod's teardown sends `NodeUnpublishVolume` (the driver keeps serving
    /// across the restart) before its journal goes; the stage stays staged
    /// and in use until a synced pass releases it (population), then
    /// `NodeUnstageVolume` runs and the volume leaves `volumesInUse`. (The
    /// mock driver's targets are mirrored mounts: unprivileged runners cannot
    /// bind mount.)
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn f325_a_restarted_host_recovers_external_volumes_before_teardown_or_reporting() {
        use rk_csi_node::csi::{NODE_PUBLISH_VOLUME, NODE_UNPUBLISH_VOLUME, NODE_UNSTAGE_VOLUME};
        use rk_csi_node::mock::{MockCsiDriver, MockRegistrar, MountEvent};
        const EXT: &str = "ext-rec.csi.example.com";
        let tmp = tempfile::tempdir().expect("tmp");
        let data = tmp.path().join("data");
        let kubelet = data.join("kubelet");
        let mirror = rk_csi_node::mock::MountMirror::new();
        let (host, csi) = node_csi_host_mirrored(&data, &kubelet, "node-a", &mirror);
        let ext_dir = tmp.path().join("plugins").join(EXT);
        std::fs::create_dir_all(&ext_dir).expect("plugin dir");
        let endpoint = ext_dir.join("csi.sock");
        let driver = MockCsiDriver::new(real_targets(EXT));
        let mirrored = mirror.clone();
        driver.set_mount_hook(move |ev| {
            mirrored.apply(ev);
            match ev {
                MountEvent::Published { path, .. } => {
                    std::fs::create_dir_all(path).expect("create target");
                }
                MountEvent::Unpublished { path, .. } => {
                    drop(std::fs::remove_dir(path));
                }
                MountEvent::Staged { .. } | MountEvent::Unstaged { .. } => {}
            }
        });
        let _csi_srv = driver.serve(&endpoint).expect("serve CSI");
        let registrar = MockRegistrar::csi(EXT, &endpoint);
        let _reg_srv = registrar
            .serve(&plugins_registry_dir(&kubelet).join(format!("{EXT}-reg.sock")))
            .expect("serve registration");
        assert!(
            csi.plugin_registry()
                .wait_for_driver(EXT, Duration::from_secs(20))
                .await
                .is_some()
        );
        let plan = vec![VolumePlan {
            name: "ctx".to_owned(),
            kind: VolumeKind::Csi(Box::new(CsiVolume {
                pv_name: "pv-ctx".to_owned(),
                driver: EXT.to_owned(),
                volume_handle: "ctx-vol-1".to_owned(),
                access_modes: vec!["ReadWriteOnce".to_owned()],
                ..CsiVolume::default()
            })),
        }];
        let mgr = Arc::new(HostVolumeManager::new(&kubelet, false).with_csi(host));
        let m = Arc::clone(&mgr);
        blocking(move || m.setup("uid-ctx", &plan))
            .await
            .expect("setup through the external driver");
        assert_eq!(driver.published().len(), 1);
        assert_eq!(driver.staged().len(), 1);
        let journals = |root: &Path| -> Vec<PathBuf> {
            walk(&root.join("pods/uid-ctx"))
                .into_iter()
                .filter(|f| f.ends_with("vol_data.json"))
                .collect()
        };
        assert_eq!(journals(csi.root()).len(), 1);
        // Stop without any teardown; the pod is deleted meanwhile and no
        // new setup comes.
        csi.shutdown();
        drop((mgr, csi));

        let (host2, csi2) = node_csi_host_mirrored(&data, &kubelet, "node-a", &mirror);
        let unique = format!("kubernetes.io/csi/{EXT}^ctx-vol-1");
        let h = Arc::clone(&csi2);
        let reported = || h.volumes_in_use_synced().is_ok() && h.volumes_in_use().contains(&unique);
        assert!(
            poll_until(reported).await,
            "the recovered volume is reported in use: {:?}",
            h.volumes_in_use()
        );
        assert!(
            csi2.plugin_registry()
                .wait_for_driver(EXT, Duration::from_secs(20))
                .await
                .is_some()
        );
        let mgr2 = Arc::new(HostVolumeManager::new(&kubelet, false).with_csi(host2));
        let m = Arc::clone(&mgr2);
        blocking(move || m.teardown("uid-ctx"))
            .await
            .expect("teardown of the recovered publication");
        assert_eq!(driver.call_count(NODE_PUBLISH_VOLUME), 1, "no second setup");
        assert_eq!(
            driver.call_count(NODE_UNPUBLISH_VOLUME),
            1,
            "NodeUnpublishVolume ran"
        );
        assert!(driver.published().is_empty());
        assert!(
            journals(csi2.root()).is_empty(),
            "the pod journal went after the unpublish"
        );
        assert_eq!(
            driver.call_count(NODE_UNSTAGE_VOLUME),
            0,
            "unstaged before a synced pass"
        );
        assert!(
            csi2.volumes_in_use().contains(&unique),
            "the stage left volumesInUse"
        );
        // A synced pass (the pod is gone) releases the stage.
        let none = BTreeSet::new();
        assert!(!csi2.manager.confirm_unowned_stages(&none).is_empty());
        assert_eq!(csi2.manager.complete_population(&none), Ok(true));
        poll_until(|| driver.staged().is_empty() && !csi2.volumes_in_use().contains(&unique)).await;
        assert_eq!(driver.call_count(NODE_UNSTAGE_VOLUME), 1);
        assert!(driver.staged().is_empty());
        assert!(!csi2.volumes_in_use().contains(&unique));
        csi2.shutdown();
    }

    /// RC16FA-09-B-R10-SERVER: a failed built-in driver refuses a kubelet
    /// start over unreadable (as over recorded) driver state, and `--no-local-csi`
    /// refuses in the startup preflight; a clean node and a control-plane-only
    /// voter (`--disable-agent`) start.
    #[test]
    fn failed_or_disabled_builtin_driver_refuses_over_unreadable_state() {
        let tmp = tempfile::tempdir().expect("tmp");
        let mut cfg = crate::ServerConfig::for_tests(tmp.path());
        let failed = LocalCsi::Failed(Arc::from("open failed"));
        check_failed_local_csi(&cfg, &failed).expect("a clean node starts");
        check_failed_local_csi(&cfg, &LocalCsi::Disabled).expect("not failed");
        let state = tmp.path().join("csi-local").join("state");
        std::fs::create_dir_all(&state).expect("state");
        std::fs::write(state.join("publications.json"), b"{not json").expect("corrupt");
        let e = check_failed_local_csi(&cfg, &failed)
            .expect_err("unreadable records")
            .to_string();
        assert!(e.contains("csi-local"), "names the unreadable state: {e}");
        cfg.local_csi = false;
        assert!(check_startup_csi_preflight(&cfg).is_err(), "--no-local-csi");
        cfg.disable_agent = true;
        check_failed_local_csi(&cfg, &failed).expect("a voter runs no kubelet");
        check_startup_csi_preflight(&cfg).expect("a voter runs no kubelet");
    }

    #[test]
    fn unavailable_host_fails_publish_with_the_reason_and_tears_down_cleanly() {
        let host = UnavailableCsi::new("storage root unusable");
        let v = CsiVolume {
            driver: DRIVER_NAME.to_owned(),
            ..CsiVolume::default()
        };
        let e = host
            .publish("uid", &[("data", &v)])
            .expect_err("unavailable");
        assert!(e.detail().contains("storage root unusable"), "{e}");
        host.unpublish("uid").expect("nothing to tear down");
    }

    /// Astra R1 P1-4: `<data-dir>/csi-local` (or `<data-dir>/csi-local/volumes`)
    /// being a symlink to another directory must fail `LocalCsi::open` before
    /// creating anything in the symlink target.
    #[test]
    fn local_csi_open_refuses_symlinked_csi_local_and_volumes_dirs() {
        let tmp = tempfile::tempdir().expect("tmp");
        let data = tmp.path().join("data");
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&data).expect("data");
        std::fs::create_dir_all(&outside).expect("outside");
        std::os::unix::fs::symlink(&outside, data.join("csi-local")).expect("symlink");

        let cfg = crate::ServerConfig::new(&data);
        let opened = LocalCsi::open(&cfg);
        assert!(
            matches!(opened, LocalCsi::Failed(_)),
            "symlinked csi-local must be refused, got {opened:?}"
        );
        assert!(
            std::fs::read_dir(&outside)
                .expect("read outside")
                .next()
                .is_none(),
            "startup must not create anything in the symlink target"
        );

        // Replace with real `csi-local` dir, but plant a symlink at `volumes`.
        std::fs::remove_file(data.join("csi-local")).expect("rm link");
        std::fs::create_dir_all(data.join("csi-local")).expect("mkdir csi-local");
        std::os::unix::fs::symlink(&outside, data.join("csi-local").join("volumes"))
            .expect("symlink volumes");
        let opened2 = LocalCsi::open(&cfg);
        assert!(
            matches!(opened2, LocalCsi::Failed(_)),
            "symlinked csi-local/volumes must be refused, got {opened2:?}"
        );
        assert!(
            std::fs::read_dir(&outside)
                .expect("read outside")
                .next()
                .is_none(),
            "startup must not create anything in symlinked volumes target"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::too_many_lines)]
    async fn external_csi_receives_publish_context_and_tracks_volumes_in_use_through_unstage() {
        use rk_csi_node::mock::{Fault, MockCsiDriver, MockRegistrar, MountEvent};
        const EXT: &str = "ctx.csi.example.com";
        let tmp = tempfile::tempdir().expect("tmp");
        let data = tmp.path().join("data");
        let kubelet = data.join("kubelet");
        let mirror = rk_csi_node::mock::MountMirror::new();
        let (host, csi) = node_csi_host_mirrored(&data, &kubelet, "node-a", &mirror);
        let reg_dir = plugins_registry_dir(&kubelet);

        let ext_dir = tmp.path().join("plugins").join(EXT);
        std::fs::create_dir_all(&ext_dir).expect("plugin dir");
        let endpoint = ext_dir.join("csi.sock");
        let driver = MockCsiDriver::new(real_targets(EXT));
        driver.require_publish_context("devicePath", "/dev/nvme1n1");
        let mirrored = mirror.clone();
        driver.set_mount_hook(move |ev| {
            mirrored.apply(ev);
            match ev {
                MountEvent::Published { path, .. } => {
                    std::fs::create_dir_all(path).expect("create target");
                }
                MountEvent::Unpublished { path, .. } => {
                    drop(std::fs::remove_dir(path));
                }
                MountEvent::Staged { .. } | MountEvent::Unstaged { .. } => {}
            }
        });
        let _csi_srv = driver.serve(&endpoint).expect("serve CSI");
        let registrar = MockRegistrar::csi(EXT, &endpoint);
        let _reg_srv = registrar
            .serve(&reg_dir.join(format!("{EXT}-reg.sock")))
            .expect("serve registration");
        assert!(
            csi.plugin_registry()
                .wait_for_driver(EXT, Duration::from_secs(20))
                .await
                .is_some()
        );

        let unique = format!("kubernetes.io/csi/{EXT}^ctx-vol-1");
        let mut publish_context = BTreeMap::new();
        publish_context.insert("devicePath".to_owned(), "/dev/nvme1n1".to_owned());
        let plan = vec![VolumePlan {
            name: "ext".to_owned(),
            kind: VolumeKind::Csi(Box::new(CsiVolume {
                pv_name: "pv-ctx".to_owned(),
                driver: EXT.to_owned(),
                volume_handle: "ctx-vol-1".to_owned(),
                access_modes: vec!["ReadWriteOnce".to_owned()],
                publish_context,
                ..CsiVolume::default()
            })),
        }];

        let mgr = Arc::new(HostVolumeManager::new(&kubelet, false).with_csi(host));
        assert!(mgr.volumes_in_use().is_empty());
        let m = Arc::clone(&mgr);
        blocking(move || m.setup("uid-ctx", &plan))
            .await
            .expect("setup with required attachmentMetadata publish_context");

        let stages = driver.stage_requests();
        assert_eq!(stages.len(), 1);
        assert_eq!(
            stages
                .first()
                .expect("stage request")
                .publish_context
                .get("devicePath")
                .map(String::as_str),
            Some("/dev/nvme1n1"),
            "NodeStageVolume received attachmentMetadata in publish_context"
        );
        let pubs = driver.publish_requests();
        assert_eq!(pubs.len(), 1);
        assert_eq!(
            pubs.first()
                .expect("publish request")
                .publish_context
                .get("devicePath")
                .map(String::as_str),
            Some("/dev/nvme1n1"),
            "NodePublishVolume received attachmentMetadata in publish_context"
        );
        assert_eq!(mgr.volumes_in_use(), vec![unique.clone()]);

        // Delay NodeUnstageVolume: volumes_in_use MUST keep the volume through
        // unpublish AND unstage until teardown finishes.
        driver.inject(
            rk_csi_node::csi::NODE_UNSTAGE_VOLUME,
            Fault::Delay(Duration::from_millis(400)),
        );
        let m = Arc::clone(&mgr);
        let teardown = tokio::task::spawn_blocking(move || m.teardown("uid-ctx"));
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(
            mgr.volumes_in_use(),
            vec![unique],
            "volume stays in volumes_in_use while unstage is still in flight"
        );
        teardown.await.expect("join").expect("teardown");
        // rc17 audit2 r9 R9-1: the pod's removal completes after its own
        // unpublish; the stage (keyed on itself) leaves volumes_in_use only
        // once NodeUnstageVolume and its cleanup completed.
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        while !mgr.volumes_in_use().is_empty() {
            assert!(
                std::time::Instant::now() < deadline,
                "volume leaves volumes_in_use once unpublish + unstage complete"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            driver.call_count(rk_csi_node::csi::NODE_UNSTAGE_VOLUME) >= 1,
            "the stage left volumes_in_use only through NodeUnstageVolume"
        );
        csi.shutdown();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::too_many_lines)]
    async fn external_csi_node_expand_volume_uses_publish_and_staging_paths() {
        use rk_csi_node::csi::NODE_EXPAND_VOLUME;
        use rk_csi_node::mock::{Fault, MockCsiDriver, MockRegistrar, MountEvent};
        const EXT: &str = "expand.csi.example.com";
        const GI2: i64 = 2 * 1024 * 1024 * 1024;
        let tmp = tempfile::tempdir().expect("tmp");
        let data = tmp.path().join("data");
        let kubelet = data.join("kubelet");
        let mirror = rk_csi_node::mock::MountMirror::new();
        let (host, csi) = node_csi_host_mirrored(&data, &kubelet, "node-a", &mirror);
        let ext_dir = tmp.path().join("plugins").join(EXT);
        std::fs::create_dir_all(&ext_dir).expect("plugin dir");
        let endpoint = ext_dir.join("csi.sock");
        // Stock capabilities: STAGE_UNSTAGE_VOLUME + GET_VOLUME_STATS +
        // EXPAND_VOLUME (like seaweedfs-csi-driver v1.4.40).
        let driver = MockCsiDriver::new(real_targets(EXT));
        let mirrored = mirror.clone();
        driver.set_mount_hook(move |ev| {
            mirrored.apply(ev);
            match ev {
                MountEvent::Published { path, .. } => {
                    std::fs::create_dir_all(path).expect("create target");
                }
                MountEvent::Unpublished { path, .. } => drop(std::fs::remove_dir(path)),
                MountEvent::Staged { .. } | MountEvent::Unstaged { .. } => {}
            }
        });
        let _csi_srv = driver.serve(&endpoint).expect("serve CSI");
        let registrar = MockRegistrar::csi(EXT, &endpoint);
        let _reg_srv = registrar
            .serve(&plugins_registry_dir(&kubelet).join(format!("{EXT}-reg.sock")))
            .expect("serve registration");
        assert!(
            csi.plugin_registry()
                .wait_for_driver(EXT, Duration::from_secs(20))
                .await
                .is_some()
        );
        let plan = vec![VolumePlan {
            name: "data".to_owned(),
            kind: VolumeKind::Csi(Box::new(CsiVolume {
                pv_name: "pv-grow".to_owned(),
                driver: EXT.to_owned(),
                volume_handle: "grow-vol-1".to_owned(),
                fs_type: "ext4".to_owned(),
                access_modes: vec!["ReadWriteMany".to_owned()],
                mount_options: vec!["noatime".to_owned()],
                ..CsiVolume::default()
            })),
        }];
        let mgr = Arc::new(HostVolumeManager::new(&kubelet, false).with_csi(host));
        let grow = |bytes: i64, secrets: BTreeMap<String, String>| {
            let m = Arc::clone(&mgr);
            blocking(move || m.expand_csi("uid-grow", "data", bytes, &secrets))
        };

        // Not published yet: retryable, no RPC.
        let early = grow(GI2, BTreeMap::new()).await;
        assert!(early.is_err(), "unpublished volume: {early:?}");
        assert!(driver.expand_requests().is_empty());

        let m = Arc::clone(&mgr);
        blocking(move || m.setup("uid-grow", &plan))
            .await
            .expect("setup");
        let secrets = BTreeMap::from([("csi.storage.k8s.io/x".to_owned(), "v".to_owned())]);
        let m = Arc::clone(&mgr);
        let supported = blocking(move || m.csi_expand_supported("uid-grow", "data")).await;
        assert!(supported.expect("capability"), "EXPAND_VOLUME advertised");
        let out = grow(GI2, secrets.clone()).await;
        assert_eq!(out.expect("expand"), CsiExpandOutcome::Expanded);
        let stage = driver.stage_requests().pop().expect("stage request");
        let publish = driver.publish_requests().pop().expect("publish request");
        let reqs = driver.expand_requests();
        let [req] = reqs.as_slice() else {
            panic!("exactly one NodeExpandVolume: {reqs:?}");
        };
        assert_eq!(req.volume_id, "grow-vol-1");
        assert_eq!(
            req.volume_path, publish.target_path,
            "volume_path is the pod publish target (upstream DeviceMountPath)"
        );
        assert!(
            req.volume_path.ends_with("/pv-grow/mount"),
            "{}",
            req.volume_path
        );
        assert_eq!(
            req.staging_target_path, stage.staging_target_path,
            "staging_target_path is set for a STAGE_UNSTAGE_VOLUME driver"
        );
        assert!(!req.staging_target_path.is_empty());
        assert_eq!(
            req.capacity_range,
            Some(CapacityRange {
                required_bytes: GI2,
                limit_bytes: 0
            })
        );
        assert_eq!(
            req.volume_capability, publish.volume_capability,
            "same access mode / fsType / mount flags as the publication"
        );
        assert_eq!(req.secrets, secrets, "nodeExpandSecretRef secrets");

        // Final vs retryable gRPC codes (upstream isFinalError / inUseError /
        // isInfeasibleError). Request a larger target (3 GiB) so the
        // per-handle applied-size cache does not short-circuit the RPC.
        const GI3: i64 = 3 * 1024 * 1024 * 1024;
        for (code, want) in [
            (
                Code::FailedPrecondition,
                Some(FinalExpandError::FailedPrecondition),
            ),
            (Code::OutOfRange, Some(FinalExpandError::Infeasible)),
            (Code::Internal, Some(FinalExpandError::Other)),
            (Code::Unavailable, None),
        ] {
            driver.inject(NODE_EXPAND_VOLUME, Fault::Fail(code, "boom".to_owned()));
            let got = grow(GI3, BTreeMap::new()).await;
            match (want, &got) {
                (Some(class), Ok(CsiExpandOutcome::Failed { class: c, message })) => {
                    assert_eq!(*c, class, "{code:?}");
                    assert!(message.contains("boom"), "{message}");
                }
                (None, Err(_)) => {}
                _ => panic!("{code:?}: unexpected {got:?}"),
            }
        }

        let m = Arc::clone(&mgr);
        blocking(move || m.teardown("uid-grow"))
            .await
            .expect("teardown");
        let gone = grow(GI3, BTreeMap::new()).await;
        assert!(gone.is_err(), "torn-down volume: {gone:?}");
        assert_eq!(driver.expand_requests().len(), 5);
        csi.shutdown();
    }

    #[test]
    fn expand_outcome_maps_volume_manager_results() {
        assert_eq!(
            expand_outcome(Ok(NodeExpansion::Expanded {
                capacity_bytes: None
            }))
            .expect("expanded"),
            CsiExpandOutcome::Expanded
        );
        assert_eq!(
            expand_outcome(Ok(NodeExpansion::NotSupported)).expect("unsupported"),
            CsiExpandOutcome::NotSupported
        );
        let not_published =
            rk_volume_manager::Error::new(rk_volume_manager::ErrorKind::NotPublished, "not yet");
        assert!(expand_outcome(Err(not_published)).is_err());
        for code in [
            Code::Cancelled,
            Code::DeadlineExceeded,
            Code::Unavailable,
            Code::ResourceExhausted,
            Code::Aborted,
        ] {
            let e = rk_volume_manager::Error::csi(
                "NodeExpandVolume",
                rk_csi_node::Status::new(code, "x"),
            );
            assert!(expand_outcome(Err(e)).is_err(), "{code:?} is retryable");
        }
        for (code, class) in [
            (
                Code::FailedPrecondition,
                FinalExpandError::FailedPrecondition,
            ),
            (Code::InvalidArgument, FinalExpandError::Infeasible),
            (Code::OutOfRange, FinalExpandError::Infeasible),
            (Code::NotFound, FinalExpandError::Infeasible),
            (Code::Internal, FinalExpandError::Other),
            (Code::Unimplemented, FinalExpandError::Other),
        ] {
            let e = rk_volume_manager::Error::csi(
                "NodeExpandVolume",
                rk_csi_node::Status::new(code, "x"),
            );
            match expand_outcome(Err(e)) {
                Ok(CsiExpandOutcome::Failed { class: c, .. }) => assert_eq!(c, class, "{code:?}"),
                other => panic!("{code:?}: {other:?}"),
            }
        }
    }

    #[test]
    fn local_csi_open_refuses_k3s_storage_root_in_any_form() {
        let tmp = tempfile::tempdir().expect("tmp");
        let default_cfg = crate::ServerConfig::new(tmp.path().join("default-check"));
        assert_eq!(
            default_cfg.k3s_storage_root,
            Path::new(K3S_LOCAL_PATH_STORAGE_ROOT),
            "production config must default to the K3s storage root constant"
        );

        // `local_driver_config` keeps `<data-dir>/local-path-provisioner` and
        // never adds `K3S_LOCAL_PATH_STORAGE_ROOT`.
        let lp_data = tmp.path().join("lp-data");
        let per_data_lp = lp_data.join("local-path-provisioner");
        std::fs::create_dir_all(&per_data_lp).expect("mkdir local-path-provisioner");
        let dcfg = local_driver_config(&lp_data, "node-a", &csi_root(&lp_data.join("kubelet")));
        assert!(dcfg.local_path_roots.contains(&per_data_lp));
        assert!(
            !dcfg
                .local_path_roots
                .contains(&PathBuf::from(K3S_LOCAL_PATH_STORAGE_ROOT))
        );

        // 1. Existing directory (with sentinel), 2. regular file, 3. symlink
        // to an existing dir, 4. dangling symlink.
        let k3s_dir = tmp.path().join("k3s-dir");
        std::fs::create_dir_all(&k3s_dir).expect("mkdir k3s-dir");
        let sentinel = k3s_dir.join("sentinel");
        std::fs::write(&sentinel, b"keep-me").expect("write sentinel");

        let k3s_file = tmp.path().join("k3s-file");
        std::fs::write(&k3s_file, b"file-marker").expect("write k3s-file");

        let link_target = tmp.path().join("link-target");
        std::fs::create_dir_all(&link_target).expect("mkdir link-target");
        let k3s_link = tmp.path().join("k3s-link");
        std::os::unix::fs::symlink(&link_target, &k3s_link).expect("symlink");

        let k3s_dangling = tmp.path().join("k3s-dangling");
        std::os::unix::fs::symlink(tmp.path().join("does-not-exist"), &k3s_dangling)
            .expect("dangling symlink");

        for (label, path) in [
            ("dir", &k3s_dir),
            ("file", &k3s_file),
            ("symlink", &k3s_link),
            ("dangling-symlink", &k3s_dangling),
        ] {
            let data = tmp.path().join(format!("data-{label}"));
            let mut cfg = crate::ServerConfig::new(&data);
            cfg.k3s_storage_root = path.clone();

            let opened = LocalCsi::open(&cfg);
            let expected = format!(
                "refusing to start local CSI: K3s local-path storage exists at {}; \
                 adopting it is not supported yet. Run this host with --no-local-csi, \
                 or remove the K3s storage after migrating it.",
                path.display()
            );
            assert_eq!(
                opened.failure_reason(),
                Some(expected.as_str()),
                "{label}: expected Failed with actionable message, got {opened:?}"
            );
            assert!(
                std::fs::symlink_metadata(&data).is_err(),
                "{label}: guard must not create data_dir or csi-local state"
            );

            // `--no-local-csi` and `--disable-agent` return `Disabled` with no
            // check even when the K3s path is present.
            let mut no_csi = cfg.clone();
            no_csi.local_csi = false;
            assert!(
                matches!(LocalCsi::open(&no_csi), LocalCsi::Disabled),
                "{label}: --no-local-csi must return Disabled"
            );

            let mut no_agent = cfg;
            no_agent.disable_agent = true;
            assert!(
                matches!(LocalCsi::open(&no_agent), LocalCsi::Disabled),
                "{label}: --disable-agent must return Disabled"
            );
        }

        // Sentinel and directory listing in `k3s_dir` remain untouched.
        assert_eq!(std::fs::read(&sentinel).expect("read sentinel"), b"keep-me");
        let entries: Vec<String> = std::fs::read_dir(&k3s_dir)
            .expect("read_dir k3s_dir")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["sentinel".to_owned()]);

        // Absent K3s root opens `Ready` as before.
        let ok_data = tmp.path().join("data-absent");
        let mut ok_cfg = crate::ServerConfig::new(&ok_data);
        ok_cfg.k3s_storage_root = tmp.path().join("absent-k3s-storage");
        let opened = LocalCsi::open(&ok_cfg);
        assert!(
            matches!(opened, LocalCsi::Ready(_)),
            "absent K3s storage root must open Ready, got {opened:?}"
        );
    }

    /// Finding D-7 repro (1): default server config with an injected stand-in
    /// K3s storage root holding a `pvc-<uid>_<ns>_<pvc>` dir must NOT include
    /// that root in `local_path_roots`, must fail closed under D-7g when the
    /// K3s root is present, and must default `adopted_delete_policy` to
    /// `Retain`. Opting in via `adopt_k3s_local_path = true` adopts the
    /// stand-in root with `Retain` policy and logs loudly which roots were
    /// adopted.
    #[test]
    fn default_server_config_does_not_adopt_k3s_local_path_root() {
        let tmp = tempfile::tempdir().expect("tmp");
        let data = tmp.path().join("data");
        let kubelet = data.join("kubelet");
        let k3s_standin = tmp.path().join("fake-k3s-storage");
        let pvc_dir = k3s_standin.join("pvc-11111111_default_db");
        std::fs::create_dir_all(&data).expect("data");
        std::fs::create_dir_all(&pvc_dir).expect("pvc dir");
        std::fs::write(pvc_dir.join("data.bin"), b"live-k3s-data").expect("write");

        let default_server_cfg = crate::ServerConfig::new(&data);
        assert!(
            !default_server_cfg.adopt_k3s_local_path,
            "ServerConfig::new must default adopt_k3s_local_path to false"
        );
        let root = csi_root(&kubelet);
        let cfg = local_driver_config_with_options(
            &data,
            "node-a",
            &root,
            default_server_cfg.adopt_k3s_local_path,
            &k3s_standin,
        );
        assert!(
            !cfg.local_path_roots.contains(&k3s_standin),
            "default config must NOT include K3s storage root in local_path_roots: {:?}",
            cfg.local_path_roots
        );
        assert_eq!(
            cfg.adopted_delete_policy,
            AdoptedDeletePolicy::Retain,
            "server-single must default adopted_delete_policy to Retain"
        );
        let opened = LocalCsi::open_with_k3s_root(&default_server_cfg, &k3s_standin);
        assert!(
            matches!(opened, LocalCsi::Failed(_)),
            "default startup with K3s root present must fail closed (D-7g), got {opened:?}"
        );

        // Opt-in (`--adopt-k3s-local-path`): adopts the stand-in root with
        // Retain policy and emits a WARN log listing the adopted root.
        let mut optin_cfg = crate::ServerConfig::new(&data);
        optin_cfg.adopt_k3s_local_path = true;
        let cursor = crate::log::cursor();
        let opened_optin = LocalCsi::open_with_k3s_root(&optin_cfg, &k3s_standin);
        let driver_optin = opened_optin.driver().expect("open opt-in driver");
        assert_eq!(
            driver_optin.config().adopted_delete_policy,
            AdoptedDeletePolicy::Retain,
            "opt-in K3s adoption must still use Retain delete policy"
        );
        assert_eq!(driver_optin.recovery_report().adopted, ["pvc-11111111"]);
        let rec = driver_optin.volume("pvc-11111111").expect("adopted record");
        assert!(!rec.ownership_handed_off);
        let entries = crate::log::entries_since(cursor);
        assert!(
            entries.iter().any(|e| e.level == crate::log::LogLevel::Warn
                && e.component == "csi-local"
                && e.event == "local_path_roots_adopted"
                && e.detail.contains(&k3s_standin.display().to_string())
                && e.detail.contains("pvc-11111111")),
            "opt-in startup must loudly WARN which roots/volumes were adopted: {entries:?}"
        );
    }

    /// A resolver whose node pod list stalls forever (`stall`) or answers
    /// "no pods" at once, counting the lists asked for.
    struct ListingResolver {
        stall: bool,
        lists: std::sync::atomic::AtomicUsize,
    }

    impl OpResolver for ListingResolver {
        fn resolve<'a>(
            &'a self,
            _driver: &'a str,
            _volume_id: &'a str,
            _entry: &'a crate::csi_gate::GateEntry,
            _op: crate::csi_gate::GateOp,
        ) -> crate::csi_gate::BoxFuture<'a, Result<crate::csi_gate::Fresh, rk_csi_node::Status>>
        {
            Box::pin(async { Ok(crate::csi_gate::Fresh::for_tests(&["ReadWriteOnce"])) })
        }

        fn wanted_handles<'a>(
            &'a self,
            _candidates: &'a [(String, String)],
        ) -> crate::csi_gate::BoxFuture<'a, Result<BTreeSet<(String, String)>, String>> {
            self.lists.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if self.stall {
                Box::pin(std::future::pending())
            } else {
                Box::pin(async { Ok(BTreeSet::new()) })
            }
        }

        fn names_volume<'a>(
            &'a self,
            _pv_name: &'a str,
            _pv_uid: &'a str,
            _driver: &'a str,
            _volume_id: &'a str,
        ) -> crate::csi_gate::BoxFuture<'a, bool> {
            Box::pin(async { true })
        }
    }

    /// The node CSI stack over the built-in driver with `resolver` (its
    /// background recovery task runs).
    fn node_csi_with_resolver<R: OpResolver>(
        data: &Path,
        kubelet: &Path,
        resolver: Arc<R>,
    ) -> Arc<NodeCsi> {
        let root = csi_root(kubelet);
        let driver = LocalDriver::open(local_driver_config(data, "node-a", &root))
            .expect("open the built-in driver");
        Arc::new(
            NodeCsi::start_inner(
                &LocalCsi::Ready(driver),
                &root,
                &plugins_registry_dir(kubelet),
                "node-a",
                CsiPluginRegistry::new(),
                Wiring {
                    resolver: Some(resolver as Arc<dyn OpResolver>),
                    ..Wiring::default()
                },
            )
            .expect("the node CSI stack starts"),
        )
    }

    async fn wait_lists(resolver: &ListingResolver, at_least: usize, what: &str) {
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        while resolver.lists.load(std::sync::atomic::Ordering::SeqCst) < at_least {
            assert!(std::time::Instant::now() < deadline, "{what}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// rc17 audit2 RC16FC-05-rate: the background recovery's pod list is
    /// suspended (the API never answers) after the recovered identities
    /// were reserved. A publish and its teardown, through the kubelet's
    /// volume manager, still complete promptly: the list never holds the
    /// recovery lock the foreground needs.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_suspended_pod_list_never_delays_foreground_publishes() {
        let tmp = tempfile::tempdir().expect("tmp");
        let data = tmp.path().join("data");
        let kubelet = data.join("kubelet");
        let resolver = Arc::new(ListingResolver {
            stall: true,
            lists: std::sync::atomic::AtomicUsize::new(0),
        });
        let csi = node_csi_with_resolver(&data, &kubelet, Arc::clone(&resolver));
        wait_lists(&resolver, 1, "the background pod list never started").await;
        csi.driver()
            .expect("built-in driver")
            .create_volume(&CreateVolumeRequest {
                name: "pvc-rate".to_owned(),
                capacity_range: Some(CapacityRange {
                    required_bytes: 1 << 20,
                    limit_bytes: 0,
                }),
                volume_capabilities: vec![VolumeCapability::mount(
                    "",
                    Vec::new(),
                    AccessModeKind::SingleNodeWriter,
                )],
                ..CreateVolumeRequest::default()
            })
            .expect("CreateVolume");
        let host = Arc::clone(&csi) as Arc<dyn CsiVolumeHost>;
        let mgr = Arc::new(HostVolumeManager::new(&kubelet, false).with_csi(host));
        // A plain thread: on the old code it stays blocked on the lock.
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let m = Arc::clone(&mgr);
        std::thread::spawn(move || {
            let setup = m.setup("uid-r", &csi_plan("pvc-rate")).map(drop);
            let teardown = setup.and_then(|()| m.teardown("uid-r"));
            drop(tx.send(teardown.map_err(|e| e.to_string())));
        });
        let done = tokio::task::spawn_blocking(move || rx.recv_timeout(Duration::from_secs(30)))
            .await
            .expect("join");
        done.expect("the publish waited on the suspended pod list")
            .expect("publish and teardown");
        assert_eq!(
            resolver.lists.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the suspended list was not the only one"
        );
        csi.shutdown();
    }

    /// rc17 audit2 RC16FC-05-D-reconcile (r7 R3): the departed-consumer
    /// reconciliation is level-triggered: after a successful pod list the
    /// background recovery lists again on every pass (and whenever the
    /// volume manager signals an ownerless stage lost its last desire),
    /// never "reconciled once, forever".
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn departed_consumers_are_reconciled_on_every_pass() {
        let tmp = tempfile::tempdir().expect("tmp");
        let data = tmp.path().join("data");
        let kubelet = data.join("kubelet");
        let resolver = Arc::new(ListingResolver {
            stall: false,
            lists: std::sync::atomic::AtomicUsize::new(0),
        });
        let csi = node_csi_with_resolver(&data, &kubelet, Arc::clone(&resolver));
        wait_lists(&resolver, 1, "the background pod list never ran").await;
        wait_lists(
            &resolver,
            3,
            "the departed-consumer reconciliation ran once and never again",
        )
        .await;
        csi.shutdown();
    }

    fn r14_record(csi: &NodeCsi, pod: &str, pv: &str, handle: &str) {
        let path = csi.manager.paths().pod_volume_dir(
            &PodUid::new(pod).unwrap(),
            rk_volume_manager::VolumePlugin::Csi,
            pv,
        );
        std::fs::create_dir_all(&path).unwrap();
        rk_volume_manager::VolData {
            driver_name: DRIVER_NAME.into(),
            volume_handle: handle.into(),
            pv_name: pv.into(),
            spec_vol_id: pv.into(),
            pod_uid: pod.into(),
            state: rk_volume_manager::JournalState::Complete,
            ..Default::default()
        }
        .store(&path)
        .unwrap();
    }

    fn r14_local(handle: &str, pv: &str) -> CsiVolume {
        CsiVolume {
            driver: DRIVER_NAME.into(),
            volume_handle: handle.into(),
            pv_name: pv.into(),
            access_modes: vec!["ReadWriteOnce".into()],
            ..CsiVolume::default()
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn r14_01_sweep_retires_behind_the_current_scan() {
        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path().join("data");
        let kubelet = data.join("kubelet");
        let (_, first) = node_csi_host(&data, &kubelet, "node-a");
        let first = first.unwrap();
        first
            .driver()
            .expect("built-in driver")
            .create_volume(&CreateVolumeRequest {
                name: "pvc-sweep".into(),
                capacity_range: Some(CapacityRange {
                    required_bytes: 1 << 20,
                    limit_bytes: 0,
                }),
                volume_capabilities: vec![VolumeCapability::mount(
                    "",
                    Vec::new(),
                    AccessModeKind::SingleNodeWriter,
                )],
                ..Default::default()
            })
            .unwrap();
        let host = first.clone();
        let targets = blocking(move || {
            host.publish("swept", &[("data", &r14_local("pvc-sweep", "pvc-sweep"))])
        })
        .await
        .unwrap();
        first.shutdown();
        std::fs::remove_file(
            targets
                .get("data")
                .unwrap()
                .parent()
                .unwrap()
                .join("vol_data.json"),
        )
        .unwrap();
        let (_, csi) = node_csi_host(&data, &kubelet, "node-a");
        let csi = csi.unwrap();
        let host = csi.clone();
        blocking(move || host.ensure_reconstructed()).await.unwrap();
        let mut rec = csi.recovery.lock().await;
        let host = csi.clone();
        let sweep = tokio::task::spawn_blocking(move || host.sweep("swept"));
        tokio::time::timeout(Duration::from_secs(10), async {
            while csi
                .driver()
                .expect("built-in driver")
                .publication_records()
                .iter()
                .any(|p| p.kind == PublicationKind::Publish)
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(!sweep.is_finished());
        r14_record(&csi, "held", "pv-a", "another");
        rec.reconstructed = false;
        Box::pin(recover(&csi.manager, &csi.gate, &mut rec, true))
            .await
            .unwrap();
        drop(rec);
        sweep.await.unwrap().unwrap();
        let host = csi.clone();
        blocking(move || host.unpublish("unrelated")).await.unwrap();
        assert!(
            csi.gate
                .register("other", &[("data", &r14_local("another", "pv-b"))])
                .is_err()
        );
        csi.shutdown();
    }

    #[derive(Default)]
    struct PausedResolver {
        started: tokio::sync::Notify,
        release: tokio::sync::Notify,
    }

    impl OpResolver for PausedResolver {
        fn resolve<'a>(
            &'a self,
            _: &'a str,
            _: &'a str,
            _: &'a crate::csi_gate::GateEntry,
            _: crate::csi_gate::GateOp,
        ) -> crate::csi_gate::BoxFuture<'a, Result<crate::csi_gate::Fresh, rk_csi_node::Status>>
        {
            Box::pin(async move {
                self.started.notify_one();
                self.release.notified().await;
                Ok(crate::csi_gate::Fresh::for_tests(&["ReadWriteOnce"]))
            })
        }
        fn wanted_handles<'a>(
            &'a self,
            _: &'a [(String, String)],
        ) -> crate::csi_gate::BoxFuture<'a, Result<BTreeSet<(String, String)>, String>> {
            Box::pin(std::future::pending())
        }
        fn names_volume<'a>(
            &'a self,
            _: &'a str,
            _: &'a str,
            _: &'a str,
            _: &'a str,
        ) -> crate::csi_gate::BoxFuture<'a, bool> {
            Box::pin(std::future::pending())
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn r14_02_host_fences_preflight_while_another_lookup_stalls() {
        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path().join("data");
        let resolver = Arc::new(PausedResolver::default());
        let csi = node_csi_with_resolver(&data, &data.join("kubelet"), resolver.clone());
        let host = csi.clone();
        blocking(move || host.ensure_reconstructed()).await.unwrap();
        let a = r14_local("pvc-race", "pv-a");
        let plan = [("data", &a)];
        let uid = PodUid::new("one").unwrap();
        csi.gate.register("one", &plan).unwrap();
        csi.manager
            .add_pod(&pod_volumes(&uid, "one", &plan))
            .unwrap();
        tokio::time::timeout(Duration::from_secs(10), resolver.started.notified())
            .await
            .unwrap();
        let mut rec = csi.recovery.lock().await;
        r14_record(&csi, "two", "pv-b", "pvc-race");
        r14_record(&csi, "three", "pv-y", "pvc-other");
        rec.reconstructed = false;
        Box::pin(recover(&csi.manager, &csi.gate, &mut rec, true))
            .await
            .unwrap();
        drop(rec);
        let lookup = csi.gate.reverify(None);
        tokio::pin!(lookup);
        let stalled =
            tokio::select! {biased; ()=&mut lookup=>false, ()=std::future::ready(())=>true};
        assert!(stalled);
        resolver.release.notify_one();
        let key = UniqueVolumeName::csi(DRIVER_NAME, "pvc-race");
        tokio::time::timeout(Duration::from_secs(10), async {
            while !csi
                .manager
                .volume_status(&key)
                .is_some_and(|s| s.failures > 0)
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(csi.gate.register("one", &plan).is_err());
        assert!(csi.manager.pin_published(&uid, "data").is_err());
        assert!(
            csi.driver()
                .expect("built-in driver")
                .publication_records()
                .is_empty()
        );
        assert!(
            !csi.manager
                .paths()
                .csi_global_dir(DRIVER_NAME, "pvc-race")
                .join("vol_data.json")
                .exists()
        );
        csi.shutdown();
    }

    /// Homelab Finding #4: `CsiVolumeHost::shutdown()` immediately cancels an
    /// in-flight `publish_pinned` blocked in `wait_for_pod_volumes_mounted`
    /// (60 s `CSI_OPERATION_TIMEOUT`), instead of stalling `Kubelet::shutdown`
    /// until systemd `SIGKILL`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn shutdown_cancels_in_flight_csi_publish_promptly() {
        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path().join("data");
        let kubelet = tmp.path().join("kubelet");
        let (host, csi) = node_csi_host(&data, &kubelet, "node-a");
        let csi = csi.expect("node csi");

        let vol = CsiVolume {
            driver: "missing.csi.example.com".to_owned(),
            volume_handle: "vol-stalled".to_owned(),
            pv_name: "pv-stalled".to_owned(),
            fs_type: "ext4".to_owned(),
            read_only: false,
            volume_attributes: BTreeMap::new(),
            publish_context: BTreeMap::new(),
            access_modes: vec!["ReadWriteOnce".to_owned()],
            ..CsiVolume::default()
        };

        let host_bg = Arc::clone(&host);
        let pub_task = tokio::task::spawn_blocking(move || {
            host_bg.publish_pinned("pod-stalled", &[("data", &vol)])
        });

        let pod_uid = PodUid::new("pod-stalled").unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while !csi.manager.pod_volume_paths(&pod_uid).contains_key("data") {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("publish registered pod in volume manager");

        let started = std::time::Instant::now();
        host.shutdown();
        let res = tokio::time::timeout(Duration::from_secs(2), pub_task)
            .await
            .expect("publish_pinned cancelled promptly on shutdown")
            .expect("blocking task did not panic");
        assert!(
            res.is_err(),
            "cancelled publish must return Err, not a fabricated handle"
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "CSI shutdown wait took {:?}",
            started.elapsed()
        );
    }
}
