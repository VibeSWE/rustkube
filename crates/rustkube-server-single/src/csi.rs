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
use std::sync::{Arc, Mutex, PoisonError};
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
use rk_kubelet::volumes::{CsiExpandOutcome, CsiVolume, CsiVolumeHost, FinalExpandError};
use rk_store_api::KvStore;
use rk_volume_manager::{
    CsiRegistryBackend, CsiVolumeSpec, MountInfoSource, MountTable, NodeExpansion, PodUid,
    PodVolumes, ProcSelfMountInfo, UniqueVolumeName, VolumeBackend, VolumeManager,
    VolumeManagerConfig, VolumeSpec,
};
use tokio::task::JoinHandle;

use crate::audit::AuditingLoopback;
use crate::csi_node_sync::BuiltinDriverState;
use crate::csi_node_sync::reconcile::CsiNodeSync;

/// How long one publish / unpublish waits before the kubelet retries.
pub const CSI_OPERATION_TIMEOUT: Duration = Duration::from_secs(60);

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

/// The node's volume backend: the built-in driver in-process next to the
/// registry of external drivers ([`HybridBackend`]) or, when the built-in
/// driver is disabled or failed to open (F-321 A2-1), the registry alone,
/// built-in volumes failing (`UNAVAILABLE`) with the reason.
enum Backend {
    Hybrid(HybridBackend<CsiRegistryBackend>),
    External {
        registry: CsiRegistryBackend,
        builtin: Arc<str>,
    },
}

impl Backend {
    fn new(local: &LocalCsi, registry: &CsiPluginRegistry) -> Self {
        let fallback = CsiRegistryBackend::new(registry.clone());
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

impl VolumeBackend for Backend {
    async fn node_capabilities(&self, driver: &str) -> Result<NodeCapabilities, Status> {
        self.refuse_builtin(driver)?;
        match self {
            Self::Hybrid(h) => h.node_capabilities(driver).await,
            Self::External { registry, .. } => registry.node_capabilities(driver).await,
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

/// Mount table of the volume manager: the kernel's (external drivers'
/// real mounts and the built-in driver's binds), plus the built-in
/// driver's symlink publications (which are not kernel mounts).
struct NodeMounts(Option<LocalDriver>);

impl MountInfoSource for NodeMounts {
    fn snapshot(&self) -> io::Result<MountTable> {
        let kernel = ProcSelfMountInfo.snapshot()?;
        match &self.0 {
            Some(d) if d.publish_mode() == PublishMode::Symlink => {
                Ok(kernel.with_mount_points(d.publications()))
            }
            Some(_) | None => Ok(kernel),
        }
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

/// The node's CSI stack (see the module docs).
pub struct NodeCsi {
    /// The built-in driver (`None`: disabled or failed to open; external
    /// drivers still work).
    driver: Option<LocalDriver>,
    /// Why built-in volumes fail at once when [`Self::driver`] is `None`.
    builtin_why: Option<Arc<str>>,
    manager: VolumeManager<Backend>,
    /// External drivers' registrations (fed by `watcher`).
    registry: CsiPluginRegistry,
    /// The running plugin watcher (taken by [`Self::shutdown`]).
    watcher: Mutex<Option<PluginWatcherHandle>>,
    /// The `CSINode` convergence loop, when started with a client (taken
    /// by [`Self::shutdown`]).
    csi_node_sync: Mutex<Option<AbortOnDrop>>,
    plugins_dir: PathBuf,
    runtime: tokio::runtime::Handle,
    root: PathBuf,
    /// Pods published through `manager` by this process.
    known: Mutex<BTreeSet<String>>,
    timeout: Duration,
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

/// The `rk-volume-manager` spec of a kubelet [`CsiVolume`].
#[must_use]
pub fn volume_spec(v: &CsiVolume) -> VolumeSpec {
    VolumeSpec::Csi(Box::new(CsiVolumeSpec {
        driver: v.driver.clone(),
        volume_handle: v.volume_handle.clone(),
        pv_name: (!v.pv_name.is_empty()).then(|| v.pv_name.clone()),
        read_only: v.read_only,
        fs_type: v.fs_type.clone(),
        mount_flags: v.mount_options.clone(),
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
        ephemeral: v.ephemeral,
        requires_republish: v.requires_republish,
        republish_generation: v.republish_generation,
        ..CsiVolumeSpec::default()
    }))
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
            None,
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
        Self::start_local_synced(
            &LocalCsi::Ready(driver),
            csi_root,
            plugins_dir,
            node_name,
            loopback,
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
        let registry = CsiPluginRegistry::new();
        let sync = CsiNodeSync::for_loopback(loopback, node_name, registry.clone())?;
        Self::start_synced(local, csi_root, plugins_dir, node_name, registry, sync)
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
        let sync = CsiNodeSync::for_node_client(client, node_name, registry.clone())?;
        Self::start_synced(local, csi_root, plugins_dir, node_name, registry, sync)
    }

    fn start_synced<C>(
        local: &LocalCsi,
        csi_root: &Path,
        plugins_dir: &Path,
        node_name: &str,
        registry: CsiPluginRegistry,
        sync: CsiNodeSync<C>,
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
        let csi = Self::start_inner(
            local,
            csi_root,
            plugins_dir,
            node_name,
            registry,
            Some(sync.hook()),
        )?;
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
        hook: Option<Arc<dyn RegistrationHook>>,
    ) -> Result<Self, String> {
        let runtime = tokio::runtime::Handle::try_current()
            .map_err(|e| format!("the CSI volume manager needs a Tokio runtime: {e}"))?;
        for dir in [csi_root, plugins_dir] {
            std::fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
        }
        let driver = local.driver().cloned();
        let manager = VolumeManager::new(
            VolumeManagerConfig::new(csi_root, node_name),
            Backend::new(local, &registry),
            Arc::new(NodeMounts(driver.clone())),
        )
        .map_err(|e| format!("start the CSI volume manager: {e}"))?;
        let watcher = {
            let _entered = runtime.enter();
            let w = PluginWatcher::new(PluginWatcherConfig::new(plugins_dir), registry.clone());
            match hook {
                Some(hook) => w.with_registration_hook(hook),
                None => w,
            }
            .spawn()
        };
        Ok(Self {
            root: manager.paths().root().to_path_buf(),
            driver,
            builtin_why: builtin_unavailable_reason(local),
            manager,
            registry,
            watcher: Mutex::new(Some(watcher)),
            csi_node_sync: Mutex::new(None),
            plugins_dir: plugins_dir.to_path_buf(),
            runtime,
            known: Mutex::new(BTreeSet::new()),
            timeout: CSI_OPERATION_TIMEOUT,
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
    /// sync and the volume manager's actors. Idempotent.
    pub fn shutdown(&self) {
        drop(
            self.csi_node_sync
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

    fn known(&self) -> std::sync::MutexGuard<'_, BTreeSet<String>> {
        self.known.lock().unwrap_or_else(PoisonError::into_inner)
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

    /// Unpublishes what the built-in driver still has published for the
    /// pod (e.g. publications made before a restart the volume manager
    /// does not know about), unstages volumes no other pod uses, then
    /// removes the pod's now-empty CSI directories. Never recursive: a
    /// directory that is not empty (still mounted) is left alone.
    fn sweep(&self, pod_uid: &str) -> Result<(), Error> {
        let pod_dir = self.root.join("pods").join(pod_uid);
        let Some(driver) = &self.driver else {
            remove_empty_pod_dirs(&pod_dir);
            return Ok(());
        };
        let records = driver.publication_records();
        let mut touched = BTreeSet::new();
        for p in records
            .iter()
            .filter(|p| p.kind == PublicationKind::Publish && p.target.starts_with(&pod_dir))
        {
            driver
                .node_unpublish_volume(&NodeUnpublishVolumeRequest {
                    volume_id: p.volume_id.clone(),
                    target_path: p.target.to_string_lossy().into_owned(),
                })
                .map_err(|e| vol_err("NodeUnpublishVolume", e))?;
            touched.insert(p.volume_id.clone());
        }
        let remaining = driver.publication_records();
        for id in &touched {
            let still_published = remaining
                .iter()
                .any(|p| &p.volume_id == id && p.kind == PublicationKind::Publish);
            if still_published {
                continue;
            }
            for stage in remaining
                .iter()
                .filter(|p| &p.volume_id == id && p.kind == PublicationKind::Stage)
            {
                driver
                    .node_unstage_volume(&NodeUnstageVolumeRequest {
                        volume_id: id.clone(),
                        staging_target_path: stage.target.to_string_lossy().into_owned(),
                    })
                    .map_err(|e| vol_err("NodeUnstageVolume", e))?;
            }
        }
        remove_empty_pod_dirs(&pod_dir);
        Ok(())
    }
}

/// Removes `<pod>/volumes/<plugin>/<name>/{mount,vol_data.json}` and the
/// emptied parents, never recursively (a still-mounted target keeps its
/// directory and every parent).
fn remove_empty_pod_dirs(pod_dir: &Path) {
    let volumes = pod_dir.join("volumes");
    if let Ok(plugins) = std::fs::read_dir(&volumes) {
        for plugin in plugins.flatten() {
            if let Ok(vols) = std::fs::read_dir(plugin.path()) {
                for v in vols.flatten() {
                    let v = v.path();
                    for file in [
                        rk_volume_manager::VOL_DATA_FILE,
                        rk_volume_manager::VOL_DATA_TMP_FILE,
                    ] {
                        std::fs::remove_file(v.join(file)).ok();
                    }
                    std::fs::remove_dir(v.join(rk_volume_manager::CSI_MOUNT_DIR)).ok();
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
    fn publish(
        &self,
        pod_uid: &str,
        volumes: &[(&str, &CsiVolume)],
    ) -> Result<BTreeMap<String, PathBuf>, Error> {
        let uid = PodUid::new(pod_uid).map_err(|e| vol_err("pod uid", e))?;
        for (_, v) in volumes {
            self.refuse_builtin(&v.driver)?;
        }
        let pod = volumes
            .iter()
            .fold(PodVolumes::new(uid.clone(), "", pod_uid), |p, (name, v)| {
                p.with_volume(name, volume_spec(v))
            });
        self.manager
            .add_pod(&pod)
            .map_err(|e| vol_err("CSI volumes", e))?;
        self.known().insert(pod_uid.to_owned());
        self.runtime
            .block_on(
                self.manager
                    .wait_for_pod_volumes_mounted(&uid, self.timeout),
            )
            .map_err(|e| vol_err("mount CSI volumes", e))?;
        let mut paths = self.manager.pod_volume_paths(&uid);
        volumes
            .iter()
            .map(|(name, _)| {
                paths
                    .remove(*name)
                    .map(|p| ((*name).to_owned(), p))
                    .ok_or_else(|| vol_err("CSI volume", format!("{name:?} has no published path")))
            })
            .collect()
    }

    fn unpublish(&self, pod_uid: &str) -> Result<(), Error> {
        let uid = PodUid::new(pod_uid).map_err(|e| vol_err("pod uid", e))?;
        if self.known().contains(pod_uid) {
            self.manager.remove_pod(&uid);
            let torn = self.runtime.block_on(
                self.manager
                    .wait_for_pod_volumes_torn_down(&uid, self.timeout),
            );
            if !torn {
                return Err(vol_err(
                    "CSI teardown",
                    format!("volumes of pod {pod_uid} are not torn down yet"),
                ));
            }
            self.known().remove(pod_uid);
        }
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
        let expanded = self.runtime.block_on(tokio::time::timeout(
            self.timeout,
            self.manager
                .expand_pod_volume(&uid, volume_name, required_bytes, secrets.clone()),
        ));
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
        let supported = self.runtime.block_on(tokio::time::timeout(
            self.timeout,
            self.manager.node_expand_supported(&uid, volume_name),
        ));
        match supported {
            Ok(result) => result.map_err(|e| vol_err("NodeGetCapabilities", e)),
            Err(_elapsed) => Err(vol_err(
                "NodeGetCapabilities",
                format!("driver of volume {volume_name:?} of pod {pod_uid} did not answer"),
            )),
        }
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
}

/// Stand-in host when the driver could not start: CSI volumes fail with
/// the start-up reason (retried by the pod worker); teardown has nothing
/// to do.
#[derive(Debug)]
pub struct UnavailableCsi(pub String);

impl CsiVolumeHost for UnavailableCsi {
    fn publish(
        &self,
        _pod_uid: &str,
        volumes: &[(&str, &CsiVolume)],
    ) -> Result<BTreeMap<String, PathBuf>, Error> {
        let drivers: Vec<&str> = volumes.iter().map(|(_, v)| v.driver.as_str()).collect();
        Err(Error::new(
            ErrorKind::Volume,
            format!(
                "CSI volumes ({drivers:?}) are unavailable: the node CSI stack failed to start: {}",
                self.0
            ),
        ))
    }

    fn unpublish(&self, _pod_uid: &str) -> Result<(), Error> {
        Ok(())
    }

    fn expand_supported(&self, _pod_uid: &str, _volume_name: &str) -> Result<bool, Error> {
        // Unknown, not "unsupported": a recovery-mode claim must not be
        // marked failed while the node CSI stack is down.
        Err(Error::new(
            ErrorKind::Volume,
            format!("the node CSI stack failed to start: {}", self.0),
        ))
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
        Err(why) => (Arc::new(UnavailableCsi(why)), None),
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
        Err(why) => (Arc::new(UnavailableCsi(why)), None),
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
    Ok(Arc::new(UnavailableCsi(why)))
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
        Err(why) => (Arc::new(UnavailableCsi(why)), None),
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
        Err(why) => (Arc::new(UnavailableCsi(why)), None),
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

    async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
        tokio::task::spawn_blocking(f).await.expect("blocking task")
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
        assert!(
            csi.driver()
                .expect("built-in driver")
                .publications()
                .is_empty()
        );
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
        assert!(
            csi2.driver()
                .expect("built-in driver")
                .publications()
                .is_empty()
        );
        assert!(!csi2.root().join("pods/uid-2").exists());
        csi2.driver()
            .expect("built-in driver")
            .delete_volume(&del)
            .expect("DeleteVolume once unpublished");
        assert!(!vol_dir.exists());
        csi2.shutdown();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn external_csi_plugins_are_discovered_and_routed_through_node_csi() {
        use rk_csi_node::mock::{MockCsiConfig, MockCsiDriver, MockRegistrar, MountEvent};
        const EXT: &str = "ext.csi.example.com";
        let tmp = tempfile::tempdir().expect("tmp");
        let data = tmp.path().join("data");
        let kubelet = data.join("kubelet");
        let (host, csi) = node_csi_host(&data, &kubelet, "node-a");
        let csi = csi.expect("the node CSI stack starts");
        let reg_dir = plugins_registry_dir(&kubelet);
        assert_eq!(csi.plugins_dir(), reg_dir);
        assert!(reg_dir.is_dir(), "the registration directory is created");
        assert!(csi.plugin_registry().get(EXT).is_none());

        // A third-party driver installs itself on the node: its CSI socket
        // plus a `node-driver-registrar` socket in plugins_registry.
        let ext_dir = tmp.path().join("plugins").join(EXT);
        std::fs::create_dir_all(&ext_dir).expect("plugin dir");
        let endpoint = ext_dir.join("csi.sock");
        let driver = MockCsiDriver::new(MockCsiConfig::new(EXT));
        // Like a real driver, `NodePublishVolume` materializes the target
        // (here a plain directory standing in for the driver's mount).
        driver.set_mount_hook(|ev| match ev {
            MountEvent::Published { path, .. } => {
                std::fs::create_dir_all(path).expect("create target");
            }
            MountEvent::Unpublished { path, .. } => {
                drop(std::fs::remove_dir(path));
            }
            MountEvent::Staged { .. } | MountEvent::Unstaged { .. } => {}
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
        let host = UnavailableCsi("storage root unusable".to_owned());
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
        use rk_csi_node::mock::{Fault, MockCsiConfig, MockCsiDriver, MockRegistrar, MountEvent};
        const EXT: &str = "ctx.csi.example.com";
        let tmp = tempfile::tempdir().expect("tmp");
        let data = tmp.path().join("data");
        let kubelet = data.join("kubelet");
        let (host, csi) = node_csi_host(&data, &kubelet, "node-a");
        let csi = csi.expect("the node CSI stack starts");
        let reg_dir = plugins_registry_dir(&kubelet);

        let ext_dir = tmp.path().join("plugins").join(EXT);
        std::fs::create_dir_all(&ext_dir).expect("plugin dir");
        let endpoint = ext_dir.join("csi.sock");
        let driver = MockCsiDriver::new(MockCsiConfig::new(EXT));
        driver.require_publish_context("devicePath", "/dev/nvme1n1");
        driver.set_mount_hook(|ev| match ev {
            MountEvent::Published { path, .. } => {
                std::fs::create_dir_all(path).expect("create target");
            }
            MountEvent::Unpublished { path, .. } => {
                drop(std::fs::remove_dir(path));
            }
            MountEvent::Staged { .. } | MountEvent::Unstaged { .. } => {}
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
        assert!(
            mgr.volumes_in_use().is_empty(),
            "volume leaves volumes_in_use once unpublish + unstage complete"
        );
        csi.shutdown();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::too_many_lines)]
    async fn external_csi_node_expand_volume_uses_publish_and_staging_paths() {
        use rk_csi_node::csi::NODE_EXPAND_VOLUME;
        use rk_csi_node::mock::{Fault, MockCsiConfig, MockCsiDriver, MockRegistrar, MountEvent};
        const EXT: &str = "expand.csi.example.com";
        const GI2: i64 = 2 * 1024 * 1024 * 1024;
        let tmp = tempfile::tempdir().expect("tmp");
        let data = tmp.path().join("data");
        let kubelet = data.join("kubelet");
        let (host, csi) = node_csi_host(&data, &kubelet, "node-a");
        let csi = csi.expect("the node CSI stack starts");
        let ext_dir = tmp.path().join("plugins").join(EXT);
        std::fs::create_dir_all(&ext_dir).expect("plugin dir");
        let endpoint = ext_dir.join("csi.sock");
        // Stock capabilities: STAGE_UNSTAGE_VOLUME + GET_VOLUME_STATS +
        // EXPAND_VOLUME (like seaweedfs-csi-driver v1.4.40).
        let driver = MockCsiDriver::new(MockCsiConfig::new(EXT));
        driver.set_mount_hook(|ev| match ev {
            MountEvent::Published { path, .. } => {
                std::fs::create_dir_all(path).expect("create target");
            }
            MountEvent::Unpublished { path, .. } => drop(std::fs::remove_dir(path)),
            MountEvent::Staged { .. } | MountEvent::Unstaged { .. } => {}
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
}
