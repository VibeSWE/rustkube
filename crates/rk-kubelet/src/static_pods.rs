//! Static Pod manifest watcher and single-generation MirrorPod reconciler.
//!
//! Watches `--pod-manifest-path` (using Linux `inotify` plus a fast periodic
//! rescan fallback), decodes YAML/JSON `Pod` / `PodList` manifests safely
//! across in-place `O_TRUNC|O_CREATE` writes, and drives one serialized
//! static pod worker and one externally visible mirror pod per
//! `(namespace, name)`.

use std::collections::{BTreeMap, HashSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_informer::Lister;
use tokio::sync::{mpsc, watch};

use crate::api::{PodObj, Typed, full_name};
use crate::context::{KubeletEnv, PodUpdate, Shared};
use crate::error::{ErrorKind, Result, err};
use crate::eviction::PodSource;
use crate::mirror_pod::{
    CONFIG_HASH_ANNOTATION_KEY, CONFIG_SOURCE_ANNOTATION_KEY, FILE_SOURCE, create_mirror_pod,
    delete_mirror_pod, has_mirror_annotation, has_node_controller_owner_ref, mirror_hash,
};
use crate::pod_worker::run_worker;
use crate::runtime::PodRuntime as _;
use crate::static_pod_yaml::yaml_or_json_to_json_docs;
use crate::status::{is_terminal_phase, restart_policy};

/// Maximum static pod manifest file size (upstream `maxConfigLength`: 10 MiB).
const MAX_MANIFEST_BYTES: u64 = 10 * 1024 * 1024;
/// Fallback / reconcile scan interval.
const SCAN_INTERVAL: Duration = Duration::from_millis(250);
/// Short retry delay when a file was partially read mid-`O_TRUNC` write or an
/// API mirror operation failed transiently.
const FAST_RETRY_INTERVAL: Duration = Duration::from_millis(50);

/// Mirror pod API observation forwarded from the pod informer to the static
/// pod controller.
#[derive(Debug)]
pub(crate) enum MirrorInformerEvent {
    /// Mirror pod added, modified, or resynced in the API server.
    Upsert(Arc<PodObj>),
    /// Mirror pod deleted from the API server.
    Deleted(Arc<PodObj>),
}

/// Normalized static pod parsed from a local manifest file.
#[derive(Clone, Debug)]
pub struct NormalizedStaticPod {
    /// Normalized `v1::Pod` (name `<orig>-<node>`, `generation = 0`,
    /// `spec.nodeName = <node>`, `config.hash` & `config.source = "file"`).
    pub pod: v1::Pod,
    /// Deterministic 128-bit hex hash of the static pod definition.
    pub config_hash: String,
}

/// Generates the static pod name `<name>-<lowercase(node_name)>` matching
/// upstream `pkg/kubelet/config/common.go:generatePodName`.
#[must_use]
pub fn generate_static_pod_name(name: &str, node_name: &str) -> String {
    format!("{name}-{}", node_name.to_ascii_lowercase())
}

/// Parses and normalizes one YAML or JSON static pod manifest (`Pod` or
/// `PodList`) for `node_name`.
///
/// # Errors
/// Returns [`ErrorKind::Config`] if the file is empty, malformed YAML/JSON,
/// missing `metadata.name`, references forbidden API objects, or is neither a
/// `Pod` nor a `PodList`.
pub fn parse_static_manifest(
    raw: &str,
    source_path: &Path,
    node_name: &str,
) -> Result<Vec<NormalizedStaticPod>> {
    let docs = yaml_or_json_to_json_docs(raw)?;
    let opts = crate::api::decode_options();
    let mut out = Vec::new();
    for doc in docs {
        let pods = decode_pod_or_list(&doc, &opts)?;
        for pod in pods {
            out.push(normalize_static_pod(pod, source_path, node_name)?);
        }
    }
    if out.is_empty() {
        return Err(err(
            ErrorKind::Config,
            "static pod manifest contained no Pod objects",
        ));
    }
    Ok(out)
}

fn decode_pod_or_list(doc: &[u8], opts: &rk_wire::DecodeOptions) -> Result<Vec<v1::Pod>> {
    let mut warnings = Vec::new();
    if let Ok(pod) = rk_wire::decode_json::<v1::Pod>(doc, opts, &mut warnings) {
        if (pod.type_meta.kind.is_empty() || pod.type_meta.kind == "Pod")
            && !pod.metadata.name.is_empty()
        {
            return Ok(vec![pod]);
        }
    }
    warnings.clear();
    if let Ok(list) = rk_wire::decode_json::<v1::PodList>(doc, opts, &mut warnings) {
        let items = list.items.unwrap_or_default();
        if list.type_meta.kind == "PodList" || !items.is_empty() {
            return Ok(items);
        }
    }
    Err(err(
        ErrorKind::Config,
        "static pod manifest is not a valid v1/Pod or v1/PodList",
    ))
}

fn normalize_static_pod(
    mut pod: v1::Pod,
    source_path: &Path,
    node_name: &str,
) -> Result<NormalizedStaticPod> {
    if pod.metadata.name.is_empty() {
        return Err(err(
            ErrorKind::Config,
            "invalid static pod: metadata.name is required",
        ));
    }
    if let Some(reason) = disallowed_api_reference(&pod) {
        return Err(err(
            ErrorKind::Config,
            format!("static pods may not reference {reason}"),
        ));
    }
    if pod.metadata.namespace.is_empty() {
        "default".clone_into(&mut pod.metadata.namespace);
    }
    // Canonicalize metadata fields before hashing so deterministic content hash
    // depends only on the static pod specification, node name, and file path.
    pod.metadata.uid.clear();
    pod.metadata.resource_version.clear();
    pod.metadata.generation = 0;
    pod.metadata.creation_timestamp = rk_api_meta::wellknown::Time::default();
    pod.metadata.deletion_timestamp = None;
    pod.metadata.deletion_grace_period_seconds = None;
    pod.status = v1::PodStatus::default();

    let hash = compute_static_pod_hash(&pod, node_name, source_path)?;

    pod.metadata.name = generate_static_pod_name(&pod.metadata.name, node_name);
    node_name.clone_into(&mut pod.spec.node_name);
    if pod.type_meta.api_version.is_empty() {
        "v1".clone_into(&mut pod.type_meta.api_version);
    }
    if pod.type_meta.kind.is_empty() {
        "Pod".clone_into(&mut pod.type_meta.kind);
    }
    let ann = pod.metadata.annotations.get_or_insert_with(BTreeMap::new);
    ann.insert(CONFIG_HASH_ANNOTATION_KEY.to_owned(), hash.clone());
    ann.insert(
        CONFIG_SOURCE_ANNOTATION_KEY.to_owned(),
        FILE_SOURCE.to_owned(),
    );
    // Upstream `applyDefaults`: static pods tolerate `NoExecute` taints so they
    // are not evicted on node problems.
    let has_no_execute = pod
        .spec
        .tolerations
        .iter()
        .any(|t| t.key.is_empty() && t.operator == "Exists" && t.effect == "NoExecute");
    if !has_no_execute {
        pod.spec.tolerations.push(v1::Toleration {
            operator: "Exists".to_owned(),
            effect: "NoExecute".to_owned(),
            ..v1::Toleration::default()
        });
    }
    Ok(NormalizedStaticPod {
        pod,
        config_hash: hash,
    })
}

/// Deterministic 128-bit FNV-1a hex hash (matching upstream `fnv.New128a()`
/// over the canonical pod representation + host + file path).
fn compute_static_pod_hash(pod: &v1::Pod, node_name: &str, source_path: &Path) -> Result<String> {
    let mut json = Vec::new();
    rk_wire::encode_json(pod, &mut json)
        .map_err(|e| err(ErrorKind::Config, format!("encode static pod: {e}")))?;
    let mut h: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;
    const PRIME: u128 = 0x0000_0000_0100_0000_0000_0000_0000_013b;
    let feed = |state: &mut u128, bytes: &[u8]| {
        for &b in bytes {
            *state ^= u128::from(b);
            *state = state.wrapping_mul(PRIME);
        }
    };
    feed(&mut h, &json);
    feed(&mut h, b"\0host:");
    feed(&mut h, node_name.as_bytes());
    feed(&mut h, b"\0file:");
    feed(&mut h, source_path.to_string_lossy().as_bytes());
    Ok(format!("{h:032x}"))
}

/// Port of upstream `podutil.HasAPIObjectReference` for static pods.
fn disallowed_api_reference(pod: &v1::Pod) -> Option<&'static str> {
    if !pod.spec.service_account_name.is_empty() || !pod.spec.service_account.is_empty() {
        return Some("serviceaccounts");
    }
    if !pod.spec.image_pull_secrets.is_empty() {
        return Some("secrets");
    }
    if !pod.spec.resource_claims.is_empty() {
        return Some("resourceclaims");
    }
    let containers = pod
        .spec
        .containers
        .as_deref()
        .unwrap_or_default()
        .iter()
        .chain(&pod.spec.init_containers);
    for c in containers {
        for ef in &c.env_from {
            if ef.config_map_ref.is_some() {
                return Some("configmaps");
            }
            if ef.secret_ref.is_some() {
                return Some("secrets");
            }
        }
        for e in &c.env {
            if let Some(vf) = e.value_from.as_deref() {
                if vf.config_map_key_ref.is_some() {
                    return Some("configmaps");
                }
                if vf.secret_key_ref.is_some() {
                    return Some("secrets");
                }
            }
        }
    }
    for v in &pod.spec.volumes {
        let s = &v.volume_source;
        if s.config_map.is_some() {
            return Some("configmaps");
        }
        if s.secret.is_some() || s.azure_file.is_some() {
            return Some("secrets");
        }
        if s.persistent_volume_claim.is_some() || s.ephemeral.is_some() {
            return Some("persistentvolumeclaims");
        }
        if s.csi.is_some() {
            return Some("csidrivers");
        }
        if let Some(proj) = s.projected.as_deref() {
            for src in proj.sources.iter().flatten() {
                if src.config_map.is_some() {
                    return Some("configmaps");
                }
                if src.secret.is_some() {
                    return Some("secrets");
                }
                if src.service_account_token.is_some() {
                    return Some("serviceaccounts");
                }
                if src.cluster_trust_bundle.is_some() {
                    return Some("clustertrustbundles");
                }
                if src.pod_certificate.is_some() {
                    return Some("podcertificates");
                }
            }
        }
    }
    None
}

// ============================================================================
// Directory scanner + Linux inotify watcher
// ============================================================================

#[derive(Clone, Debug)]
struct DesiredStaticPod {
    pod: v1::Pod,
    config_hash: String,
    file_epoch: u64,
}

#[derive(Clone, Debug)]
struct FileEntry {
    dev: u64,
    ino: u64,
    epoch: u64,
    pods: Vec<NormalizedStaticPod>,
}

struct DirScanner {
    root: PathBuf,
    node_name: String,
    files: BTreeMap<PathBuf, FileEntry>,
    next_epoch: u64,
}

impl DirScanner {
    fn new(root: PathBuf, node_name: String) -> Self {
        Self {
            root,
            node_name,
            files: BTreeMap::new(),
            next_epoch: 1,
        }
    }

    fn alloc_epoch(&mut self) -> u64 {
        let e = self.next_epoch;
        self.next_epoch = self.next_epoch.saturating_add(1);
        e
    }

    /// Scans `self.root` (a directory or single manifest file). Returns the
    /// complete desired static pod map keyed by `(namespace, name)` plus
    /// `has_transient_error` (`true` when a file could not yet be parsed, e.g.
    /// mid `O_TRUNC|O_CREATE` write, so the controller schedules a fast retry).
    fn scan(
        &mut self,
        deleted_names: &HashSet<OsString>,
        inotify_active: bool,
    ) -> (BTreeMap<(String, String), DesiredStaticPod>, bool) {
        let mut transient = false;
        let paths = match std::fs::metadata(&self.root) {
            Ok(meta) if meta.is_file() => vec![self.root.clone()],
            Ok(meta) if meta.is_dir() => match std::fs::read_dir(&self.root) {
                Ok(rd) => {
                    let mut list = Vec::new();
                    for entry in rd.flatten() {
                        let name = entry.file_name();
                        if name.to_string_lossy().starts_with('.') {
                            continue;
                        }
                        let path = entry.path();
                        if entry.metadata().is_ok_and(|m| m.is_file()) {
                            list.push(path);
                        }
                    }
                    list.sort();
                    list
                }
                Err(_) => {
                    transient = true;
                    return (self.desired_map(), transient);
                }
            },
            Ok(_) => Vec::new(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(_) => {
                transient = true;
                return (self.desired_map(), transient);
            }
        };

        let present: HashSet<PathBuf> = paths.iter().cloned().collect();
        self.files.retain(|p, _| present.contains(p));

        for path in paths {
            let meta = match std::fs::metadata(&path) {
                Ok(m) if m.is_file() => m,
                Ok(_) => continue,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    self.files.remove(&path);
                    continue;
                }
                Err(_) => {
                    transient = true;
                    continue;
                }
            };
            if meta.len() > MAX_MANIFEST_BYTES {
                transient = true;
                continue;
            }
            let (dev, ino) = file_dev_ino(&meta);
            let raw = match std::fs::read_to_string(&path) {
                Ok(s) => s,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    self.files.remove(&path);
                    continue;
                }
                Err(_) => {
                    transient = true;
                    continue;
                }
            };
            let Ok(parsed) = parse_static_manifest(&raw, &path, &self.node_name) else {
                // Partial/truncated write (`O_TRUNC|O_CREATE`) or invalid edit:
                // preserve any previously valid pods for this file until the
                // file stabilizes or is deleted.
                transient = true;
                continue;
            };
            let was_deleted = path.file_name().is_some_and(|n| deleted_names.contains(n));
            let epoch = match self.files.get(&path) {
                Some(prev) => {
                    let inode_changed =
                        dev != 0 && ino != 0 && (prev.dev != dev || prev.ino != ino);
                    if was_deleted || (!inotify_active && inode_changed) {
                        self.alloc_epoch()
                    } else {
                        prev.epoch
                    }
                }
                None => self.alloc_epoch(),
            };
            self.files.insert(
                path,
                FileEntry {
                    dev,
                    ino,
                    epoch,
                    pods: parsed,
                },
            );
        }

        (self.desired_map(), transient)
    }

    fn desired_map(&self) -> BTreeMap<(String, String), DesiredStaticPod> {
        let mut out = BTreeMap::new();
        for entry in self.files.values() {
            for item in &entry.pods {
                let key = (
                    item.pod.metadata.namespace.clone(),
                    item.pod.metadata.name.clone(),
                );
                out.insert(
                    key,
                    DesiredStaticPod {
                        pod: item.pod.clone(),
                        config_hash: item.config_hash.clone(),
                        file_epoch: entry.epoch,
                    },
                );
            }
        }
        out
    }
}

#[cfg(unix)]
fn file_dev_ino(meta: &std::fs::Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt as _;
    (meta.dev(), meta.ino())
}

#[cfg(not(unix))]
fn file_dev_ino(_meta: &std::fs::Metadata) -> (u64, u64) {
    (0, 0)
}

#[cfg(target_os = "linux")]
mod fs_watch {
    use std::collections::HashSet;
    use std::ffi::OsString;
    use std::io;
    use std::os::fd::OwnedFd;
    use std::os::unix::ffi::OsStringExt as _;
    use std::path::Path;

    use rustix::fs::inotify;
    use tokio::io::unix::AsyncFd;

    pub(super) struct InotifyWatcher {
        fd: AsyncFd<OwnedFd>,
    }

    impl InotifyWatcher {
        fn open_raw(path: &Path) -> io::Result<OwnedFd> {
            let fd = inotify::init(inotify::CreateFlags::NONBLOCK | inotify::CreateFlags::CLOEXEC)?;
            let flags = inotify::WatchFlags::CREATE
                | inotify::WatchFlags::CLOSE_WRITE
                | inotify::WatchFlags::MODIFY
                | inotify::WatchFlags::MOVED_TO
                | inotify::WatchFlags::DELETE
                | inotify::WatchFlags::MOVED_FROM
                | inotify::WatchFlags::DELETE_SELF
                | inotify::WatchFlags::MOVE_SELF;
            inotify::add_watch(&fd, path, flags)?;
            Ok(fd)
        }

        pub(super) async fn try_new(path: std::path::PathBuf) -> io::Result<Self> {
            let fd = tokio::task::spawn_blocking(move || Self::open_raw(&path))
                .await
                .map_err(|e| io::Error::other(format!("inotify init join: {e}")))??;
            // `AsyncFd::new` is deprecated in favour of the `unsafe` `register`.
            // Here `OwnedFd` is moved into `AsyncFd` and never exposed, so the
            // I/O-safety precondition holds while keeping `#![forbid(unsafe_code)]`.
            #[allow(deprecated)]
            let async_fd = AsyncFd::new(fd)?;
            Ok(Self { fd: async_fd })
        }

        pub(super) async fn wait_events(
            &self,
            deleted_names: &mut HashSet<OsString>,
        ) -> io::Result<bool> {
            let mut guard = self.fd.readable().await?;
            let mut need_reopen = false;
            match guard.try_io(|inner| read_batch(inner.get_ref(), deleted_names, &mut need_reopen))
            {
                Ok(res) => {
                    res?;
                    Ok(need_reopen)
                }
                Err(_would_block) => Ok(false),
            }
        }
    }

    fn read_batch(
        fd: &OwnedFd,
        deleted_names: &mut HashSet<OsString>,
        need_reopen: &mut bool,
    ) -> io::Result<()> {
        let mut buf = [core::mem::MaybeUninit::<u8>::uninit(); 4096];
        let mut got_any = false;
        loop {
            let mut reader = inotify::Reader::new(fd, &mut buf);
            let mut batch_any = false;
            loop {
                match reader.next() {
                    Ok(ev) => {
                        got_any = true;
                        batch_any = true;
                        let flags = ev.events();
                        if flags.intersects(
                            inotify::ReadFlags::DELETE_SELF
                                | inotify::ReadFlags::MOVE_SELF
                                | inotify::ReadFlags::IGNORED,
                        ) {
                            *need_reopen = true;
                        }
                        if flags
                            .intersects(inotify::ReadFlags::DELETE | inotify::ReadFlags::MOVED_FROM)
                        {
                            if let Some(name) = ev.file_name() {
                                deleted_names.insert(OsString::from_vec(name.to_bytes().to_vec()));
                            }
                        }
                    }
                    Err(rustix::io::Errno::AGAIN) => break,
                    Err(e) => return Err(io::Error::from(e)),
                }
            }
            if !batch_any {
                break;
            }
        }
        if !got_any {
            return Err(io::Error::from(io::ErrorKind::WouldBlock));
        }
        Ok(())
    }
}

// ============================================================================
// Single-Generation Static Pod & MirrorPod Controller
// ============================================================================

enum SlotState {
    Running {
        static_uid: String,
        config_hash: String,
        file_epoch: u64,
        mirror_uid: Option<String>,
        pod: v1::Pod,
    },
    Terminating {
        static_uid: String,
        config_hash: String,
        old_mirror_uid: Option<String>,
        pending_desired: Option<DesiredStaticPod>,
    },
}

struct Controller<E: KubeletEnv> {
    sh: Arc<Shared<E>>,
    lister: Lister<PodObj>,
    manifest_path: PathBuf,
    scanner: Option<DirScanner>,
    slots: BTreeMap<(String, String), SlotState>,
    uid_to_key: BTreeMap<String, (String, String)>,
    pending_mirror_deletes: BTreeMap<(String, String), String>,
    worker_done_tx: mpsc::Sender<String>,
    initial_scan_done: bool,
}

impl<E: KubeletEnv> Controller<E> {
    async fn scan_blocking(
        &mut self,
        deleted_names: HashSet<OsString>,
        inotify_active: bool,
    ) -> (BTreeMap<(String, String), DesiredStaticPod>, bool) {
        let mut scanner = self.scanner.take().unwrap_or_else(|| {
            DirScanner::new(self.manifest_path.clone(), self.sh.config.node_name.clone())
        });
        match tokio::task::spawn_blocking(move || {
            let out = scanner.scan(&deleted_names, inotify_active);
            (scanner, out)
        })
        .await
        {
            Ok((scanner, out)) => {
                self.scanner = Some(scanner);
                out
            }
            Err(_) => {
                self.scanner = Some(DirScanner::new(
                    self.manifest_path.clone(),
                    self.sh.config.node_name.clone(),
                ));
                (BTreeMap::new(), true)
            }
        }
    }
    /// Adopts an existing static pod sandbox across a kubelet restart.
    /// Matches both upstream's `pod.UID == config_hash` and legacy
    /// `{config_hash}-g<seq>` UIDs from earlier versions.
    fn adopt_existing_static_uid(
        sandboxes: &[crate::runtime::SandboxInfo],
        key: &(String, String),
        config_hash: &str,
    ) -> Option<String> {
        let prefix = format!("{config_hash}-g");
        let chosen = sandboxes
            .iter()
            .filter(|s| {
                s.namespace == key.0
                    && s.name == key.1
                    && (s.pod_uid == config_hash || s.pod_uid.starts_with(&prefix))
            })
            .max_by_key(|s| (s.ready, s.created_ns))?;
        Some(chosen.pod_uid.clone())
    }

    fn adopt_existing_mirror(
        &self,
        key: &(String, String),
        config_hash: &str,
    ) -> Option<Arc<PodObj>> {
        let cached = self.lister.get(&key.0, &key.1)?;
        let node_uid = self.sh.mirrors.node_uid();
        if cached.0.metadata.deletion_timestamp.is_some()
            || mirror_hash(&cached.0) != Some(config_hash)
            || !has_node_controller_owner_ref(&cached.0, &self.sh.config.node_name, &node_uid)
            || is_terminal_phase(&cached.0.status.phase)
        {
            return None;
        }
        Some(cached)
    }

    fn spawn_worker(&self, pod: v1::Pod) {
        let uid = pod.metadata.uid.clone();
        let pod_obj = Arc::new(Typed(pod));
        let (tx, rx) = watch::channel(PodUpdate {
            pod: Arc::clone(&pod_obj),
            removed: false,
            source: PodSource::Static,
        });
        let mut senders = self
            .sh
            .senders
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *self.sh.shutdown.borrow() {
            return;
        }
        // Clear any tombstone from a prior incarnation of this static pod UID
        // (`config_hash`) so recreating an identical manifest reuses the
        // upstream-compatible UID cleanly (same lock order as `manager.rs`).
        self.sh
            .finished
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|u| u != &uid);
        senders.insert(uid.clone(), tx);
        let wake = self
            .sh
            .registry
            .register(&uid, &full_name(&pod_obj.metadata));
        let sh_worker = Arc::clone(&self.sh);
        let uid_worker = uid.clone();
        let done_tx = self.worker_done_tx.clone();
        let handle = tokio::spawn(async move {
            run_worker(sh_worker, uid_worker.clone(), rx, wake).await;
            let _sent = done_tx.send(uid_worker).await.is_ok();
        });
        self.sh
            .workers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(uid, handle);
        drop(senders);
    }

    fn stop_worker(&self, static_uid: &str) {
        let senders = self
            .sh
            .senders
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(tx) = senders.get(static_uid) {
            tx.send_modify(|u| {
                u.removed = true;
            });
        }
    }

    async fn apply_desired(
        &mut self,
        desired: BTreeMap<(String, String), DesiredStaticPod>,
        startup_sandboxes: Option<&[crate::runtime::SandboxInfo]>,
    ) {
        // 1. Handle slots whose manifest disappeared or changed.
        let keys: Vec<(String, String)> = self.slots.keys().cloned().collect();
        for key in keys {
            let next_opt = desired.get(&key).cloned();
            let transition = match self.slots.get_mut(&key) {
                Some(SlotState::Running {
                    static_uid,
                    config_hash,
                    file_epoch,
                    mirror_uid,
                    ..
                }) => match next_opt {
                    None => Some((
                        static_uid.clone(),
                        config_hash.clone(),
                        mirror_uid.clone(),
                        None,
                    )),
                    Some(next)
                        if next.config_hash != *config_hash || next.file_epoch != *file_epoch =>
                    {
                        Some((
                            static_uid.clone(),
                            config_hash.clone(),
                            mirror_uid.clone(),
                            Some(next),
                        ))
                    }
                    Some(_) => None,
                },
                Some(SlotState::Terminating {
                    pending_desired, ..
                }) => {
                    // Coalesce rapid updates/deletes while terminating without
                    // restarting termination or spawning overlapping workers.
                    *pending_desired = next_opt;
                    None
                }
                None => None,
            };
            if let Some((static_uid, config_hash, old_mirror_uid, pending_desired)) = transition {
                self.stop_worker(&static_uid);
                self.slots.insert(
                    key,
                    SlotState::Terminating {
                        static_uid,
                        config_hash,
                        old_mirror_uid,
                        pending_desired,
                    },
                );
            }
        }

        // 2. Start workers for newly added manifests.
        for (key, spec) in desired {
            if self.slots.contains_key(&key) {
                continue;
            }
            if let Some(sandboxes) = startup_sandboxes {
                let adopted_uid =
                    Self::adopt_existing_static_uid(sandboxes, &key, &spec.config_hash);
                let existing_mirror = self.adopt_existing_mirror(&key, &spec.config_hash);
                let reuse_mirror = existing_mirror.as_ref().map(|cached| {
                    let mut status = cached.0.status.clone();
                    status.observed_generation = 0;
                    (cached.0.metadata.uid.clone(), status)
                });
                self.start_generation(
                    key,
                    spec,
                    reuse_mirror,
                    adopted_uid,
                    existing_mirror.as_deref(),
                )
                .await;
            } else {
                self.start_generation(key, spec, None, None, None).await;
            }
        }
    }

    async fn start_generation(
        &mut self,
        key: (String, String),
        spec: DesiredStaticPod,
        reuse_mirror: Option<(String, v1::PodStatus)>,
        adopted_static_uid: Option<String>,
        observed_mirror: Option<&PodObj>,
    ) {
        // Match upstream `pkg/kubelet/config/common.go`: a static pod's
        // internal kubelet UID equals its `kubernetes.io/config.hash` so pod
        // volume directories live at `<pods_dir>/<config_hash>/volumes/`.
        let static_uid = adopted_static_uid.unwrap_or_else(|| spec.config_hash.clone());
        self.sh.mirrors.register_static_name(&key.0, &key.1);
        self.sh.mirrors.register_static_uid(&static_uid);

        let mut worker_pod = spec.pod.clone();
        worker_pod.metadata.uid = static_uid.clone();
        let mirror_uid = if let Some((existing_uid, existing_status)) = reuse_mirror {
            // Seed the static pod worker with the surviving mirror's
            // non-terminal status so kubelet restart preserves probe/container
            // readiness and recreated identical static pods advance `restartCount`.
            worker_pod.status = existing_status;
            self.sh.mirrors.bind(&static_uid, &existing_uid);
            if let Some(mirror_pod) = observed_mirror {
                self.sh.status.observe_api(&mirror_pod.0);
            }
            Some(existing_uid)
        } else {
            None
        };

        self.uid_to_key.insert(static_uid.clone(), key.clone());
        self.slots.insert(
            key.clone(),
            SlotState::Running {
                static_uid: static_uid.clone(),
                config_hash: spec.config_hash,
                file_epoch: spec.file_epoch,
                mirror_uid: mirror_uid.clone(),
                pod: spec.pod,
            },
        );
        self.spawn_worker(worker_pod);

        if mirror_uid.is_some() {
            if observed_mirror.is_none() {
                self.sh.status.rebind_static_mirror(&static_uid);
            }
        } else {
            self.ensure_mirror_for_key(&key).await;
        }
    }

    async fn on_worker_done(&mut self, static_uid: String) {
        self.sh.mirrors.unregister_static_uid(&static_uid);
        let Some(key) = self.uid_to_key.remove(&static_uid) else {
            return;
        };
        let is_current = matches!(
            self.slots.get(&key),
            Some(SlotState::Running { static_uid: u, .. } | SlotState::Terminating { static_uid: u, .. })
                if *u == static_uid
        );
        if !is_current {
            return;
        }
        let Some(state) = self.slots.remove(&key) else {
            self.sh.mirrors.unregister_static_name(&key.0, &key.1);
            return;
        };
        match state {
            SlotState::Terminating {
                config_hash: old_hash,
                old_mirror_uid,
                pending_desired,
                ..
            } => match pending_desired {
                None => {
                    self.delete_or_queue_mirror(&key, old_mirror_uid.as_deref())
                        .await;
                    if !self.pending_mirror_deletes.contains_key(&key) {
                        self.sh.mirrors.unregister_static_name(&key.0, &key.1);
                    }
                }
                Some(next) => {
                    let reusable = self.reusable_mirror_for_identical(
                        &key,
                        &old_hash,
                        old_mirror_uid.as_deref(),
                        &next,
                    );
                    if let Some((m_uid, m_status)) = reusable {
                        self.start_generation(key, next, Some((m_uid, m_status)), None, None)
                            .await;
                    } else {
                        self.delete_or_queue_mirror(&key, old_mirror_uid.as_deref())
                            .await;
                        self.start_generation(key, next, None, None, None).await;
                    }
                }
            },
            SlotState::Running { mirror_uid, .. } => {
                // Unexpected worker exit while running (e.g. shutdown).
                if !*self.sh.shutdown.borrow() {
                    self.delete_or_queue_mirror(&key, mirror_uid.as_deref())
                        .await;
                }
                self.sh.mirrors.unregister_static_name(&key.0, &key.1);
            }
        }
    }

    /// Checks whether a removed-and-recreated static pod with the **identical**
    /// `config.hash` can reuse its still-running mirror pod (matching upstream
    /// `mirror_pod_test.go:160-203`, where the container restarts with
    /// `restartCount == 1`). Never reuses a terminal, deleting, mismatched, or
    /// `RestartPolicy: Never` mirror pod.
    fn reusable_mirror_for_identical(
        &self,
        key: &(String, String),
        old_hash: &str,
        old_mirror_uid: Option<&str>,
        next: &DesiredStaticPod,
    ) -> Option<(String, v1::PodStatus)> {
        if next.config_hash != old_hash || restart_policy(&next.pod) == "Never" {
            return None;
        }
        let cached = self.lister.get(&key.0, &key.1)?;
        if cached.0.metadata.deletion_timestamp.is_some()
            || mirror_hash(&cached.0) != Some(next.config_hash.as_str())
            || is_terminal_phase(&cached.0.status.phase)
        {
            return None;
        }
        if let Some(expected_uid) = old_mirror_uid {
            if cached.0.metadata.uid != expected_uid {
                return None;
            }
        }
        let mut status = cached.0.status.clone();
        // Ensure `observed_generation` stays 0 on static pod status seed.
        status.observed_generation = 0;
        Some((cached.0.metadata.uid.clone(), status))
    }

    async fn delete_or_queue_mirror(&mut self, key: &(String, String), mirror_uid: Option<&str>) {
        let uid = mirror_uid
            .filter(|u| !u.is_empty())
            .map(str::to_owned)
            .or_else(|| {
                self.lister
                    .get(&key.0, &key.1)
                    .filter(|p| has_mirror_annotation(&p.0))
                    .map(|p| p.0.metadata.uid.clone())
            });
        let Some(uid) = uid else {
            return;
        };
        let _ = self.sh.mirrors.unbind_mirror(&uid);
        match delete_mirror_pod(&*self.sh.deps.client, &self.sh.ctx, &key.0, &key.1, &uid).await {
            Ok(_) => {
                self.pending_mirror_deletes.remove(key);
            }
            Err(_) => {
                self.pending_mirror_deletes.insert(key.clone(), uid);
            }
        }
    }

    async fn ensure_mirror_for_key(&mut self, key: &(String, String)) -> bool {
        let (static_uid, config_hash, pod_spec, cur_mirror_uid) = match self.slots.get(key) {
            Some(SlotState::Running {
                static_uid,
                config_hash,
                mirror_uid,
                pod,
                ..
            }) => (
                static_uid.clone(),
                config_hash.clone(),
                pod.clone(),
                mirror_uid.clone(),
            ),
            _ => return true,
        };
        if let Some(uid) = cur_mirror_uid {
            // Confirm existing mirror still matches in lister (if cached).
            if let Some(cached) = self.lister.get(&key.0, &key.1) {
                if cached.0.metadata.uid == uid
                    && cached.0.metadata.deletion_timestamp.is_none()
                    && mirror_hash(&cached.0) == Some(config_hash.as_str())
                {
                    return true;
                }
            } else {
                return true;
            }
        }
        let node_uid = self.sh.mirrors.node_uid();
        if node_uid.is_empty() {
            return false;
        }
        match create_mirror_pod(
            &*self.sh.deps.client,
            &self.sh.ctx,
            &pod_spec,
            &self.sh.config.node_name,
            &node_uid,
        )
        .await
        {
            Ok(created) => {
                let new_uid = created.metadata.uid;
                if let Some(SlotState::Running {
                    static_uid: cur_suid,
                    mirror_uid,
                    ..
                }) = self.slots.get_mut(key)
                {
                    if *cur_suid == static_uid {
                        *mirror_uid = Some(new_uid.clone());
                        self.sh.mirrors.bind(&static_uid, &new_uid);
                        self.sh.status.rebind_static_mirror(&static_uid);
                    }
                }
                true
            }
            Err(_) => false,
        }
    }

    async fn on_mirror_event(&mut self, ev: MirrorInformerEvent) {
        match ev {
            MirrorInformerEvent::Deleted(pod) => {
                let key = (pod.metadata.namespace.clone(), pod.metadata.name.clone());
                let del_uid = pod.metadata.uid.as_str();
                let _ = self.sh.mirrors.unbind_mirror(del_uid);
                let mut recreate = false;
                match self.slots.get_mut(&key) {
                    Some(SlotState::Running { mirror_uid, .. }) => {
                        if mirror_uid.as_deref() == Some(del_uid) || mirror_uid.is_none() {
                            *mirror_uid = None;
                            recreate = true;
                        }
                    }
                    Some(SlotState::Terminating { old_mirror_uid, .. }) => {
                        if old_mirror_uid.as_deref() == Some(del_uid) {
                            *old_mirror_uid = None;
                        }
                    }
                    None => {
                        if self.pending_mirror_deletes.get(&key).map(String::as_str)
                            == Some(del_uid)
                        {
                            self.pending_mirror_deletes.remove(&key);
                            self.sh.mirrors.unregister_static_name(&key.0, &key.1);
                        }
                    }
                }
                if recreate {
                    let _ = self.ensure_mirror_for_key(&key).await;
                }
            }
            MirrorInformerEvent::Upsert(pod) => {
                let key = (pod.metadata.namespace.clone(), pod.metadata.name.clone());
                let api_uid = pod.metadata.uid.clone();
                let mut delete_and_recreate = false;
                let mut orphan_delete = false;
                match self.slots.get_mut(&key) {
                    Some(SlotState::Running {
                        static_uid,
                        config_hash,
                        mirror_uid,
                        ..
                    }) => {
                        let deleting = pod.metadata.deletion_timestamp.is_some();
                        let hash_ok = mirror_hash(&pod.0) == Some(config_hash.as_str());
                        if deleting || !hash_ok {
                            if mirror_uid.as_deref() == Some(api_uid.as_str()) {
                                *mirror_uid = None;
                            }
                            let _ = self.sh.mirrors.unbind_mirror(&api_uid);
                            delete_and_recreate = true;
                        } else {
                            if mirror_uid.as_deref() != Some(api_uid.as_str()) {
                                *mirror_uid = Some(api_uid.clone());
                                self.sh.mirrors.bind(static_uid, &api_uid);
                                self.sh.status.rebind_static_mirror(static_uid);
                            }
                            self.sh.status.observe_api(&pod.0);
                        }
                    }
                    Some(SlotState::Terminating { old_mirror_uid, .. }) => {
                        // Keep the old mirror pod alive during graceful termination;
                        // observe status updates if it matches our terminating generation.
                        if old_mirror_uid.as_deref() == Some(api_uid.as_str()) {
                            self.sh.status.observe_api(&pod.0);
                        }
                    }
                    None => {
                        if self.initial_scan_done {
                            let node_uid = self.sh.mirrors.node_uid();
                            if has_mirror_annotation(&pod.0)
                                && has_node_controller_owner_ref(
                                    &pod.0,
                                    &self.sh.config.node_name,
                                    &node_uid,
                                )
                            {
                                orphan_delete = true;
                            }
                        }
                    }
                }
                if delete_and_recreate {
                    let _del = delete_mirror_pod(
                        &*self.sh.deps.client,
                        &self.sh.ctx,
                        &key.0,
                        &key.1,
                        &api_uid,
                    )
                    .await
                    .is_ok();
                    let _ = self.ensure_mirror_for_key(&key).await;
                } else if orphan_delete {
                    let _del = delete_mirror_pod(
                        &*self.sh.deps.client,
                        &self.sh.ctx,
                        &key.0,
                        &key.1,
                        &api_uid,
                    )
                    .await
                    .is_ok();
                }
            }
        }
    }

    async fn reconcile_mirrors(&mut self) -> bool {
        let mut all_ok = true;
        // 1. Retry any pending mirror deletions.
        let pending: Vec<((String, String), String)> = self
            .pending_mirror_deletes
            .iter()
            .map(|(k, u)| (k.clone(), u.clone()))
            .collect();
        for (key, uid) in pending {
            match delete_mirror_pod(&*self.sh.deps.client, &self.sh.ctx, &key.0, &key.1, &uid).await
            {
                Ok(_) => {
                    self.pending_mirror_deletes.remove(&key);
                    if !self.slots.contains_key(&key) {
                        self.sh.mirrors.unregister_static_name(&key.0, &key.1);
                    }
                }
                Err(_) => all_ok = false,
            }
        }
        // 2. Ensure every Running slot has a valid live mirror pod.
        let running_keys: Vec<(String, String)> = self
            .slots
            .iter()
            .filter(|(_, s)| matches!(s, SlotState::Running { .. }))
            .map(|(k, _)| k.clone())
            .collect();
        for key in running_keys {
            let needs = match self.slots.get(&key) {
                Some(SlotState::Running {
                    mirror_uid: None, ..
                }) => true,
                Some(SlotState::Running {
                    mirror_uid: Some(uid),
                    config_hash,
                    ..
                }) => self.lister.get(&key.0, &key.1).is_some_and(|p| {
                    p.0.metadata.uid != *uid
                        || p.0.metadata.deletion_timestamp.is_some()
                        || mirror_hash(&p.0) != Some(config_hash.as_str())
                }),
                _ => false,
            };
            if needs && !self.ensure_mirror_for_key(&key).await {
                all_ok = false;
            }
        }
        // 3. Clean up orphaned mirror pods belonging to this node after initial scan.
        if self.initial_scan_done {
            let node_uid = self.sh.mirrors.node_uid();
            if !node_uid.is_empty() {
                for pod in self.lister.list_all() {
                    let key = (pod.metadata.namespace.clone(), pod.metadata.name.clone());
                    if self.slots.contains_key(&key) {
                        continue;
                    }
                    if has_mirror_annotation(&pod.0)
                        && has_node_controller_owner_ref(
                            &pod.0,
                            &self.sh.config.node_name,
                            &node_uid,
                        )
                    {
                        let _del = delete_mirror_pod(
                            &*self.sh.deps.client,
                            &self.sh.ctx,
                            &key.0,
                            &key.1,
                            &pod.metadata.uid,
                        )
                        .await
                        .is_ok();
                    }
                }
            }
        }
        all_ok
    }
}

enum ControllerStep {
    Shutdown,
    WorkerDone(String),
    MirrorEvent(MirrorInformerEvent),
    Scan { reopen_watch: bool },
}

async fn next_step(
    stop: &mut watch::Receiver<bool>,
    worker_done_rx: &mut mpsc::Receiver<String>,
    mirror_rx: &mut mpsc::Receiver<MirrorInformerEvent>,
    #[cfg(target_os = "linux")] watcher: Option<&fs_watch::InotifyWatcher>,
    deleted_names: &mut HashSet<OsString>,
    interval: Duration,
) -> ControllerStep {
    #[cfg(target_os = "linux")]
    if let Some(w) = watcher {
        return tokio::select! {
            biased;
            _ = stop.changed() => ControllerStep::Shutdown,
            Some(uid) = worker_done_rx.recv() => ControllerStep::WorkerDone(uid),
            Some(ev) = mirror_rx.recv() => ControllerStep::MirrorEvent(ev),
            res = w.wait_events(deleted_names) => {
                let reopen_watch = res.unwrap_or(true);
                ControllerStep::Scan { reopen_watch }
            }
            () = tokio::time::sleep(interval) => ControllerStep::Scan { reopen_watch: false },
        };
    }
    let _ = deleted_names;
    tokio::select! {
        biased;
        _ = stop.changed() => ControllerStep::Shutdown,
        Some(uid) = worker_done_rx.recv() => ControllerStep::WorkerDone(uid),
        Some(ev) = mirror_rx.recv() => ControllerStep::MirrorEvent(ev),
        () = tokio::time::sleep(interval) => ControllerStep::Scan { reopen_watch: true },
    }
}

/// Runs the static pod file watcher + MirrorPod reconciler until kubelet shutdown.
pub(crate) async fn run_controller<E: KubeletEnv>(
    sh: Arc<Shared<E>>,
    manifest_path: PathBuf,
    lister: Lister<PodObj>,
    mut mirror_rx: mpsc::Receiver<MirrorInformerEvent>,
    initial_ready: tokio::sync::oneshot::Sender<()>,
) {
    let mut stop = sh.shutdown.clone();
    let (worker_done_tx, mut worker_done_rx) = mpsc::channel(256);
    let mut ctrl = Controller {
        manifest_path: manifest_path.clone(),
        scanner: Some(DirScanner::new(
            manifest_path.clone(),
            sh.config.node_name.clone(),
        )),
        sh,
        lister,
        slots: BTreeMap::new(),
        uid_to_key: BTreeMap::new(),
        pending_mirror_deletes: BTreeMap::new(),
        worker_done_tx,
        initial_scan_done: false,
    };

    let mut deleted_names: HashSet<OsString> = HashSet::new();
    #[cfg(target_os = "linux")]
    let mut watcher = fs_watch::InotifyWatcher::try_new(manifest_path.clone())
        .await
        .ok();

    // Perform an immediate initial scan before entering the select loop.
    #[cfg(target_os = "linux")]
    let inotify_active = watcher.is_some();
    #[cfg(not(target_os = "linux"))]
    let inotify_active = false;
    let (desired, mut fast_retry) = ctrl
        .scan_blocking(std::mem::take(&mut deleted_names), inotify_active)
        .await;
    let startup_sandboxes = ctrl
        .sh
        .deps
        .runtime
        .list_sandboxes()
        .await
        .unwrap_or_default();
    ctrl.initial_scan_done = true;
    ctrl.apply_desired(desired, Some(&startup_sandboxes)).await;
    // Signal after static UIDs are registered so startup orphan sweeps never
    // reap surviving static pod sandboxes across a kubelet restart.
    let _signaled = initial_ready.send(());
    if !ctrl.reconcile_mirrors().await {
        fast_retry = true;
    }

    loop {
        if *stop.borrow() {
            return;
        }
        let interval = if fast_retry {
            FAST_RETRY_INTERVAL
        } else {
            SCAN_INTERVAL
        };
        let step = next_step(
            &mut stop,
            &mut worker_done_rx,
            &mut mirror_rx,
            #[cfg(target_os = "linux")]
            watcher.as_ref(),
            &mut deleted_names,
            interval,
        )
        .await;
        match step {
            ControllerStep::Shutdown => return,
            ControllerStep::WorkerDone(uid) => ctrl.on_worker_done(uid).await,
            ControllerStep::MirrorEvent(ev) => ctrl.on_mirror_event(ev).await,
            ControllerStep::Scan { reopen_watch } => {
                #[cfg(target_os = "linux")]
                if reopen_watch {
                    watcher = fs_watch::InotifyWatcher::try_new(manifest_path.clone())
                        .await
                        .ok();
                }
                #[cfg(not(target_os = "linux"))]
                let _ = reopen_watch;
                #[cfg(target_os = "linux")]
                let active = watcher.is_some();
                #[cfg(not(target_os = "linux"))]
                let active = false;
                let (desired, transient) = ctrl
                    .scan_blocking(std::mem::take(&mut deleted_names), active)
                    .await;
                ctrl.apply_desired(desired, None).await;
                let mirrors_ok = ctrl.reconcile_mirrors().await;
                fast_retry = transient || !mirrors_ok;
            }
        }
    }
}
