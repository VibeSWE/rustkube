//! Durable write-ahead intent journal at `/var/lib/cni/results/` (or a
//! configurable state directory).
//!
//! Protocol:
//! 1. **Before** executing plugin 0 of `ADD`, [`ResultJournal::write_pending`]
//!    atomically writes `<key>.rkcni.pending` (`O_CREAT|O_EXCL` temp file
//!    `.rkcni-tmp-*` -> `fsync` -> `rename` -> `fsync` parent dir).
//! 2. After `ADD` succeeds, [`ResultJournal::commit`] atomically writes the
//!    committed record `<key>.rkcni.committed`, then removes `<key>.rkcni.pending`
//!    and `fsync`s the directory.
//! 3. **Before** executing reverse `DEL`, [`ResultJournal::write_deleting`]
//!    atomically writes `<key>.rkcni.deleting`. Only after reverse `DEL` succeeds
//!    are `.rkcni.committed`, `.rkcni.pending`, and `.rkcni.deleting` removed.
//! 4. If the process crashes at **any** point during `ADD` or `DEL`, crash
//!    recovery scans `.rkcni.deleting` and `.rkcni.pending` entries (quarantining
//!    corrupt files individually) and replays strict reverse `DEL`.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::config::NetworkConfigList;
use crate::error::{CniError, CniErrorKind};
use crate::sha256;
use crate::types::{Attachment, CniResult, PodArgs, RuntimeConfigInput};

/// Default result & journal directory.
pub const DEFAULT_STATE_DIR: &str = "/var/lib/cni/results";

const JOURNAL_SCHEMA_VERSION: u32 = 1;
const COMMITTED_SUFFIX: &str = ".rkcni.committed";
const PENDING_SUFFIX: &str = ".rkcni.pending";
const DELETING_SUFFIX: &str = ".rkcni.deleting";
const TMP_PREFIX: &str = ".rkcni-tmp-";

static TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Lifecycle state of a persisted journal record.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum JournalState {
    /// Intent recorded before/during `ADD`; uncommitted and eligible for crash-recovery teardown.
    Pending,
    /// `ADD` completed and committed; holds the authoritative `prevResult` for `CHECK` and `DEL`.
    Committed,
    /// Durable teardown intent recorded before/during `DEL`; replayed by crash recovery if interrupted.
    Deleting,
}

/// Durable journal record persisted per `(network, container_id, ifname)`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct JournalEntry {
    /// Journal format schema version.
    pub schema_version: u32,
    /// Pending intent, committed attachment, or deleting intent.
    pub state: JournalState,
    /// CNI network name.
    pub network_name: String,
    /// Deterministic 64-hex `CNI_CONTAINERID`.
    pub container_id: String,
    /// Sandbox interface name (e.g., `"eth0"`).
    pub ifname: String,
    /// Path to the pinned `nsfs` network namespace.
    pub netns: PathBuf,
    /// Pod arguments (`CNI_ARGS`) used for `ADD` / `DEL`.
    #[serde(default)]
    pub pod_args: PodArgs,
    /// Runtime config inputs used for `ADD` / `DEL`.
    #[serde(default)]
    pub runtime_config: RuntimeConfigInput,
    /// Exact effective plugin configuration list executed during `ADD`, retained
    /// so crash recovery and `DEL` remain accurate even if `/etc/cni/net.d` changes.
    pub config_list: NetworkConfigList,
    /// Number of plugins in `config_list.plugins` known to have completed `ADD`.
    #[serde(default)]
    pub completed_plugins: usize,
    /// Final `CniResult` (when `Committed`) or latest intermediate `prevResult` (when `Pending`/`Deleting`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<CniResult>,
}

impl JournalEntry {
    /// Create a fresh [`JournalState::Pending`] intent entry before plugin 0 runs.
    pub fn new_pending(config_list: &NetworkConfigList, attachment: &Attachment) -> Self {
        Self {
            schema_version: JOURNAL_SCHEMA_VERSION,
            state: JournalState::Pending,
            network_name: config_list.name.clone(),
            container_id: attachment.container_id.clone(),
            ifname: attachment.ifname.clone(),
            netns: attachment.netns.clone(),
            pod_args: attachment.pod_args.clone(),
            runtime_config: attachment.runtime_config.clone(),
            config_list: config_list.clone(),
            completed_plugins: 0,
            result: None,
        }
    }

    /// Create a [`JournalState::Deleting`] intent entry before running reverse `DEL`.
    pub fn new_deleting(
        config_list: &NetworkConfigList,
        attachment: &Attachment,
        result: Option<CniResult>,
    ) -> Self {
        Self {
            schema_version: JOURNAL_SCHEMA_VERSION,
            state: JournalState::Deleting,
            network_name: config_list.name.clone(),
            container_id: attachment.container_id.clone(),
            ifname: attachment.ifname.clone(),
            netns: attachment.netns.clone(),
            pod_args: attachment.pod_args.clone(),
            runtime_config: attachment.runtime_config.clone(),
            config_list: config_list.clone(),
            completed_plugins: config_list.plugins.len(),
            result,
        }
    }

    /// Reconstruct an [`Attachment`] suitable for `DEL` or `CHECK` from this journaled record.
    pub fn to_attachment(&self) -> Attachment {
        Attachment {
            container_id: self.container_id.clone(),
            netns: self.netns.clone(),
            ifname: self.ifname.clone(),
            pod_args: self.pod_args.clone(),
            runtime_config: self.runtime_config.clone(),
        }
    }

    /// Reconstruct an effective [`Attachment`] from a journaled record for `CHECK` or `DEL`.
    ///
    /// Replays the recorded `pod_args` and `runtime_config` verbatim (even when empty,
    /// so caller-supplied fields absent during `ADD` are never injected on restart),
    /// falling back to `caller.netns` only when the journaled `netns` path is empty.
    pub fn merge_with_caller(&self, caller: &Attachment) -> Attachment {
        let netns = if !self.netns.as_os_str().is_empty() {
            self.netns.clone()
        } else {
            caller.netns.clone()
        };
        Attachment {
            container_id: self.container_id.clone(),
            netns,
            ifname: self.ifname.clone(),
            pod_args: self.pod_args.clone(),
            runtime_config: self.runtime_config.clone(),
        }
    }
}

/// Result of scanning journal intent files (`.rkcni.pending` or `.rkcni.deleting`).
pub(crate) struct JournalScanResult {
    pub(crate) entries: Vec<JournalEntry>,
    pub(crate) quarantined: Vec<(PathBuf, String)>,
}

/// Durable on-disk journal store managing pending, committed, and deleting records.
#[derive(Clone, Debug)]
pub struct ResultJournal {
    state_dir: PathBuf,
}

impl Default for ResultJournal {
    fn default() -> Self {
        Self::new(DEFAULT_STATE_DIR)
    }
}

impl ResultJournal {
    /// Create a journal store rooted at `state_dir`.
    pub fn new(state_dir: impl Into<PathBuf>) -> Self {
        Self {
            state_dir: state_dir.into(),
        }
    }

    /// Root directory of this journal store.
    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    /// Compute the collision-free RustKube-scoped committed record path:
    /// `<state_dir>/<prefix>-<sha256>.rkcni.committed`.
    pub fn committed_path(&self, network: &str, container_id: &str, ifname: &str) -> PathBuf {
        let key = collision_free_key(network, container_id, ifname);
        self.state_dir.join(format!("{key}{COMMITTED_SUFFIX}"))
    }

    /// Compute the collision-free RustKube-scoped pending intent path:
    /// `<state_dir>/<prefix>-<sha256>.rkcni.pending`.
    pub fn pending_path(&self, network: &str, container_id: &str, ifname: &str) -> PathBuf {
        let key = collision_free_key(network, container_id, ifname);
        self.state_dir.join(format!("{key}{PENDING_SUFFIX}"))
    }

    /// Compute the collision-free RustKube-scoped deleting intent path:
    /// `<state_dir>/<prefix>-<sha256>.rkcni.deleting`.
    pub fn deleting_path(&self, network: &str, container_id: &str, ifname: &str) -> PathBuf {
        let key = collision_free_key(network, container_id, ifname);
        self.state_dir.join(format!("{key}{DELETING_SUFFIX}"))
    }

    /// Durably write (or update) a [`JournalState::Pending`] intent entry before/during `ADD`.
    pub fn write_pending(&self, entry: &JournalEntry) -> Result<PathBuf, CniError> {
        self.ensure_dir()?;
        let mut pending = entry.clone();
        pending.state = JournalState::Pending;
        let target = self.pending_path(
            &pending.network_name,
            &pending.container_id,
            &pending.ifname,
        );
        let bytes = serde_json::to_vec(&pending)
            .map_err(|e| CniError::json("serialize pending CNI journal entry", e))?;
        self.write_atomic_synced(&target, &bytes)?;
        Ok(target)
    }

    /// Durably write (or update) a [`JournalState::Deleting`] intent entry before/during `DEL`.
    pub fn write_deleting(&self, entry: &JournalEntry) -> Result<PathBuf, CniError> {
        self.ensure_dir()?;
        let mut deleting = entry.clone();
        deleting.state = JournalState::Deleting;
        let target = self.deleting_path(
            &deleting.network_name,
            &deleting.container_id,
            &deleting.ifname,
        );
        let bytes = serde_json::to_vec(&deleting)
            .map_err(|e| CniError::json("serialize deleting CNI journal entry", e))?;
        self.write_atomic_synced(&target, &bytes)?;
        Ok(target)
    }

    /// Atomically commit a completed `ADD` entry (`.rkcni-tmp-*` -> `fsync` ->
    /// `rename` to `<key>.rkcni.committed` -> `fsync` dir -> unlink `<key>.rkcni.pending` -> `fsync` dir).
    pub fn commit(&self, entry: &JournalEntry, result: CniResult) -> Result<PathBuf, CniError> {
        self.ensure_dir()?;
        let mut committed = entry.clone();
        committed.state = JournalState::Committed;
        committed.completed_plugins = committed.config_list.plugins.len();
        committed.result = Some(result);

        let committed_target = self.committed_path(
            &committed.network_name,
            &committed.container_id,
            &committed.ifname,
        );
        let pending_target = self.pending_path(
            &committed.network_name,
            &committed.container_id,
            &committed.ifname,
        );

        let bytes = serde_json::to_vec(&committed)
            .map_err(|e| CniError::json("serialize committed CNI journal entry", e))?;
        self.write_atomic_synced(&committed_target, &bytes)?;

        // Pending file is now superseded by the durably committed record.
        match fs::remove_file(&pending_target) {
            Ok(()) => self.sync_dir()?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(CniError::io(
                    format!(
                        "remove superseded pending journal {}",
                        pending_target.display()
                    ),
                    e,
                ));
            }
        }

        Ok(committed_target)
    }

    /// Load a committed journal entry, if present.
    pub fn load_committed(
        &self,
        network: &str,
        container_id: &str,
        ifname: &str,
    ) -> Result<Option<JournalEntry>, CniError> {
        let path = self.committed_path(network, container_id, ifname);
        read_entry_if_exists(&path)
    }

    /// Load a pending journal entry, if present.
    pub fn load_pending(
        &self,
        network: &str,
        container_id: &str,
        ifname: &str,
    ) -> Result<Option<JournalEntry>, CniError> {
        let path = self.pending_path(network, container_id, ifname);
        read_entry_if_exists(&path)
    }

    /// Load a deleting journal entry, if present.
    pub fn load_deleting(
        &self,
        network: &str,
        container_id: &str,
        ifname: &str,
    ) -> Result<Option<JournalEntry>, CniError> {
        let path = self.deleting_path(network, container_id, ifname);
        read_entry_if_exists(&path)
    }

    /// Remove a pending journal entry (after successful rollback or crash recovery).
    pub fn remove_pending(
        &self,
        network: &str,
        container_id: &str,
        ifname: &str,
    ) -> Result<(), CniError> {
        let path = self.pending_path(network, container_id, ifname);
        self.remove_synced(&path)
    }

    /// Remove a committed journal entry (after successful `DEL` or `GC`).
    pub fn remove_committed(
        &self,
        network: &str,
        container_id: &str,
        ifname: &str,
    ) -> Result<(), CniError> {
        let path = self.committed_path(network, container_id, ifname);
        self.remove_synced(&path)
    }

    /// Remove a deleting journal entry (after successful `DEL` or crash recovery).
    pub fn remove_deleting(
        &self,
        network: &str,
        container_id: &str,
        ifname: &str,
    ) -> Result<(), CniError> {
        let path = self.deleting_path(network, container_id, ifname);
        self.remove_synced(&path)
    }

    /// List all valid pending (`*.rkcni.pending`) journal entries in `state_dir`,
    /// skipping corrupt files individually instead of aborting the scan.
    pub fn list_pending(&self) -> Result<Vec<JournalEntry>, CniError> {
        Ok(self.scan_by_suffix(PENDING_SUFFIX, false)?.entries)
    }

    /// List all valid deleting (`*.rkcni.deleting`) journal entries in `state_dir`,
    /// skipping corrupt files individually instead of aborting the scan.
    pub fn list_deleting(&self) -> Result<Vec<JournalEntry>, CniError> {
        Ok(self.scan_by_suffix(DELETING_SUFFIX, false)?.entries)
    }

    /// Scan pending entries, quarantining any corrupt `.rkcni.pending` files individually.
    pub(crate) fn scan_pending_with_quarantine(&self) -> Result<JournalScanResult, CniError> {
        self.scan_by_suffix(PENDING_SUFFIX, true)
    }

    /// Scan deleting entries, quarantining any corrupt `.rkcni.deleting` files individually.
    pub(crate) fn scan_deleting_with_quarantine(&self) -> Result<JournalScanResult, CniError> {
        self.scan_by_suffix(DELETING_SUFFIX, true)
    }

    /// List all committed journal entries belonging to `network_name`.
    pub fn list_committed_for_network(
        &self,
        network_name: &str,
    ) -> Result<Vec<JournalEntry>, CniError> {
        let scan = self.scan_by_suffix(COMMITTED_SUFFIX, false)?;
        Ok(scan
            .entries
            .into_iter()
            .filter(|e| e.state == JournalState::Committed && e.network_name == network_name)
            .collect())
    }

    fn scan_by_suffix(
        &self,
        suffix: &str,
        quarantine_corrupt: bool,
    ) -> Result<JournalScanResult, CniError> {
        if !self.state_dir.exists() {
            return Ok(JournalScanResult {
                entries: Vec::new(),
                quarantined: Vec::new(),
            });
        }
        let mut out = Vec::new();
        let mut quarantined = Vec::new();

        for entry in fs::read_dir(&self.state_dir).map_err(|e| {
            CniError::io(format!("read journal dir {}", self.state_dir.display()), e)
        })? {
            let entry = entry.map_err(|e| {
                CniError::io(
                    format!("iterate journal dir {}", self.state_dir.display()),
                    e,
                )
            })?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            // Only skip our own temp files (`.rkcni-tmp-*`) and hidden dotfiles;
            // NEVER filter on substring `.tmp.` because valid network names like
            // `review.tmp.net` may contain `.tmp.`!
            if name.starts_with(TMP_PREFIX) || name.starts_with('.') {
                continue;
            }
            if !name.ends_with(suffix) {
                continue;
            }

            match read_entry_if_exists(&path) {
                Ok(Some(parsed)) => out.push(parsed),
                Ok(None) => {}
                Err(err) => {
                    if matches!(err.kind(), CniErrorKind::Json { .. }) {
                        if quarantine_corrupt {
                            let dest = self.quarantine_file(&path);
                            quarantined.push((dest, err.to_string()));
                        }
                    } else {
                        return Err(err);
                    }
                }
            }
        }
        Ok(JournalScanResult {
            entries: out,
            quarantined,
        })
    }

    fn quarantine_file(&self, path: &Path) -> PathBuf {
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let file_name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("corrupt-entry");
        let dest = self
            .state_dir
            .join(format!("{file_name}.corrupt.{}.{seq}", std::process::id()));
        if fs::rename(path, &dest).is_ok() {
            // Best-effort directory fsync after moving a corrupt entry aside.
            drop(self.sync_dir());
            dest
        } else {
            path.to_path_buf()
        }
    }

    fn ensure_dir(&self) -> Result<(), CniError> {
        fs::create_dir_all(&self.state_dir).map_err(|e| {
            CniError::io(
                format!("create journal dir {}", self.state_dir.display()),
                e,
            )
        })
    }

    fn write_atomic_synced(&self, target: &Path, bytes: &[u8]) -> Result<(), CniError> {
        let (mut file, tmp_path) = self.create_unique_temp_file()?;

        let write_result = (|| -> Result<(), CniError> {
            file.write_all(bytes).map_err(|e| {
                CniError::io(format!("write temp journal {}", tmp_path.display()), e)
            })?;
            file.sync_all().map_err(|e| {
                CniError::io(format!("fsync temp journal {}", tmp_path.display()), e)
            })?;
            drop(file);

            fs::rename(&tmp_path, target).map_err(|e| {
                CniError::io(
                    format!(
                        "atomic rename {} -> {}",
                        tmp_path.display(),
                        target.display()
                    ),
                    e,
                )
            })?;
            self.sync_dir()?;
            Ok(())
        })();

        if write_result.is_err() {
            // Best-effort temp file cleanup while propagating the original write error.
            drop(fs::remove_file(&tmp_path));
        }
        write_result
    }

    fn create_unique_temp_file(&self) -> Result<(File, PathBuf), CniError> {
        let pid = std::process::id();
        for _ in 0..64 {
            let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let tmp_path = self
                .state_dir
                .join(format!("{TMP_PREFIX}{pid}-{seq}-{nanos}"));
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)
            {
                Ok(f) => return Ok((f, tmp_path)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(CniError::io(
                        format!("create temp journal {}", tmp_path.display()),
                        e,
                    ));
                }
            }
        }
        Err(CniError::journal(
            "atomic write",
            "exhausted retries creating unique temp file",
        ))
    }

    fn remove_synced(&self, path: &Path) -> Result<(), CniError> {
        match fs::remove_file(path) {
            Ok(()) => self.sync_dir(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(CniError::io(
                format!("remove journal file {}", path.display()),
                e,
            )),
        }
    }

    fn sync_dir(&self) -> Result<(), CniError> {
        let dir = File::open(&self.state_dir).map_err(|e| {
            CniError::io(format!("open journal dir {}", self.state_dir.display()), e)
        })?;
        dir.sync_all()
            .map_err(|e| CniError::io(format!("fsync journal dir {}", self.state_dir.display()), e))
    }
}

fn read_entry_if_exists(path: &Path) -> Result<Option<JournalEntry>, CniError> {
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(CniError::io(format!("read journal {}", path.display()), e)),
    };
    let entry: JournalEntry = serde_json::from_slice(&bytes)
        .map_err(|e| CniError::json(format!("decode journal {}", path.display()), e))?;
    Ok(Some(entry))
}

/// Produce a collision-free, filesystem-safe journal key from `(network, container_id, ifname)`.
///
/// Uses a short sanitized network prefix for human debuggability paired with a
/// 64-hex SHA-256 digest of the length-delimited tuple so `(a-b, c, eth0)` can
/// never alias `(a, b-c, eth0)`, and total filename length always stays well
/// below Linux `NAME_MAX` (255 bytes).
fn collision_free_key(network: &str, container_id: &str, ifname: &str) -> String {
    let mut preimage = Vec::with_capacity(network.len() + container_id.len() + ifname.len() + 32);
    preimage.extend_from_slice(network.len().to_string().as_bytes());
    preimage.push(b':');
    preimage.extend_from_slice(network.as_bytes());
    preimage.push(0);
    preimage.extend_from_slice(container_id.len().to_string().as_bytes());
    preimage.push(b':');
    preimage.extend_from_slice(container_id.as_bytes());
    preimage.push(0);
    preimage.extend_from_slice(ifname.len().to_string().as_bytes());
    preimage.push(b':');
    preimage.extend_from_slice(ifname.as_bytes());

    let hash = sha256::hex_lower(&sha256::digest(&preimage));

    let raw_prefix: String = network
        .chars()
        .take(48)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    // Never allow a leading dot so a network name starting with '.' never looks hidden.
    let trimmed = raw_prefix.trim_start_matches('.');
    let prefix = if trimmed.is_empty() { "net" } else { trimmed };

    format!("{prefix}-{hash}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_state_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rk-cni-journal-{}-{}-{}",
            label,
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn pending_to_committed_and_deleting_transitions() {
        let dir = temp_state_dir("transition");
        let journal = ResultJournal::new(&dir);
        let cfg = NetworkConfigList::from_json_str(
            r#"{"cniVersion":"1.1.0","name":"podnet","plugins":[{"type":"loopback"}]}"#,
            true,
        )
        .unwrap();
        let att = Attachment::new("0123456789abcdef", "/run/netns/sb1");

        let pending = JournalEntry::new_pending(&cfg, &att);
        journal.write_pending(&pending).unwrap();
        assert_eq!(journal.list_pending().unwrap().len(), 1);
        assert!(
            journal
                .load_committed("podnet", "0123456789abcdef", "eth0")
                .unwrap()
                .is_none()
        );

        let result = CniResult {
            cni_version: "1.1.0".to_string(),
            ..Default::default()
        };
        journal.commit(&pending, result.clone()).unwrap();

        assert!(journal.list_pending().unwrap().is_empty());
        let loaded = journal
            .load_committed("podnet", "0123456789abcdef", "eth0")
            .unwrap()
            .unwrap();
        assert_eq!(loaded.state, JournalState::Committed);
        assert_eq!(loaded.result, Some(result.clone()));

        let deleting = JournalEntry::new_deleting(&cfg, &att, Some(result));
        journal.write_deleting(&deleting).unwrap();
        assert_eq!(journal.list_deleting().unwrap().len(), 1);
        assert_eq!(
            journal
                .load_deleting("podnet", "0123456789abcdef", "eth0")
                .unwrap()
                .unwrap()
                .state,
            JournalState::Deleting
        );
        journal
            .remove_deleting("podnet", "0123456789abcdef", "eth0")
            .unwrap();
        assert!(journal.list_deleting().unwrap().is_empty());

        drop(fs::remove_dir_all(&dir));
    }

    #[test]
    fn network_name_with_dot_tmp_dot_is_not_skipped_and_keys_never_alias() {
        let dir = temp_state_dir("dottmp-alias");
        let journal = ResultJournal::new(&dir);

        // Collision check: ("a-b", "c", "eth0") vs ("a", "b-c", "eth0")
        assert_ne!(
            journal.committed_path("a-b", "c", "eth0"),
            journal.committed_path("a", "b-c", "eth0")
        );
        assert_ne!(
            journal.pending_path("a-b", "c", "eth0"),
            journal.pending_path("a", "b-c", "eth0")
        );

        // Network name containing `.tmp.` must be persisted & discovered.
        let cfg = NetworkConfigList::from_json_str(
            r#"{"cniVersion":"1.1.0","name":"review.tmp.net","plugins":[{"type":"loopback"}]}"#,
            true,
        )
        .unwrap();
        let att = Attachment::new("cid-1234", "/run/netns/sb-tmp");
        let pending = JournalEntry::new_pending(&cfg, &att);
        journal.write_pending(&pending).unwrap();

        let listed = journal.list_pending().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].network_name, "review.tmp.net");

        // Corrupt `.rkcni.pending` file must be quarantined individually without aborting healthy entries.
        let corrupt_path = dir.join("broken.rkcni.pending");
        fs::write(&corrupt_path, b"{not valid json").unwrap();

        let scan = journal.scan_pending_with_quarantine().unwrap();
        assert_eq!(scan.entries.len(), 1);
        assert_eq!(scan.entries[0].network_name, "review.tmp.net");
        assert_eq!(scan.quarantined.len(), 1);
        assert!(!corrupt_path.exists(), "corrupt file must be moved aside");
        assert!(
            scan.quarantined[0].0.exists(),
            "quarantined copy must exist"
        );

        drop(fs::remove_dir_all(&dir));
    }

    #[test]
    fn merge_with_caller_preserves_recorded_empty_pod_args_and_runtime_config() {
        let cfg = NetworkConfigList::from_json_str(
            r#"{"cniVersion":"1.1.0","name":"podnet","plugins":[{"type":"loopback"}]}"#,
            true,
        )
        .unwrap();
        let add_att = Attachment::new("cid-empty", "/run/netns/sb-empty");
        let entry = JournalEntry::new_pending(&cfg, &add_att);

        let mut caller = Attachment::new("cid-empty", "/run/netns/sb-caller");
        caller.pod_args.pod_namespace = "injected-ns".to_string();
        caller.pod_args.pod_name = "injected-pod".to_string();
        caller
            .pod_args
            .extra
            .insert("EXTRA_KEY".to_string(), "extra-val".to_string());
        caller.runtime_config.mac = Some("02:aa:bb:cc:dd:ee".to_string());

        let merged = entry.merge_with_caller(&caller);
        assert_eq!(merged.netns, PathBuf::from("/run/netns/sb-empty"));
        assert_eq!(merged.pod_args, PodArgs::default());
        assert_eq!(merged.runtime_config, RuntimeConfigInput::default());

        // Only empty journaled netns falls back to caller.netns; pod_args/runtime_config stay verbatim.
        let mut no_ns_entry = entry;
        no_ns_entry.netns = PathBuf::new();
        let merged_no_ns = no_ns_entry.merge_with_caller(&caller);
        assert_eq!(merged_no_ns.netns, PathBuf::from("/run/netns/sb-caller"));
        assert_eq!(merged_no_ns.pod_args, PodArgs::default());
        assert_eq!(merged_no_ns.runtime_config, RuntimeConfigInput::default());
    }
}
