//! Durable write-ahead intent journal at `/var/lib/cni/results/` (or a
//! configurable state directory).
//!
//! Protocol:
//! 1. **Before** executing plugin 0 of `ADD`, [`ResultJournal::write_pending`]
//!    atomically writes `<network>-<container_id>-<ifname>.pending` (`fsync`
//!    temp file -> `rename` -> `fsync` parent dir).
//! 2. After `ADD` succeeds, [`ResultJournal::commit`] atomically writes the
//!    committed libcni-layout record `<network>-<container_id>-<ifname>`
//!    (`fsync` temp file -> `rename` -> `fsync` parent dir), then removes
//!    `<key>.pending` and `fsync`s the directory.
//! 3. If the process crashes at **any** point between step 1 and step 2
//!    (including after `host-local` IPAM allocated an IP and before journal
//!    commit), crash recovery scans for `*.pending` entries and executes strict
//!    reverse `DEL` to reclaim all IPAM/veth/portmap resources cleanly.

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::config::NetworkConfigList;
use crate::error::CniError;
use crate::types::{Attachment, CniResult, PodArgs, RuntimeConfigInput};

/// Default libcni-compatible result & journal directory.
pub const DEFAULT_STATE_DIR: &str = "/var/lib/cni/results";

const JOURNAL_SCHEMA_VERSION: u32 = 1;
const PENDING_SUFFIX: &str = ".pending";

static TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Lifecycle state of a persisted journal record.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum JournalState {
    /// Intent recorded before/during `ADD`; uncommitted and eligible for crash-recovery teardown.
    Pending,
    /// `ADD` completed and committed; holds the authoritative `prevResult` for `CHECK` and `DEL`.
    Committed,
}

/// Durable journal record persisted per `(network, container_id, ifname)`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct JournalEntry {
    /// Journal format schema version.
    pub schema_version: u32,
    /// Pending intent vs. committed attachment.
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
    /// Final `CniResult` (when `Committed`) or latest intermediate `prevResult` (when `Pending`).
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

    /// Reconstruct an [`Attachment`] suitable for `DEL` during crash recovery.
    pub fn to_attachment(&self) -> Attachment {
        Attachment {
            container_id: self.container_id.clone(),
            netns: self.netns.clone(),
            ifname: self.ifname.clone(),
            pod_args: self.pod_args.clone(),
            runtime_config: self.runtime_config.clone(),
        }
    }
}

/// Durable on-disk journal store managing pending intent and committed records.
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
        Self { state_dir: state_dir.into() }
    }

    /// Root directory of this journal store.
    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    /// Compute the libcni-compatible committed record path:
    /// `<state_dir>/<network>-<container_id>-<ifname>`.
    pub fn committed_path(&self, network: &str, container_id: &str, ifname: &str) -> PathBuf {
        self.state_dir.join(format!(
            "{}-{}-{}",
            sanitize_segment(network),
            sanitize_segment(container_id),
            sanitize_segment(ifname)
        ))
    }

    /// Compute the write-ahead pending intent path:
    /// `<state_dir>/<network>-<container_id>-<ifname>.pending`.
    pub fn pending_path(&self, network: &str, container_id: &str, ifname: &str) -> PathBuf {
        self.state_dir.join(format!(
            "{}-{}-{}{PENDING_SUFFIX}",
            sanitize_segment(network),
            sanitize_segment(container_id),
            sanitize_segment(ifname)
        ))
    }

    /// Durably write (or update) a [`JournalState::Pending`] intent entry before/during `ADD`.
    pub fn write_pending(&self, entry: &JournalEntry) -> Result<PathBuf, CniError> {
        self.ensure_dir()?;
        let mut pending = entry.clone();
        pending.state = JournalState::Pending;
        let target = self.pending_path(&pending.network_name, &pending.container_id, &pending.ifname);
        let bytes = serde_json::to_vec(&pending)
            .map_err(|e| CniError::json("serialize pending CNI journal entry", e))?;
        self.write_atomic_synced(&target, &bytes)?;
        Ok(target)
    }

    /// Atomically commit a completed `ADD` entry (`<key>.tmp` -> `fsync` ->
    /// `rename` to `<key>` -> `fsync` dir -> unlink `<key>.pending` -> `fsync` dir).
    pub fn commit(&self, entry: &JournalEntry, result: CniResult) -> Result<PathBuf, CniError> {
        self.ensure_dir()?;
        let mut committed = entry.clone();
        committed.state = JournalState::Committed;
        committed.completed_plugins = committed.config_list.plugins.len();
        committed.result = Some(result);

        let committed_target =
            self.committed_path(&committed.network_name, &committed.container_id, &committed.ifname);
        let pending_target =
            self.pending_path(&committed.network_name, &committed.container_id, &committed.ifname);

        let bytes = serde_json::to_vec(&committed)
            .map_err(|e| CniError::json("serialize committed CNI journal entry", e))?;
        self.write_atomic_synced(&committed_target, &bytes)?;

        // Pending file is now superseded by the durably committed record.
        match fs::remove_file(&pending_target) {
            Ok(()) => self.sync_dir()?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(CniError::io(
                    format!("remove superseded pending journal {}", pending_target.display()),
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

    /// List all pending (`*.pending`) journal entries currently in `state_dir`.
    pub fn list_pending(&self) -> Result<Vec<JournalEntry>, CniError> {
        if !self.state_dir.exists() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for entry in fs::read_dir(&self.state_dir)
            .map_err(|e| CniError::io(format!("read journal dir {}", self.state_dir.display()), e))?
        {
            let entry = entry.map_err(|e| {
                CniError::io(format!("iterate journal dir {}", self.state_dir.display()), e)
            })?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            if name.ends_with(PENDING_SUFFIX) && !name.contains(".tmp.") {
                if let Some(parsed) = read_entry_if_exists(&path)? {
                    out.push(parsed);
                }
            }
        }
        Ok(out)
    }

    /// List all committed journal entries belonging to `network_name`.
    pub fn list_committed_for_network(
        &self,
        network_name: &str,
    ) -> Result<Vec<JournalEntry>, CniError> {
        if !self.state_dir.exists() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for entry in fs::read_dir(&self.state_dir)
            .map_err(|e| CniError::io(format!("read journal dir {}", self.state_dir.display()), e))?
        {
            let entry = entry.map_err(|e| {
                CniError::io(format!("iterate journal dir {}", self.state_dir.display()), e)
            })?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            if name.ends_with(PENDING_SUFFIX) || name.contains(".tmp.") || name.starts_with('.') {
                continue;
            }
            if let Ok(Some(parsed)) = read_entry_if_exists(&path)
                && parsed.state == JournalState::Committed
                && parsed.network_name == network_name
            {
                out.push(parsed);
            }
        }
        Ok(out)
    }

    fn ensure_dir(&self) -> Result<(), CniError> {
        fs::create_dir_all(&self.state_dir)
            .map_err(|e| CniError::io(format!("create journal dir {}", self.state_dir.display()), e))
    }

    fn write_atomic_synced(&self, target: &Path, bytes: &[u8]) -> Result<(), CniError> {
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let file_name = target
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| CniError::journal("atomic write", "target path has no filename"))?;
        let tmp_path = self.state_dir.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

        let write_result = (|| -> Result<(), CniError> {
            let mut file = File::create(&tmp_path).map_err(|e| {
                CniError::io(format!("create temp journal {}", tmp_path.display()), e)
            })?;
            file.write_all(bytes).map_err(|e| {
                CniError::io(format!("write temp journal {}", tmp_path.display()), e)
            })?;
            file.sync_all().map_err(|e| {
                CniError::io(format!("fsync temp journal {}", tmp_path.display()), e)
            })?;
            drop(file);

            fs::rename(&tmp_path, target).map_err(|e| {
                CniError::io(
                    format!("atomic rename {} -> {}", tmp_path.display(), target.display()),
                    e,
                )
            })?;
            self.sync_dir()?;
            Ok(())
        })();

        if write_result.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }
        write_result
    }

    fn remove_synced(&self, path: &Path) -> Result<(), CniError> {
        match fs::remove_file(path) {
            Ok(()) => self.sync_dir(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(CniError::io(format!("remove journal file {}", path.display()), e)),
        }
    }

    fn sync_dir(&self) -> Result<(), CniError> {
        let dir = File::open(&self.state_dir)
            .map_err(|e| CniError::io(format!("open journal dir {}", self.state_dir.display()), e))?;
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

fn sanitize_segment(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_state_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rk-cni-journal-{}-{}-{}",
            label,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn pending_to_committed_atomic_transition() {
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
        assert!(journal.load_committed("podnet", "0123456789abcdef", "eth0").unwrap().is_none());

        let result = CniResult { cni_version: "1.1.0".to_string(), ..Default::default() };
        journal.commit(&pending, result.clone()).unwrap();

        assert!(journal.list_pending().unwrap().is_empty());
        let loaded = journal.load_committed("podnet", "0123456789abcdef", "eth0").unwrap().unwrap();
        assert_eq!(loaded.state, JournalState::Committed);
        assert_eq!(loaded.result, Some(result));

        let _ = fs::remove_dir_all(&dir);
    }
}
