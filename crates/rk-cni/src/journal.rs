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
    /// Records whose content satisfies their suffix invariant
    /// ([`record_invariant`]).
    pub(crate) entries: Vec<JournalEntry>,
    /// Corrupt records: `(path, error)` — undecodable, a symlink / non-regular
    /// file, or decodable but violating the suffix invariant. With
    /// quarantining an undecodable record's path is the quarantined copy;
    /// every other malformed record is left in place.
    pub(crate) quarantined: Vec<(PathBuf, String)>,
    /// The decodable records among `quarantined` (suffix-invariant
    /// violations), so their owner is known.
    pub(crate) mismatched: Vec<JournalEntry>,
    /// Identity-mismatched records among `quarantined` whose owner is
    /// digest-verified ([`digest_verified_owner`]).
    pub(crate) digest_owned: Vec<(PathBuf, JournalEntry)>,
}

/// Strict scan of one journal record kind ([`ResultJournal::scan_committed`],
/// [`ResultJournal::scan_pending`], [`ResultJournal::scan_deleting`]): the
/// valid entries **and** every malformed record, so a caller deciding
/// whether an attachment is live never mistakes a corrupt record for a
/// missing one.
#[derive(Clone, Debug, Default)]
pub struct JournalRecordScan {
    /// Valid entries (every network) whose content matches the file suffix:
    /// `.committed` ⇒ `state == Committed` with a `result`; `.pending` ⇒
    /// `Pending`; `.deleting` ⇒ `Deleting`.
    pub entries: Vec<JournalEntry>,
    /// Records that exist but are malformed: `(path, error)` — undecodable,
    /// a symlink (dangling or not) or other non-regular file, or a `state` /
    /// `result` contradicting the suffix (left in place, never quarantined
    /// by this scan). Only names in the writer's exact key grammar
    /// ([`parse_journal_key_filename`]) are records: strays never appear.
    pub malformed: Vec<(PathBuf, String)>,
    /// The decodable records among [`Self::malformed`] (suffix-invariant
    /// violations): their owner (`container_id`, `ifname`) is known, but
    /// they are NEVER valid attachment state.
    pub malformed_entries: Vec<JournalEntry>,
    /// Identity-mismatched records among [`Self::malformed`] — e.g. `A`'s
    /// record copied to `backup-net-a-<A's digest>.rkcni.committed` —
    /// whose decoded `(network_name, container_id, ifname)` hashes to
    /// exactly the 64-hex digest in their file name: `(path, record)`.
    ///
    /// The digest proves the file name was derived for the record's own
    /// `(container_id, ifname)`, so that is its **owner** — even though the
    /// prefix (`backup-net-a` ≠ `net-a`) or `config_list.name` disagrees.
    /// Such a record stays malformed (it is listed in [`Self::malformed`],
    /// never in [`Self::entries`]): it is NEVER adopted, listed nor
    /// replayed — its owner is only used to attribute it. A record under
    /// ANOTHER key's digest (e.g. `B`'s file holding `A`'s record) is never
    /// listed here: its owner stays unknown.
    pub digest_owned: Vec<(PathBuf, JournalEntry)>,
}

/// Strict scan of committed records (historical name of [`JournalRecordScan`]).
pub type CommittedScan = JournalRecordScan;

/// The `state` a record stored under `suffix` must carry.
fn suffix_state(suffix: &str) -> JournalState {
    match suffix {
        COMMITTED_SUFFIX => JournalState::Committed,
        DELETING_SUFFIX => JournalState::Deleting,
        _ => JournalState::Pending,
    }
}

/// Suffix ⇔ content invariant of every journal record:
/// `.committed` ⇒ `state == Committed && result.is_some()`, `.deleting` ⇒
/// `state == Deleting`, `.pending` ⇒ `state == Pending`. A violation is a
/// malformed record — NEVER valid attachment state.
fn record_invariant(entry: &JournalEntry, expected: JournalState) -> Result<(), String> {
    if entry.state != expected {
        return Err(format!(
            "{expected:?} journal record has state {:?}",
            entry.state
        ));
    }
    if expected == JournalState::Committed && entry.result.is_none() {
        return Err("committed record has no result".to_owned());
    }
    Ok(())
}

/// Identity invariant of every journal record: the record's own
/// `(network_name, container_id, ifname)` key ([`collision_free_key`]) must
/// be exactly the stem of the file name it is stored under, AND its
/// top-level `network_name` must equal its embedded `config_list.name`
/// (otherwise a replayed `DEL` would release a different network than the
/// one the record is filed — and marked released — under).
///
/// A record stored under ANOTHER key's name (e.g. sandbox `B`'s
/// `.committed` file holding `A`'s otherwise valid record) is malformed
/// with an **unknown** owner: neither the file name nor the content can be
/// trusted, so `A`'s `container_id` / `netns` are never replayed for `B`.
fn record_identity(entry: &JournalEntry, file_name: &str, suffix: &str) -> Result<(), String> {
    let key = collision_free_key(&entry.network_name, &entry.container_id, &entry.ifname);
    if entry.network_name == entry.config_list.name
        && file_name.strip_suffix(suffix) == Some(key.as_str())
    {
        Ok(())
    } else {
        Err(identity_mismatch_reason())
    }
}

/// Keyed-read variant of [`record_identity`]: the record read from the
/// path of `(network, container_id, ifname)` must carry exactly that key,
/// and its embedded `config_list.name` must be that same `network`.
fn record_identity_keyed(
    entry: &JournalEntry,
    network: &str,
    container_id: &str,
    ifname: &str,
) -> Result<(), String> {
    if entry.network_name == network
        && entry.config_list.name == network
        && entry.container_id == container_id
        && entry.ifname == ifname
    {
        Ok(())
    } else {
        Err(identity_mismatch_reason())
    }
}

/// Whether `entry`'s own `(network_name, container_id, ifname)` key digest
/// ([`collision_free_key`]) is exactly the digest of `file_name` (in the
/// exact key grammar, [`parse_journal_key_filename`]), whatever its prefix:
/// the file name was then derived for `entry`'s `(container_id, ifname)`,
/// which is the record's digest-verified owner.
fn digest_verified_owner(entry: &JournalEntry, file_name: &str) -> bool {
    parse_journal_key_filename(file_name).is_some_and(|k| {
        key_digest(&entry.network_name, &entry.container_id, &entry.ifname) == k.digest
    })
}

#[cold]
#[inline(never)]
fn identity_mismatch_reason() -> String {
    "journal record identity (network, container id, ifname, config list name) does not match its file name: owner unknown"
        .to_owned()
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
        read_entry_checked(
            &path,
            JournalState::Committed,
            (network, container_id, ifname),
        )
    }

    /// Load a pending journal entry, if present.
    pub fn load_pending(
        &self,
        network: &str,
        container_id: &str,
        ifname: &str,
    ) -> Result<Option<JournalEntry>, CniError> {
        let path = self.pending_path(network, container_id, ifname);
        read_entry_checked(
            &path,
            JournalState::Pending,
            (network, container_id, ifname),
        )
    }

    /// Load a deleting journal entry, if present.
    pub fn load_deleting(
        &self,
        network: &str,
        container_id: &str,
        ifname: &str,
    ) -> Result<Option<JournalEntry>, CniError> {
        let path = self.deleting_path(network, container_id, ifname);
        read_entry_checked(
            &path,
            JournalState::Deleting,
            (network, container_id, ifname),
        )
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
    /// skipping corrupt files (and records whose `state` is not `Pending`)
    /// individually instead of aborting the scan. Liveness decisions use
    /// [`Self::scan_pending`].
    pub fn list_pending(&self) -> Result<Vec<JournalEntry>, CniError> {
        Ok(self.scan_by_suffix(PENDING_SUFFIX, false)?.entries)
    }

    /// List all valid deleting (`*.rkcni.deleting`) journal entries in `state_dir`,
    /// skipping corrupt files (and records whose `state` is not `Deleting`)
    /// individually instead of aborting the scan. Liveness decisions use
    /// [`Self::scan_deleting`].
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

    /// List all valid committed (`*.rkcni.committed`) journal entries across
    /// **every** network name, skipping corrupt files individually (lets a
    /// caller find a sandbox's attachment by container id even after the
    /// default network changed).
    pub fn list_committed(&self) -> Result<Vec<JournalEntry>, CniError> {
        Ok(self.scan_by_suffix(COMMITTED_SUFFIX, false)?.entries)
    }

    /// Strict variant of [`Self::list_committed`]: every valid committed
    /// record **plus** every malformed one ([`CommittedScan::malformed`]).
    ///
    /// A `*.rkcni.committed` record is malformed when it cannot be decoded,
    /// when its `state` is not [`JournalState::Committed`], when its
    /// `result` is missing / `null`, or when the directory entry is a
    /// symlink (even a dangling one) or otherwise not a regular file: such a
    /// record is NEVER silently skipped (it may be a Ready sandbox's live
    /// attachment).
    ///
    /// I/O errors (directory or record unreadable, `EACCES`, `EIO`, a
    /// non-directory `state_dir`, ...) are `Err`; only a missing (`ENOENT`)
    /// state directory is an empty scan. Callers that must not treat
    /// "corrupt" as "absent" (e.g. a kubelet deciding whether a Ready
    /// sandbox still owns a live attachment) use this scan.
    pub fn scan_committed(&self) -> Result<CommittedScan, CniError> {
        self.scan_strict(COMMITTED_SUFFIX)
    }

    /// Strict scan of `*.rkcni.pending` records (same contract as
    /// [`Self::scan_committed`]; a pending record must have state `Pending`).
    pub fn scan_pending(&self) -> Result<JournalRecordScan, CniError> {
        self.scan_strict(PENDING_SUFFIX)
    }

    /// Strict scan of `*.rkcni.deleting` records (same contract as
    /// [`Self::scan_committed`]; a deleting record must have state
    /// `Deleting`).
    pub fn scan_deleting(&self) -> Result<JournalRecordScan, CniError> {
        self.scan_strict(DELETING_SUFFIX)
    }

    fn scan_strict(&self, suffix: &str) -> Result<JournalRecordScan, CniError> {
        let scan = self.scan_by_suffix(suffix, false)?;
        Ok(JournalRecordScan {
            entries: scan.entries,
            malformed: scan.quarantined,
            malformed_entries: scan.mismatched,
            digest_owned: scan.digest_owned,
        })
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
            .filter(|e| e.network_name == network_name)
            .collect())
    }

    fn scan_by_suffix(
        &self,
        suffix: &str,
        quarantine_corrupt: bool,
    ) -> Result<JournalScanResult, CniError> {
        // Never `Path::exists()` / `Path::is_file()`: they turn `EACCES` /
        // `EIO` into `false`, i.e. a metadata error into an empty scan.
        // Only `ENOENT` is "absent"; every other error is propagated.
        let dir_iter = match fs::read_dir(&self.state_dir) {
            Ok(it) => it,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(JournalScanResult {
                    entries: Vec::new(),
                    quarantined: Vec::new(),
                    mismatched: Vec::new(),
                    digest_owned: Vec::new(),
                });
            }
            Err(e) => {
                return Err(CniError::io(
                    format!("read journal dir {}", self.state_dir.display()),
                    e,
                ));
            }
        };
        let expected = suffix_state(suffix);
        let mut out = Vec::new();
        let mut quarantined = Vec::new();
        let mut mismatched = Vec::new();
        let mut digest_owned = Vec::new();

        for entry in dir_iter {
            let entry = entry.map_err(|e| {
                CniError::io(
                    format!("iterate journal dir {}", self.state_dir.display()),
                    e,
                )
            })?;
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            // Only skip our own temp files (`.rkcni-tmp-*`) and hidden dotfiles;
            // NEVER filter on substring `.tmp.` because valid network names like
            // `review.tmp.net` may contain `.tmp.`!
            if name.starts_with(TMP_PREFIX) || name.starts_with('.') {
                continue;
            }
            // Only the writer's exact key grammar is a journal record: a
            // stray (`00-corrupt.rkcni.committed`, …) is skipped BEFORE any
            // `lstat` / `open`, so an unreadable (`000`) one or a FIFO never
            // aborts the scan.
            if !name.ends_with(suffix) || parse_journal_key_filename(&name).is_none() {
                continue;
            }
            let path = entry.path();
            // `DirEntry::file_type` never follows symlinks (lstat semantics).
            let file_type = match entry.file_type() {
                Ok(t) => t,
                // Removed concurrently between `readdir` and `stat`.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => {
                    return Err(CniError::io(
                        format!("stat journal record {}", path.display()),
                        e,
                    ));
                }
            };
            if file_type.is_symlink() {
                // The journal only ever writes regular files: a symlink under
                // a record name — dangling or not — is corruption, never
                // "absent" (following a dangling one yields `NotFound`,
                // which would turn a Ready sandbox's record into no record).
                quarantined.push((path, "journal record is a symlink".to_owned()));
                continue;
            }
            if !file_type.is_file() {
                // A record name that is not a regular file is never "absent".
                quarantined.push((path, "journal record is not a regular file".to_owned()));
                continue;
            }

            match read_entry_if_exists(&path) {
                // Identity first: a record stored under another key's file
                // name has an UNKNOWN owner — reported malformed, but never
                // listed among the owner-known `mismatched` records — unless
                // its own tuple hashes to the file name's digest, which
                // proves its owner (still malformed: never adopted nor
                // replayed).
                Ok(Some(parsed)) if record_identity(&parsed, &name, suffix).is_err() => {
                    if digest_verified_owner(&parsed, &name) {
                        digest_owned.push((path.clone(), parsed));
                    }
                    quarantined.push((path, identity_mismatch_reason()));
                }
                Ok(Some(parsed)) => match record_invariant(&parsed, expected) {
                    Ok(()) => out.push(parsed),
                    Err(why) => {
                        // Content contradicts the suffix (e.g. a `.deleting`
                        // file holding `state: committed` + a result): never
                        // valid state; left in place for an operator.
                        quarantined.push((path, why));
                        mismatched.push(parsed);
                    }
                },
                Ok(None) => {}
                // Swapped for a non-regular file after `readdir`.
                Err(err) if matches!(err.kind(), CniErrorKind::MalformedRecord { .. }) => {
                    quarantined.push((path, err.to_string()));
                }
                Err(err) => {
                    if matches!(err.kind(), CniErrorKind::Json { .. }) {
                        if quarantine_corrupt {
                            let dest = self.quarantine_file(&path);
                            quarantined.push((dest, err.to_string()));
                        } else {
                            quarantined.push((path, err.to_string()));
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
            mismatched,
            digest_owned,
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

/// F-324 R8-4: opens record `path` relative to its journal dir: the dir
/// as given (it may be a `/proc/self/fd/<n>` handle path), then the name
/// as one component with `openat2` `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS
/// | RESOLVE_NO_XDEV` and `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`:
/// a record mounted over its name is `EXDEV`. Kernels without `openat2`
/// (before 5.6): `openat` with the same flags, and the file's mount ID
/// must be the dir's (`/proc/self/fdinfo`), else `EXDEV`.
fn open_record(path: &Path) -> rustix::io::Result<rustix::fd::OwnedFd> {
    use rustix::fs::{Mode, OFlags, ResolveFlags};
    use rustix::io::Errno;
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(Errno::INVAL);
    };
    let dir = rustix::fs::open(
        if dir.as_os_str().is_empty() {
            Path::new(".")
        } else {
            dir
        },
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    match rustix::fs::openat2(
        &dir,
        name,
        flags,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    ) {
        Err(Errno::NOSYS) => {
            let fd = rustix::fs::openat(&dir, name, flags, Mode::empty())?;
            match (fd_mnt_id(&dir), fd_mnt_id(&fd)) {
                (Some(a), Some(b)) if a != b => Err(Errno::XDEV),
                _ => Ok(fd),
            }
        }
        r => r,
    }
}

/// The mount ID of `fd` (`/proc/self/fdinfo/<fd>` `mnt_id`).
fn fd_mnt_id(fd: &rustix::fd::OwnedFd) -> Option<u64> {
    use rustix::fd::AsRawFd as _;
    let t = fs::read_to_string(format!("/proc/self/fdinfo/{}", fd.as_raw_fd())).ok()?;
    t.lines()
        .find_map(|l| l.strip_prefix("mnt_id:"))
        .and_then(|v| v.trim().parse().ok())
}

/// Reads a record, never following a symlink and never blocking: only a
/// missing name (`ENOENT`) is `Ok(None)`.
///
/// The name is `lstat`ed first and opened relative to its journal dir
/// ([`open_record`]: never through a symlink or across a mount), then
/// `fstat`ed on the open descriptor: anything but a regular file — symlink
/// (even a dangling one), FIFO, socket, device, directory — is
/// [`CniErrorKind::MalformedRecord`] (never "absent", and a FIFO planted
/// under a record name can never hang a teardown holding the sandbox
/// lock), and so is a record on another mount than its dir (R8-4).
fn read_entry_if_exists(path: &Path) -> Result<Option<JournalEntry>, CniError> {
    use std::io::Read as _;
    let malformed = |what: &str| {
        CniError::new(CniErrorKind::MalformedRecord {
            path: path.to_path_buf(),
            reason: format!("journal record is {what}"),
        })
    };
    let describe = |ft: std::fs::FileType| {
        use std::os::unix::fs::FileTypeExt as _;
        if ft.is_symlink() {
            "a symlink"
        } else if ft.is_fifo() {
            "a FIFO"
        } else if ft.is_socket() {
            "a socket"
        } else if ft.is_block_device() || ft.is_char_device() {
            "a device"
        } else if ft.is_dir() {
            "a directory"
        } else {
            "not a regular file"
        }
    };
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.file_type().is_file() => {
            return Err(malformed(describe(meta.file_type())));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(CniError::io(format!("lstat journal {}", path.display()), e));
        }
    }
    let fd = match open_record(path) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        // Swapped for a symlink / socket between `lstat` and `open`.
        Err(rustix::io::Errno::LOOP) => return Err(malformed("a symlink")),
        Err(rustix::io::Errno::NXIO) => return Err(malformed("a socket")),
        // F-324 R8-4: a record bind-mounted over its name.
        Err(rustix::io::Errno::XDEV) => {
            return Err(malformed("on another mount than its journal dir"));
        }
        Err(e) => {
            return Err(CniError::io(
                format!("open journal {}", path.display()),
                std::io::Error::from(e),
            ));
        }
    };
    let mut file = File::from(fd);
    let meta = file
        .metadata()
        .map_err(|e| CniError::io(format!("fstat journal {}", path.display()), e))?;
    if !meta.is_file() {
        return Err(malformed(describe(meta.file_type())));
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|e| CniError::io(format!("read journal {}", path.display()), e))?;
    let entry: JournalEntry = serde_json::from_slice(&bytes)
        .map_err(|e| CniError::json(format!("decode journal {}", path.display()), e))?;
    Ok(Some(entry))
}

/// [`read_entry_if_exists`] plus the identity invariant
/// ([`record_identity_keyed`]: the record must belong to the
/// `(network, container_id, ifname)` key it was read for) and the suffix
/// invariant ([`record_invariant`]): a record whose content contradicts its
/// file name is `Err` ([`CniErrorKind::MalformedRecord`]), never returned as
/// valid.
fn read_entry_checked(
    path: &Path,
    expected: JournalState,
    (network, container_id, ifname): (&str, &str, &str),
) -> Result<Option<JournalEntry>, CniError> {
    let Some(entry) = read_entry_if_exists(path)? else {
        return Ok(None);
    };
    record_identity_keyed(&entry, network, container_id, ifname)
        .and_then(|()| record_invariant(&entry, expected))
        .map_err(|reason| {
            CniError::new(CniErrorKind::MalformedRecord {
                path: path.to_path_buf(),
                reason,
            })
        })?;
    Ok(Some(entry))
}

/// Maximum length (in bytes — the writer's prefix alphabet is ASCII) of
/// the sanitized network-name prefix of a journal key file name
/// ([`collision_free_key`]): the network name is truncated to this many
/// characters before sanitizing.
pub const JOURNAL_PREFIX_MAX_LEN: usize = 48;

/// Length of the lowercase-hex SHA-256 digest of a journal key file name.
pub const JOURNAL_DIGEST_HEX_LEN: usize = 64;

/// Prefix the writer substitutes when a network name sanitizes to nothing
/// (empty, or only dots).
const EMPTY_PREFIX_FALLBACK: &str = "net";

/// Suffix ⇔ state of every journal record kind.
const RECORD_SUFFIXES: [(&str, JournalState); 3] = [
    (COMMITTED_SUFFIX, JournalState::Committed),
    (PENDING_SUFFIX, JournalState::Pending),
    (DELETING_SUFFIX, JournalState::Deleting),
];

/// Byte of the writer's prefix alphabet: ASCII alphanumerics, `_`, `.`, `-`.
const fn is_prefix_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')
}

/// The sanitized network-name prefix the writer puts in front of a journal
/// key's digest: the first [`JOURNAL_PREFIX_MAX_LEN`] characters of
/// `network`, every character outside `[A-Za-z0-9_.-]` replaced with `_`,
/// leading dots stripped (a record never looks hidden), and `net` when
/// nothing is left.
///
/// The mapping is **not injective**: `.net-b` and `net-b`, `net/b` and
/// `net_b`, and any two names sharing their first 48 characters all yield
/// the same prefix — a prefix never names its network verbatim.
fn sanitize_prefix(network: &str) -> String {
    let raw: String = network
        .chars()
        .take(JOURNAL_PREFIX_MAX_LEN)
        .map(|c| match u8::try_from(c) {
            Ok(b) if is_prefix_byte(b) => c,
            _ => '_',
        })
        .collect();
    match raw.trim_start_matches('.') {
        "" => EMPTY_PREFIX_FALLBACK.to_owned(),
        trimmed => trimmed.to_owned(),
    }
}

/// Produce a collision-free, filesystem-safe journal key from `(network, container_id, ifname)`.
///
/// Uses a short sanitized network prefix ([`sanitize_prefix`]) for human
/// debuggability paired with a 64-hex SHA-256 digest of the
/// length-delimited tuple so `(a-b, c, eth0)` can never alias
/// `(a, b-c, eth0)`, and total filename length always stays well below
/// Linux `NAME_MAX` (255 bytes). Every key satisfies the exact grammar of
/// [`parse_journal_key_filename`].
fn collision_free_key(network: &str, container_id: &str, ifname: &str) -> String {
    let hash = key_digest(network, container_id, ifname);
    let prefix = sanitize_prefix(network);
    format!("{prefix}-{hash}")
}

/// 64-hex SHA-256 digest of the length-delimited `(network, container_id,
/// ifname)` tuple: the digest part of [`collision_free_key`].
fn key_digest(network: &str, container_id: &str, ifname: &str) -> String {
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

    sha256::hex_lower(&sha256::digest(&preimage))
}

/// Whether `prefix` is exactly a prefix the journal writer can produce
/// ([`sanitize_prefix`]): `1..=`[`JOURNAL_PREFIX_MAX_LEN`] bytes of
/// `[A-Za-z0-9_.-]`, never starting with `.`.
#[must_use]
pub fn is_valid_journal_filename_prefix(prefix: &str) -> bool {
    (1..=JOURNAL_PREFIX_MAX_LEN).contains(&prefix.len())
        && !prefix.starts_with('.')
        && prefix.bytes().all(is_prefix_byte)
}

/// The parts of a file name in the journal writer's exact key grammar
/// ([`parse_journal_key_filename`]).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct JournalKeyName<'a> {
    /// Sanitized network-name prefix ([`is_valid_journal_filename_prefix`]).
    pub prefix: &'a str,
    /// [`JOURNAL_DIGEST_HEX_LEN`] lowercase hex digits: SHA-256 of the
    /// length-delimited `(network, container_id, ifname)` key.
    pub digest: &'a str,
    /// Record kind named by the suffix (`.rkcni.committed` /
    /// `.rkcni.pending` / `.rkcni.deleting`).
    pub state: JournalState,
}

/// Parses `name` against the **exact** grammar of journal record file
/// names the writer produces ([`ResultJournal::committed_path`] /
/// [`ResultJournal::pending_path`] / [`ResultJournal::deleting_path`]):
///
/// `<prefix>-<digest>.rkcni.{committed,pending,deleting}` where `prefix`
/// satisfies [`is_valid_journal_filename_prefix`] and `digest` is exactly
/// [`JOURNAL_DIGEST_HEX_LEN`] lowercase hex digits.
///
/// `None` = not a journal key: the journal never writes, reads nor retires
/// such a file as any sandbox's record (e.g. `00-corrupt.rkcni.committed`,
/// or `backup-<48-char prefix>-<digest>.rkcni.committed` whose prefix is
/// 55 characters long).
#[must_use]
pub fn parse_journal_key_filename(name: &str) -> Option<JournalKeyName<'_>> {
    let (stem, state) = RECORD_SUFFIXES
        .iter()
        .find_map(|&(sfx, state)| name.strip_suffix(sfx).map(|stem| (stem, state)))?;
    // The digest never contains `-`: the last `-` is the separator.
    let (prefix, digest) = stem.rsplit_once('-')?;
    let digest_ok = digest.len() == JOURNAL_DIGEST_HEX_LEN
        && digest
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    (digest_ok && is_valid_journal_filename_prefix(prefix)).then_some(JournalKeyName {
        prefix,
        digest,
        state,
    })
}

/// The network names that sanitize to `prefix` ([`sanitize_prefix`])
/// **only** by stripping leading dots — `prefix` itself, `.prefix`,
/// `..prefix`, … up to [`JOURNAL_PREFIX_MAX_LEN`] characters (plus the
/// empty and all-dot names for the `net` fallback) — i.e. every preimage
/// of `prefix` involving no character substitution and no truncation.
///
/// Candidate networks for attributing a journal file name to a sandbox by
/// its digest. NOT every preimage: substituted (`net/b` → `net_b`) and
/// truncated names cannot be enumerated, so a digest matching none of
/// these candidates proves nothing about the file's owner.
pub fn journal_prefix_preimages(prefix: &str) -> impl Iterator<Item = String> + '_ {
    // Number of leading dots `k` for which `"." * k + prefix` is neither
    // truncated nor empty: `0..=MAX - len` (a valid prefix has `len <= MAX`).
    let dotted = if is_valid_journal_filename_prefix(prefix) {
        JOURNAL_PREFIX_MAX_LEN
            .saturating_sub(prefix.len())
            .saturating_add(1)
    } else {
        0
    };
    let fallback = if prefix == EMPTY_PREFIX_FALLBACK {
        JOURNAL_PREFIX_MAX_LEN.saturating_add(1)
    } else {
        0
    };
    (0..dotted)
        .map(move |k| format!("{}{prefix}", ".".repeat(k)))
        .chain((0..fallback).map(|k| ".".repeat(k)))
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

    /// Every file name the writer produces parses under the exact key
    /// grammar, with the writer's own prefix, digest and suffix state; and
    /// a name sanitized only by stripping leading dots is among its
    /// prefix's preimages.
    #[test]
    fn writer_file_names_satisfy_the_exact_key_grammar() {
        let journal = ResultJournal::new("/nonexistent");
        let long = "n".repeat(60);
        let dotted_long = format!(".{}", "a".repeat(48));
        let exact = "b".repeat(48);
        let networks = [
            "podnet",
            ".net-b",
            "..x",
            "net/b",
            "",
            "...",
            "Net-UPPER.v2",
            "\u{fc}n\u{ef}",
            " space",
            long.as_str(),
            dotted_long.as_str(),
            exact.as_str(),
        ];
        type PathFn = fn(&ResultJournal, &str, &str, &str) -> PathBuf;
        let kinds: [(PathFn, JournalState); 3] = [
            (ResultJournal::committed_path, JournalState::Committed),
            (ResultJournal::pending_path, JournalState::Pending),
            (ResultJournal::deleting_path, JournalState::Deleting),
        ];
        for net in networks {
            let key = collision_free_key(net, "cid", "eth0");
            for (path_of, state) in kinds {
                let path = path_of(&journal, net, "cid", "eth0");
                let name = path.file_name().unwrap().to_str().unwrap();
                let parsed = parse_journal_key_filename(name)
                    .unwrap_or_else(|| panic!("writer name {name:?} rejected"));
                assert_eq!(parsed.state, state, "{name}");
                assert_eq!(parsed.prefix, sanitize_prefix(net), "{name}");
                assert_eq!(format!("{}-{}", parsed.prefix, parsed.digest), key);
                assert!(is_valid_journal_filename_prefix(parsed.prefix));
            }
            let prefix = sanitize_prefix(net);
            let lossless_but_dots =
                net.chars().count() <= JOURNAL_PREFIX_MAX_LEN && net.bytes().all(is_prefix_byte);
            assert_eq!(
                journal_prefix_preimages(&prefix).any(|n| n == net),
                lossless_but_dots,
                "{net:?} -> {prefix:?}"
            );
            for candidate in journal_prefix_preimages(&prefix) {
                assert_eq!(sanitize_prefix(&candidate), prefix, "{candidate:?}");
            }
        }
    }

    /// Names outside the writer's exact grammar are never journal keys.
    #[test]
    fn non_writer_file_names_are_rejected() {
        let hex = "0123456789abcdef".repeat(4);
        let p48 = "p".repeat(48);
        let p49 = "p".repeat(49);
        let bad = [
            "00-corrupt.rkcni.committed".to_owned(),
            format!("backup-{p48}-{hex}.rkcni.committed"),
            format!("{p49}-{hex}.rkcni.pending"),
            format!("-{hex}.rkcni.committed"),
            format!(".net-b-{hex}.rkcni.deleting"),
            format!("net b-{hex}.rkcni.committed"),
            format!("net/b-{hex}.rkcni.committed"),
            format!("net\u{e9}-{hex}.rkcni.committed"),
            format!("net-{}.rkcni.committed", hex.to_uppercase()),
            format!("net-{}.rkcni.committed", &hex[1..]),
            format!("net-{hex}0.rkcni.committed"),
            format!("net{hex}.rkcni.committed"),
            format!("net-{hex}.rkcni.committed.bak"),
            format!("net-{hex}.rkcni.other"),
            format!("net-{hex}"),
        ];
        for name in &bad {
            assert_eq!(parse_journal_key_filename(name), None, "{name:?}");
        }
        let good = format!("Net_.v-2-{hex}.rkcni.deleting");
        assert_eq!(
            parse_journal_key_filename(&good),
            Some(JournalKeyName {
                prefix: "Net_.v-2",
                digest: &hex,
                state: JournalState::Deleting,
            })
        );
        assert!(parse_journal_key_filename(&format!("{p48}-{hex}.rkcni.pending")).is_some());
        assert_eq!(journal_prefix_preimages(&p49).count(), 0);
        assert_eq!(journal_prefix_preimages(".x").count(), 0);
        assert_eq!(
            journal_prefix_preimages(&p48).collect::<Vec<_>>(),
            vec![p48.clone()]
        );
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

        // A corrupt keyed `.rkcni.pending` record must be quarantined
        // individually without aborting healthy entries.
        let corrupt_path = journal.pending_path("broken", "cid-9", "eth0");
        fs::write(&corrupt_path, b"{not valid json").unwrap();
        // A stray outside the key grammar is never a record: skipped and
        // left untouched.
        let stray = dir.join("broken.rkcni.pending");
        fs::write(&stray, b"{not valid json").unwrap();

        let scan = journal.scan_pending_with_quarantine().unwrap();
        assert_eq!(scan.entries.len(), 1);
        assert_eq!(scan.entries[0].network_name, "review.tmp.net");
        assert_eq!(scan.quarantined.len(), 1);
        assert!(!corrupt_path.exists(), "corrupt file must be moved aside");
        assert!(stray.exists(), "a stray is never quarantined");
        assert!(
            scan.quarantined[0].0.exists(),
            "quarantined copy must exist"
        );

        drop(fs::remove_dir_all(&dir));
    }

    /// R5 P1-3: a malformed committed record is reported by the strict
    /// scan (never silently dropped) and left in place.
    #[test]
    fn strict_committed_scan_reports_malformed_records() {
        let dir = temp_state_dir("strict-committed");
        let j = ResultJournal::new(&dir);
        let bad = j.committed_path("net-a", "cid-1", "eth0");
        fs::write(&bad, b"{not json").unwrap();
        assert!(
            j.list_committed().unwrap().is_empty(),
            "lenient list skips it"
        );
        let scan = j.scan_committed().unwrap();
        assert!(scan.entries.is_empty());
        assert_eq!(scan.malformed.len(), 1);
        assert_eq!(scan.malformed[0].0, bad);
        assert!(bad.exists(), "never quarantined by the strict scan");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// R7 P1-2: a decodable `.committed` record whose `state` is not
    /// `committed`, or whose `result` is missing / `null`, is malformed —
    /// never silently filtered into "no attachment".
    #[test]
    fn strict_committed_scan_rejects_wrong_state_and_null_result() {
        let dir = temp_state_dir("strict-state");
        let j = ResultJournal::new(&dir);
        let cfg = NetworkConfigList::from_json_str(
            r#"{"cniVersion":"1.1.0","name":"net-a","plugins":[{"type":"loopback"}]}"#,
            true,
        )
        .unwrap();
        let att = Attachment::new("cid-1", "/run/netns/x");
        let result = CniResult {
            cni_version: "1.1.0".to_string(),
            ..Default::default()
        };
        let path = j
            .commit(&JournalEntry::new_pending(&cfg, &att), result)
            .unwrap();
        let good: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(j.scan_committed().unwrap().entries.len(), 1);

        type Damage = fn(&mut serde_json::Value);
        let variants: [(&str, Damage); 4] = [
            ("state", |v| v["state"] = "pending".into()),
            ("state", |v| v["state"] = "deleting".into()),
            ("result", |v| v["result"] = serde_json::Value::Null),
            ("result", |v| {
                v.as_object_mut().unwrap().remove("result");
            }),
        ];
        for (why, damage) in variants {
            let mut bad = good.clone();
            damage(&mut bad);
            fs::write(&path, serde_json::to_vec(&bad).unwrap()).unwrap();
            let scan = j.scan_committed().unwrap();
            assert!(scan.entries.is_empty(), "{bad}");
            assert_eq!(scan.malformed.len(), 1, "{bad}");
            assert_eq!(scan.malformed[0].0, path);
            assert!(scan.malformed[0].1.contains(why), "{:?}", scan.malformed);
        }
        fs::write(&path, serde_json::to_vec(&good).unwrap()).unwrap();
        let scan = j.scan_committed().unwrap();
        assert_eq!(scan.entries.len(), 1);
        assert!(scan.malformed.is_empty());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// R7 P1-3: only a missing state directory is an empty scan; a state
    /// "directory" that is a regular file (`ENOTDIR`) or unreadable
    /// (`EACCES`) is an error, and a non-file record name is malformed.
    #[test]
    fn journal_scan_never_swallows_metadata_errors() {
        let parent = temp_state_dir("metadata");
        let missing = ResultJournal::new(parent.join("missing"));
        assert!(missing.scan_committed().unwrap().entries.is_empty());
        assert!(missing.list_pending().unwrap().is_empty());

        let file = parent.join("not-a-dir");
        fs::write(&file, b"x").unwrap();
        let j = ResultJournal::new(&file);
        assert!(j.scan_committed().is_err(), "ENOTDIR is never 'empty'");
        assert!(j.list_pending().is_err());
        assert!(j.list_deleting().is_err());

        let dir = parent.join("records");
        fs::create_dir(&dir).unwrap();
        let j = ResultJournal::new(&dir);
        fs::create_dir(j.committed_path("net-a", "cid-1", "eth0")).unwrap();
        let scan = j.scan_committed().unwrap();
        assert_eq!(scan.malformed.len(), 1, "a directory record is malformed");

        // Unreadable directory (meaningless as root: CAP_DAC_OVERRIDE).
        if !rustix::process::geteuid().is_root() {
            use std::os::unix::fs::PermissionsExt as _;
            let locked = parent.join("locked");
            fs::create_dir(&locked).unwrap();
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
            let j = ResultJournal::new(&locked);
            assert!(j.scan_committed().is_err(), "EACCES is never 'empty'");
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
        }
        fs::remove_dir_all(&parent).unwrap();
    }

    /// R9 P1-1: sandbox `B`'s `.committed` file holding sandbox `A`'s
    /// otherwise valid committed record is malformed with an UNKNOWN owner
    /// on both the scan and the keyed read — never `A`'s valid entry, never
    /// an owner-known malformed entry, never "absent".
    #[test]
    fn record_stored_under_another_keys_file_name_is_malformed_unknown_owner() {
        let dir = temp_state_dir("identity");
        let j = ResultJournal::new(&dir);
        let cfg = NetworkConfigList::from_json_str(
            r#"{"cniVersion":"1.1.0","name":"net-a","plugins":[{"type":"loopback"}]}"#,
            true,
        )
        .unwrap();
        let result = CniResult {
            cni_version: "1.1.0".to_string(),
            ..Default::default()
        };
        let a_path = j
            .commit(
                &JournalEntry::new_pending(&cfg, &Attachment::new("cid-a", "/run/netns/a")),
                result,
            )
            .unwrap();
        let b_path = j.committed_path("net-a", "cid-b", "eth0");
        fs::copy(&a_path, &b_path).unwrap();

        let scan = j.scan_committed().unwrap();
        assert_eq!(scan.entries.len(), 1, "only A's own record is valid");
        assert_eq!(scan.entries[0].container_id, "cid-a");
        assert_eq!(scan.malformed.len(), 1);
        assert_eq!(scan.malformed[0].0, b_path);
        assert!(
            scan.malformed[0].1.contains("identity"),
            "{:?}",
            scan.malformed
        );
        assert!(
            scan.malformed_entries.is_empty(),
            "owner unknown: A's content is never trusted as B's owner"
        );
        assert!(
            scan.digest_owned.is_empty(),
            "A's tuple never hashes to B's digest: owner never attributed to A"
        );
        assert_eq!(j.list_committed().unwrap().len(), 1);

        let err = j.load_committed("net-a", "cid-b", "eth0").unwrap_err();
        assert!(err.is_corrupt_record(), "{err}");
        assert!(matches!(err.kind(), CniErrorKind::MalformedRecord { .. }));
        assert!(
            j.load_committed("net-a", "cid-a", "eth0")
                .unwrap()
                .is_some()
        );

        // Same for intents: a `.deleting` / `.pending` under B's name.
        type Load = fn(&ResultJournal, &str, &str, &str) -> Result<Option<JournalEntry>, CniError>;
        let intents: [(PathBuf, Load); 2] = [
            (
                j.deleting_path("net-a", "cid-b", "eth0"),
                ResultJournal::load_deleting,
            ),
            (
                j.pending_path("net-a", "cid-b", "eth0"),
                ResultJournal::load_pending,
            ),
        ];
        for (path, load) in intents {
            let mut v: serde_json::Value =
                serde_json::from_slice(&fs::read(&a_path).unwrap()).unwrap();
            v["state"] = if path.to_string_lossy().ends_with(DELETING_SUFFIX) {
                "deleting".into()
            } else {
                "pending".into()
            };
            fs::write(&path, serde_json::to_vec(&v).unwrap()).unwrap();
            assert!(
                load(&j, "net-a", "cid-b", "eth0")
                    .unwrap_err()
                    .is_corrupt_record()
            );
            fs::remove_file(&path).unwrap();
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    /// R10 P2-3: a record filed under `net-a` whose top-level
    /// `network_name` is `net-a` but whose embedded `config_list.name` is
    /// `net-b` is malformed with an UNKNOWN owner on every suffix, on both
    /// the scan and the keyed read — a replayed `DEL` would release `net-b`
    /// while `net-a` is marked released.
    #[test]
    fn record_whose_config_list_name_contradicts_network_name_is_malformed() {
        let dir = temp_state_dir("cfgname");
        let j = ResultJournal::new(&dir);
        let cfg = NetworkConfigList::from_json_str(
            r#"{"cniVersion":"1.1.0","name":"net-a","plugins":[{"type":"loopback"}]}"#,
            true,
        )
        .unwrap();
        let result = CniResult {
            cni_version: "1.1.0".to_string(),
            ..Default::default()
        };
        let path = j
            .commit(
                &JournalEntry::new_pending(&cfg, &Attachment::new("cid-x", "/run/netns/x")),
                result,
            )
            .unwrap();
        assert_eq!(j.scan_committed().unwrap().entries.len(), 1);
        let mut v: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(v["network_name"], "net-a");
        assert_eq!(v["config_list"]["name"], "net-a");
        v["config_list"]["name"] = "net-b".into();
        fs::write(&path, serde_json::to_vec(&v).unwrap()).unwrap();

        let scan = j.scan_committed().unwrap();
        assert!(scan.entries.is_empty(), "never a valid entry");
        assert!(scan.malformed_entries.is_empty(), "owner unknown");
        assert_eq!(scan.malformed.len(), 1);
        assert_eq!(scan.malformed[0].0, path);
        // Its own tuple still hashes to the file name's digest: the owner
        // `cid-x` is digest-verified, though the record stays malformed.
        assert_eq!(scan.digest_owned.len(), 1);
        assert_eq!(scan.digest_owned[0].0, path);
        assert_eq!(scan.digest_owned[0].1.container_id, "cid-x");
        assert!(j.list_committed().unwrap().is_empty());
        let err = j.load_committed("net-a", "cid-x", "eth0").unwrap_err();
        assert!(err.is_corrupt_record(), "{err}");
        assert!(
            j.load_committed("net-b", "cid-x", "eth0")
                .unwrap()
                .is_none()
        );

        // Same for `.pending` / `.deleting` intents.
        fs::remove_file(&path).unwrap();
        type Load = fn(&ResultJournal, &str, &str, &str) -> Result<Option<JournalEntry>, CniError>;
        type Scan = fn(&ResultJournal) -> Result<JournalRecordScan, CniError>;
        let intents: [(PathBuf, &str, Load, Scan); 2] = [
            (
                j.deleting_path("net-a", "cid-x", "eth0"),
                "deleting",
                ResultJournal::load_deleting,
                ResultJournal::scan_deleting,
            ),
            (
                j.pending_path("net-a", "cid-x", "eth0"),
                "pending",
                ResultJournal::load_pending,
                ResultJournal::scan_pending,
            ),
        ];
        for (p, state, load, scan) in intents {
            v["state"] = state.into();
            fs::write(&p, serde_json::to_vec(&v).unwrap()).unwrap();
            let s = scan(&j).unwrap();
            assert!(s.entries.is_empty() && s.malformed_entries.is_empty());
            assert_eq!(s.malformed.len(), 1);
            assert!(
                load(&j, "net-a", "cid-x", "eth0")
                    .unwrap_err()
                    .is_corrupt_record()
            );
            fs::remove_file(&p).unwrap();
        }
        fs::remove_dir_all(&dir).unwrap();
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
