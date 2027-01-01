//! Durable per-pod kubelet records (`container_history_state`) backed by
//! [`CheckpointDir`]: the F-340 container history (section [`HISTORY`]) and
//! other per-pod sections, each identified by a one-character tag.
//!
//! When the kubelet re-creates a dead pod sandbox, rustkube-rt's
//! `RemoveSandbox` removes the sandbox's container records with it. Before
//! that, the pod worker keeps each container's newest exited attempt (its
//! real exit) and decides from it: a successful `OnFailure` container and a
//! `Never` container are not run again, the next attempt is `previous + 1`
//! (upstream `computePodActions`).
//!
//! Why the kubelet keeps this, not the runtime: after an in-place binary
//! swap the kubelet adopts the previous release's runtime, which keeps
//! running (and removing records with the sandbox) until it is itself
//! restarted. History kept by the kubelet holds from the swap on, with no
//! runtime wire change.
//!
//! Format: a `v2` header line, then one line per section line:
//!
//! ```text
//! v2
//! <tag>\t<uid>\t<line>
//! ```
//!
//! `<uid>` is escaped ([`escape_field`]); `<line>` is opaque to this module
//! (its owner escapes fields and joins them with `\t`; it never holds a raw
//! `\n`). A [`HISTORY`] line is the container record of
//! [`PriorCheckpoint::record`]. A `v1` file (one history record per line,
//! no tag) is read as all [`HISTORY`].
//!
//! State invariants:
//!
//! * **When persisted:** [`PriorCheckpoint::record`] runs **before** the
//!   stale sandbox's records are removed; if it fails, the teardown does not
//!   start (retried with back-off), so history is never lost to a kubelet
//!   crash between the removal and the next start. The published status may
//!   lag (an exit 0 that was never published) and cannot stand in for it.
//!   Every change rewrites the whole file (`<name>.tmp` → `fsync` → `rename`
//!   → directory `fsync`): a crash leaves the old or the new file, never a
//!   mix. A failed write leaves the cache unchanged, but the rename may
//!   already be visible. The next update must synchronize the whole file
//!   before acknowledging even a section that matches the cache.
//! * **When re-read:** at kubelet start ([`PriorCheckpoint::new`]); a pod
//!   worker takes its entry when it starts. Evidence (F-340 r5): this
//!   checkpoint and the runtime's own records only; the published status
//!   is a rendering input, and seeds held entries only for a pod with no
//!   journal (`PodWorker::seed_uninitialized`).
//! * **When released:** once the pod is gone ([`PriorCheckpoint::release`]:
//!   every section, next to the other per-pod checkpoints); the history
//!   shrinks as the runtime holds older incarnations of its own again.
//! * **Unknown tags** are skipped by readers, never corrupt, and kept
//!   verbatim through rewrites (a newer kubelet's section survives an older
//!   one).
//! * **Damaged file** (torn, foreign, a bad [`HISTORY`] line, or a newer
//!   `v3`+ format, recognized from the version line as bytes): never
//!   applied in part, never fatal to the kubelet and never rewritten in
//!   place. It is set aside durably (`container_history_state.damaged-<ns>`,
//!   directory `fsync`), and no history is written until, once the pod
//!   informer synced, every pod bound to the node is durably recorded as
//!   uncertain in [`RECOVERY_FILE`] ([`PriorCheckpoint::complete_recovery`]).
//!   An uncertain pod is seeded like a pod with no journal (its one-shot
//!   work held, never run again on the published status), until its
//!   decisions are durably resolved
//!   ([`PriorCheckpoint::resolve_uncertain`]); the marker survives every
//!   rewrite and restart until then.
//! * **Unreadable file** (an I/O error such as `EIO` or `EMFILE`): never
//!   taken as empty. Every write first reads it again, and fails until a
//!   read succeeds.
//! * **Bounded by the pods, never by a count (F340-R3-13):** the
//!   [`HISTORY`] section holds one record per container name, with at most
//!   one spec image and reasons cut to [`MAX_REASON`] bytes. Names come only
//!   from the pod's spec and its ephemeral containers: an admitted pod's
//!   own API object bounds them, so the history of every admitted pod — and
//!   the seeding of a large pod on upgrade — always fits, and no start ever
//!   retries forever on a full history. Other (opaque) sections are at most
//!   [`MAX_SECTION`] bytes each and together at most [`MAX_FILE`] bytes (a
//!   larger write fails and changes nothing; nothing is ever truncated).
//!
//! # Rollback contract (F340-R3-14)
//!
//! An r13 reader rejects F-330’s `@3` records with a creation image.
//! An r10 reader rejects r11's optional `@2` flag `c`. Validation covers
//! every history section in the file. A single such entry can therefore
//! make the checkpoint unreadable by r10 for all pods on this node.
//! No mixed downgrade with nonterminal pods is supported.
//!
//! Downgrading the kubelet below rc17 (for example to rc16) is **not
//! supported** while this file holds a pod's history: an older kubelet
//! ignores [`PRIOR_FILE`], and the history can be the only record that a
//! container completed (its runtime record removed with a stale sandbox),
//! so the older kubelet may run completed work again. Before reverting,
//! every pod on the node must be terminal or deleted (or the node drained);
//! the supported rollback for a cluster is the documented restore, never an
//! in-place binary downgrade. In the other direction this kubelet treats a
//! file written by a newer one as damaged history: it is set aside, never
//! rewritten, and its pods are uncertain ([`RECOVERY_FILE`]).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::checkpoint::{CheckpointDir, INVENTORY_FILE, Loaded, inventory_marker};
use crate::error::{ErrorKind, Result, err};
use crate::eviction_checkpoint::{escape_field, unescape_field};

/// Checkpoint file name.
pub const PRIOR_FILE: &str = "container_history_state";
/// Recovery marker: the pods whose history is uncertain since a damaged
/// [`PRIOR_FILE`] was set aside (one escaped UID per line after `v1`).
pub const RECOVERY_FILE: &str = "container_history_recovery";
/// Format version this kubelet writes.
const VERSION: u32 = 2;
/// Section tag of the F-340 container history.
pub const HISTORY: char = 'h';
/// Bytes of an exit reason kept.
pub const MAX_REASON: usize = 256;
/// Largest opaque section (its lines, `\n` included); never applied to
/// [`HISTORY`], which is bounded by the pod's container names.
pub const MAX_SECTION: usize = 256 << 10;
/// Largest total of the header and the complete encoded rows of every
/// non-[`HISTORY`] section (F340-R4-14: history rows, framing included,
/// are never charged).
pub const MAX_FILE: usize = 4 << 20;

/// One container's newest exited attempt.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PriorRecord {
    /// Container name.
    pub name: String,
    /// Runtime container id.
    pub id: String,
    /// Attempt (`restartCount`).
    pub attempt: u32,
    /// Start time (ns since the epoch, `0` unknown).
    pub started_ns: u64,
    /// `exitCode`.
    pub code: i32,
    /// Terminating signal.
    pub signal: i32,
    /// Exit reason.
    pub reason: String,
    /// Exit time (ns since the epoch).
    pub finished_ns: u64,
    /// It was running when the kubelet released its sandbox (restarted
    /// unless `Never`, even after a clean exit on `SIGTERM`).
    pub killed: bool,
    /// Rebuilt from the published status while this checkpoint was corrupt:
    /// held (not run again unless `Always`) for good.
    pub held: bool,
}

/// A pod's sections, by tag; each a list of opaque lines.
type Sections = BTreeMap<char, Vec<String>>;

/// What the file on disk allows.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FileState {
    /// Read (or absent): writes allowed.
    Ready,
    /// The file (or the recovery marker) could not be read: its content is
    /// unknown. Every write first retries the read and fails until one
    /// succeeds; nothing is taken as empty.
    Unreadable,
    /// The file was corrupt or of a newer format: it is (or must still be)
    /// set aside, and writes wait for [`PriorCheckpoint::complete_recovery`]
    /// to mark the node's bound pods uncertain.
    NeedsRecovery,
}

#[derive(Debug)]
struct Inner {
    entries: BTreeMap<String, Sections>,
    /// A failed synchronized write may have installed a different body.
    /// Opening or rereading a visible file proves neither that its rename
    /// was synchronized nor that it will survive a power loss.
    /// Only a successful whole-file replacement clears this under the lock.
    rewrite_required: bool,
    state: FileState,
    /// The damaged file is still at [`PRIOR_FILE`] (setting it aside failed).
    aside_pending: bool,
    /// Pods whose history is uncertain ([`RECOVERY_FILE`]).
    uncertain: BTreeSet<String>,
    /// The name the damaged file was set aside as.
    damaged: Option<String>,
    /// No inventory marker yet: written (`origin=upgrade`) before the
    /// first history write.
    marker_absent: bool,
}

/// The durable per-pod records of every pod on the node.
#[derive(Debug)]
pub struct PriorCheckpoint {
    store: Arc<CheckpointDir>,
    /// Serialises checkpoint writers so `inner` is never held across blocking `fsync`.
    io_lock: Mutex<()>,
    inner: Mutex<Inner>,
    /// [`Self::fresh_inventory`].
    fresh: bool,
}

/// What the inventory marker ([`INVENTORY_FILE`]) says.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Inventory {
    /// `origin=fresh`: the directory was created, atomically with this
    /// marker, where none existed.
    Fresh,
    /// `origin=upgrade`: written by this kubelet into a directory that held
    /// no marker (an earlier release's, or a volatile one).
    Upgrade,
    /// No marker yet.
    Absent,
    /// Unreadable, torn or of an unknown form: not fresh, never rewritten.
    Unknown,
}

fn read_inventory(store: &CheckpointDir) -> Inventory {
    match store.load_classified(INVENTORY_FILE) {
        Loaded::Missing => Inventory::Absent,
        Loaded::Body(raw) => {
            let text = core::str::from_utf8(&raw).unwrap_or_default();
            let mut f = text.trim_end_matches('\n').split(' ');
            match (f.next(), f.next(), f.next(), f.next()) {
                (Some("v1"), Some(g), Some("origin=fresh"), None) if !g.is_empty() => {
                    Inventory::Fresh
                }
                (Some("v1"), Some(g), Some("origin=upgrade"), None) if !g.is_empty() => {
                    Inventory::Upgrade
                }
                _ => Inventory::Unknown,
            }
        }
        Loaded::Corrupt | Loaded::Unreadable(_) => Inventory::Unknown,
    }
}

/// A history record as a [`HISTORY`] line.
fn encode_record(r: &PriorRecord) -> String {
    format!(
        "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
        escape_field(&r.name),
        escape_field(&r.id),
        r.attempt,
        r.started_ns,
        r.code,
        r.signal,
        r.finished_ns,
        u8::from(r.killed),
        u8::from(r.held),
        escape_field(&r.reason),
    )
}

fn flag(s: &str) -> Option<bool> {
    match s {
        "0" => Some(false),
        "1" => Some(true),
        _ => None,
    }
}

fn decode_record(line: &str) -> Option<PriorRecord> {
    let mut p = line.splitn(10, '\t');
    let r = PriorRecord {
        name: unescape_field(p.next()?)?,
        id: unescape_field(p.next()?)?,
        attempt: p.next()?.parse().ok()?,
        started_ns: p.next()?.parse().ok()?,
        code: p.next()?.parse().ok()?,
        signal: p.next()?.parse().ok()?,
        finished_ns: p.next()?.parse().ok()?,
        killed: flag(p.next()?)?,
        held: flag(p.next()?)?,
        reason: unescape_field(p.next()?)?,
    };
    (!r.name.is_empty()).then_some(r)
}

/// A pod's [`HISTORY`] lines as records; `None` when any line is bad or a
/// container repeats.
fn decode_history(lines: &[String]) -> Option<Vec<PriorRecord>> {
    let mut out: Vec<PriorRecord> = Vec::with_capacity(lines.len());
    for line in lines {
        let r = decode_record(line)?;
        if out.iter().any(|x| x.name == r.name) {
            return None;
        }
        out.push(r);
    }
    Some(out)
}

/// F340-R4-14: the bytes [`MAX_FILE`] charges — the header and every
/// complete encoded row of a non-[`HISTORY`] section (tag, escaped uid,
/// line, separators and newline). [`HISTORY`] rows, framing included, are
/// never charged: they are bounded by the pods' container names.
fn charged_bytes(entries: &BTreeMap<String, Sections>) -> usize {
    let header = format!("v{VERSION}\n").len();
    entries.iter().fold(header, |acc, (uid, sections)| {
        let uid = escape_field(uid).len();
        sections
            .iter()
            .filter(|(tag, _)| **tag != HISTORY)
            .flat_map(|(tag, lines)| lines.iter().map(move |l| (tag.len_utf8(), l.len())))
            .fold(acc, |a, (t, l)| a.saturating_add(t + 1 + uid + 1 + l + 1))
    })
}

fn section_bytes(lines: &[String]) -> usize {
    lines.iter().map(|l| l.len().saturating_add(1)).sum()
}

fn tag_ok(tag: char) -> bool {
    !tag.is_whitespace() && !tag.is_control()
}

fn encode(entries: &BTreeMap<String, Sections>) -> String {
    let mut out = format!("v{VERSION}\n");
    for (uid, sections) in entries {
        let uid = escape_field(uid);
        for (tag, lines) in sections {
            for line in lines {
                let row = format!("{tag}\t{uid}\t{line}\n");
                out.push_str(&row);
            }
        }
    }
    out
}

/// How a file read: `Err(true)` a newer format, `Err(false)` corrupt.
fn decode(raw: &[u8]) -> core::result::Result<BTreeMap<String, Sections>, bool> {
    // The version line is read as bytes, before anything else is decoded: a
    // newer file is recognized as newer whatever its body holds.
    let (head, body) = raw
        .iter()
        .position(|&b| b == b'\n')
        .map_or((raw, &[][..]), |i| {
            (
                raw.get(..i).unwrap_or_default(),
                raw.get(i + 1..).unwrap_or_default(),
            )
        });
    let version: u32 = head
        .strip_prefix(b"v")
        .filter(|d| !d.is_empty() && d.len() <= 9 && d.iter().all(u8::is_ascii_digit))
        .and_then(|d| core::str::from_utf8(d).ok())
        .and_then(|v| v.parse().ok())
        .ok_or(false)?;
    if version > VERSION {
        return Err(true);
    }
    if version == 0 {
        return Err(false);
    }
    let text = core::str::from_utf8(body).ok().ok_or(false)?;
    let rows = text.split_terminator('\n');
    let mut out: BTreeMap<String, Sections> = BTreeMap::new();
    for row in rows {
        let (tag, rest) = if version == 1 {
            (HISTORY, row)
        } else {
            let mut chars = row.chars();
            let tag = chars.next().ok_or(false)?;
            let rest = chars.as_str().strip_prefix('\t').ok_or(false)?;
            if !tag_ok(tag) {
                return Err(false);
            }
            (tag, rest)
        };
        let (uid, line) = rest.split_once('\t').ok_or(false)?;
        let uid = unescape_field(uid).ok_or(false)?;
        if uid.is_empty() {
            return Err(false);
        }
        out.entry(uid)
            .or_default()
            .entry(tag)
            .or_default()
            .push(line.to_owned());
    }
    // Known sections are validated whole; unknown ones are kept as read.
    let valid = out
        .values()
        .filter_map(|s| s.get(&HISTORY))
        .all(|h| crate::container_journal::decode_all(h).is_some());
    if !valid {
        return Err(false);
    }
    Ok(out)
}

/// `s` cut to at most [`MAX_REASON`] bytes on a character boundary.
fn bounded_reason(s: &str) -> String {
    let mut end = s.len().min(MAX_REASON);
    while !s.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    s.get(..end).unwrap_or_default().to_owned()
}

/// Decodes the recovery marker: the uncertain pods.
fn decode_marker(raw: &[u8]) -> Option<BTreeSet<String>> {
    let text = core::str::from_utf8(raw).ok()?;
    let mut rows = text.split_terminator('\n');
    if rows.next()? != "v1" {
        return None;
    }
    rows.map(unescape_field)
        .map(|u| u.filter(|u| !u.is_empty()))
        .collect()
}

fn encode_marker(uids: &BTreeSet<String>) -> String {
    let mut out = String::from("v1\n");
    for uid in uids {
        let line = format!("{}\n", escape_field(uid));
        out.push_str(&line);
    }
    out
}

/// The outcome of reading both files.
struct Read {
    /// Even a valid, empty checkpoint may be an unsynchronized replacement.
    loaded_history: bool,
    entries: BTreeMap<String, Sections>,
    state: FileState,
    uncertain: BTreeSet<String>,
    /// The history file itself is damaged (set it aside).
    aside: bool,
}

fn read_files(store: &CheckpointDir) -> Read {
    let mut read = Read {
        loaded_history: false,
        entries: BTreeMap::new(),
        state: FileState::Ready,
        uncertain: BTreeSet::new(),
        aside: false,
    };
    match store.load_classified(RECOVERY_FILE) {
        Loaded::Missing => {}
        Loaded::Body(raw) => match decode_marker(&raw) {
            Some(u) => read.uncertain = u,
            // A damaged marker: every bound pod is uncertain again.
            None => read.state = FileState::NeedsRecovery,
        },
        Loaded::Corrupt => read.state = FileState::NeedsRecovery,
        Loaded::Unreadable(_) => {
            read.state = FileState::Unreadable;
            return read;
        }
    }
    match store.load_classified(PRIOR_FILE) {
        Loaded::Missing => {}
        Loaded::Body(raw) => match decode(&raw) {
            Ok(e) => {
                read.entries = e;
                read.loaded_history = true;
            }
            Err(_newer_or_corrupt) => {
                read.state = FileState::NeedsRecovery;
                read.aside = true;
            }
        },
        Loaded::Corrupt => {
            read.state = FileState::NeedsRecovery;
            read.aside = true;
        }
        Loaded::Unreadable(_) => read.state = FileState::Unreadable,
    }
    read
}

fn damaged_name() -> String {
    let ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    format!("{PRIOR_FILE}.damaged-{ns}")
}

impl PriorCheckpoint {
    /// Opens the checkpoint. Never fails, and never rewrites a file it
    /// could not apply:
    ///
    /// * corrupt or of a newer format: set aside durably
    ///   (`container_history_state.damaged-<ns>`); writes wait for
    ///   [`Self::complete_recovery`];
    /// * unreadable: every write retries the read first and fails until one
    ///   succeeds.
    #[must_use]
    pub fn new(store: Arc<CheckpointDir>) -> Self {
        let read = read_files(&store);
        let inventory = read_inventory(&store);
        let mut inner = Inner {
            entries: read.entries,
            rewrite_required: read.loaded_history,
            state: read.state,
            aside_pending: read.aside,
            uncertain: read.uncertain,
            damaged: None,
            marker_absent: inventory == Inventory::Absent,
        };
        if read.aside {
            inner.entries.clear();
        }
        Self {
            store,
            io_lock: Mutex::new(()),
            inner: Mutex::new(inner),
            fresh: inventory == Inventory::Fresh,
        }
    }

    /// The kubelet half of the F-340 full-wipe determination (the whole
    /// determination is `PodWorker::total_loss`; user decision, rc17): the
    /// durable inventory marker ([`INVENTORY_FILE`]) says `origin=fresh` —
    /// the checkpoint directory was absent on persistent storage and was
    /// created atomically with the marker
    /// ([`crate::checkpoint::CheckpointDir::open`]). Read once, at open.
    /// Never fresh: a directory without a marker (an earlier release's
    /// directory, or one left by a non-atomic path), one marked
    /// `origin=upgrade`, an unreadable or unknown marker, a directory on
    /// `tmpfs` / `ramfs`, and the in-memory default — every open of those
    /// is conservative.
    #[must_use]
    pub fn fresh_inventory(&self) -> bool {
        self.fresh
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Writes are blocked: the file is unreadable, or a damaged one awaits
    /// [`Self::complete_recovery`].
    #[must_use]
    pub fn blocked(&self) -> bool {
        self.lock().state != FileState::Ready
    }

    /// A damaged file was set aside and the node's bound pods are not yet
    /// marked uncertain ([`Self::complete_recovery`]).
    #[must_use]
    pub fn needs_recovery(&self) -> bool {
        self.lock().state == FileState::NeedsRecovery
    }

    /// The name the damaged file was set aside as (this process).
    #[must_use]
    pub fn damaged_file(&self) -> Option<String> {
        self.lock().damaged.clone()
    }

    /// Pods whose history is uncertain (or, before recovery completed,
    /// every pod): any history may be missing, so nothing that is not
    /// `restartPolicy: Always` is run again on published status alone.
    #[must_use]
    pub fn corrupt(&self) -> bool {
        let g = self.lock();
        g.state == FileState::NeedsRecovery || !g.uncertain.is_empty()
    }

    /// Pod `uid`'s history is uncertain (recovery pending, or listed in the
    /// recovery marker).
    #[must_use]
    pub fn uncertain(&self, uid: &str) -> bool {
        let g = self.lock();
        g.state == FileState::NeedsRecovery || g.uncertain.contains(uid)
    }

    /// Ends the recovery of a damaged file: the damaged file is set aside
    /// (retried if that failed) and `bound` (the pods bound to this node
    /// now) is durably recorded as uncertain; writes are then allowed.
    /// Nothing to do otherwise.
    ///
    /// # Errors
    /// Setting the file aside or writing the marker failed (retry).
    pub fn complete_recovery(&self, bound: impl IntoIterator<Item = String>) -> Result<()> {
        let _io = self.io_lock.lock().unwrap_or_else(PoisonError::into_inner);
        let (uncertain, encoded, aside_name) = {
            let mut g = self.lock();
            if g.state == FileState::Unreadable {
                self.reread(&mut g)?;
            }
            if g.state != FileState::NeedsRecovery {
                return Ok(());
            }
            let mut uncertain = g.uncertain.clone();
            uncertain.extend(bound.into_iter().filter(|u| !u.is_empty()));
            let encoded = encode_marker(&uncertain);
            let aside_name = g
                .aside_pending
                .then(|| g.damaged.clone().unwrap_or_else(damaged_name));
            (uncertain, encoded, aside_name)
        };
        // The marker is durable BEFORE the damaged file moves: a crash in
        // between finds the damaged file (or the marker) again, never
        // neither. Performed without holding `inner` across `fsync`.
        self.store.store_synced(RECOVERY_FILE, encoded.as_bytes())?;
        let aside_done = match &aside_name {
            Some(aside) => self.store.set_aside(PRIOR_FILE, aside).is_ok(),
            None => true,
        };
        let mut g = self.lock();
        g.uncertain = uncertain;
        if let Some(aside) = aside_name {
            g.entries.clear();
            g.aside_pending = !aside_done;
            g.damaged = Some(aside);
            if !aside_done {
                return Err(err(
                    ErrorKind::Volume,
                    format!("{PRIOR_FILE}: the damaged file could not be set aside"),
                ));
            }
        }
        g.state = FileState::Ready;
        Ok(())
    }

    /// Durably drops pod `uid` from the recovery marker once its decisions
    /// no longer rest on the lost history.
    ///
    /// # Errors
    /// The marker write failed (`uid` stays uncertain; retry).
    pub fn resolve_uncertain(&self, uid: &str) -> Result<()> {
        let _io = self.io_lock.lock().unwrap_or_else(PoisonError::into_inner);
        let (next, encoded) = {
            let g = self.lock();
            if g.state != FileState::Ready || !g.uncertain.contains(uid) {
                return Ok(());
            }
            let mut next = g.uncertain.clone();
            next.remove(uid);
            let encoded = encode_marker(&next);
            (next, encoded)
        };
        self.store.store_synced(RECOVERY_FILE, encoded.as_bytes())?;
        self.lock().uncertain = next;
        Ok(())
    }

    /// Retries an unreadable read.
    fn reread(&self, g: &mut Inner) -> Result<()> {
        let read = read_files(&self.store);
        if read.state == FileState::Unreadable {
            return Err(err(
                ErrorKind::Volume,
                format!("{PRIOR_FILE} is unreadable: nothing is written until it is read"),
            ));
        }
        g.rewrite_required = read.loaded_history;
        g.entries = read.entries;
        g.uncertain = read.uncertain;
        g.state = read.state;
        g.aside_pending = read.aside;
        if read.aside {
            g.entries.clear();
        }
        Ok(())
    }

    /// The recorded history of pod `uid`.
    #[must_use]
    pub fn get(&self, uid: &str) -> Vec<PriorRecord> {
        decode_history(&self.section(uid, HISTORY)).unwrap_or_default()
    }

    /// Pods with any section (orphan cleanup).
    #[must_use]
    pub fn uids(&self) -> Vec<String> {
        self.lock().entries.keys().cloned().collect()
    }

    /// Durably replaces pod `uid`'s history with `recs` (none: removes it).
    /// Unchanged history writes nothing after successful synchronization.
    ///
    /// # Errors
    /// As [`Self::record_section`].
    pub fn record(&self, uid: &str, recs: &[PriorRecord]) -> Result<()> {
        let lines: Vec<String> = recs
            .iter()
            .map(|r| {
                encode_record(&PriorRecord {
                    reason: bounded_reason(&r.reason),
                    ..r.clone()
                })
            })
            .collect();
        self.record_section(uid, HISTORY, &lines)
    }

    /// Pod `uid`'s container journal ([`crate::container_journal`]).
    #[must_use]
    pub fn journal(&self, uid: &str) -> Vec<crate::container_journal::Entry> {
        crate::container_journal::decode_all(&self.section(uid, HISTORY)).unwrap_or_default()
    }

    /// Durably replaces pod `uid`'s container journal with `entries` (none:
    /// removes it). Unchanged entries write nothing after synchronization.
    ///
    /// # Errors
    /// As [`Self::record_section`].
    pub fn record_journal(
        &self,
        uid: &str,
        entries: &[crate::container_journal::Entry],
    ) -> Result<()> {
        let mut sorted: Vec<&crate::container_journal::Entry> = entries.iter().collect();
        sorted.sort_by(|a, b| a.name.cmp(&b.name));
        let lines: Vec<String> = sorted
            .into_iter()
            .map(crate::container_journal::encode)
            .collect();
        self.record_section(uid, HISTORY, &lines)
    }

    /// The lines of section `tag` of pod `uid` (none: empty).
    #[must_use]
    pub fn section(&self, uid: &str, tag: char) -> Vec<String> {
        self.lock()
            .entries
            .get(uid)
            .and_then(|s| s.get(&tag))
            .cloned()
            .unwrap_or_default()
    }

    /// Durably replaces section `tag` of pod `uid` with `lines` (an empty
    /// slice clears it); the pod's other sections are kept. Unchanged lines
    /// write nothing after synchronization. Lines are opaque.
    ///
    /// # Errors
    /// A line holding a raw `\n`, a whitespace or control `tag`, an opaque
    /// section over [`MAX_SECTION`] or a file over [`MAX_FILE`] bytes
    /// ([`HISTORY`] not counted for either), a newer file
    /// on disk, or a storage error. A failed directory `fsync` may leave
    /// the new file visible. The cache retains the last acknowledged body.
    pub fn record_section(&self, uid: &str, tag: char, lines: &[String]) -> Result<()> {
        if uid.is_empty()
            || !tag_ok(tag)
            || lines.iter().any(|l| l.contains('\n'))
            || (tag == HISTORY && crate::container_journal::decode_all(lines).is_none())
        {
            return Err(err(
                ErrorKind::Invalid,
                format!(
                    "pod {uid} record {tag:?}: empty uid, bad tag, a raw newline or a bad history line"
                ),
            ));
        }
        let bytes = section_bytes(lines);
        if tag != HISTORY && bytes > MAX_SECTION {
            return Err(err(
                ErrorKind::Invalid,
                format!("pod {uid} record {tag:?}: {bytes} bytes"),
            ));
        }
        let lines = lines.to_vec();
        self.update(uid, |sections| {
            if lines.is_empty() {
                sections.remove(&tag);
            } else {
                sections.insert(tag, lines);
            }
        })
    }

    /// Durably removes section `tag` of pod `uid`.
    ///
    /// # Errors
    /// As [`Self::record_section`].
    pub fn clear_section(&self, uid: &str, tag: char) -> Result<()> {
        self.record_section(uid, tag, &[])
    }

    /// Durably removes every section of pod `uid` once the pod is gone.
    ///
    /// # Errors
    /// As [`Self::record_section`]; the sections then stay recorded.
    pub fn release(&self, uid: &str) -> Result<()> {
        self.update(uid, BTreeMap::clear)
    }

    fn update(&self, uid: &str, f: impl FnOnce(&mut Sections)) -> Result<()> {
        let _io = self.io_lock.lock().unwrap_or_else(PoisonError::into_inner);
        let (next, body, write_marker) = {
            let mut g = self.lock();
            if g.state == FileState::Unreadable {
                self.reread(&mut g)?;
            }
            if g.state == FileState::NeedsRecovery {
                return Err(err(
                    ErrorKind::Volume,
                    format!(
                        "{PRIOR_FILE} was damaged and set aside: nothing is written until the bound \
                         pods are marked uncertain"
                    ),
                ));
            }
            let mut sections = g.entries.get(uid).cloned().unwrap_or_default();
            f(&mut sections);
            if !g.rewrite_required
                && g.entries
                    .get(uid)
                    .map_or(sections.is_empty(), |old| *old == sections)
            {
                return Ok(());
            }
            let mut next = g.entries.clone();
            if sections.is_empty() {
                next.remove(uid);
            } else {
                next.insert(uid.to_owned(), sections);
            }
            let charged = charged_bytes(&next);
            if charged > MAX_FILE {
                return Err(err(
                    ErrorKind::Invalid,
                    format!("{PRIOR_FILE}: its non-history rows would be {charged} bytes"),
                ));
            }
            let body = encode(&next);
            let write_marker = g.marker_absent;
            // The error cannot distinguish a failure before rename from one
            // after it. Never authorize cleanup from cached equality alone.
            g.rewrite_required = true;
            (next, body, write_marker)
        };
        let marker_written = if write_marker {
            // Records only that this kubelet adopted a directory without a
            // marker; `origin=upgrade` is as conservative as no marker, so
            // a failed write is retried on the next write, never fatal.
            let marker = inventory_marker("upgrade");
            self.store
                .store_synced(INVENTORY_FILE, marker.as_bytes())
                .is_ok()
        } else {
            false
        };
        if marker_written {
            self.lock().marker_absent = false;
        }
        self.store.store_synced(PRIOR_FILE, body.as_bytes())?;
        let mut g = self.lock();
        g.entries = next;
        g.rewrite_required = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(name: &str, code: i32) -> PriorRecord {
        PriorRecord {
            name: name.to_owned(),
            id: format!("k1-{name}-0"),
            attempt: 0,
            started_ns: 5,
            code,
            signal: 0,
            reason: "tab\there\nline\r\\".to_owned(),
            finished_ns: 9,
            killed: code != 0,
            held: false,
        }
    }

    fn lines(xs: &[&str]) -> Vec<String> {
        xs.iter().map(|&x| x.to_owned()).collect()
    }

    #[test]
    fn records_reload_and_release() {
        let store = Arc::new(CheckpointDir::in_memory());
        let c = PriorCheckpoint::new(Arc::clone(&store));
        assert!(!c.corrupt());
        c.record("u1", &[rec("a", 0), rec("b", 137)]).unwrap();
        c.record("u2", &[rec("x", 1)]).unwrap();
        let again = PriorCheckpoint::new(Arc::clone(&store));
        assert_eq!(again.get("u1"), [rec("a", 0), rec("b", 137)]);
        assert_eq!(again.uids(), ["u1", "u2"]);
        again.release("u1").unwrap();
        let third = PriorCheckpoint::new(Arc::clone(&store));
        assert!(third.get("u1").is_empty());
        assert_eq!(third.get("u2"), [rec("x", 1)]);
    }

    #[test]
    fn escaping_round_trips_every_field_and_uid() {
        let store = Arc::new(CheckpointDir::in_memory());
        let c = PriorCheckpoint::new(Arc::clone(&store));
        let mut r = rec("n\tame\n", -1);
        r.id = "i\\d\r".to_owned();
        let uid = "u\t\n\\1";
        let other = format!("{}\t{}", escape_field("x\ty"), escape_field("z\nw\r"));
        c.record(uid, std::slice::from_ref(&r)).unwrap();
        c.record_section(uid, 'o', &[other.clone(), "a\rb".to_owned()])
            .unwrap();
        let again = PriorCheckpoint::new(store);
        assert!(!again.corrupt());
        assert_eq!(again.uids(), [uid]);
        assert_eq!(again.get(uid), [r]);
        assert_eq!(again.section(uid, 'o'), [other, "a\rb".to_owned()]);
    }

    #[test]
    fn sections_are_independent_and_released_with_the_pod() {
        let store = Arc::new(CheckpointDir::in_memory());
        let c = PriorCheckpoint::new(Arc::clone(&store));
        c.record_section("u1", 'o', &lines(&["owed"])).unwrap();
        assert_eq!(c.uids(), ["u1"], "a pod with only a section is listed");
        c.record("u1", &[rec("a", 0)]).unwrap();
        c.record_section("u1", 'f', &lines(&["f1", "f2"])).unwrap();
        c.clear_section("u1", 'o').unwrap();
        c.record("u1", &[]).unwrap();
        let again = PriorCheckpoint::new(Arc::clone(&store));
        assert!(again.section("u1", 'o').is_empty());
        assert!(again.get("u1").is_empty());
        assert_eq!(again.section("u1", 'f'), ["f1", "f2"]);
        again.release("u1").unwrap();
        assert!(PriorCheckpoint::new(store).uids().is_empty());
    }

    #[test]
    fn unknown_tags_are_skipped_and_kept() {
        let store = Arc::new(CheckpointDir::in_memory());
        store
            .store(
                PRIOR_FILE,
                b"v2\nz\tu1\tfuture\\tdata\tmore\nh\tu1\ta\tid\t0\t0\t0\t0\t0\t0\t0\tr\n",
            )
            .unwrap();
        let c = PriorCheckpoint::new(Arc::clone(&store));
        assert!(!c.corrupt());
        assert_eq!(c.get("u1").len(), 1);
        c.record("u1", &[rec("b", 0)]).unwrap();
        let again = PriorCheckpoint::new(store);
        assert_eq!(again.section("u1", 'z'), ["future\\tdata\tmore"]);
        assert_eq!(again.get("u1"), [rec("b", 0)]);
    }

    #[test]
    fn a_v1_file_is_read_as_history() {
        let store = Arc::new(CheckpointDir::in_memory());
        store
            .store(PRIOR_FILE, b"v1\nu1\ta\tid\t3\t5\t1\t0\t9\t1\t0\tError\n")
            .unwrap();
        let c = PriorCheckpoint::new(Arc::clone(&store));
        assert!(!c.corrupt());
        let got = c.get("u1");
        assert_eq!(got.len(), 1);
        let r = got.first().unwrap();
        assert_eq!(
            (r.name.as_str(), r.attempt, r.code, r.killed),
            ("a", 3, 1, true)
        );
        c.record("u2", &[rec("x", 0)]).unwrap();
        let body = store.load(PRIOR_FILE).unwrap().unwrap();
        assert!(body.starts_with(b"v2\nh\tu1\ta\tid\t3\t"), "{body:?}");
    }

    #[test]
    fn a_failed_write_keeps_the_previous_history() {
        let store = Arc::new(CheckpointDir::in_memory());
        let c = PriorCheckpoint::new(Arc::clone(&store));
        c.record("u1", &[rec("a", 0)]).unwrap();
        store.set_fail_writes(true);
        assert!(c.record("u1", &[rec("a", 1)]).is_err());
        assert!(c.record_section("u1", 'o', &lines(&["x"])).is_err());
        assert!(c.release("u1").is_err());
        assert_eq!(c.get("u1"), [rec("a", 0)]);
        assert!(c.section("u1", 'o').is_empty());
        store.set_fail_writes(false);
        assert_eq!(PriorCheckpoint::new(store).get("u1"), [rec("a", 0)]);
    }

    #[test]
    fn a_crash_between_temp_write_and_rename_keeps_the_old_file() {
        let dir = std::env::temp_dir().join(format!(
            "rk-prior-ckpt-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let store = Arc::new(CheckpointDir::open(&dir).unwrap());
        let c = PriorCheckpoint::new(Arc::clone(&store));
        c.record("u1", &[rec("a", 0)]).unwrap();
        // The next write's temp file was written, then the node lost power
        // before the rename.
        let tmp = dir.join(format!("{PRIOR_FILE}.tmp"));
        std::fs::write(&tmp, b"v2\nh\tu1\ta\tid\t1\t0\t1\t0\t0\t0\t0\tr\n").unwrap();
        let after = PriorCheckpoint::new(Arc::new(CheckpointDir::open(&dir).unwrap()));
        assert!(!after.corrupt());
        assert_eq!(after.get("u1"), [rec("a", 0)]);
        after.record("u1", &[rec("a", 1)]).unwrap();
        let again = PriorCheckpoint::new(Arc::new(CheckpointDir::open(&dir).unwrap()));
        assert_eq!(again.get("u1"), [rec("a", 1)]);
        drop(std::fs::remove_dir_all(&dir));
    }

    #[test]
    fn a_damaged_file_is_set_aside_and_bound_pods_become_uncertain() {
        let bodies: [&[u8]; 10] = [
            b"",
            b"v0\n",
            b"h\tu1\n",
            b"v2\nh\tu1\ta\n",
            b"v2\nh\tu1\ta\tid\t0\t0\t0\t0\t0\t2\t0\tr\n",
            b"v2\nh\tu1\ta\tid\t0\t0\t0\t0\t0\t0\t0\tr\nh\tu1\ta\tid\t1\t0\t0\t0\t0\t0\t0\tr\n",
            b"v2\nz\tu1\tgood\nh\tu1\tbad\n",
            b"v2\nzz\tu1\tx\n",
            b"\xff",
            b"v2\n\xff\n",
        ];
        for body in bodies {
            let store = Arc::new(CheckpointDir::in_memory());
            store.store(PRIOR_FILE, body).unwrap();
            let c = PriorCheckpoint::new(Arc::clone(&store));
            assert!(c.corrupt() && c.blocked() && c.needs_recovery(), "{body:?}");
            assert!(c.uids().is_empty());
            assert!(
                c.record("u1", &[rec("a", 0)]).is_err(),
                "writes wait for recovery"
            );
            assert_eq!(
                store.load(PRIOR_FILE).unwrap().as_deref(),
                Some(body),
                "never rewritten in place"
            );
            c.complete_recovery(["u1".to_owned(), "u2".to_owned()])
                .unwrap();
            assert!(!c.blocked() && c.uncertain("u1") && c.uncertain("u2") && !c.uncertain("u3"));
            let aside = c.damaged_file().expect("set aside");
            assert_eq!(
                store.load(&aside).unwrap().as_deref(),
                Some(body),
                "kept as is"
            );
            assert_eq!(store.load(PRIOR_FILE).unwrap(), None);
            c.record("u1", &[rec("a", 0)]).unwrap();
            let again = PriorCheckpoint::new(Arc::clone(&store));
            assert!(
                !again.blocked() && again.uncertain("u2"),
                "the marker survives: {body:?}"
            );
            assert_eq!(again.get("u1"), [rec("a", 0)]);
            again.resolve_uncertain("u2").unwrap();
            assert!(!PriorCheckpoint::new(store).uncertain("u2"));
        }
    }

    /// F340-R2-5: a file from a newer binary — even one whose body is not
    /// UTF-8 — is never overwritten by this one.
    #[test]
    fn f340_r2_5_a_newer_file_is_never_overwritten() {
        let store = Arc::new(CheckpointDir::in_memory());
        store.store(PRIOR_FILE, b"v3\n\xff").unwrap();
        let c = PriorCheckpoint::new(Arc::clone(&store));
        let r = c.record("u2", &[rec("a", 0)]);
        assert!(r.is_err(), "a newer file was overwritten: {r:?}");
        assert_eq!(
            store.load(PRIOR_FILE).unwrap().as_deref(),
            Some(&b"v3\n\xff"[..]),
            "the newer file's bytes changed"
        );
    }

    #[test]
    fn a_newer_file_is_never_applied_or_overwritten() {
        let newers: [&[u8]; 3] = [b"v3\nh\tu1\twhatever\n", b"v3\n\xff", b"v12\n"];
        for newer in newers {
            let store = Arc::new(CheckpointDir::in_memory());
            store.store(PRIOR_FILE, newer).unwrap();
            let c = PriorCheckpoint::new(Arc::clone(&store));
            assert!(c.blocked());
            assert!(c.record("u2", &[rec("a", 0)]).is_err());
            assert!(c.record_section("u2", 'o', &lines(&["x"])).is_err());
            c.complete_recovery(Vec::new()).unwrap();
            let aside = c.damaged_file().expect("set aside");
            c.record("u2", &[rec("a", 0)]).unwrap();
            assert_eq!(
                store.load(&aside).unwrap().as_deref(),
                Some(newer),
                "{newer:?}"
            );
        }
    }

    #[test]
    fn an_unreadable_file_is_never_taken_as_empty() {
        let store = Arc::new(CheckpointDir::in_memory());
        PriorCheckpoint::new(Arc::clone(&store))
            .record("u1", &[rec("a", 0)])
            .unwrap();
        // One transient read failure (EIO, EMFILE) at kubelet start: the
        // next write reads again first and keeps the other pods.
        store.fail_next_reads(1);
        let c = PriorCheckpoint::new(Arc::clone(&store));
        assert!(c.blocked() && c.get("u1").is_empty());
        c.record("u2", &[rec("b", 1)]).unwrap();
        assert_eq!(c.get("u1"), [rec("a", 0)]);
        let again = PriorCheckpoint::new(Arc::clone(&store));
        assert_eq!(again.get("u1"), [rec("a", 0)]);
        assert_eq!(again.get("u2"), [rec("b", 1)]);
        // Reads keep failing: every write fails, nothing is replaced.
        store.fail_next_reads(u32::MAX);
        let blocked = PriorCheckpoint::new(Arc::clone(&store));
        assert!(blocked.record("u3", &[rec("c", 0)]).is_err());
        assert!(blocked.release("u1").is_err());
        assert!(blocked.complete_recovery(Vec::new()).is_err());
        store.fail_next_reads(0);
        let after = PriorCheckpoint::new(store);
        assert_eq!(after.uids(), ["u1", "u2"]);
    }

    /// F340-R2-4: a crash during recovery — after the marker, before the
    /// damaged file moved — leaves both: the pods stay uncertain.
    #[test]
    fn a_crash_during_recovery_keeps_the_pods_uncertain() {
        let store = Arc::new(CheckpointDir::in_memory());
        store.store(PRIOR_FILE, b"v2\ntorn\n").unwrap();
        let c = PriorCheckpoint::new(Arc::clone(&store));
        store.fail_writes_after(1);
        assert!(c.complete_recovery(["u1".to_owned()]).is_err());
        store.fail_writes_after(u32::MAX);
        let again = PriorCheckpoint::new(Arc::clone(&store));
        assert!(again.needs_recovery() && again.uncertain("u1"));
        again.complete_recovery(Vec::new()).unwrap();
        assert!(again.uncertain("u1") && !again.blocked());
        assert!(PriorCheckpoint::new(store).uncertain("u1"));
    }

    #[test]
    fn a_damaged_marker_keeps_the_history() {
        let store = Arc::new(CheckpointDir::in_memory());
        PriorCheckpoint::new(Arc::clone(&store))
            .record("u1", &[rec("a", 0)])
            .unwrap();
        store.store(RECOVERY_FILE, b"torn").unwrap();
        let c = PriorCheckpoint::new(Arc::clone(&store));
        assert!(c.needs_recovery() && c.damaged_file().is_none());
        c.complete_recovery(["u1".to_owned()]).unwrap();
        assert!(c.uncertain("u1"));
        assert_eq!(c.get("u1"), [rec("a", 0)]);
    }

    #[test]
    fn the_journal_is_the_history_section() {
        use crate::container_journal::{Entry, Kind, Observed, Phase};
        let store = Arc::new(CheckpointDir::in_memory());
        let c = PriorCheckpoint::new(Arc::clone(&store));
        let o = Observed {
            attempt: 2,
            id: "k1-b-2".to_owned(),
            phase: Phase::Running,
            started_ns: 4,
            exit: None,
        };
        let b = Entry::held_seed("b", Kind::Init, &o);
        let a = Entry::first("a", Kind::App, &o);
        c.record_journal("u1", &[b.clone(), a.clone()]).unwrap();
        c.record_section("u1", 'o', &lines(&["theirs"])).unwrap();
        let again = PriorCheckpoint::new(store);
        assert_eq!(again.journal("u1"), [a, b], "sorted by name");
        assert_eq!(again.section("u1", 'o'), ["theirs"]);
        again.record_journal("u1", &[]).unwrap();
        assert!(again.journal("u1").is_empty() && again.uids() == ["u1"]);
    }

    #[test]
    fn bounded_never_truncated() {
        let c = PriorCheckpoint::new(Arc::new(CheckpointDir::in_memory()));
        assert!(
            c.record_section("u", HISTORY, &lines(&["not a record"]))
                .is_err(),
            "history lines are validated before they are written"
        );
        let big = vec!["x".repeat(4096); MAX_SECTION / 4096];
        assert!(c.record_section("u", 'f', &big).is_err(), "over the cap");
        assert!(c.section("u", 'f').is_empty(), "never truncated");
        assert!(c.record_section("u", 'f', &lines(&["a\nb"])).is_err());
        assert!(c.record_section("u", '\t', &lines(&["a"])).is_err());
        let mut long = rec("a", 0);
        long.reason = "é".repeat(MAX_REASON);
        c.record("u", &[long]).unwrap();
        let kept = c.get("u");
        let reason = &kept.first().unwrap().reason;
        assert!(reason.len() <= MAX_REASON && reason.chars().all(|ch| ch == 'é'));
    }

    /// F340-R3-13: no record cap: 1000 names of one pod (each a constant-size
    /// record) are written and read back whole.
    #[test]
    fn f340_r3_13_a_large_pod_history_always_fits() {
        use crate::container_journal::{Entry, Kind, Observed};
        let store = Arc::new(CheckpointDir::in_memory());
        let c = PriorCheckpoint::new(Arc::clone(&store));
        let many: Vec<Entry> = (0..1000)
            .map(|i| {
                let o = Observed {
                    attempt: 0,
                    id: format!("k{i}-0"),
                    ..Observed::default()
                };
                Entry::first(&format!("init-{i}"), Kind::Init, &o)
            })
            .collect();
        c.record_journal("u", &many)
            .expect("a large pod's history was refused");
        assert_eq!(PriorCheckpoint::new(store).journal("u").len(), 1000);
    }

    fn scratch(tag: &str, base: &std::path::Path) -> std::path::PathBuf {
        base.join(format!(
            "rk-prior-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ))
    }

    fn reopen(dir: &std::path::Path) -> (Arc<CheckpointDir>, PriorCheckpoint) {
        let store = Arc::new(CheckpointDir::open(dir).unwrap());
        let c = PriorCheckpoint::new(Arc::clone(&store));
        (store, c)
    }

    /// F340-R4-1 (coordinator ruling r5 (2)): an absent directory on
    /// persistent storage is created atomically with `origin=fresh` before
    /// any pod work, so every later open — after a crash before the first
    /// seed, after two interrupted boots — is still fresh; a crash before
    /// the rename leaves only the staging sibling, and the next open is
    /// fresh again. Writes keep the marker.
    #[test]
    fn f340_r4_1_an_absent_directory_is_fresh_across_reopens() {
        // Exercise the persistent filesystem branch even when TMPDIR is
        // tmpfs. Only the filesystem type is supplied, all I/O is real.
        let reopen = |path: &std::path::Path| {
            let store = Arc::new(CheckpointDir::open_with_statfs(path, &|_| Ok(0xef53)).unwrap());
            let checkpoint = PriorCheckpoint::new(Arc::clone(&store));
            (store, checkpoint)
        };
        let root = scratch("fresh", &std::env::temp_dir());
        std::fs::create_dir_all(&root).unwrap();
        let dir = root.join("checkpoints");
        // A crash while staging: the sibling holds a partial directory.
        let staging = root.join(".checkpoints.rk-new");
        std::fs::create_dir_all(&staging).unwrap();
        std::fs::write(staging.join("partial"), b"x").unwrap();
        let (store, c) = reopen(&dir);
        assert_eq!(store.origin(), crate::checkpoint::Origin::Fresh);
        assert!(c.fresh_inventory());
        assert!(!staging.exists(), "the staging sibling is consumed");
        assert!(dir.join(INVENTORY_FILE).exists(), "durable before pod work");
        drop((store, c));
        // Two interrupted boots: nothing was seeded, still fresh.
        for _ in 0..2 {
            let (store, c) = reopen(&dir);
            assert_eq!(store.origin(), crate::checkpoint::Origin::Present);
            assert!(c.fresh_inventory(), "a crash before the seed stays fresh");
        }
        let (_s, c) = reopen(&dir);
        c.record("u1", &[rec("a", 0)]).unwrap();
        let (_s, c) = reopen(&dir);
        assert!(c.fresh_inventory(), "a write never changes the origin");
        assert_eq!(c.get("u1").len(), 1);
        drop(std::fs::remove_dir_all(&root));
    }

    /// F340-R4-1: an earlier release's directory (present, no marker) is
    /// conservative on every open; the first write marks it
    /// `origin=upgrade`, which is never fresh either.
    #[test]
    fn f340_r4_1_an_rc16_directory_is_never_fresh() {
        let root = scratch("rc16", &std::env::temp_dir());
        let dir = root.join("checkpoints");
        std::fs::create_dir_all(&dir).unwrap();
        // rc16 left other checkpoints and no container history.
        CheckpointDir::open(&dir)
            .unwrap()
            .store("resource_allocations", b"v1\n")
            .unwrap();
        for _ in 0..2 {
            let (store, c) = reopen(&dir);
            assert_eq!(store.origin(), crate::checkpoint::Origin::Present);
            assert!(!c.fresh_inventory(), "no marker: conservative");
            assert!(!dir.join(INVENTORY_FILE).exists(), "nothing written yet");
        }
        let (_s, c) = reopen(&dir);
        c.record("u1", &[rec("a", 0)]).unwrap();
        let marker = std::fs::read_to_string(dir.join(INVENTORY_FILE)).unwrap();
        assert!(marker.contains("origin=upgrade"), "{marker}");
        for _ in 0..2 {
            let (_s, c) = reopen(&dir);
            assert!(!c.fresh_inventory(), "upgrade is never fresh");
        }
        drop(std::fs::remove_dir_all(&root));
    }

    /// F340-R4-1: on `tmpfs` an absent directory is an ordinary reboot:
    /// created without a marker, never fresh.
    #[test]
    fn f340_r4_1_a_tmpfs_store_is_never_fresh() {
        let shm = std::path::Path::new("/dev/shm");
        let tmpfs = rk_mount::rustix::fs::statfs(shm).is_ok_and(|s| {
            #[allow(clippy::unnecessary_cast)]
            let t = s.f_type as i64;
            t == 0x0102_1994
        });
        if !tmpfs {
            eprintln!("skipped: /dev/shm is not tmpfs here");
            return;
        }
        let root = scratch("tmpfs", shm);
        let dir = root.join("checkpoints");
        let (store, c) = reopen(&dir);
        assert_eq!(store.origin(), crate::checkpoint::Origin::Volatile);
        assert!(!c.fresh_inventory());
        assert!(!dir.join(INVENTORY_FILE).exists());
        let (_s, c) = reopen(&dir);
        assert!(!c.fresh_inventory());
        drop(std::fs::remove_dir_all(&root));
    }

    /// F340-R5-8: a failed parent probe (EINTR here, injected for the
    /// probe alone: mkdir, rename and sync stay real) is inconclusive: the
    /// absent directory is created plainly, without a marker, and neither
    /// this open nor any later one is fresh. A probe that answers tmpfs is
    /// volatile whatever the host's storage.
    #[test]
    fn f340_r5_8_a_failed_probe_is_never_fresh() {
        use crate::checkpoint::Origin;
        let root = scratch("probe", &std::env::temp_dir());
        let dir = root.join("checkpoints");
        let eintr = |_: &std::path::Path| -> std::io::Result<i64> {
            Err(std::io::Error::from_raw_os_error(4))
        };
        let store = Arc::new(CheckpointDir::open_with_statfs(&dir, &eintr).unwrap());
        assert_eq!(store.origin(), Origin::Unverified);
        assert!(!dir.join(INVENTORY_FILE).exists(), "no marker");
        assert!(!PriorCheckpoint::new(store).fresh_inventory());
        for _ in 0..2 {
            let (s, c) = reopen(&dir);
            assert_eq!(s.origin(), Origin::Present);
            assert!(
                !c.fresh_inventory(),
                "an unverified directory is never fresh"
            );
        }
        let tmpfs = |_: &std::path::Path| -> std::io::Result<i64> { Ok(0x0102_1994) };
        let vdir = root.join("volatile");
        let store = Arc::new(CheckpointDir::open_with_statfs(&vdir, &tmpfs).unwrap());
        assert_eq!(store.origin(), Origin::Volatile);
        assert!(!PriorCheckpoint::new(store).fresh_inventory());
        drop(std::fs::remove_dir_all(&root));
    }

    /// F340-R4-1: the marker is positive evidence only — the in-memory
    /// default, an unreadable or torn marker are never fresh, and an
    /// unknown marker is never rewritten.
    #[test]
    fn f340_r4_1_only_a_readable_fresh_marker_is_fresh() {
        assert!(PriorCheckpoint::new(Arc::new(CheckpointDir::in_memory_fresh())).fresh_inventory());
        assert!(!PriorCheckpoint::new(Arc::new(CheckpointDir::in_memory())).fresh_inventory());
        let unreadable = Arc::new(CheckpointDir::in_memory_fresh());
        unreadable.fail_reads_of(INVENTORY_FILE, 1);
        assert!(!PriorCheckpoint::new(Arc::clone(&unreadable)).fresh_inventory());
        let torn = Arc::new(CheckpointDir::in_memory());
        torn.store(INVENTORY_FILE, b"v1 origin=fresh\n").unwrap();
        let c = PriorCheckpoint::new(Arc::clone(&torn));
        assert!(!c.fresh_inventory());
        c.record("u1", &[rec("a", 0)]).unwrap();
        assert_eq!(
            torn.load(INVENTORY_FILE).unwrap().as_deref(),
            Some(&b"v1 origin=fresh\n"[..]),
            "an unknown marker is kept"
        );
    }

    /// F340-R4-14: history rows, framing included, are never charged:
    /// 1000 names for each of 110 pods with 36-byte UIDs are written and
    /// read back whole, next to opaque sections.
    #[test]
    fn f340_r4_14_history_framing_is_never_charged() {
        use crate::container_journal::{Entry, Kind, Observed};
        let store = Arc::new(CheckpointDir::in_memory());
        let c = PriorCheckpoint::new(Arc::clone(&store));
        let names: Vec<Entry> = (0..1000)
            .map(|i| {
                let o = Observed {
                    attempt: 0,
                    id: format!("k{i}-0"),
                    ..Observed::default()
                };
                Entry::first(&format!("c{i}"), Kind::App, &o)
            })
            .collect();
        let uid = |p: usize| format!("{p:08x}-0000-4000-8000-000000000000");
        for p in 0..110 {
            assert_eq!(uid(p).len(), 36);
            c.record_journal(&uid(p), &names)
                .unwrap_or_else(|e| panic!("pod {p}: {e}"));
            if p % 10 == 0 {
                c.record_section(&uid(p), 'f', &lines(&["opaque"])).unwrap();
            }
        }
        let back = PriorCheckpoint::new(store);
        for p in 0..110 {
            assert_eq!(back.journal(&uid(p)).len(), 1000, "pod {p}");
        }
        assert_eq!(back.section(&uid(0), 'f'), lines(&["opaque"]));
    }

    /// F340-R4-14: opaque rows are charged whole (header, tag, uid,
    /// separators, newline): a file filled to within a few bytes of
    /// [`MAX_FILE`] takes any history row, and refuses one more opaque row.
    #[test]
    fn f340_r4_14_opaque_rows_are_charged_whole() {
        use crate::container_journal::{Entry, Kind, Observed};
        let c = PriorCheckpoint::new(Arc::new(CheckpointDir::in_memory()));
        let uid = "0000000a-0000-4000-8000-000000000000";
        // Each row: "f\t<uid>\t<line>\n" = 1 + 1 + 36 + 1 + line + 1.
        let line = "x".repeat(4096 - 40);
        let per_row = 4096;
        let header = "v2\n".len();
        let mut pods = 0usize;
        let mut used = header;
        while used + (MAX_SECTION / per_row) * per_row <= MAX_FILE - 64 {
            let rows = vec![line.clone(); MAX_SECTION / per_row];
            c.record_section(
                &format!("{pods:08x}-0000-4000-8000-000000000000"),
                'f',
                &rows,
            )
            .unwrap();
            used += rows.len() * per_row;
            pods += 1;
        }
        assert_eq!(charged_bytes(&c.lock().entries), used);
        let o = Observed {
            attempt: 0,
            id: "k-0".to_owned(),
            ..Observed::default()
        };
        c.record_journal(uid, &[Entry::first("a", Kind::App, &o)])
            .expect("a history row is never charged");
        let left = MAX_FILE - used;
        let over = vec!["y".repeat(left.saturating_sub(40) + 1)];
        assert!(c.record_section(uid, 'g', &over).is_err(), "one byte over");
        let fits = vec!["y".repeat(left - 40)];
        c.record_section(uid, 'g', &fits)
            .expect("exactly at the cap");
    }
}
