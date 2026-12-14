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
//!   mix. A failed write changes nothing, in memory or on disk.
//! * **When re-read:** at kubelet start ([`PriorCheckpoint::new`]); a pod
//!   worker takes its entry when it starts. Precedence: this checkpoint,
//!   then the runtime's own records, then the published status.
//! * **When released:** once the pod is gone ([`PriorCheckpoint::release`]:
//!   every section, next to the other per-pod checkpoints); the history
//!   shrinks as the runtime holds older incarnations of its own again.
//! * **Unknown tags** are skipped by readers, never corrupt, and kept
//!   verbatim through rewrites (a newer kubelet's section survives an older
//!   one).
//! * **Corrupt file** (torn, foreign, unreadable, or a bad [`HISTORY`]
//!   line): never applied in part and never fatal to the kubelet:
//!   [`PriorCheckpoint::corrupt`] is reported, and the workers fail safe (a
//!   container whose history then rests only on the published status is not
//!   run again unless `restartPolicy: Always`). The first successful write
//!   replaces it.
//! * **Newer file** (`v3` or later): treated as corrupt, and never
//!   overwritten: every write fails, so the callers do not act on it (a
//!   stale sandbox is not torn down).
//! * **Bounded:** at most [`MAX_RECORDS_PER_POD`] history records per pod,
//!   reasons cut to [`MAX_REASON`] bytes, a section at most [`MAX_SECTION`]
//!   bytes and the file at most [`MAX_FILE`] bytes (a larger write fails and
//!   changes nothing; nothing is ever truncated).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use crate::checkpoint::CheckpointDir;
use crate::error::{ErrorKind, Result, err};
use crate::eviction_checkpoint::{escape_field, unescape_field};

/// Checkpoint file name.
pub const PRIOR_FILE: &str = "container_history_state";
/// Format version this kubelet writes.
const VERSION: u32 = 2;
/// Section tag of the F-340 container history.
pub const HISTORY: char = 'h';
/// History records kept per pod (one per container name).
pub const MAX_RECORDS_PER_POD: usize = 256;
/// Bytes of an exit reason kept.
pub const MAX_REASON: usize = 256;
/// Largest section (its lines, `\n` included).
pub const MAX_SECTION: usize = 256 << 10;
/// Largest encoded checkpoint.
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

/// The durable per-pod records of every pod on the node.
#[derive(Debug)]
pub struct PriorCheckpoint {
    store: Arc<CheckpointDir>,
    entries: Mutex<BTreeMap<String, Sections>>,
    corrupt: AtomicBool,
    /// The file on disk is of a newer format: never overwritten.
    newer: bool,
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

/// A pod's [`HISTORY`] lines as records; `None` when any line is bad, a
/// container repeats, or there are too many.
fn decode_history(lines: &[String]) -> Option<Vec<PriorRecord>> {
    let mut out: Vec<PriorRecord> = Vec::with_capacity(lines.len());
    for line in lines {
        let r = decode_record(line)?;
        if out.iter().any(|x| x.name == r.name) || out.len() >= MAX_RECORDS_PER_POD {
            return None;
        }
        out.push(r);
    }
    Some(out)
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
    let text = core::str::from_utf8(raw).ok().ok_or(false)?;
    let mut rows = text.split_terminator('\n');
    let version: u32 = rows
        .next()
        .and_then(|h| h.strip_prefix('v'))
        .and_then(|v| v.parse().ok())
        .ok_or(false)?;
    if version > VERSION {
        return Err(true);
    }
    if version == 0 {
        return Err(false);
    }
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
        .all(|h| decode_history(h).is_some() && section_bytes(h) <= MAX_SECTION);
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

impl PriorCheckpoint {
    /// Opens the checkpoint. Never fails: an unreadable, corrupt or newer
    /// file is reported by [`Self::corrupt`] and left in place (a corrupt
    /// one until the first successful write replaces it).
    #[must_use]
    pub fn new(store: Arc<CheckpointDir>) -> Self {
        let (entries, corrupt, newer) = match store.load(PRIOR_FILE) {
            Ok(None) => (BTreeMap::new(), false, false),
            Ok(Some(raw)) => match decode(&raw) {
                Ok(e) => (e, false, false),
                Err(newer) => (BTreeMap::new(), true, newer),
            },
            Err(_unreadable) => (BTreeMap::new(), true, false),
        };
        Self {
            store,
            entries: Mutex::new(entries),
            corrupt: AtomicBool::new(corrupt),
            newer,
        }
    }

    /// The checkpoint could not be read at kubelet start: the history of
    /// containers whose records the runtime removed before is unknown.
    #[must_use]
    pub fn corrupt(&self) -> bool {
        self.corrupt.load(Ordering::Acquire)
    }

    /// The recorded history of pod `uid`.
    #[must_use]
    pub fn get(&self, uid: &str) -> Vec<PriorRecord> {
        decode_history(&self.section(uid, HISTORY)).unwrap_or_default()
    }

    /// Pods with any section (orphan cleanup).
    #[must_use]
    pub fn uids(&self) -> Vec<String> {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .keys()
            .cloned()
            .collect()
    }

    /// Durably replaces pod `uid`'s history with `recs` (none: removes it).
    /// Unchanged history writes nothing.
    ///
    /// # Errors
    /// As [`Self::record_section`], or too many records.
    pub fn record(&self, uid: &str, recs: &[PriorRecord]) -> Result<()> {
        if recs.len() > MAX_RECORDS_PER_POD {
            return Err(err(
                ErrorKind::Invalid,
                format!("container history of pod {uid}: {} records", recs.len()),
            ));
        }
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

    /// The lines of section `tag` of pod `uid` (none: empty).
    #[must_use]
    pub fn section(&self, uid: &str, tag: char) -> Vec<String> {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(uid)
            .and_then(|s| s.get(&tag))
            .cloned()
            .unwrap_or_default()
    }

    /// Durably replaces section `tag` of pod `uid` with `lines` (an empty
    /// slice clears it); the pod's other sections are kept. Unchanged lines
    /// write nothing. Lines are opaque, stored as given.
    ///
    /// # Errors
    /// A line holding a raw `\n`, a whitespace or control `tag`, a section
    /// over [`MAX_SECTION`] or a file over [`MAX_FILE`] bytes, a newer file
    /// on disk, or a storage error (including the directory `fsync`);
    /// nothing then changes, in memory or on disk.
    pub fn record_section(&self, uid: &str, tag: char, lines: &[String]) -> Result<()> {
        if uid.is_empty() || !tag_ok(tag) || lines.iter().any(|l| l.contains('\n')) {
            return Err(err(
                ErrorKind::Invalid,
                format!("pod {uid} record {tag:?}: empty uid, bad tag or a raw newline"),
            ));
        }
        let bytes = section_bytes(lines);
        if bytes > MAX_SECTION {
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
        let mut g = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let mut sections = g.get(uid).cloned().unwrap_or_default();
        f(&mut sections);
        if g.get(uid)
            .map_or(sections.is_empty(), |old| *old == sections)
        {
            return Ok(());
        }
        if self.newer {
            return Err(err(
                ErrorKind::Invalid,
                format!("{PRIOR_FILE} is of a newer format (> v{VERSION}): not overwritten"),
            ));
        }
        let mut next = g.clone();
        if sections.is_empty() {
            next.remove(uid);
        } else {
            next.insert(uid.to_owned(), sections);
        }
        let body = encode(&next);
        if body.len() > MAX_FILE {
            return Err(err(
                ErrorKind::Invalid,
                format!("{PRIOR_FILE} would be {} bytes", body.len()),
            ));
        }
        self.store.store_synced(PRIOR_FILE, body.as_bytes())?;
        *g = next;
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
    fn corrupt_or_foreign_content_is_reported_never_applied() {
        let bodies: [&[u8]; 9] = [
            b"",
            b"v0\n",
            b"h\tu1\n",
            b"v2\nh\tu1\ta\n",
            b"v2\nh\tu1\ta\tid\t0\t0\t0\t0\t0\t2\t0\tr\n",
            b"v2\nh\tu1\ta\tid\t0\t0\t0\t0\t0\t0\t0\tr\nh\tu1\ta\tid\t1\t0\t0\t0\t0\t0\t0\tr\n",
            b"v2\nz\tu1\tgood\nh\tu1\tbad\n",
            b"v2\nzz\tu1\tx\n",
            b"\xff",
        ];
        for body in bodies {
            let store = Arc::new(CheckpointDir::in_memory());
            store.store(PRIOR_FILE, body).unwrap();
            let c = PriorCheckpoint::new(Arc::clone(&store));
            assert!(c.corrupt(), "{body:?}");
            assert!(c.uids().is_empty());
            c.record("u1", &[rec("a", 0)]).unwrap();
            assert!(!PriorCheckpoint::new(store).corrupt(), "replaced: {body:?}");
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
        let store = Arc::new(CheckpointDir::in_memory());
        let newer = b"v3\nh\tu1\twhatever\n";
        store.store(PRIOR_FILE, newer).unwrap();
        let c = PriorCheckpoint::new(Arc::clone(&store));
        assert!(c.corrupt());
        assert!(c.record("u1", &[rec("a", 0)]).is_err());
        assert!(c.record_section("u1", 'o', &lines(&["x"])).is_err());
        assert_eq!(store.load(PRIOR_FILE).unwrap().as_deref(), Some(&newer[..]));
    }

    #[test]
    fn bounded_never_truncated() {
        let c = PriorCheckpoint::new(Arc::new(CheckpointDir::in_memory()));
        let many: Vec<PriorRecord> = (0..=MAX_RECORDS_PER_POD)
            .map(|i| rec(&format!("c{i}"), 0))
            .collect();
        assert!(c.record("u", &many).is_err());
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
}
