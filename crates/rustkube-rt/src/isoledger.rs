//! R4 P1-1: the durable per-container **isolation ledger** — the strongest
//! `--isolation` mode each container was created or started under.
//!
//! A spec alone cannot tell how strongly a container was confined: under
//! `--isolation full` even an empty-rootfs, uid/gid 0, no-groups,
//! `capabilities = 0` container drops every capability and joins its pod's
//! namespaces, while `--isolation none` runs the very same spec as a plain,
//! fully privileged host process. So the creating mode is persisted next to
//! the journal, raised (R5 P1-4) to the active mode before a start under a
//! stronger one, and every start **and** exec refuses an active mode weaker
//! than it ([`refuse_isolation_downgrade`]). A container with no matching
//! ledger entry (a record journaled before the ledger existed, a legacy
//! `isolation.v1` entry, or one whose entry was lost) has an **unknown** mode
//! and is refused under `--isolation none` until it is recreated.
//!
//! The ledger is a sidecar file so the journal / snapshot / API wire formats
//! (and the exact `722d2ae` / `127db85` legacy record decoding) stay
//! byte-for-byte unchanged.
//!
//! ## On-disk format (`<journal dir>/isolation.v2`, `0600`)
//!
//! [`LEDGER_HEADER`], then one `<container id>\t<created_ns>\t<mode>\n`
//! line per container (`mode` = [`Isolation::as_arg`]). R5 P1-5: an entry
//! binds to one container *instance* — it applies only when `created_ns`
//! equals the journaled record's `created_ns` (the `ContainerCreated` event
//! timestamp), so an entry for an earlier container that reused the id never
//! applies; only `\n`-terminated lines count, so a torn tail (`foo` cut from
//! `foobar\t…`) is discarded instead of naming another container.
//!
//! It is rewritten whole on every change, relative to the pinned journal
//! directory fd: R5 P1-6 `unlinkat` of the temp name, `O_CREAT | O_EXCL`
//! (`0600`, so a hard link planted at the temp name is never written
//! through), write, `fsync`, `renameat`, directory `fsync` (R6 P1-4: a
//! failed directory `fsync` fails the change). Anything lost (a
//! torn or missing file, an unparsable line) only ever turns an entry into
//! *unknown*, which is stricter, never weaker.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::fs::{AtFlags, FileType, Mode, OFlags};

use crate::api::ErrorCode;
use crate::ids::ContainerId;
use crate::journal::State;
use crate::launch::Isolation;
use crate::supervise::{ApiErr, api_err};

/// Ledger file name inside the journal directory (R5 P1-5: `v2` binds each
/// entry to its container's `created_ns`; a legacy `isolation.v1` is never
/// read, so its containers are *unknown*).
pub const LEDGER_FILE: &str = "isolation.v2";
/// Temp file the ledger is rewritten through.
pub const LEDGER_TMP: &str = "isolation.v2.tmp";
/// First line of the ledger file.
pub const LEDGER_HEADER: &str = "rk-isolation-ledger v2\n";
/// Read bound (a ledger line is at most ~100 bytes per container).
const MAX_LEDGER_BYTES: u64 = 16 * 1024 * 1024;

/// One ledger entry: the container instance (`created_ns`) and its mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LedgerEntry {
    /// `created_ns` of the journaled container record the entry belongs to.
    pub created_ns: u64,
    /// Strongest mode the container was created / started under.
    pub mode: Isolation,
}

/// The isolation mode of every container (see module docs).
#[derive(Debug)]
pub struct IsolationLedger {
    dir: OwnedFd,
    modes: BTreeMap<ContainerId, LedgerEntry>,
}

impl IsolationLedger {
    /// Loads the ledger from the pinned journal directory `dir`, dropping
    /// entries that do not match a container `state` holds with exactly the
    /// same `created_ns`. A missing, foreign (not a private regular file of
    /// our euid) or malformed ledger yields no entries — every container is
    /// then *unknown*, which only refuses more.
    ///
    /// # Errors
    /// The directory fd cannot be duplicated.
    pub fn load_at(dir: BorrowedFd<'_>, state: &State) -> io::Result<Self> {
        let dir = dir.try_clone_to_owned()?;
        let mut modes = read_ledger(dir.as_fd()).unwrap_or_default();
        let before = modes.len();
        modes.retain(|id, e| {
            state
                .containers
                .get(id)
                .is_some_and(|c| c.created_ns == e.created_ns)
        });
        let ledger = Self { dir, modes };
        if ledger.modes.len() != before {
            // Best effort: a stale entry is harmless (it never matches).
            drop(ledger.persist());
        }
        Ok(ledger)
    }

    /// The mode container `id` — the instance journaled at `created_ns` —
    /// was created / last raised under; `None` = unknown (no entry, or one
    /// for another instance of that id).
    #[must_use]
    pub fn mode_of(&self, id: &ContainerId, created_ns: u64) -> Option<Isolation> {
        self.modes
            .get(id)
            .filter(|e| e.created_ns == created_ns)
            .map(|e| e.mode)
    }

    /// Durably records that `id`, journaled (or about to be journaled) with
    /// `created_ns`, runs under `iso` — at create time **before** its
    /// `ContainerCreated` is journaled, and (R5 P1-4) before a start under a
    /// stronger mode than the recorded one.
    ///
    /// # Errors
    /// The ledger could not be rewritten (nothing changes in memory).
    pub fn record(&mut self, id: ContainerId, created_ns: u64, iso: Isolation) -> io::Result<()> {
        let prev = self.modes.insert(
            id,
            LedgerEntry {
                created_ns,
                mode: iso,
            },
        );
        self.persist().inspect_err(|_| {
            match prev {
                Some(p) => self.modes.insert(id, p),
                None => self.modes.remove(&id),
            };
        })
    }

    /// Drops `id`'s entry (container removed). Best effort: a stale entry
    /// on disk is pruned at the next load and never matches a re-create.
    pub fn forget(&mut self, id: &ContainerId) {
        if self.modes.remove(id).is_some() {
            drop(self.persist());
        }
    }

    /// The serialized ledger.
    #[must_use]
    pub fn encode(&self) -> String {
        let mut s = String::with_capacity(LEDGER_HEADER.len() + self.modes.len() * 100);
        s.push_str(LEDGER_HEADER);
        for (id, e) in &self.modes {
            s.push_str(id.as_str());
            s.push('\t');
            push_u64_decimal(&mut s, e.created_ns);
            s.push('\t');
            s.push_str(e.mode.as_arg());
            s.push('\n');
        }
        s
    }

    /// R5 P1-6: the `journal.rs` compaction pattern — never opens an
    /// existing inode at the temp name (a planted hard link to another file
    /// is unlinked, never truncated or written through).
    fn persist(&self) -> io::Result<()> {
        let _ignored = rustix::fs::unlinkat(&self.dir, LEDGER_TMP, AtFlags::empty());
        let fd = rustix::fs::openat(
            &self.dir,
            LEDGER_TMP,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )?;
        let mut f = File::from(fd);
        let res = f
            .write_all(self.encode().as_bytes())
            .and_then(|()| f.sync_all())
            .and_then(|()| {
                rustix::fs::renameat(&self.dir, LEDGER_TMP, &self.dir, LEDGER_FILE)
                    .map_err(io::Error::from)
            });
        if let Err(e) = res {
            let _ignored = rustix::fs::unlinkat(&self.dir, LEDGER_TMP, AtFlags::empty());
            return Err(e);
        }
        // R6 P1-4: the rename is durable only once the directory is synced;
        // a failed directory `fsync` fails the record, so `start_container`
        // (and create) stop before launching / journaling.
        rustix::fs::fsync(&self.dir)?;
        Ok(())
    }
}

/// Formats `v` in base 10 directly into `out` via a 20-byte stack buffer (zero heap alloc).
fn push_u64_decimal(out: &mut String, mut v: u64) {
    let mut buf = [0u8; 20];
    let mut i = buf.len();
    loop {
        i -= 1;
        if let Some(slot) = buf.get_mut(i) {
            *slot = b'0' + u8::try_from(v % 10).unwrap_or(0);
        }
        v /= 10;
        if v == 0 {
            break;
        }
    }
    if let Some(digits) = buf.get(i..).and_then(|b| core::str::from_utf8(b).ok()) {
        out.push_str(digits);
    }
}

/// Reads and parses the ledger; `None` when it is missing or untrusted.
fn read_ledger(dir: BorrowedFd<'_>) -> Option<BTreeMap<ContainerId, LedgerEntry>> {
    let fd = rustix::fs::openat(
        dir,
        LEDGER_FILE,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    let st = rustix::fs::fstat(&fd).ok()?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
        || st.st_uid != rustix::process::geteuid().as_raw()
        || st.st_mode & 0o022 != 0
    {
        return None;
    }
    let mut text = String::new();
    File::from(fd)
        .take(MAX_LEDGER_BYTES)
        .read_to_string(&mut text)
        .ok()?;
    Some(parse_ledger(&text))
}

/// Parses a ledger body. A wrong header yields nothing; a malformed line is
/// skipped (that container stays *unknown*); R5 P1-5: a trailing line that
/// is not `\n`-terminated (a torn write) is discarded.
#[must_use]
pub fn parse_ledger(text: &str) -> BTreeMap<ContainerId, LedgerEntry> {
    let mut modes = BTreeMap::new();
    let Some(body) = text.strip_prefix(LEDGER_HEADER) else {
        return modes;
    };
    for line in body.split_inclusive('\n') {
        let Some(line) = line.strip_suffix('\n') else {
            continue; // unterminated tail
        };
        let mut f = line.split('\t');
        let (Some(id), Some(ns), Some(mode), None) = (f.next(), f.next(), f.next(), f.next())
        else {
            continue;
        };
        let ns = (!ns.is_empty() && ns.bytes().all(|b| b.is_ascii_digit()))
            .then(|| ns.parse::<u64>().ok())
            .flatten();
        if let (Some(id), Some(created_ns), Some(mode)) =
            (ContainerId::new(id), ns, Isolation::parse(mode))
        {
            modes.insert(id, LedgerEntry { created_ns, mode });
        }
    }
    modes
}

/// R4 P1-1: refuses to `what` (launch / exec into) a container whose
/// creating mode `created` is stronger than the `active` mode — or, under
/// `--isolation none`, unknown (a legacy record): `none` would skip the
/// capability drop and every namespace the container was confined by.
///
/// # Errors
/// `FailedPrecondition` naming both modes; the container must be recreated.
pub fn refuse_isolation_downgrade(
    created: Option<Isolation>,
    active: Isolation,
    what: &str,
) -> Result<(), ApiErr> {
    match (created, active) {
        (_, Isolation::Full) | (Some(Isolation::None), Isolation::None) => Ok(()),
        (Some(Isolation::Full), Isolation::None) => Err(api_err(
            ErrorCode::FailedPrecondition,
            format!(
                "refusing to {what} container: it was created under --isolation full, but \
                 this runtime runs --isolation none (no capability drop, no namespaces); \
                 recreate it"
            ),
        )),
        (None, Isolation::None) => Err(api_err(
            ErrorCode::FailedPrecondition,
            format!(
                "refusing to {what} container: its original isolation mode is unknown \
                 (no isolation ledger entry for this container instance) and this runtime \
                 runs --isolation none; recreate it"
            ),
        )),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn cid(s: &str) -> ContainerId {
        ContainerId::new(s).unwrap()
    }

    fn e(created_ns: u64, mode: Isolation) -> LedgerEntry {
        LedgerEntry { created_ns, mode }
    }

    fn rec(created_ns: u64) -> crate::journal::ContainerRec {
        crate::journal::ContainerRec {
            spec: crate::api::ContainerSpec::default(),
            state: crate::api::ContainerState::Created,
            pid: 0,
            created_ns,
            started_ns: 0,
            exit: None,
            log_incomplete: false,
            as_of: 0,
        }
    }

    fn tmp(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "rk-isoledger-{tag}-{}-{}",
            std::process::id(),
            crate::util::now_ns()
        ))
    }

    #[test]
    fn downgrade_matrix() {
        use Isolation::{Full, None as Off};
        for created in [Some(Full), Some(Off), None] {
            assert!(refuse_isolation_downgrade(created, Full, "launch").is_ok());
        }
        assert!(refuse_isolation_downgrade(Some(Off), Off, "launch").is_ok());
        let (code, msg) = refuse_isolation_downgrade(Some(Full), Off, "exec into").unwrap_err();
        assert_eq!(code, ErrorCode::FailedPrecondition);
        assert!(msg.contains("exec into") && msg.contains("created under --isolation full"));
        let (code, msg) = refuse_isolation_downgrade(None, Off, "launch").unwrap_err();
        assert_eq!(code, ErrorCode::FailedPrecondition);
        assert!(msg.contains("unknown") && msg.contains("recreate"), "{msg}");
    }

    #[test]
    fn parse_is_strict_and_fails_toward_unknown() {
        let m = parse_ledger(
            "rk-isolation-ledger v2\na\t1\tfull\nb\t22\tnone\nc\t3\tbogus\nd\t\tfull\n\
             e\t-1\tnone\nf\t+5\tnone\ng\t4\tnone\textra\n../x\t5\tnone\nh 6 none\n",
        );
        assert_eq!(m.len(), 2, "{m:?}");
        assert_eq!(m.get(&cid("a")), Some(&e(1, Isolation::Full)));
        assert_eq!(m.get(&cid("b")), Some(&e(22, Isolation::None)));
        // The legacy v1 format (no created_ns binding) is never read.
        assert!(parse_ledger("rk-isolation-ledger v1\nnone a\n").is_empty());
        assert!(parse_ledger("").is_empty());
    }

    /// R5 P1-5 (b): a torn, unterminated tail (`foo` cut from
    /// `foobar\t…\tnone\n`) is discarded and leaves `foo`'s own entry as it
    /// was — it can never overwrite a shorter id's entry.
    #[test]
    fn unterminated_trailing_line_is_discarded() {
        let full = "rk-isolation-ledger v2\nfoo\t7\tfull\nfoobar\t9\tnone\n";
        let m = parse_ledger(full);
        assert_eq!(m.get(&cid("foo")), Some(&e(7, Isolation::Full)));
        for cut in ["foo", "foobar\t9", "foobar\t9\tnone", "foo\t7\tnone"] {
            let torn = format!("rk-isolation-ledger v2\nfoo\t7\tfull\n{cut}");
            let m = parse_ledger(&torn);
            assert_eq!(m.len(), 1, "{cut:?}: {m:?}");
            assert_eq!(m.get(&cid("foo")), Some(&e(7, Isolation::Full)), "{cut:?}");
        }
    }

    /// R5 P1-5 (a): an entry applies only to the container instance with
    /// the same `created_ns`; one left by an earlier container that reused
    /// the id is unknown (refused under `none`) and pruned at load.
    #[test]
    fn mismatched_created_ns_is_unknown_and_refused_under_none() {
        let dir = tmp("ns");
        let pin = crate::journal::prepare_private_dir(&dir).unwrap();
        let mut state = State::default();
        let mut l = IsolationLedger::load_at(pin.as_fd(), &state).unwrap();
        l.record(cid("c"), 100, Isolation::None).unwrap();
        assert_eq!(l.mode_of(&cid("c"), 100), Some(Isolation::None));
        assert_eq!(l.mode_of(&cid("c"), 101), None, "other instance");
        assert!(
            refuse_isolation_downgrade(l.mode_of(&cid("c"), 101), Isolation::None, "exec into")
                .is_err()
        );
        // The journaled `c` is a NEWER instance (reused id): stale entry pruned.
        state.containers.insert(cid("c"), rec(200));
        let l = IsolationLedger::load_at(pin.as_fd(), &state).unwrap();
        assert_eq!(l.mode_of(&cid("c"), 200), None);
        assert_eq!(l.mode_of(&cid("c"), 100), None, "pruned");
        let (code, _) =
            refuse_isolation_downgrade(l.mode_of(&cid("c"), 200), Isolation::None, "launch")
                .unwrap_err();
        assert_eq!(code, ErrorCode::FailedPrecondition);
        assert_eq!(
            std::fs::read_to_string(dir.join(LEDGER_FILE)).unwrap(),
            LEDGER_HEADER
        );
        drop(std::fs::remove_dir_all(&dir));
    }

    #[test]
    fn record_forget_reload_and_prune() {
        let dir = tmp("rt");
        let pin = crate::journal::prepare_private_dir(&dir).unwrap();
        let mut state = State::default();
        let mut l = IsolationLedger::load_at(pin.as_fd(), &state).unwrap();
        assert_eq!(l.mode_of(&cid("a"), 1), None);
        l.record(cid("a"), 1, Isolation::Full).unwrap();
        l.record(cid("b"), 2, Isolation::None).unwrap();
        l.record(cid("gone"), 3, Isolation::None).unwrap();
        let text = std::fs::read_to_string(dir.join(LEDGER_FILE)).unwrap();
        assert_eq!(
            text,
            "rk-isolation-ledger v2\na\t1\tfull\nb\t2\tnone\ngone\t3\tnone\n"
        );
        // Reload against a state holding `a` and `b` only: `gone` is pruned.
        state.containers.insert(cid("a"), rec(1));
        state.containers.insert(cid("b"), rec(2));
        let mut l = IsolationLedger::load_at(pin.as_fd(), &state).unwrap();
        assert_eq!(l.mode_of(&cid("a"), 1), Some(Isolation::Full));
        assert_eq!(l.mode_of(&cid("b"), 2), Some(Isolation::None));
        assert_eq!(l.mode_of(&cid("gone"), 3), None);
        let text = std::fs::read_to_string(dir.join(LEDGER_FILE)).unwrap();
        assert_eq!(text, "rk-isolation-ledger v2\na\t1\tfull\nb\t2\tnone\n");
        l.forget(&cid("a"));
        let l = IsolationLedger::load_at(pin.as_fd(), &state).unwrap();
        assert_eq!(l.mode_of(&cid("a"), 1), None, "forgotten -> unknown");
        // A group/world-writable ledger is untrusted: everything unknown.
        std::fs::write(
            dir.join(LEDGER_FILE),
            "rk-isolation-ledger v2\na\t1\tnone\n",
        )
        .unwrap();
        std::fs::set_permissions(
            dir.join(LEDGER_FILE),
            std::os::unix::fs::PermissionsExt::from_mode(0o622),
        )
        .unwrap();
        let l = IsolationLedger::load_at(pin.as_fd(), &state).unwrap();
        assert_eq!(l.mode_of(&cid("a"), 1), None);
        assert!(!dir.join(LEDGER_TMP).exists(), "no temp left behind");
        drop(std::fs::remove_dir_all(&dir));
    }

    /// R5 P1-6: a hard link planted at the temp name (pointing at another
    /// file) is unlinked, never truncated or written through; the linked
    /// file keeps its exact contents and the ledger still lands.
    #[test]
    fn hard_link_at_temp_path_is_never_written_through() {
        let dir = tmp("hl");
        let pin = crate::journal::prepare_private_dir(&dir).unwrap();
        let victim = dir.join("victim");
        std::fs::write(&victim, b"precious contents\n").unwrap();
        std::fs::hard_link(&victim, dir.join(LEDGER_TMP)).unwrap();
        let mut l = IsolationLedger::load_at(pin.as_fd(), &State::default()).unwrap();
        l.record(cid("a"), 1, Isolation::Full).unwrap();
        assert_eq!(std::fs::read(&victim).unwrap(), b"precious contents\n");
        assert_eq!(
            std::os::unix::fs::MetadataExt::nlink(&std::fs::metadata(&victim).unwrap()),
            1,
            "the planted link was removed, not reused"
        );
        assert_eq!(
            std::fs::read_to_string(dir.join(LEDGER_FILE)).unwrap(),
            "rk-isolation-ledger v2\na\t1\tfull\n"
        );
        drop(std::fs::remove_dir_all(&dir));
    }

    /// R6 P1-4: a failed directory `fsync` after the rename fails
    /// `record` (and rolls the in-memory entry back), so a start never
    /// launches on a ledger change that may not survive a crash. Fault
    /// injection: an `O_PATH` directory fd still serves `openat` /
    /// `renameat`, but `fsync` on it fails with `EBADF`.
    #[test]
    fn failed_directory_fsync_fails_record() {
        let dir = tmp("dirsync");
        let pin = crate::journal::prepare_private_dir(&dir).unwrap();
        let path_fd = rustix::fs::open(
            &dir,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let mut l = IsolationLedger::load_at(path_fd.as_fd(), &State::default()).unwrap();
        let err = l.record(cid("a"), 1, Isolation::Full).unwrap_err();
        assert_eq!(
            err.raw_os_error(),
            Some(rustix::io::Errno::BADF.raw_os_error()),
            "{err}"
        );
        assert_eq!(l.mode_of(&cid("a"), 1), None, "rolled back in memory");
        // The same change through a regular directory fd succeeds.
        let mut l = IsolationLedger::load_at(pin.as_fd(), &State::default()).unwrap();
        l.record(cid("a"), 1, Isolation::Full).unwrap();
        assert_eq!(l.mode_of(&cid("a"), 1), Some(Isolation::Full));
        drop(std::fs::remove_dir_all(&dir));
    }
}
