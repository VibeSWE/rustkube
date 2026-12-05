//! R4 P1-1: the durable per-container **isolation ledger** — the
//! `--isolation` mode each container was created under.
//!
//! A spec alone cannot tell how strongly a container was confined: under
//! `--isolation full` even an empty-rootfs, uid/gid 0, no-groups,
//! `capabilities = 0` container drops every capability and joins its pod's
//! namespaces, while `--isolation none` runs the very same spec as a plain,
//! fully privileged host process. So the creating mode is persisted next to
//! the journal and every start **and** exec refuses an active mode weaker
//! than it ([`refuse_isolation_downgrade`]). A container with no ledger
//! entry (a record journaled before the ledger existed, or one whose entry
//! was lost) has an **unknown** mode and is refused under `--isolation
//! none` until it is recreated.
//!
//! The ledger is a sidecar file so the journal / snapshot / API wire formats
//! (and the exact `722d2ae` / `127db85` legacy record decoding) stay
//! byte-for-byte unchanged.
//!
//! ## On-disk format (`<journal dir>/isolation.v1`, `0600`)
//!
//! [`LEDGER_HEADER`], then one `<mode> <container id>\n` line per container
//! (`mode` = [`Isolation::as_arg`]). It is rewritten whole (temp file +
//! `renameat`, relative to the pinned journal directory fd) on every change.
//! Like journal appends it is not `fsync`ed: anything lost (a torn or
//! missing file, an unparsable line) only ever turns an entry into
//! *unknown*, which is stricter, never weaker.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::fs::{FileType, Mode, OFlags};

use crate::api::ErrorCode;
use crate::ids::ContainerId;
use crate::journal::State;
use crate::launch::Isolation;
use crate::supervise::{ApiErr, api_err};

/// Ledger file name inside the journal directory.
pub const LEDGER_FILE: &str = "isolation.v1";
/// Temp file the ledger is rewritten through.
const LEDGER_TMP: &str = "isolation.v1.tmp";
/// First line of the ledger file.
pub const LEDGER_HEADER: &str = "rk-isolation-ledger v1\n";
/// Read bound (a ledger line is at most ~70 bytes per container).
const MAX_LEDGER_BYTES: u64 = 16 * 1024 * 1024;

/// The creating `--isolation` mode of every container (see module docs).
#[derive(Debug)]
pub struct IsolationLedger {
    dir: OwnedFd,
    modes: BTreeMap<ContainerId, Isolation>,
}

impl IsolationLedger {
    /// Loads the ledger from the pinned journal directory `dir`, dropping
    /// entries for containers `state` no longer holds. A missing, foreign
    /// (not a private regular file of our euid) or malformed ledger yields no
    /// entries — every container is then *unknown*, which only refuses more.
    ///
    /// # Errors
    /// The directory fd cannot be duplicated.
    pub fn load_at(dir: BorrowedFd<'_>, state: &State) -> io::Result<Self> {
        let dir = dir.try_clone_to_owned()?;
        let mut modes = read_ledger(dir.as_fd()).unwrap_or_default();
        let before = modes.len();
        modes.retain(|id, _| state.containers.contains_key(id));
        let ledger = Self { dir, modes };
        if ledger.modes.len() != before {
            // Best effort: a stale entry is harmless (a create overwrites it).
            let _ = ledger.persist();
        }
        Ok(ledger)
    }

    /// The mode `id` was created under; `None` = unknown (legacy).
    #[must_use]
    pub fn mode_of(&self, id: &ContainerId) -> Option<Isolation> {
        self.modes.get(id).copied()
    }

    /// Durably records that `id` is being created under `iso` (called
    /// **before** its `ContainerCreated` is journaled, so a journaled
    /// container never lacks the entry its creator wrote).
    ///
    /// # Errors
    /// The ledger could not be rewritten (nothing changes in memory).
    pub fn record(&mut self, id: ContainerId, iso: Isolation) -> io::Result<()> {
        let prev = self.modes.insert(id, iso);
        self.persist().inspect_err(|_| {
            match prev {
                Some(p) => self.modes.insert(id, p),
                None => self.modes.remove(&id),
            };
        })
    }

    /// Drops `id`'s entry (container removed). Best effort: a stale entry
    /// on disk is pruned at the next load and overwritten by a re-create.
    pub fn forget(&mut self, id: &ContainerId) {
        if self.modes.remove(id).is_some() {
            let _ = self.persist();
        }
    }

    /// The serialized ledger.
    #[must_use]
    pub fn encode(&self) -> String {
        let mut s = String::with_capacity(LEDGER_HEADER.len() + self.modes.len() * 72);
        s.push_str(LEDGER_HEADER);
        for (id, m) in &self.modes {
            s.push_str(m.as_arg());
            s.push(' ');
            s.push_str(id.as_str());
            s.push('\n');
        }
        s
    }

    fn persist(&self) -> io::Result<()> {
        let fd = rustix::fs::openat(
            &self.dir,
            LEDGER_TMP,
            OFlags::WRONLY | OFlags::CREATE | OFlags::TRUNC | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )?;
        File::from(fd).write_all(self.encode().as_bytes())?;
        rustix::fs::renameat(&self.dir, LEDGER_TMP, &self.dir, LEDGER_FILE)?;
        Ok(())
    }
}

/// Reads and parses the ledger; `None` when it is missing or untrusted.
fn read_ledger(dir: BorrowedFd<'_>) -> Option<BTreeMap<ContainerId, Isolation>> {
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
/// skipped (that container stays *unknown*).
#[must_use]
pub fn parse_ledger(text: &str) -> BTreeMap<ContainerId, Isolation> {
    let mut modes = BTreeMap::new();
    let Some(body) = text.strip_prefix(LEDGER_HEADER) else {
        return modes;
    };
    for line in body.split_terminator('\n') {
        let Some((mode, id)) = line.split_once(' ') else {
            continue;
        };
        if let (Some(mode), Some(id)) = (Isolation::parse(mode), ContainerId::new(id)) {
            modes.insert(id, mode);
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
                 (journaled before the isolation ledger) and this runtime runs \
                 --isolation none; recreate it"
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
        let m = parse_ledger("rk-isolation-ledger v1\nfull a\nnone b\nbogus c\nfull\nfull ../x\n");
        assert_eq!(m.len(), 2);
        assert_eq!(m.get(&cid("a")), Some(&Isolation::Full));
        assert_eq!(m.get(&cid("b")), Some(&Isolation::None));
        assert!(parse_ledger("rk-isolation-ledger v2\nfull a\n").is_empty());
        assert!(parse_ledger("").is_empty());
    }

    #[test]
    fn record_forget_reload_and_prune() {
        let dir = std::env::temp_dir().join(format!(
            "rk-isoledger-{}-{}",
            std::process::id(),
            crate::util::now_ns()
        ));
        let pin = crate::journal::prepare_private_dir(&dir).unwrap();
        let mut state = State::default();
        let mut l = IsolationLedger::load_at(pin.as_fd(), &state).unwrap();
        assert_eq!(l.mode_of(&cid("a")), None);
        l.record(cid("a"), Isolation::Full).unwrap();
        l.record(cid("b"), Isolation::None).unwrap();
        l.record(cid("gone"), Isolation::None).unwrap();
        let text = std::fs::read_to_string(dir.join(LEDGER_FILE)).unwrap();
        assert_eq!(text, "rk-isolation-ledger v1\nfull a\nnone b\nnone gone\n");
        // Reload against a state holding `a` and `b` only: `gone` is pruned.
        for id in ["a", "b"] {
            state.containers.insert(
                cid(id),
                crate::journal::ContainerRec {
                    spec: crate::api::ContainerSpec::default(),
                    state: crate::api::ContainerState::Created,
                    pid: 0,
                    created_ns: 0,
                    started_ns: 0,
                    exit: None,
                    log_incomplete: false,
                    as_of: 0,
                },
            );
        }
        let mut l = IsolationLedger::load_at(pin.as_fd(), &state).unwrap();
        assert_eq!(l.mode_of(&cid("a")), Some(Isolation::Full));
        assert_eq!(l.mode_of(&cid("b")), Some(Isolation::None));
        assert_eq!(l.mode_of(&cid("gone")), None);
        let text = std::fs::read_to_string(dir.join(LEDGER_FILE)).unwrap();
        assert_eq!(text, "rk-isolation-ledger v1\nfull a\nnone b\n");
        l.forget(&cid("a"));
        let l = IsolationLedger::load_at(pin.as_fd(), &state).unwrap();
        assert_eq!(l.mode_of(&cid("a")), None, "forgotten -> unknown");
        // A group/world-writable ledger is untrusted: everything unknown.
        std::fs::write(dir.join(LEDGER_FILE), "rk-isolation-ledger v1\nnone a\n").unwrap();
        std::fs::set_permissions(
            dir.join(LEDGER_FILE),
            std::os::unix::fs::PermissionsExt::from_mode(0o622),
        )
        .unwrap();
        let l = IsolationLedger::load_at(pin.as_fd(), &state).unwrap();
        assert_eq!(l.mode_of(&cid("a")), None);
        drop(std::fs::remove_dir_all(&dir));
    }
}
