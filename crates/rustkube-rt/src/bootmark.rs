//! F-340: the **boot mark** — the kernel boot id the journal's sandboxes and
//! containers were recorded in.
//!
//! Namespaces and processes never survive a reboot, but a run dir on
//! persistent storage (`--runtime-socket` under a data dir) keeps the journal
//! and the sandbox pin *files* (their nsfs bind mounts are gone). A journal
//! replayed in another boot therefore describes only dead objects: every
//! sandbox is journaled stopped and torn down, every container is already
//! lost (the fresh anchor has no entry for it). The boot rule never relies on
//! probing each object; the per-pin check ([`crate::launch::verify_sandbox_pins_at`])
//! is the second, independent layer.
//!
//! A sidecar next to the journal (like [`crate::isoledger`]) so the journal,
//! snapshot and API wire formats stay byte-for-byte unchanged and an older
//! binary still opens the journal.
//!
//! ## On-disk format (`<journal dir>/boot.v1`, `0600`)
//!
//! [`BOOT_HEADER`], then the boot id and `\n`. Rewritten through
//! [`BOOT_TMP`]: `unlinkat`, `O_CREAT | O_EXCL | O_NOFOLLOW`, write, `fsync`,
//! `renameat`, directory `fsync` — a failed step fails rt startup (before the
//! API is served), so no sandbox is ever created in a boot the mark does not
//! name. Anything unreadable or malformed is [`BootCheck::Unknown`]: the boot
//! rule is then not applied (never a guess that kills live state).

use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::BorrowedFd;

use rustix::fs::{AtFlags, FileType, Mode, OFlags};

/// Mark file name inside the journal directory.
pub const BOOT_FILE: &str = "boot.v1";
/// Temp file the mark is rewritten through.
pub const BOOT_TMP: &str = "boot.v1.tmp";
/// First line of the mark file.
pub const BOOT_HEADER: &str = "rk-boot-mark v1\n";
/// The kernel's per-boot random id.
pub const BOOT_ID_PATH: &str = "/proc/sys/kernel/random/boot_id";
/// Read bound (header + a 36-byte uuid + `\n`).
const MAX_BOOT_BYTES: u64 = 256;

/// What the recorded mark says about the journal's objects.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BootCheck {
    /// Recorded in this boot.
    Same,
    /// Recorded in another boot (`recorded`): every journaled sandbox and
    /// container is dead.
    Other {
        /// The recorded boot id.
        recorded: String,
    },
    /// No mark (a journal written by an older binary, or a fresh run dir).
    Unrecorded,
    /// The mark or this boot's id cannot be read or trusted: the boot rule
    /// is not applied.
    Unknown(String),
}

/// A plausible boot id: a 36-character lowercase uuid.
#[must_use]
pub fn valid_boot_id(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_digit() || (b'a'..=b'f').contains(&b),
        })
}

/// This boot's id ([`BOOT_ID_PATH`]).
///
/// # Errors
/// Unreadable, or not a [`valid_boot_id`].
pub fn current_boot_id() -> io::Result<String> {
    let raw = std::fs::read_to_string(BOOT_ID_PATH)?;
    let id = raw.trim();
    if valid_boot_id(id) {
        Ok(id.to_owned())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{BOOT_ID_PATH}: not a boot id: {id:?}"),
        ))
    }
}

/// Parses a mark body: the boot id, or `None` for anything malformed (a
/// wrong header, a torn or extra line, an invalid id).
#[must_use]
pub fn parse_mark(text: &str) -> Option<&str> {
    let id = text.strip_prefix(BOOT_HEADER)?.strip_suffix('\n')?;
    valid_boot_id(id).then_some(id)
}

/// Compares the mark in the journal directory `dir` with `current` (this
/// boot's id, or why it is unreadable).
#[must_use]
pub fn check(dir: BorrowedFd<'_>, current: Result<&str, &str>) -> BootCheck {
    let text = match read_mark(dir) {
        Ok(None) => return BootCheck::Unrecorded,
        Ok(Some(t)) => t,
        Err(e) => return BootCheck::Unknown(format!("{BOOT_FILE}: {e}")),
    };
    let Some(recorded) = parse_mark(&text) else {
        return BootCheck::Unknown(format!("{BOOT_FILE}: malformed"));
    };
    match current {
        Err(why) => BootCheck::Unknown(why.to_owned()),
        Ok(now) if now == recorded => BootCheck::Same,
        Ok(_) => BootCheck::Other {
            recorded: recorded.to_owned(),
        },
    }
}

/// Reads the mark: `Ok(None)` when absent; an error when it exists but is
/// not our private regular file or cannot be read.
fn read_mark(dir: BorrowedFd<'_>) -> io::Result<Option<String>> {
    let fd = match rustix::fs::openat(
        dir,
        BOOT_FILE,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let st = rustix::fs::fstat(&fd)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
        || st.st_uid != rustix::process::geteuid().as_raw()
        || st.st_mode & 0o022 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "not a private regular file of ours",
        ));
    }
    let mut text = String::new();
    File::from(fd)
        .take(MAX_BOOT_BYTES)
        .read_to_string(&mut text)?;
    Ok(Some(text))
}

/// Durably records `boot` as the journal's boot (the
/// [`crate::isoledger`] rewrite pattern: never writes through an existing
/// inode at the temp name; a failed directory `fsync` fails the record).
///
/// # Errors
/// An invalid id or any failed step.
pub fn record(dir: BorrowedFd<'_>, boot: &str) -> io::Result<()> {
    if !valid_boot_id(boot) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a boot id"));
    }
    let _ignored = rustix::fs::unlinkat(dir, BOOT_TMP, AtFlags::empty());
    let fd = rustix::fs::openat(
        dir,
        BOOT_TMP,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )?;
    let mut f = File::from(fd);
    let res = f
        .write_all(format!("{BOOT_HEADER}{boot}\n").as_bytes())
        .and_then(|()| f.sync_all())
        .and_then(|()| {
            rustix::fs::renameat(dir, BOOT_TMP, dir, BOOT_FILE).map_err(io::Error::from)
        });
    if let Err(e) = res {
        let _ignored = rustix::fs::unlinkat(dir, BOOT_TMP, AtFlags::empty());
        return Err(e);
    }
    rustix::fs::fsync(dir)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsFd as _;

    const A: &str = "0f6c3b8e-1d2a-4c55-9e7f-0123456789ab";
    const B: &str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";

    fn tmp(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "rk-bootmark-{tag}-{}-{}",
            std::process::id(),
            crate::util::now_ns()
        ))
    }

    #[test]
    fn ids_and_bodies_are_strict() {
        assert!(valid_boot_id(A));
        assert!(!valid_boot_id(&A.to_uppercase()));
        assert!(!valid_boot_id(&A[..35]));
        assert!(!valid_boot_id("0f6c3b8e-1d2a-4c55-9e7f+0123456789ab"));
        assert_eq!(parse_mark(&format!("{BOOT_HEADER}{A}\n")), Some(A));
        assert_eq!(parse_mark(&format!("{BOOT_HEADER}{A}")), None, "torn");
        assert_eq!(parse_mark(&format!("{BOOT_HEADER}{A}\n{B}\n")), None);
        assert_eq!(parse_mark(&format!("rk-boot-mark v2\n{A}\n")), None);
        if let Ok(now) = current_boot_id() {
            assert!(valid_boot_id(&now), "{now}");
        }
    }

    #[test]
    fn unrecorded_same_other_unknown() {
        let dir = tmp("check");
        let pin = crate::journal::prepare_private_dir(&dir).unwrap();
        assert_eq!(check(pin.as_fd(), Ok(A)), BootCheck::Unrecorded);
        record(pin.as_fd(), A).unwrap();
        assert_eq!(check(pin.as_fd(), Ok(A)), BootCheck::Same);
        assert_eq!(
            check(pin.as_fd(), Ok(B)),
            BootCheck::Other {
                recorded: A.to_owned()
            }
        );
        assert!(matches!(
            check(pin.as_fd(), Err("unreadable")),
            BootCheck::Unknown(_)
        ));
        record(pin.as_fd(), B).unwrap();
        assert_eq!(check(pin.as_fd(), Ok(B)), BootCheck::Same);
        assert!(!dir.join(BOOT_TMP).exists());
        std::fs::write(dir.join(BOOT_FILE), "garbage").unwrap();
        assert!(matches!(check(pin.as_fd(), Ok(B)), BootCheck::Unknown(_)));
        assert!(record(pin.as_fd(), "nope").is_err());
        drop(std::fs::remove_dir_all(&dir));
    }

    /// A hard link planted at the temp name is unlinked, never written through.
    #[test]
    fn planted_temp_link_is_never_written_through() {
        let dir = tmp("link");
        let pin = crate::journal::prepare_private_dir(&dir).unwrap();
        let victim = dir.join("victim");
        std::fs::write(&victim, "keep").unwrap();
        std::fs::hard_link(&victim, dir.join(BOOT_TMP)).unwrap();
        record(pin.as_fd(), A).unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep");
        assert_eq!(check(pin.as_fd(), Ok(A)), BootCheck::Same);
        drop(std::fs::remove_dir_all(&dir));
    }
}
