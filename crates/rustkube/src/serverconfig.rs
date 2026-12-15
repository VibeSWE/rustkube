//! F-324 R9-7: the server configuration file an install leaves, read,
//! edited and written by the binary alone (install.sh never reads or
//! writes it; it passes `install-service --config PATH
//! [--enable-agent-join]` to the STAGED binary, first with `--check`).
//!
//! - [`prepare`]: the file read ONCE through the checked reader
//!   ([`crate::hostroles::open_input`]: bounded, nonblocking, no symlink,
//!   FIFO or mount), its identity kept; the [`DEFAULT_TEXT`] when absent;
//!   with `enable_join`, [`set_agent_join`] applied. These exact bytes are
//!   what `install-service` validates.
//! - [`install`]: those exact bytes written atomically (a fresh `O_EXCL`
//!   file in the pinned directory, `fsync`, then `renameat`: with
//!   `RENAME_NOREPLACE` when the file was absent, otherwise only while the
//!   name still holds the file read; then the directory `fsync`ed). Bytes
//!   equal to the file's are not written at all.

use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd as _, OwnedFd};
use std::path::{Path, PathBuf};

use rustix::fs::{AtFlags, FileType, Mode, OFlags, RenameFlags};
use rustix::io::Errno;

/// The configuration written when there is none (install.sh's default
/// before R9-7, with the registry example restricted to loopback).
pub const DEFAULT_TEXT: &str = "\
# RustKube server configuration: every key is a `rustkube server` flag
# without the leading `--` (see `rustkube server --help`); a list repeats the
# flag. Apply changes with `systemctl restart rustkube`.
#
# node-name: my-node
# pod-cidr: 10.244.0.0/16
# disable: [metrics-api]
# insecure-registry:
#   - 127.0.0.1:5000
";

/// The comment written above an appended `enable-agent-join: true`.
const JOIN_COMMENT: &str =
    "# Multi-node: rustkube agent workers (new ones also need bootstrap-token-file: PATH).";

/// A file's identity: device and inode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ident {
    dev: u64,
    ino: u64,
}

/// The configuration an install leaves ([`prepare`]).
#[derive(Debug)]
pub struct Prepared {
    /// Where it is installed.
    pub path: PathBuf,
    /// The file as read (`None`: it was absent).
    pub before: Option<(Ident, String)>,
    /// The exact bytes installed and validated.
    pub text: String,
    /// `--enable-agent-join` was applied.
    pub enable_join: bool,
}

impl Prepared {
    /// Whether [`install`] writes anything.
    #[must_use]
    pub fn changes(&self) -> bool {
        self.before.as_ref().is_none_or(|(_, t)| *t != self.text)
    }
}

/// Reads `path` through [`crate::hostroles::open_input`] (once), or takes
/// [`DEFAULT_TEXT`] when it is absent, and applies [`set_agent_join`]
/// when `enable_join`.
///
/// # Errors
/// The file is unsafe (a symlink, FIFO, mount or special file), larger
/// than [`crate::hostroles::INPUT_CAP`], not UTF-8, or unreadable.
pub fn prepare(path: &Path, enable_join: bool) -> Result<Prepared, String> {
    let before = match crate::hostroles::open_input(path) {
        Ok(f) => Some(read_whole(path, f)?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("--config {e}")),
    };
    let base = before.as_ref().map_or(DEFAULT_TEXT, |(_, t)| t.as_str());
    let text = if enable_join {
        set_agent_join(base)
    } else {
        base.to_owned()
    };
    Ok(Prepared {
        path: path.to_path_buf(),
        before,
        text,
        enable_join,
    })
}

fn read_whole(path: &Path, f: std::fs::File) -> Result<(Ident, String), String> {
    let st =
        rustix::fs::fstat(&f).map_err(|e| format!("--config {}: fstat: {e}", path.display()))?;
    let mut text = String::new();
    f.take(crate::hostroles::INPUT_CAP + 1)
        .read_to_string(&mut text)
        .map_err(|e| format!("--config {}: {e}", path.display()))?;
    if u64::try_from(text.len()).unwrap_or(u64::MAX) > crate::hostroles::INPUT_CAP {
        return Err(format!(
            "--config {}: larger than {} bytes (not read)",
            path.display(),
            crate::hostroles::INPUT_CAP
        ));
    }
    Ok((
        Ident {
            dev: st.st_dev,
            ino: st.st_ino,
        },
        text,
    ))
}

/// `text` with `enable-agent-join: true`: a line starting
/// `enable-agent-join:` is replaced (all of them, as install.sh's `sed`
/// did), otherwise the setting is appended under a comment.
#[must_use]
pub fn set_agent_join(text: &str) -> String {
    const KEY: &str = "enable-agent-join:";
    if text.lines().any(|l| l.starts_with(KEY)) {
        let mut out = String::with_capacity(text.len());
        for l in text.split_inclusive('\n') {
            if l.starts_with(KEY) {
                out.push_str("enable-agent-join: true");
                if l.ends_with('\n') {
                    out.push('\n');
                }
            } else {
                out.push_str(l);
            }
        }
        return out;
    }
    let mut out = text.to_owned();
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(JOIN_COMMENT);
    out.push_str("\nenable-agent-join: true\n");
    out
}

/// Installs `p.text` at `p.path` (see the module doc); returns whether it
/// wrote. The directory is created `0755` when missing (never through a
/// symlink).
///
/// # Errors
/// The directory cannot be opened, the file was created, replaced or
/// removed since [`prepare`] read it, or a write fails: the file is left
/// as it was.
pub fn install(p: &Prepared) -> Result<bool, String> {
    if !p.changes() {
        return Ok(false);
    }
    let fail = |why: String| {
        format!(
            "{}: not written ({why}); it is left as it was",
            p.path.display()
        )
    };
    let (Some(parent), Some(name)) = (p.path.parent(), p.path.file_name()) else {
        return Err(fail("not a file path".to_owned()));
    };
    let dir = open_dir(parent).map_err(&fail)?;
    let tmp = format!(".{}.rk-new-{}", name.to_string_lossy(), std::process::id());
    let fd = rustix::fs::openat(
        dir.as_fd(),
        tmp.as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o644),
    )
    .map_err(|e| fail(format!("create {tmp}: {e}")))?;
    let placed = write_then_place(&dir, fd, &tmp, name, p);
    if placed.is_err() {
        // Best effort: the temporary name is ours alone.
        let _unlinked = rustix::fs::unlinkat(dir.as_fd(), tmp.as_str(), AtFlags::empty());
    }
    placed.map_err(fail)?;
    rustix::fs::fsync(&dir).map_err(|e| format!("{}: fsync: {e}", parent.display()))?;
    Ok(true)
}

fn write_then_place(
    dir: &OwnedFd,
    fd: OwnedFd,
    tmp: &str,
    name: &std::ffi::OsStr,
    p: &Prepared,
) -> Result<(), String> {
    // fchmod: the mode is 0644 whatever the umask.
    rustix::fs::fchmod(&fd, Mode::from_raw_mode(0o644)).map_err(|e| format!("fchmod: {e}"))?;
    let mut f = std::fs::File::from(fd);
    f.write_all(p.text.as_bytes())
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("write: {e}"))?;
    match &p.before {
        None => {
            rustix::fs::renameat_with(dir.as_fd(), tmp, dir.as_fd(), name, RenameFlags::NOREPLACE)
                .map_err(|e| match e {
                    Errno::EXIST => "it was created after it was read".to_owned(),
                    e => format!("rename: {e}"),
                })
        }
        Some((id, _)) => {
            // The name must still hold the file read. The residual: a
            // root writer between this check and the rename (install-service
            // holds the host lock; another root process is not excluded).
            match rustix::fs::statat(dir.as_fd(), name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(st)
                    if FileType::from_raw_mode(st.st_mode) == FileType::RegularFile
                        && st.st_dev == id.dev
                        && st.st_ino == id.ino => {}
                Ok(_) => return Err("it was replaced after it was read".to_owned()),
                Err(e) => return Err(format!("it changed after it was read ({e})")),
            }
            rustix::fs::renameat(dir.as_fd(), tmp, dir.as_fd(), name)
                .map_err(|e| format!("rename: {e}"))
        }
    }
}

fn open_dir(dir: &Path) -> Result<OwnedFd, String> {
    match rustix::fs::mkdir(dir, Mode::from_raw_mode(0o755)) {
        Ok(()) | Err(Errno::EXIST) => {}
        Err(e) => return Err(format!("mkdir {}: {e}", dir.display())),
    }
    rustix::fs::open(
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| format!("open {}: {e}", dir.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The edit install.sh's `enable_join` made: replace, else append.
    #[test]
    fn agent_join_is_set_as_the_installer_set_it() {
        assert_eq!(
            set_agent_join("a: 1\nenable-agent-join: false\nb: 2\n"),
            "a: 1\nenable-agent-join: true\nb: 2\n"
        );
        assert_eq!(
            set_agent_join("a: 1"),
            format!("a: 1\n{JOIN_COMMENT}\nenable-agent-join: true\n")
        );
        let once = set_agent_join(DEFAULT_TEXT);
        assert!(once.starts_with(DEFAULT_TEXT), "{once}");
        assert_eq!(set_agent_join(&once), once);
    }

    /// An absent file installs the default with NOREPLACE; a present one
    /// is replaced only while it is the file read; equal bytes are not
    /// written.
    #[test]
    fn the_checked_bytes_are_installed_only_over_the_file_read() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("etc/config.yaml");
        let p = prepare(&path, true).unwrap();
        assert!(p.before.is_none() && p.text.contains("enable-agent-join: true"));
        assert!(install(&p).unwrap());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), p.text);
        let again = prepare(&path, true).unwrap();
        assert!(!again.changes());
        assert!(!install(&again).unwrap());
        let edit = prepare(&path, false).unwrap();
        // Replaced after the read: refused, left as the other writer left it.
        let mut p2 = edit;
        p2.text.push_str("node-name: x\n");
        let other = tmp.path().join("etc/other.yaml");
        std::fs::write(&other, "other: 1\n").unwrap();
        std::fs::rename(&other, &path).unwrap();
        let e = install(&p2).unwrap_err();
        assert!(e.contains("replaced after it was read"), "{e}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "other: 1\n");
        // Created after an absent read: refused.
        let new = tmp.path().join("etc/new.yaml");
        let p3 = prepare(&new, false).unwrap();
        std::fs::write(&new, "late: 1\n").unwrap();
        let e = install(&p3).unwrap_err();
        assert!(e.contains("created after it was read"), "{e}");
        assert_eq!(std::fs::read_to_string(&new).unwrap(), "late: 1\n");
        let leftovers: Vec<_> = std::fs::read_dir(tmp.path().join("etc"))
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().contains(".rk-new-"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }

    /// A FIFO or symlink at the path is refused without blocking.
    #[test]
    fn an_unsafe_config_is_refused_by_the_checked_reader() {
        let tmp = tempfile::tempdir().unwrap();
        let fifo = tmp.path().join("fifo.yaml");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &fifo,
            FileType::Fifo,
            Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        let e = prepare(&fifo, true).unwrap_err();
        assert!(e.contains("not a regular file"), "{e}");
        let link = tmp.path().join("link.yaml");
        std::os::unix::fs::symlink("/etc/hostname", &link).unwrap();
        let e = prepare(&link, true).unwrap_err();
        assert!(e.contains("symlink"), "{e}");
    }
}
