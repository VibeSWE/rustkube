//! R6 P1-2: the per-node `rk-proxy` table **owner marker**, persisted in
//! private node state (`<data-dir>/`[`OWNER_MARKER_FILE`], `0600`).
//!
//! The proxy only ever programs (or deletes) an `inet` table that carries
//! exactly its `NFTA_TABLE_USERDATA` owner marker. A fresh random marker per
//! process would turn a table left in the kernel by a crashed
//! `rustkube-server-single` into a permanently refused `ForeignTable`. The
//! marker is therefore generated once per node (data dir), persisted
//! durably **before** the first table create — under the held
//! [`rk_proxy::rk_proxy_nft::TableOwnership`] lock — and adopted on every
//! later start ([`rk_proxy::ProxyController::with_owner_marker`]): a
//! restarted server resumes its own surviving table, while a table carrying
//! any other (or no) marker is still refused.
//!
//! Persisting: relative to the pinned data-dir fd, `unlinkat` the temp name,
//! `O_CREAT | O_EXCL | O_NOFOLLOW` (`0600`), write, `fsync`, `linkat` to the
//! final name (never clobbers an existing marker; a lost race re-reads it),
//! `unlinkat` the temp name, directory `fsync`. Loading fails closed: a
//! symlink, a non-regular file, a file of another uid or with group/world
//! access, or a malformed marker is an error, never silently replaced.

use std::fs::File;
use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;

use rk_proxy::ProxyController;
use rk_proxy::rk_proxy_nft::{NFT_USERDATA_MAXLEN, NftBackend, OWNER_MARKER_PREFIX};
use rustix::fs::{AtFlags, FileType, Mode, OFlags};
use rustix::io::Errno;

use crate::error::{ServerError, err_io};

/// Marker file name inside `--data-dir`.
pub(crate) const OWNER_MARKER_FILE: &str = "proxy-table-owner.v1";
/// Temp name the marker is written through.
const OWNER_MARKER_TMP: &str = ".proxy-table-owner.v1.tmp";

/// Adopts the node's persisted owner marker into `proxy` (persisting the
/// proxy's fresh marker first when the node has none yet).
///
/// # Errors
/// [`ServerError`] when the marker cannot be loaded, persisted or adopted.
pub(crate) fn adopt_persisted_owner_marker<B: NftBackend>(
    proxy: ProxyController<B>,
    data_dir: &Path,
) -> Result<ProxyController<B>, ServerError> {
    let marker = load_or_persist_owner_marker(data_dir, proxy.applier().owner_marker())?;
    proxy
        .with_owner_marker(marker)
        .map_err(|e| err_io(format!("adopt rk-proxy owner marker: {e}")))
}

/// Returns the marker persisted in `data_dir`; when there is none, durably
/// persists `fresh` first and returns it.
///
/// # Errors
/// [`ServerError`] for an untrusted or malformed persisted marker, an
/// invalid `fresh`, or any I/O failure (including the directory `fsync`).
pub(crate) fn load_or_persist_owner_marker(
    data_dir: &Path,
    fresh: &[u8],
) -> Result<Vec<u8>, ServerError> {
    if !is_valid_marker(fresh) {
        return Err(err_io(
            "refusing to persist a malformed rk-proxy owner marker",
        ));
    }
    let dir = rustix::fs::open(
        data_dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| io_err("open data dir", data_dir, e))?;
    if let Some(marker) = read_marker(dir.as_fd(), data_dir)? {
        return Ok(marker);
    }
    if persist_marker(&dir, fresh).map_err(|e| io_err("persist owner marker in", data_dir, e))? {
        return Ok(fresh.to_vec());
    }
    // Lost a creation race: the winner's marker is the node's marker.
    read_marker(dir.as_fd(), data_dir)?
        .ok_or_else(|| err_io("rk-proxy owner marker vanished after a concurrent create"))
}

fn is_valid_marker(m: &[u8]) -> bool {
    m.starts_with(OWNER_MARKER_PREFIX.as_bytes())
        && m.len() <= NFT_USERDATA_MAXLEN
        && m.iter().all(u8::is_ascii_graphic)
}

/// `Ok(None)` when no marker is persisted yet.
fn read_marker(dir: BorrowedFd<'_>, data_dir: &Path) -> Result<Option<Vec<u8>>, ServerError> {
    let fd = match rustix::fs::openat(
        dir,
        OWNER_MARKER_FILE,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(e) => return Err(io_err("open owner marker in", data_dir, e)),
    };
    let st = rustix::fs::fstat(&fd).map_err(|e| io_err("stat owner marker in", data_dir, e))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
        || st.st_uid != rustix::process::geteuid().as_raw()
        || st.st_mode & 0o077 != 0
    {
        return Err(err_io(format!(
            "rk-proxy owner marker {} must be a private (0600) regular file of this user",
            data_dir.join(OWNER_MARKER_FILE).display()
        )));
    }
    let mut marker = Vec::with_capacity(NFT_USERDATA_MAXLEN);
    File::from(fd)
        .take(NFT_USERDATA_MAXLEN as u64 + 1)
        .read_to_end(&mut marker)
        .map_err(|e| err_io(format!("read rk-proxy owner marker: {e}")))?;
    if !is_valid_marker(&marker) {
        return Err(err_io(format!(
            "rk-proxy owner marker {} is malformed; remove it only together with the \
             proxy's nftables table",
            data_dir.join(OWNER_MARKER_FILE).display()
        )));
    }
    Ok(Some(marker))
}

/// `Ok(true)`: `marker` is now durably the node's marker; `Ok(false)`: a
/// concurrent creator won (nothing of ours left behind).
fn persist_marker(dir: &OwnedFd, marker: &[u8]) -> std::io::Result<bool> {
    // Never open an existing inode at the temp name (a planted hard link is
    // unlinked, never written through).
    // Best effort: absent, or left for the next start to unlink.
    let _unlinked = rustix::fs::unlinkat(dir, OWNER_MARKER_TMP, AtFlags::empty());
    let fd = rustix::fs::openat(
        dir,
        OWNER_MARKER_TMP,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )?;
    let mut f = File::from(fd);
    let linked = f
        .write_all(marker)
        .and_then(|()| f.sync_all())
        .and_then(|()| {
            match rustix::fs::linkat(
                dir,
                OWNER_MARKER_TMP,
                dir,
                OWNER_MARKER_FILE,
                AtFlags::empty(),
            ) {
                Ok(()) => Ok(true),
                Err(Errno::EXIST) => Ok(false),
                Err(e) => Err(e.into()),
            }
        });
    // Best effort: absent, or left for the next start to unlink.
    let _unlinked = rustix::fs::unlinkat(dir, OWNER_MARKER_TMP, AtFlags::empty());
    let linked = linked?;
    rustix::fs::fsync(dir)?;
    Ok(linked)
}

#[cold]
#[inline(never)]
fn io_err(what: &str, path: &Path, e: impl core::fmt::Display) -> ServerError {
    err_io(format!("{what} {}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;
    use std::sync::Arc;

    use rk_proxy::rk_proxy_model::ProxyConfig;
    use rk_proxy::rk_proxy_nft::{
        FakeNftBackend, NftErrorKind, OWNER_MARKER_PREFIX, ProxyNftApplier, TableOwnership,
    };
    use rk_proxy::{ProxyController, ProxyControllerConfig};

    use super::{OWNER_MARKER_FILE, adopt_persisted_owner_marker, load_or_persist_owner_marker};

    const NFPROTO_INET: u8 = 1;

    fn applier(b: &Arc<FakeNftBackend>, table: &str) -> ProxyNftApplier<Arc<FakeNftBackend>> {
        ProxyNftApplier::with_proxy_config(Arc::clone(b), table, &ProxyConfig::for_node("n1"))
            .unwrap()
    }

    fn marker(tag: &str) -> Vec<u8> {
        format!("{OWNER_MARKER_PREFIX}{tag}").into_bytes()
    }

    /// The first start persists its fresh marker (`0600`, exact bytes);
    /// every later start gets that same marker back, whatever it offers.
    #[test]
    fn marker_is_persisted_once_private_and_reloaded() {
        let dir = tempfile::tempdir().unwrap();
        let first = load_or_persist_owner_marker(dir.path(), &marker("a")).unwrap();
        assert_eq!(first, marker("a"));
        let path = dir.path().join(OWNER_MARKER_FILE);
        let meta = std::fs::symlink_metadata(&path).unwrap();
        assert!(meta.file_type().is_file());
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::read(&path).unwrap(), marker("a"));
        let again = load_or_persist_owner_marker(dir.path(), &marker("b")).unwrap();
        assert_eq!(again, marker("a"), "stable per-node marker");
        let leftovers: Vec<_> = std::fs::read_dir(dir.path()).unwrap().collect();
        assert_eq!(leftovers.len(), 1, "no temp file left behind");
    }

    /// Untrusted or malformed persisted markers fail closed (never
    /// silently replaced); a malformed fresh marker is never persisted.
    #[test]
    fn untrusted_or_malformed_marker_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        assert!(load_or_persist_owner_marker(dir.path(), b"not-a-marker").is_err());
        assert!(!dir.path().join(OWNER_MARKER_FILE).exists());

        let path = dir.path().join(OWNER_MARKER_FILE);
        std::fs::write(&path, b"garbage\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(load_or_persist_owner_marker(dir.path(), &marker("a")).is_err());

        std::fs::write(&path, marker("x")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_or_persist_owner_marker(dir.path(), &marker("a")).is_err());

        std::fs::remove_file(&path).unwrap();
        let target = dir.path().join("elsewhere");
        std::fs::write(&target, marker("x")).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();
        assert!(load_or_persist_owner_marker(dir.path(), &marker("a")).is_err());
    }

    /// The controller wiring: a restarted proxy adopts the persisted marker
    /// in place of its fresh one.
    #[test]
    fn controller_adopts_the_persisted_marker() {
        let dir = tempfile::tempdir().unwrap();
        let b = Arc::new(FakeNftBackend::new());
        let first =
            ProxyController::new(ProxyControllerConfig::for_node("n1"), Arc::clone(&b)).unwrap();
        let first = adopt_persisted_owner_marker(first, dir.path()).unwrap();
        let persisted = first.applier().owner_marker().to_vec();
        drop(first);
        let second =
            ProxyController::new(ProxyControllerConfig::for_node("n1"), Arc::clone(&b)).unwrap();
        assert_ne!(second.applier().owner_marker(), persisted.as_slice());
        let second = adopt_persisted_owner_marker(second, dir.path()).unwrap();
        assert_eq!(second.applier().owner_marker(), persisted.as_slice());
    }

    /// R6 P1-2: a crash leaves the programmed table in the kernel; a restart
    /// on the same data dir loads the persisted marker and re-adopts the
    /// table (programs and finally deletes it) without `ForeignTable`, while
    /// a table carrying a different marker is still refused untouched.
    #[test]
    fn crash_restart_readopts_own_table_and_still_refuses_foreign() {
        let dir = tempfile::tempdir().unwrap();
        let t = format!("rk_r6own_{}", std::process::id());
        let b = Arc::new(FakeNftBackend::new());

        // First run: persist before the first create, then program.
        let first = applier(&b, &t);
        let m = load_or_persist_owner_marker(dir.path(), first.owner_marker()).unwrap();
        let mut first = first.with_owner_marker(m.clone()).unwrap();
        first.bootstrap().unwrap();
        assert!(first.owns_programmed_table());
        drop(first); // crash: no teardown, the table survives

        // Without the persisted marker the survivor is foreign.
        let mut stranger = applier(&b, &t);
        assert_eq!(
            stranger.bootstrap().unwrap_err().kind(),
            NftErrorKind::ForeignTable
        );

        // Restart on the same data dir: re-adopted cleanly.
        let restarted = applier(&b, &t);
        assert_ne!(restarted.owner_marker(), m.as_slice());
        let m2 = load_or_persist_owner_marker(dir.path(), restarted.owner_marker()).unwrap();
        assert_eq!(m2, m);
        let mut restarted = restarted.with_owner_marker(m2).unwrap();
        restarted.bootstrap().unwrap();
        assert!(restarted.owns_programmed_table());
        restarted.bootstrap().unwrap();
        let own = TableOwnership::acquire(&t).unwrap();
        assert!(restarted.teardown_owned(&own).unwrap().is_some());
        assert!(
            !b.state_snapshot()
                .tables
                .contains_key(&(NFPROTO_INET, t.clone()))
        );
        drop(own);

        // A same-named table with a different marker is still refused.
        b.seed_foreign_table(NFPROTO_INET, &t, Some(marker("someone-else")));
        let before = b.state_snapshot();
        let m3 = load_or_persist_owner_marker(dir.path(), &marker("fresh")).unwrap();
        let mut again = applier(&b, &t).with_owner_marker(m3).unwrap();
        assert_eq!(
            again.bootstrap().unwrap_err().kind(),
            NftErrorKind::ForeignTable
        );
        assert_eq!(b.state_snapshot(), before, "foreign table untouched");
    }
}
