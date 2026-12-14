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
//! Persisting: relative to the pinned data-dir fd, create a temp file under
//! a name unique to this writer (R7 P1-3: pid + per-process counter +
//! clock nanos, `O_CREAT | O_EXCL | O_NOFOLLOW`, `0600`; concurrent
//! first-starts never share, unlink or link each other's temp file), write,
//! `fsync`, `linkat` to the final name (never clobbers an existing marker;
//! a lost race unlinks its own temp file and returns the validated winning
//! marker), `unlinkat` its own temp name, directory `fsync`. Loading fails
//! closed: a symlink, a FIFO or other non-regular file (opened
//! `O_NONBLOCK`, so it cannot stall startup), a file of another uid or with
//! group/world access, or a malformed marker is an error, never silently
//! replaced.
//!
//! Shared by every `rk-proxy` host: the embedded node of
//! `rustkube-server-single` and the `rustkube agent` worker
//! (`rustkube::agent`), each under its own `--data-dir`.

use std::fs::File;
use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use rk_proxy::ProxyController;
use rk_proxy::rk_proxy_model::ProxyConfig;
use rk_proxy::rk_proxy_nft::{
    NFT_USERDATA_MAXLEN, NftBackend, NftError, OWNER_MARKER_PREFIX, OwnedTeardown, ProxyNftApplier,
    TableOwnership,
};
use rustix::fs::{AtFlags, FileType, Mode, OFlags};
use rustix::io::Errno;

use crate::error::{ServerError, err_io};

/// Marker file name inside `--data-dir`.
pub const OWNER_MARKER_FILE: &str = "proxy-table-owner.v1";
/// Prefix of the per-writer temp names the marker is written through
/// ([`temp_name`]).
const OWNER_MARKER_TMP_PREFIX: &str = ".proxy-table-owner.v1.tmp.";
/// Bound on fresh temp names tried when one is unexpectedly taken.
const TEMP_NAME_ATTEMPTS: usize = 16;

/// R7 P1-3: a temp name unique to this writer — pid, a per-process
/// counter and the clock's nanoseconds — so concurrent creators (threads
/// or processes) never open, link or unlink each other's temp file.
fn temp_name() -> String {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    format!(
        "{OWNER_MARKER_TMP_PREFIX}{}.{seq}.{nanos:08x}",
        std::process::id()
    )
}

/// Adopts the node's persisted owner marker into `proxy` (persisting the
/// proxy's fresh marker first when the node has none yet).
///
/// # Errors
/// [`ServerError`] when the marker cannot be loaded, persisted or adopted.
pub fn adopt_persisted_owner_marker<B: NftBackend>(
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
pub fn load_or_persist_owner_marker(data_dir: &Path, fresh: &[u8]) -> Result<Vec<u8>, ServerError> {
    load_or_persist_with(data_dir, fresh, &|| {})
}

/// [`load_or_persist_owner_marker`] calling `before_link` between the
/// durable temp-file write and its `linkat` (tests interleave racing
/// creators there).
fn load_or_persist_with(
    data_dir: &Path,
    fresh: &[u8],
    before_link: &dyn Fn(),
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
    if persist_marker(&dir, fresh, before_link)
        .map_err(|e| io_err("persist owner marker in", data_dir, e))?
    {
        return Ok(fresh.to_vec());
    }
    // Lost a creation race (our own temp file is already unlinked): the
    // winner's published, validated marker is the node's marker — never
    // our unpublished one.
    read_marker(dir.as_fd(), data_dir)?
        .ok_or_else(|| err_io("rk-proxy owner marker vanished after a concurrent create"))
}

/// The owner marker persisted in `data_dir`, if any (never creates one;
/// a missing `data_dir` has none).
///
/// # Errors
/// [`ServerError`] for an untrusted or malformed marker or an I/O failure.
pub fn persisted_owner_marker(data_dir: &Path) -> Result<Option<Vec<u8>>, ServerError> {
    let dir = match rustix::fs::open(
        data_dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(dir) => dir,
        Err(Errno::NOENT) => return Ok(None),
        Err(e) => return Err(io_err("open data dir", data_dir, e)),
    };
    read_marker(dir.as_fd(), data_dir)
}

/// What [`retire_persisted_owner_table`] did.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Retired {
    /// No marker persisted in the data dir: this node's proxy never ran
    /// from it, so nothing was opened or probed.
    NoMarker,
    /// The table carrying this data dir's marker was deleted.
    Deleted,
    /// No table carries this data dir's marker: it is absent, or a foreign
    /// or unmarked same-named table, which is left untouched.
    NotOwned,
}

/// RC16FC-07-A2-1 / A2-3: retires the Service proxy table a previous run
/// from `data_dir` kept (a default stop keeps it for the pods it serves)
/// when this run will not reconcile it: the proxy is disabled now, or the
/// pods it served are being torn down after a failed start.
///
/// Only with a persisted marker: `open` then yields the backend and the
/// exclusive `(netns, table)` lock (a concurrently running proxy makes it
/// fail), and the table is deleted only while it carries exactly that
/// marker, generation-pinned
/// ([`ProxyNftApplier::teardown_owned_outcome`] in `PendingVerification`);
/// foreign and unmarked tables are preserved.
///
/// # Errors
/// [`ServerError`] when the marker cannot be read, `open` fails, or the
/// owner probe or delete fails (the table is then left in place).
pub fn retire_persisted_owner_table<B: NftBackend>(
    data_dir: &Path,
    table: &str,
    open: impl FnOnce() -> Result<(B, TableOwnership), NftError>,
) -> Result<Retired, ServerError> {
    let Some(marker) = persisted_owner_marker(data_dir)? else {
        return Ok(Retired::NoMarker);
    };
    let fail = |e: NftError| err_io(format!("retire rk-proxy nftables table inet {table}: {e}"));
    let (backend, ownership) = open().map_err(fail)?;
    let mut applier =
        ProxyNftApplier::with_proxy_config(backend, table, &ProxyConfig::for_node("retire"))
            .and_then(|a| a.with_owner_marker(marker))
            .map_err(fail)?;
    Ok(
        match applier.teardown_owned_outcome(&ownership).map_err(fail)? {
            OwnedTeardown::Deleted(_) => Retired::Deleted,
            OwnedTeardown::NotOwned | OwnedTeardown::AlreadyAbsent => Retired::NotOwned,
        },
    )
}

fn is_valid_marker(m: &[u8]) -> bool {
    m.starts_with(OWNER_MARKER_PREFIX.as_bytes())
        && m.len() <= NFT_USERDATA_MAXLEN
        && m.iter().all(u8::is_ascii_graphic)
}

/// `Ok(None)` when no marker is persisted yet. R7 P1-4: opened
/// `O_NONBLOCK`, so a FIFO (or device) planted at the marker path is
/// rejected by the regular-file check instead of blocking startup.
fn read_marker(dir: BorrowedFd<'_>, data_dir: &Path) -> Result<Option<Vec<u8>>, ServerError> {
    let fd = match rustix::fs::openat(
        dir,
        OWNER_MARKER_FILE,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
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
///
/// R7 P1-3: the temp file is created `O_EXCL` under a name unique to this
/// writer ([`temp_name`]); only that name is ever linked or unlinked, so a
/// concurrent creator's (or a stale) temp file is never touched, and the
/// published marker is always exactly the bytes its linker wrote.
fn persist_marker(dir: &OwnedFd, marker: &[u8], before_link: &dyn Fn()) -> std::io::Result<bool> {
    let mut attempt = 0usize;
    let (tmp, fd) = loop {
        let tmp = temp_name();
        match rustix::fs::openat(
            dir,
            tmp.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        ) {
            Ok(fd) => break (tmp, fd),
            // Someone else's file under our would-be name: never touched;
            // pick a fresh name.
            Err(Errno::EXIST) if attempt + 1 < TEMP_NAME_ATTEMPTS => attempt += 1,
            Err(e) => return Err(e.into()),
        }
    };
    let mut f = File::from(fd);
    let linked = f
        .write_all(marker)
        .and_then(|()| f.sync_all())
        .and_then(|()| {
            before_link();
            match rustix::fs::linkat(dir, tmp.as_str(), dir, OWNER_MARKER_FILE, AtFlags::empty()) {
                Ok(()) => Ok(true),
                Err(Errno::EXIST) => Ok(false),
                Err(e) => Err(e.into()),
            }
        });
    // Our own temp name only. Best effort: on failure it is merely an
    // orphaned private temp file, never read as a marker.
    let _unlinked = rustix::fs::unlinkat(dir, tmp.as_str(), AtFlags::empty());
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

    use super::{
        OWNER_MARKER_FILE, OWNER_MARKER_TMP_PREFIX, Retired, adopt_persisted_owner_marker,
        load_or_persist_owner_marker, load_or_persist_with, retire_persisted_owner_table,
    };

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

    /// R7 P1-3: two first-starts racing to create the marker. Writer B
    /// has durably written its temp file and is about to link it when
    /// writer A links; B's `linkat` then gets `EEXIST`. Each writer only
    /// ever touches its OWN temp file, so the published marker is exactly
    /// what its linker wrote, and both return that single persisted marker
    /// (the loser never returns its unpublished one). Stale or foreign
    /// temp files are never touched.
    #[test]
    fn r7_p1_3_racing_creators_agree_on_the_single_published_marker() {
        use std::sync::mpsc::sync_channel;
        use std::time::Duration;

        let dir = tempfile::tempdir().unwrap();
        // Pre-existing temp files (legacy fixed name, a stale per-writer
        // name): never unlinked, linked or written through.
        let legacy = dir.path().join(".proxy-table-owner.v1.tmp");
        let stale = dir.path().join(format!("{OWNER_MARKER_TMP_PREFIX}stale"));
        for p in [&legacy, &stale] {
            std::fs::write(p, marker("planted")).unwrap();
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        let (b_ready_tx, b_ready_rx) = sync_channel::<()>(1);
        let (a_done_tx, a_done_rx) = sync_channel::<()>(1);
        let path = dir.path().to_path_buf();
        let b = std::thread::spawn(move || {
            load_or_persist_with(&path, &marker("b"), &|| {
                b_ready_tx.send(()).unwrap();
                a_done_rx
                    .recv_timeout(Duration::from_secs(10))
                    .expect("writer A finished");
            })
        });
        let a = load_or_persist_with(dir.path(), &marker("a"), &|| {
            b_ready_rx
                .recv_timeout(Duration::from_secs(10))
                .expect("writer B wrote its temp file");
        });
        a_done_tx.send(()).unwrap();
        let b = b.join().unwrap();

        let published = std::fs::read(dir.path().join(OWNER_MARKER_FILE)).unwrap();
        let a = a.expect("winner A");
        let b = b.expect("loser B returns the winner's marker");
        assert_eq!(a, published, "winner returns the published marker");
        assert_eq!(b, published, "loser returns the published marker");
        assert_eq!(published, marker("a"));
        for p in [&legacy, &stale] {
            assert_eq!(std::fs::read(p).unwrap(), marker("planted"), "untouched");
        }
        let mut names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        assert_eq!(
            names.len(),
            3,
            "no temp file of either writer left: {names:?}"
        );

        // Free-running stress: many concurrent first-starts per data dir
        // always agree on one published marker.
        for round in 0..20 {
            let dir = tempfile::tempdir().unwrap();
            let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
            let got: Vec<_> = (0..8)
                .map(|i| {
                    let path = dir.path().to_path_buf();
                    let barrier = std::sync::Arc::clone(&barrier);
                    std::thread::spawn(move || {
                        barrier.wait();
                        load_or_persist_owner_marker(&path, &marker(&format!("r{round}w{i}")))
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|h| h.join().unwrap().unwrap())
                .collect();
            let published = std::fs::read(dir.path().join(OWNER_MARKER_FILE)).unwrap();
            assert!(got.iter().all(|m| *m == published), "round {round}");
        }
    }

    /// R7 P1-4: a FIFO planted at the marker path is rejected at once (it
    /// is opened `O_NONBLOCK` and fails the regular-file check) instead of
    /// blocking startup forever in `open(2)`.
    #[test]
    fn r7_p1_4_fifo_marker_fails_fast_instead_of_blocking() {
        use std::time::{Duration, Instant};

        let dir = tempfile::tempdir().unwrap();
        rustix::fs::mknodat(
            rustix::fs::CWD,
            dir.path().join(OWNER_MARKER_FILE).as_path(),
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let path = dir.path().to_path_buf();
        let start = Instant::now();
        // Detached: on a regression the thread stays blocked in `open`.
        std::thread::spawn(move || {
            let _sent = tx.send(load_or_persist_owner_marker(&path, &marker("a")));
        });
        let res = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("startup blocked on a FIFO marker");
        assert!(res.is_err(), "a FIFO marker must be refused");
        assert!(start.elapsed() < Duration::from_secs(1));
        let meta = std::fs::symlink_metadata(dir.path().join(OWNER_MARKER_FILE)).unwrap();
        assert!(
            std::os::unix::fs::FileTypeExt::is_fifo(&meta.file_type()),
            "never replaced"
        );
    }

    /// RC16FC-07-A2-1: retiring a kept table (the proxy is disabled now)
    /// deletes only a table carrying this data dir's persisted marker;
    /// without a marker nothing is even opened, foreign and unmarked tables
    /// survive, and a concurrently running proxy (lock held) refuses it.
    #[test]
    fn retire_deletes_only_the_table_of_this_data_dirs_marker() {
        let table = format!("rk_retire_{}", std::process::id());
        let has = |b: &Arc<FakeNftBackend>| {
            b.state_snapshot()
                .tables
                .contains_key(&(NFPROTO_INET, table.clone()))
        };
        let open = |b: &Arc<FakeNftBackend>| {
            let b = Arc::clone(b);
            let table = table.clone();
            move || {
                let own = b.acquire_table_ownership(&table)?;
                Ok((b, own))
            }
        };
        let dir = tempfile::tempdir().unwrap();

        // No marker: the proxy never ran from this data dir.
        let opened = std::cell::Cell::new(false);
        let r = retire_persisted_owner_table::<Arc<FakeNftBackend>>(dir.path(), &table, || {
            opened.set(true);
            Err(rk_proxy::rk_proxy_nft::NftError::new(
                NftErrorKind::Io,
                "open",
                "opened without a marker",
            ))
        });
        assert_eq!(r.unwrap(), Retired::NoMarker);
        assert!(!opened.get());

        // The kept table of this data dir's proxy: deleted.
        let b = Arc::new(FakeNftBackend::new());
        let mut kept = applier(&b, &table);
        let marker = load_or_persist_owner_marker(dir.path(), kept.owner_marker()).unwrap();
        kept.bootstrap().unwrap();
        drop(kept);
        assert!(has(&b));
        let r = retire_persisted_owner_table(dir.path(), &table, open(&b)).unwrap();
        assert_eq!(r, Retired::Deleted);
        assert!(!has(&b), "kept table retired");
        let r = retire_persisted_owner_table(dir.path(), &table, open(&b)).unwrap();
        assert_eq!(r, Retired::NotOwned, "idempotent");

        // Foreign or unmarked same-named tables: untouched.
        for userdata in [Some(b"rustkube-proxy/owner/v1/other".to_vec()), None] {
            let b = Arc::new(FakeNftBackend::new());
            b.seed_foreign_table(NFPROTO_INET, &table, userdata);
            let before = b.state_snapshot();
            let r = retire_persisted_owner_table(dir.path(), &table, open(&b)).unwrap();
            assert_eq!(r, Retired::NotOwned);
            assert_eq!(b.state_snapshot(), before);
        }

        // A live owner holds the lock: refused, table left in place.
        let b = Arc::new(FakeNftBackend::new());
        let mut live = applier(&b, &table).with_owner_marker(marker).unwrap();
        live.bootstrap().unwrap();
        let held = b.acquire_table_ownership(&table).unwrap();
        let r = retire_persisted_owner_table(dir.path(), &table, || {
            let own = b.acquire_table_ownership(&table)?;
            Ok((Arc::clone(&b), own))
        });
        assert!(r.is_err(), "a concurrent owner refuses retirement");
        assert!(has(&b));
        drop(held);
    }
}
