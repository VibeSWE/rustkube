//! Shared test helpers (temp dirs, privilege gating, mountinfo lookups).
#![allow(clippy::expect_used)]
#![allow(dead_code, clippy::print_stderr)]

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rk_mount::rustix::fd::OwnedFd;
use rk_mount::rustix::fs::{self, Mode, OFlags};

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// Self-deleting temporary directory (no `tempfile` dependency).
pub(crate) struct TempDir {
    path: PathBuf,
}

impl TempDir {
    pub(crate) fn new(tag: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        let path =
            std::env::temp_dir().join(format!("rk-test-{tag}-{}-{n}-{nanos}", std::process::id()));
        std::fs::create_dir(&path).expect("create temp dir");
        Self { path }
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn join(&self, rel: &str) -> PathBuf {
        self.path.join(rel)
    }

    /// `O_PATH | O_DIRECTORY` fd on the temp dir (or a relative child).
    pub(crate) fn open(&self, rel: &str) -> OwnedFd {
        open_path(&self.join(rel))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        // Best-effort temp directory cleanup in test harness Drop.
        drop(std::fs::remove_dir_all(&self.path));
    }
}

pub(crate) fn open_path(path: &Path) -> OwnedFd {
    fs::open(path, OFlags::PATH | OFlags::CLOEXEC, Mode::empty()).expect("open O_PATH")
}

/// Returns `true` if the test may use privileged syscalls. When
/// `RK_REQUIRE_PRIVILEGED=1` is set (gboat CI) a non-root run panics instead
/// of silently skipping, so exit-criteria tests can never be vacuous.
pub(crate) fn privileged(test: &str) -> bool {
    let root = rk_mount::rustix::process::geteuid().is_root();
    if !root {
        assert!(
            std::env::var_os("RK_REQUIRE_PRIVILEGED").is_none(),
            "{test}: RK_REQUIRE_PRIVILEGED is set but not running as root"
        );
        eprintln!("SKIP {test}: requires root / CAP_SYS_ADMIN");
    }
    root
}

/// The `/proc/self/mountinfo` line whose mount point is exactly `path`
/// (topmost one if stacked).
pub(crate) fn mountinfo_line(path: &Path) -> Option<String> {
    let want = path.to_str()?.to_owned();
    let info = std::fs::read_to_string("/proc/self/mountinfo").ok()?;
    info.lines()
        .rev()
        .find(|l| l.split(' ').nth(4) == Some(want.as_str()))
        .map(str::to_owned)
}

pub(crate) fn ino(path: &Path) -> (u64, u64) {
    let m = std::fs::symlink_metadata(path).expect("lstat");
    (m.dev(), m.ino())
}

pub(crate) fn fd_ino(fd: &OwnedFd) -> (u64, u64) {
    let st = fs::fstat(fd).expect("fstat");
    #[allow(clippy::useless_conversion)]
    (u64::from(st.st_dev), u64::from(st.st_ino))
}
