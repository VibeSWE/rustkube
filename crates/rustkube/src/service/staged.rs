//! Commit the exact image that performed preflight, while its host lock
//! is still held. The shell owns no destination writes.

use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use crate::quiesce::HostLock;

pub(super) const WRAPPER: &[u8] = include_bytes!("../../../../install/rustkube-uninstall.sh");

/// Only reuse an executable destination with byte-for-byte equality.
/// Compare through separate readers so a mismatch never affects the copy.
fn identical(bin: &Path, source: &Path) -> io::Result<bool> {
    let m = bin.symlink_metadata()?;
    if !m.is_file() || m.permissions().mode() & 0o111 == 0 || m.len() != source.metadata()?.len() {
        return Ok(false);
    }
    let (mut a, mut b) = (File::open(bin)?, File::open(source)?);
    let (mut x, mut y) = (vec![0; 65536], vec![0; 65536]);
    loop {
        let n = a.read(&mut x)?;
        if n == 0 {
            return Ok(b.read(&mut y)? == 0);
        }
        let chunk = y
            .get_mut(..n)
            .ok_or_else(|| io::Error::other("invalid read size"))?;
        b.read_exact(chunk)?;
        if x.get(..n) != Some(&*chunk) {
            return Ok(false);
        }
    }
}

/// `source` is /proc/self/exe in production. Nothing invokes an existing
/// destination, including on an upgrade from a non-executable copy.
pub(super) fn place(_lock: &HostLock, source: &Path, bin: &Path, etc: &Path) -> Result<(), String> {
    let parent = bin.parent().ok_or("missing binary directory")?;
    crate::testhook::point("staged-commit");
    fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    if !identical(bin, source).unwrap_or(false) {
        let mut image =
            File::open(source).map_err(|e| format!("open {}: {e}", source.display()))?;
        super::write_with(bin, 0o755, |f| io::copy(&mut image, f).map(drop))?;
    }
    super::write_atomic(
        &parent.join(crate::uninstall::UNINSTALL_SCRIPT),
        WRAPPER,
        0o755,
    )?;
    fs::create_dir_all(etc).map_err(|e| format!("mkdir {}: {e}", etc.display()))?;
    let dir = rustix::fs::open(
        etc,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::NOFOLLOW,
        rustix::fs::Mode::empty(),
    )
    .map_err(|e| format!("open {}: {e}", etc.display()))?;
    rustix::fs::fchmod(&dir, rustix::fs::Mode::from_raw_mode(0o755))
        .map_err(|e| format!("chmod {}: {e}", etc.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn staged_placement_holds_the_lock_through_binary_and_wrapper() {
        let tmp = tempfile::tempdir().unwrap();
        let lock = tmp.path().join("host.lock");
        let bin = tmp.path().join("bin/rustkube");
        let source = tmp.path().join("staged");
        let etc = tmp.path().join("etc");
        fs::create_dir_all(bin.parent().unwrap()).unwrap();
        fs::write(&bin, b"old").unwrap();
        fs::write(&source, b"candidate").unwrap();
        let guard = crate::quiesce::lock_at(&lock).unwrap();
        let reached = std::rc::Rc::new(std::cell::Cell::new(false));
        let hit = reached.clone();
        let competing = lock.clone();
        let before = bin.clone();
        let hook = crate::testhook::set(move |point| {
            if point == "staged-commit" {
                assert_eq!(fs::read(&before).unwrap(), b"old");
                assert!(crate::quiesce::lock_at(&competing).is_err());
                hit.set(true);
            }
        });
        place(&guard, &source, &bin, &etc).unwrap();
        drop(hook);
        assert!(reached.get());
        let wrapper = bin.with_file_name(crate::uninstall::UNINSTALL_SCRIPT);
        assert_eq!(fs::read(wrapper).unwrap(), WRAPPER);
        assert_eq!(fs::read(&bin).unwrap(), b"candidate");
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o644)).unwrap();
        place(&guard, &source, &bin, &etc).unwrap();
        assert_eq!(
            fs::metadata(&bin).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert!(crate::quiesce::lock_at(&lock).is_err());
        drop(guard);
        assert!(crate::quiesce::lock_at(&lock).is_ok());
    }
}
