//! `emptyDir` (disk / tmpfs), memory-backed Secret volumes and `hostPath`
//! type validation.

#[path = "../../rk-mount/tests/common/mod.rs"]
mod common;

use std::os::unix::fs::PermissionsExt;

use common::{TempDir, privileged};
use rk_mount::rustix::fs as rfs;
use rk_projected::{
    AtomicWriter, EmptyDirMedium, Error, FileProjection, HostPathType, Payload, prepare_host_path,
    setup_empty_dir, setup_memory_backed_dir,
};

const TMPFS_MAGIC: i64 = 0x0102_1994;

#[allow(clippy::useless_conversion, clippy::unnecessary_cast)]
fn fs_type(path: &std::path::Path) -> i64 {
    rfs::statfs(path).unwrap().f_type as i64
}

fn mode(path: &std::path::Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o7777
}

#[test]
fn empty_dir_disk() {
    let t = TempDir::new("ed-disk");
    let v = setup_empty_dir(t.open(""), "cache", EmptyDirMedium::Disk).unwrap();
    assert!(!v.is_memory_backed());
    assert_eq!(mode(&t.join("cache")), 0o777);
    // Idempotent re-setup.
    let again = setup_empty_dir(t.open(""), "cache", EmptyDirMedium::Disk).unwrap();
    drop(again);
    std::fs::write(t.join("cache/f"), b"x").unwrap();
    v.teardown(t.open(""), "cache").unwrap();
    assert!(!t.join("cache").exists());
    for bad in ["", ".", "..", "a/b"] {
        assert!(matches!(
            setup_empty_dir(t.open(""), bad, EmptyDirMedium::Disk),
            Err(Error::InvalidVolumeName(_))
        ));
    }
}

#[test]
fn empty_dir_memory_is_size_capped_tmpfs() {
    if !privileged("empty_dir_memory_is_size_capped_tmpfs") {
        return;
    }
    let t = TempDir::new("ed-mem");
    let v = setup_empty_dir(
        t.open(""),
        "scratch",
        EmptyDirMedium::Memory {
            size_limit_bytes: Some(2 << 20),
        },
    )
    .unwrap();
    assert!(v.is_memory_backed());
    assert_eq!(fs_type(&t.join("scratch")), TMPFS_MAGIC);
    assert_eq!(mode(&t.join("scratch")), 0o777);
    let vfs = rfs::statvfs(t.join("scratch")).unwrap();
    assert_eq!(vfs.f_blocks * vfs.f_frsize, 2 << 20);
    assert!(
        vfs.f_flag
            .contains(rfs::StatVfsMountFlags::NOSUID | rfs::StatVfsMountFlags::NODEV)
    );
    let line = common::mountinfo_line(&t.join("scratch")).unwrap();
    eprintln!(
        "emptyDir{{Memory}} mountinfo: {line} (noswap={})",
        v.noswap()
    );
    // dir() is the tmpfs root.
    assert_eq!(fs_type_fd(v.dir()), TMPFS_MAGIC);
    v.teardown(t.open(""), "scratch").unwrap();
    assert!(!t.join("scratch").exists());
}

#[allow(clippy::useless_conversion, clippy::unnecessary_cast)]
fn fs_type_fd(fd: rk_mount::rustix::fd::BorrowedFd<'_>) -> i64 {
    rfs::fstatfs(fd).unwrap().f_type as i64
}

#[test]
fn secret_volume_on_tmpfs_with_atomic_writer() {
    if !privileged("secret_volume_on_tmpfs_with_atomic_writer") {
        return;
    }
    let t = TempDir::new("secret-tmpfs");
    let v = setup_memory_backed_dir(t.open(""), "tls", Some(1 << 20)).unwrap();
    let mut w = AtomicWriter::new(v.dir()).unwrap();
    let p: Payload = [(
        "tls.key".to_owned(),
        FileProjection::new(b"PRIVATE".to_vec(), 0o600),
    )]
    .into();
    let out = w.write(&p).unwrap();
    assert_eq!(std::fs::read(t.join("tls/tls.key")).unwrap(), b"PRIVATE");
    assert_eq!(
        fs_type(&t.join("tls").join(&out.generation)),
        TMPFS_MAGIC,
        "secret bytes must live on tmpfs"
    );
    assert_eq!(mode(&t.join("tls")), 0o755);
    drop(w);
    v.teardown(t.open(""), "tls").unwrap();
}

#[test]
fn host_path_types() {
    let t = TempDir::new("hostpath");
    let p = |rel: &str| t.join(rel).to_str().unwrap().to_owned();
    std::fs::create_dir(t.join("dir")).unwrap();
    std::fs::write(t.join("file"), b"x").unwrap();
    let _sock = std::os::unix::net::UnixListener::bind(t.join("sock")).unwrap();

    assert!(
        prepare_host_path(&p("dir"), HostPathType::Directory)
            .unwrap()
            .is_dir()
    );
    assert!(prepare_host_path(&p("file"), HostPathType::File).is_ok());
    assert!(prepare_host_path(&p("sock"), HostPathType::Socket).is_ok());
    assert!(prepare_host_path("/dev/null", HostPathType::CharDevice).is_ok());
    assert!(prepare_host_path(&p("file"), HostPathType::Unset).is_ok());
    for (path, ty) in [
        (p("file"), HostPathType::Directory),
        (p("dir"), HostPathType::File),
        (p("sock"), HostPathType::File),
        ("/dev/null".to_owned(), HostPathType::BlockDevice),
        (p("dir"), HostPathType::CharDevice),
        (p("missing"), HostPathType::Directory),
        (p("missing"), HostPathType::Unset),
        ("relative/path".to_owned(), HostPathType::Unset),
        (format!("{}/../etc", p("dir")), HostPathType::Unset),
    ] {
        assert!(
            matches!(prepare_host_path(&path, ty), Err(Error::HostPath { .. })),
            "{path} {ty:?}"
        );
    }

    let created = prepare_host_path(&p("new/a/b"), HostPathType::DirectoryOrCreate).unwrap();
    assert!(created.is_dir());
    assert_eq!(mode(&t.join("new/a/b")) & 0o777, 0o755);
    let f = prepare_host_path(&p("dir/new.sock.conf"), HostPathType::FileOrCreate).unwrap();
    assert!(!f.is_dir());
    assert_eq!(mode(&t.join("dir/new.sock.conf")), 0o644);
    assert!(matches!(
        prepare_host_path(&p("nodir/f"), HostPathType::FileOrCreate),
        Err(Error::HostPath { .. })
    ));
    assert!(matches!(
        prepare_host_path(&p("file"), HostPathType::DirectoryOrCreate),
        Err(Error::HostPath { .. })
    ));
    assert_eq!(
        HostPathType::parse("FileOrCreate"),
        Some(HostPathType::FileOrCreate)
    );
    assert_eq!(HostPathType::parse(""), Some(HostPathType::Unset));
    assert_eq!(HostPathType::parse("Bogus"), None);
}
