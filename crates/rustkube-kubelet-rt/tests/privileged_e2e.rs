//! Consolidated privileged real-host E2E suite for `rustkube-kubelet-rt`
//! (ComposeFS/EROFS image mount, read-only lower verification, writable upper
//! layer, and crash-safe idempotent teardown).
//!
//! Gated: skips cleanly (prints reason, exits 0) unless
//! `RK_REQUIRE_PRIVILEGED=1` is set as root on Linux. Put scratch state on a
//! disk-backed filesystem (`/var/tmp` by default, override with
//! `RK_COMPOSEFS_TEST_DIR`) because Linux file-backed EROFS requires
//! `a_ops->read_folio` (btrfs/ext4/xfs; `tmpfs` returns `ENOTBLK`).

#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout
)]

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use rustix::fs::{Mode, OFlags, StatVfsMountFlags};
use rustkube_kubelet_rt::composefs::{
    BACKEND_LABEL_COMPOSEFS, EROFS_SUPER_MAGIC_V1, OVERLAYFS_SUPER_MAGIC, ROOTFS_BACKEND_MARKER,
};
use rustkube_kubelet_rt::{RootfsBackend, RtPodRuntime, RtRuntimeConfig};

fn privileged_gate(name: &str) -> bool {
    let required = std::env::var("RK_REQUIRE_PRIVILEGED").as_deref() == Ok("1");
    if !required {
        println!(
            "privileged_e2e::{name}: skipped (set RK_REQUIRE_PRIVILEGED=1 as root on a disk-backed filesystem)"
        );
        return false;
    }
    assert!(
        rustix::process::geteuid().is_root(),
        "privileged_e2e::{name}: RK_REQUIRE_PRIVILEGED=1 requires root"
    );
    true
}

fn scratch_dir(tag: &str) -> PathBuf {
    let base = std::env::var_os("RK_COMPOSEFS_TEST_DIR")
        .map_or_else(|| PathBuf::from("/var/tmp"), PathBuf::from);
    let dir = base.join(format!("rk-composefs-e2e-{tag}-{}", std::process::id()));
    std::fs::remove_dir_all(&dir).ok();
    std::fs::create_dir_all(&dir).expect("create disk-backed scratch dir");
    dir
}

fn copy_busybox(dst: &Path) -> bool {
    for cand in ["/usr/bin/busybox", "/bin/busybox"] {
        if Path::new(cand).exists() {
            std::fs::create_dir_all(dst.parent().expect("parent")).expect("mkdir bin");
            std::fs::copy(cand, dst).expect("copy busybox");
            std::fs::set_permissions(dst, std::fs::Permissions::from_mode(0o755)).expect("chmod");
            return true;
        }
    }
    false
}

/// Verifies `/proc/mounts` options for a ComposeFS/EROFS overlay mount.
///
/// Accepts both legacy `lowerdir=.../erofs::.../objects` and Linux 6.8+ new
/// mount API `lowerdir+=.../erofs,datadir+=.../objects` alongside
/// `metacopy=on` and `redirect_dir=on`. Overlayfs lists `redirect_dir` only
/// when it differs from the module default, so on a kernel whose default is
/// already on (`/sys/module/overlay/parameters/redirect_dir` = `Y`) the option
/// is absent; any explicit value other than `on` still fails.
fn has_composefs_overlay_opts(merged_line: &str) -> bool {
    let default_on = std::fs::read_to_string("/sys/module/overlay/parameters/redirect_dir")
        .is_ok_and(|v| v.trim() == "Y");
    has_composefs_overlay_opts_with(merged_line, default_on)
}

fn has_composefs_overlay_opts_with(merged_line: &str, redirect_default_on: bool) -> bool {
    let Some(opts_field) = merged_line.split_whitespace().nth(3) else {
        return false;
    };
    let opts: Vec<&str> = opts_field.split(',').collect();
    let has_metacopy = opts.contains(&"metacopy=on");
    let has_redirect = opts.contains(&"redirect_dir=on")
        || (redirect_default_on && !opts.iter().any(|o| o.starts_with("redirect_dir=")));
    if !(has_metacopy && has_redirect) {
        return false;
    }
    let has_legacy_lower = opts.iter().any(|o| {
        o.strip_prefix("lowerdir=")
            .is_some_and(|v| v.contains("::") && v.contains("erofs") && v.contains("objects"))
    });
    let has_new_api_lower = opts.iter().any(|o| {
        o.strip_prefix("lowerdir+=")
            .is_some_and(|v| v.contains("erofs"))
    }) && opts.iter().any(|o| {
        o.strip_prefix("datadir+=")
            .is_some_and(|v| v.contains("objects"))
    });
    has_legacy_lower || has_new_api_lower
}

fn verify_composefs_mounts(cdir: &Path, merged: &Path, merged_str: &str) {
    let erofs_dir = cdir.join("erofs");
    assert_eq!(
        std::fs::read_to_string(cdir.join(ROOTFS_BACKEND_MARKER))
            .unwrap()
            .trim(),
        BACKEND_LABEL_COMPOSEFS
    );

    let efd = rustix::fs::open(
        &erofs_dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .expect("open erofs mount");
    let esfs = rustix::fs::fstatfs(&efd).expect("fstatfs erofs");
    assert_eq!(
        u32::try_from(esfs.f_type).unwrap_or(0),
        EROFS_SUPER_MAGIC_V1,
        "erofs mount has wrong f_type"
    );
    let esvfs = rustix::fs::fstatvfs(&efd).expect("fstatvfs erofs");
    assert!(
        esvfs.f_flag.contains(StatVfsMountFlags::RDONLY),
        "erofs mount must be ST_RDONLY"
    );
    let ro_err = std::fs::write(erofs_dir.join("mutate"), b"nope").unwrap_err();
    assert_eq!(
        ro_err.raw_os_error(),
        Some(rustix::io::Errno::ROFS.raw_os_error()),
        "writing to EROFS image mount must fail with EROFS: {ro_err}"
    );
    drop(efd);

    let mfd = rustix::fs::open(
        merged,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .expect("open merged mount");
    let msfs = rustix::fs::fstatfs(&mfd).expect("fstatfs merged");
    assert_eq!(
        u32::try_from(msfs.f_type).unwrap_or(0),
        OVERLAYFS_SUPER_MAGIC,
        "merged mount has wrong f_type"
    );
    let msvfs = rustix::fs::fstatvfs(&mfd).expect("fstatvfs merged");
    assert!(
        msvfs.f_flag.contains(StatVfsMountFlags::NODEV),
        "merged mount must be ST_NODEV"
    );
    drop(mfd);

    let mounts = std::fs::read_to_string("/proc/mounts").expect("read /proc/mounts");
    let merged_line = mounts
        .lines()
        .find(|l| l.split_whitespace().nth(1) == Some(merged_str))
        .expect("merged mount in /proc/mounts");
    assert!(
        has_composefs_overlay_opts(merged_line),
        "merged overlay missing composefs options: {merged_line}"
    );
}

#[test]
fn composefs_overlay_opts_accepts_linux_6_8_plus_and_legacy_formats() {
    let linux_6_19 = "none /var/tmp/x/containers/kcfs-0/merged overlay \
        rw,seclabel,nodev,relatime,lowerdir+=/var/tmp/x/containers/kcfs-0/erofs,\
        datadir+=/var/tmp/x/objects,upperdir=/var/tmp/x/upper,workdir=/var/tmp/x/work,\
        redirect_dir=on,uuid=on,metacopy=on 0 0";
    assert!(has_composefs_overlay_opts_with(linux_6_19, false));

    let legacy = "overlay /var/tmp/x/containers/kcfs-0/merged overlay \
        rw,nodev,relatime,lowerdir=/var/tmp/x/containers/kcfs-0/erofs::/var/tmp/x/objects,\
        upperdir=/var/tmp/x/upper,workdir=/var/tmp/x/work,redirect_dir=on,metacopy=on 0 0";
    assert!(has_composefs_overlay_opts_with(legacy, false));

    let plain_overlay = "overlay /var/tmp/x/merged overlay \
        rw,nodev,lowerdir=/var/tmp/x/layer0,upperdir=/var/tmp/x/upper,workdir=/var/tmp/x/work 0 0";
    assert!(!has_composefs_overlay_opts_with(plain_overlay, true));

    let missing_datadir = "none /var/tmp/x/merged overlay \
        rw,nodev,lowerdir+=/var/tmp/x/erofs,redirect_dir=on,metacopy=on 0 0";
    assert!(!has_composefs_overlay_opts_with(missing_datadir, true));

    // Default-on kernels omit `redirect_dir` from /proc/mounts.
    let default_on = "none /var/tmp/x/containers/kcfs-0/merged overlay \
        rw,nodev,relatime,lowerdir+=/var/tmp/x/containers/kcfs-0/erofs,\
        datadir+=/var/tmp/x/objects,upperdir=/var/tmp/x/upper,workdir=/var/tmp/x/work,\
        uuid=on,metacopy=on,nouserxattr 0 0";
    assert!(has_composefs_overlay_opts_with(default_on, true));
    assert!(!has_composefs_overlay_opts_with(default_on, false));
    let explicit_off = default_on.replace("metacopy=on", "metacopy=on,redirect_dir=nofollow");
    assert!(!has_composefs_overlay_opts_with(&explicit_off, true));
}

#[test]
fn composefs_erofs_mount_read_only_upper_write_and_clean_teardown() {
    if !privileged_gate("composefs_erofs_mount_read_only_upper_write_and_clean_teardown") {
        return;
    }

    let root = scratch_dir("full");
    let state_dir = root.join("state");
    let layer_base = root.join("layer-base");
    let layer_top = root.join("layer-top");

    std::fs::create_dir_all(layer_base.join("etc")).unwrap();
    std::fs::create_dir_all(layer_base.join("old")).unwrap();
    std::fs::write(layer_base.join("etc/image.txt"), b"composefs-image-data\n").unwrap();
    std::fs::write(
        layer_base.join("etc/deleted.txt"),
        b"should-be-whited-out\n",
    )
    .unwrap();
    std::fs::write(layer_base.join("old/stale.txt"), b"opaque-removed\n").unwrap();
    let has_busybox = copy_busybox(&layer_base.join("bin/busybox"));

    std::fs::create_dir_all(layer_top.join("etc")).unwrap();
    std::fs::create_dir_all(layer_top.join("old")).unwrap();
    std::fs::write(layer_top.join("etc/.wh.deleted.txt"), b"").unwrap();
    std::fs::write(layer_top.join("old/.wh..wh..opq"), b"").unwrap();
    std::fs::write(layer_top.join("old/fresh.txt"), b"fresh-layer\n").unwrap();
    std::fs::write(layer_top.join("etc/hl1.txt"), b"hardlinked\n").unwrap();
    std::fs::hard_link(layer_top.join("etc/hl1.txt"), layer_top.join("etc/hl2.txt")).unwrap();

    let rt = RtPodRuntime::new_with_rootfs_backend(
        RtRuntimeConfig {
            state_dir: state_dir.clone(),
            ..RtRuntimeConfig::default()
        },
        RootfsBackend::ComposeFs,
    );

    let cid = "kcfs-0";
    let pod = "0a1b2c3d-0000-4000-8000-000000000099";
    let merged_str = rt
        .prepare_container_rootfs(cid, Some(pod), &[layer_top, layer_base])
        .expect("mount ComposeFS/EROFS rootfs");
    let merged = PathBuf::from(&merged_str);
    let cdir = state_dir.join("containers").join(cid);
    let erofs_dir = cdir.join("erofs");

    verify_composefs_mounts(&cdir, &merged, &merged_str);

    // Verify flattened contents through the live ComposeFS overlay mount.
    assert_eq!(
        std::fs::read_to_string(merged.join("etc/image.txt")).unwrap(),
        "composefs-image-data\n"
    );
    assert!(
        !merged.join("etc/deleted.txt").exists(),
        "whiteout entry must be hidden"
    );
    assert!(
        !merged.join("old/stale.txt").exists(),
        "opaque directory must hide lower-layer file"
    );
    assert_eq!(
        std::fs::read_to_string(merged.join("old/fresh.txt")).unwrap(),
        "fresh-layer\n"
    );
    assert_eq!(
        std::fs::read_to_string(merged.join("etc/hl2.txt")).unwrap(),
        "hardlinked\n"
    );

    // Execute busybox directly out of the ComposeFS merged rootfs if available.
    if has_busybox {
        let out = Command::new(merged.join("bin/busybox"))
            .args(["echo", "composefs-exec-ok"])
            .output()
            .expect("exec busybox from composefs merged rootfs");
        assert!(out.status.success(), "busybox failed: {out:?}");
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            "composefs-exec-ok"
        );
    }

    // Writable upper layer works without modifying EROFS or objects.
    std::fs::write(merged.join("etc/runtime-write.txt"), b"upper-write\n").unwrap();
    assert_eq!(
        std::fs::read_to_string(cdir.join("upper/etc/runtime-write.txt")).unwrap(),
        "upper-write\n"
    );
    assert!(
        !erofs_dir.join("etc/runtime-write.txt").exists(),
        "upper write must not appear in read-only EROFS mount"
    );

    // Clean, idempotent teardown removes both mounts and the container dir.
    rt.release_container_rootfs(cid)
        .expect("first release_container_rootfs");
    rt.release_container_rootfs(cid)
        .expect("idempotent second release_container_rootfs");
    assert!(!cdir.exists(), "container dir still exists after teardown");

    let mounts_after = std::fs::read_to_string("/proc/mounts").expect("read /proc/mounts after");
    assert!(
        !mounts_after.contains(merged_str.as_str())
            && !mounts_after.contains(&erofs_dir.to_string_lossy().into_owned()),
        "mounts leaked after teardown"
    );

    std::fs::remove_dir_all(&root).ok();
    println!("RK privileged_e2e composefs_erofs ok");
}

/// Persists fresh namespaces `names` (plus, when `user`, a new user namespace
/// owning them) as nsfs pins in `sandbox` with util-linux `unshare
/// --<ns>=FILE`, as `rustkube-launch sandbox` pins them. Any setup failure
/// fails the test: the gate already demanded root + `RK_REQUIRE_PRIVILEGED=1`.
fn pin_sandbox(sandbox: &Path, names: &[&str], user: bool) {
    std::fs::create_dir_all(sandbox).expect("create sandbox dir");
    let mut cmd = Command::new("unshare");
    let mut all = names.to_vec();
    if user {
        all.push("user");
        cmd.arg("--map-root-user");
    }
    for ns in &all {
        std::fs::write(sandbox.join(ns), b"").expect("create pin file");
        cmd.arg(format!("--{ns}={}", sandbox.join(ns).display()));
    }
    let out = cmd.arg("true").output().expect("run util-linux unshare");
    assert!(
        out.status.success(),
        "unshare {all:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn unpin_sandbox(sandbox: &Path) {
    for ns in ["ipc", "net", "uts", "user"] {
        rustix::mount::unmount(sandbox.join(ns), rustix::mount::UnmountFlags::DETACH).ok();
    }
}

/// `cat` of `files` inside the namespaces pinned in `sandbox`.
fn read_in(sandbox: &Path, names: &[&str], files: &[&str]) -> String {
    let mut cmd = Command::new("nsenter");
    for ns in names {
        cmd.arg(format!("--{ns}={}", sandbox.join(ns).display()));
    }
    let out = cmd.arg("cat").args(files).output().expect("run nsenter");
    assert!(out.status.success(), "nsenter failed: {out:?}");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Pod sysctls are written inside a sandbox's pinned `ipc` / `uts` / `net`
/// namespaces (nsfs bind mounts) and never into the node's own namespaces:
/// a pin of a host namespace is refused, and the pins' owning user namespace
/// must be the sandbox's own `user` pin (`hostUsers: false`) or the host's.
#[test]
fn sysctls_land_in_pinned_sandbox_namespaces_only() {
    use rustkube_kubelet_rt::sysctl::{apply, plan};
    if !privileged_gate("sysctls") {
        return;
    }
    let run = scratch_dir("sysctl");
    let sb = |uid: &str| run.join("sandboxes").join(uid);
    let read = |p: &str| std::fs::read_to_string(p).unwrap().trim().to_owned();
    let host_shm = read("/proc/sys/kernel/shm_rmid_forced");
    let host_port = read("/proc/sys/net/ipv4/ip_unprivileged_port_start");
    let host_domain = read("/proc/sys/kernel/domainname");
    let want_shm = if host_shm == "1" { "0" } else { "1" };
    let want_port = if host_port == "123" { "124" } else { "123" };
    let own_ns = |ns: &str| std::fs::read_link(format!("/proc/thread-self/ns/{ns}")).unwrap();
    let own = || (own_ns("ipc"), own_ns("net"), own_ns("uts"), own_ns("user"));
    let own_before = own();
    let sysctls = || {
        plan(
            &[
                ("kernel.shm_rmid_forced".to_owned(), want_shm.to_owned()),
                (
                    "net.ipv4.ip_unprivileged_port_start".to_owned(),
                    want_port.to_owned(),
                ),
                ("kernel.domainname".to_owned(), "rk-sysctl.test".to_owned()),
            ],
            false,
            false,
        )
        .unwrap()
    };
    let shm_only = || {
        plan(
            &[("kernel.shm_rmid_forced".to_owned(), want_shm.to_owned())],
            false,
            false,
        )
        .unwrap()
    };
    let files = [
        "/proc/sys/kernel/shm_rmid_forced",
        "/proc/sys/net/ipv4/ip_unprivileged_port_start",
        "/proc/sys/kernel/domainname",
    ];
    let expected = format!("{want_shm}\n{want_port}\nrk-sysctl.test\n");

    // 1. Host user namespace sandbox: written in its pinned namespaces.
    pin_sandbox(&sb("pod-host"), &["ipc", "net", "uts"], false);
    apply(&run, "pod-host", false, sysctls()).expect("apply sysctls");
    assert_eq!(
        read_in(&sb("pod-host"), &["ipc", "net", "uts"], &files),
        expected
    );

    // 2. A pin of the node's own namespace is refused before any write.
    std::fs::create_dir_all(sb("pod-hostpin")).unwrap();
    std::fs::write(sb("pod-hostpin").join("ipc"), b"").unwrap();
    rustix::mount::mount_bind("/proc/self/ns/ipc", sb("pod-hostpin").join("ipc"))
        .expect("bind host ipc namespace");
    let e = apply(&run, "pod-hostpin", false, shm_only()).expect_err("host pin");
    assert!(e.detail().contains("host's own namespace"), "{e}");

    // 3. `hostUsers: false`: pins owned by the sandbox's own user namespace.
    pin_sandbox(&sb("pod-userns"), &["ipc", "net", "uts"], true);
    apply(&run, "pod-userns", true, sysctls()).expect("apply in child userns");
    assert_eq!(
        read_in(&sb("pod-userns"), &["ipc", "net", "uts"], &files),
        expected
    );
    // ... but never when the caller expects the host user namespace,
    let e = apply(&run, "pod-userns", false, shm_only()).expect_err("child-owned pins");
    assert!(
        e.detail()
            .contains("not owned by the sandbox's user namespace"),
        "{e}"
    );
    // ... nor for host-owned pins paired with an unrelated `user` pin,
    pin_sandbox(&sb("pod-mixed"), &["ipc"], false);
    std::fs::write(sb("pod-mixed").join("user"), b"").expect("create user pin file");
    let out = Command::new("unshare")
        .arg("--map-root-user")
        .arg(format!("--user={}", sb("pod-mixed").join("user").display()))
        .arg("true")
        .output()
        .expect("run util-linux unshare --user");
    assert!(out.status.success(), "unshare --user failed: {out:?}");
    let e = apply(&run, "pod-mixed", true, shm_only()).expect_err("foreign owner");
    assert!(
        e.detail()
            .contains("not owned by the sandbox's user namespace"),
        "{e}"
    );
    // ... nor without a `user` pin at all.
    let e = apply(&run, "pod-host", true, shm_only()).expect_err("no user pin");
    assert!(e.detail().contains("\"user\""), "{e}");

    // The node's own values and this thread's namespaces are untouched.
    assert_eq!(
        read("/proc/sys/kernel/shm_rmid_forced"),
        host_shm,
        "node ipc sysctl touched"
    );
    assert_eq!(
        read("/proc/sys/net/ipv4/ip_unprivileged_port_start"),
        host_port,
        "node net sysctl touched"
    );
    assert_eq!(
        read("/proc/sys/kernel/domainname"),
        host_domain,
        "node uts sysctl touched"
    );
    assert_eq!(own(), own_before);

    for uid in ["pod-host", "pod-hostpin", "pod-userns", "pod-mixed"] {
        unpin_sandbox(&sb(uid));
    }
    std::fs::remove_dir_all(&run).ok();
    println!("RK privileged_e2e sysctls ok");
}
