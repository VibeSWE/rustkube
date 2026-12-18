//! Default `HOME` injection for containers created through `rustkube-rt`.

use std::path::Path;

use rustkube_rt::api::ContainerSpec;
use rustkube_rt::launch::{default_home_for_rootfs, has_home_env};

fn mount_covers_etc_passwd(container_path: &str) -> bool {
    let trimmed = container_path.trim_end_matches('/');
    trimmed.is_empty() || trimmed == "/etc" || trimmed == "/etc/passwd"
}

/// Populates a containerd/`runc`-compatible default `HOME` in `spec.env` from
/// the mounted `spec.rootfs` when `HOME` is unset (preserving any explicit
/// `HOME`, including `HOME=`).
///
/// Storing the default in `ContainerSpec.env` ensures both PID 1 and later
/// `exec` sessions (and adopted older `rustkube-rt` daemons) observe the same
/// `HOME` without letting `exec` read live container files from the host. When
/// a volume mount covers `/etc` or `/etc/passwd`, resolution is deferred to
/// `rustkube-launch init` after `pivot_root` so the mounted file takes effect.
pub(crate) fn apply_default_home(spec: &mut ContainerSpec) {
    if spec.rootfs.is_empty()
        || has_home_env(&spec.env)
        || spec
            .mounts
            .iter()
            .any(|m| mount_covers_etc_passwd(&m.container_path))
    {
        return;
    }
    let home = default_home_for_rootfs(Path::new(&spec.rootfs), spec.uid, spec.gid, &spec.groups);
    spec.env.push(format!("HOME={home}"));
    // Keep a previously fitting spec within the journal record limit;
    // `rustkube-launch init` still applies the default at exec time.
    if spec.id.is_some() && !rustkube_rt::journal::container_fits(spec) {
        spec.env.pop();
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::cognitive_complexity)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    use rustkube_rt::api::{ContainerSpec, MountSpec};
    use rustkube_rt::ids::{ContainerId, PodUid};

    use super::*;

    #[test]
    fn apply_default_home_respects_overrides_mounts_and_journal_limit() {
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                drop(std::fs::remove_dir_all(&self.0));
            }
        }
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let root =
            std::env::temp_dir().join(format!("rk-kubelet-rt-home-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(root.join("etc")).expect("etc");
        let _guard = Cleanup(root.clone());
        std::fs::set_permissions(root.join("etc"), std::fs::Permissions::from_mode(0o755))
            .expect("chmod etc");
        std::fs::write(
            root.join("etc/passwd"),
            "root:x:0:0:root:/root:/bin/ash\n\
             operator:x:1000:1000:operator:/home/operator:/sbin/nologin\n\
             nobody:x:65534:65534:nobody:/nonexistent:/sbin/nologin\n",
        )
        .expect("passwd");
        std::fs::set_permissions(
            root.join("etc/passwd"),
            std::fs::Permissions::from_mode(0o644),
        )
        .expect("chmod passwd");
        let root_str = root.to_str().expect("utf8 root").to_owned();

        let mk_spec = |uid: u32, env: &[&str], mounts: &[&str]| ContainerSpec {
            id: Some(ContainerId::new("ctr-home-test").expect("id")),
            pod_uid: Some(PodUid::new("pod-home-test").expect("pod")),
            name: "app".to_owned(),
            argv: vec!["/bin/true".to_owned()],
            rootfs: root_str.clone(),
            uid,
            gid: uid,
            env: env.iter().map(|&s| s.to_owned()).collect(),
            mounts: mounts
                .iter()
                .map(|&p| MountSpec {
                    source_root: String::new(),
                    sub_path: String::new(),
                    container_path: p.to_owned(),
                    read_only: true,
                    subpath_symlinks_beneath: false,
                    root_identity: None,
                    host_path: false,
                    propagation: rk_mount::MountPropagation::None,
                    devices: false,
                    non_recursive_read_only: false,
                    source_fd: false,
                })
                .collect(),
            ..ContainerSpec::default()
        };

        // Unset HOME resolves from container rootfs /etc/passwd, else "/".
        let mut s = mk_spec(0, &["A=1"], &[]);
        apply_default_home(&mut s);
        assert_eq!(s.env, vec!["A=1", "HOME=/root"]);

        let mut s = mk_spec(1000, &["XDG_CONFIG_HOME=/xdg"], &[]);
        apply_default_home(&mut s);
        assert_eq!(s.env, vec!["XDG_CONFIG_HOME=/xdg", "HOME=/home/operator"]);

        let mut s = mk_spec(65534, &[], &[]);
        apply_default_home(&mut s);
        assert_eq!(s.env, vec!["HOME=/nonexistent"]);

        let mut s = mk_spec(9999, &[], &[]);
        apply_default_home(&mut s);
        assert_eq!(s.env, vec!["HOME=/"]);

        // Explicit overrides (including empty `HOME=`) are preserved verbatim.
        for explicit in ["HOME=/custom", "HOME="] {
            let mut s = mk_spec(0, &[explicit], &[]);
            apply_default_home(&mut s);
            assert_eq!(s.env, vec![explicit]);
        }

        // Empty rootfs never falls back to host /etc/passwd.
        let mut s = mk_spec(0, &[], &[]);
        s.rootfs.clear();
        apply_default_home(&mut s);
        assert!(s.env.is_empty());

        // Mounts covering /etc or /etc/passwd defer resolution to `init`.
        for covered in ["/etc/passwd", "/etc", "/etc/", "/"] {
            let mut s = mk_spec(0, &[], &[covered]);
            apply_default_home(&mut s);
            assert!(s.env.is_empty(), "mount {covered} must defer default HOME");
        }

        // Unrelated mounts under /etc do not suppress default HOME.
        let mut s = mk_spec(0, &[], &["/etc/hosts", "/etc/tailscale", "/etc/passwd.d"]);
        apply_default_home(&mut s);
        assert_eq!(s.env, vec!["HOME=/root"]);

        // Never push a fitting spec over the journal record size bound.
        let mut full = mk_spec(0, &[], &[]);
        let chunk = format!("P={}", "x".repeat(32 * 1024 - 16));
        while rustkube_rt::journal::container_fits(&full) {
            full.env.push(chunk.clone());
        }
        full.env.pop();
        let (mut lo, mut hi) = (0usize, 32 * 1024);
        while lo < hi {
            let mid = lo + (hi - lo).div_ceil(2);
            full.env.push(format!("Q={}", "y".repeat(mid)));
            if rustkube_rt::journal::container_fits(&full) {
                lo = mid;
            } else {
                hi = mid - 1;
            }
            full.env.pop();
        }
        if lo > 0 {
            full.env.push(format!("Q={}", "y".repeat(lo)));
        }
        assert!(rustkube_rt::journal::container_fits(&full));
        apply_default_home(&mut full);
        assert!(
            !has_home_env(&full.env),
            "default HOME must be popped when it would overflow MAX_RECORD"
        );
        assert!(
            rustkube_rt::journal::container_fits(&full),
            "apply_default_home must not push spec past MAX_RECORD"
        );
    }
}
