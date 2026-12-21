use super::*;

#[test]
fn user_namespace_mappings_must_isolate() {
    let r = |host_id, container_id, length| IdMapping {
        host_id,
        container_id,
        length,
    };
    let ok = UserNamespaceMapping {
        uids: vec![r(65_536, 0, 65_536)],
        gids: vec![r(65_536, 0, 65_536)],
    };
    assert!(ok.is_valid());
    for bad in [
        UserNamespaceMapping::default(),
        UserNamespaceMapping {
            gids: Vec::new(),
            ..ok.clone()
        },
        UserNamespaceMapping {
            uids: vec![r(0, 0, 65_536)],
            ..ok.clone()
        },
        UserNamespaceMapping {
            gids: vec![r(1, 0, 0)],
            ..ok.clone()
        },
        UserNamespaceMapping {
            uids: vec![r(u32::MAX, 0, 2)],
            ..ok
        },
    ] {
        assert!(!bad.is_valid(), "{bad:?}");
    }
}

#[test]
fn private_paths_need_a_kubelet_owned_0700_root_and_immutable_parents() {
    use std::os::unix::fs::PermissionsExt as _;
    let chmod = |p: &Path, m: u32| {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).expect("chmod");
    };
    let Some(base) = super::private_test_tmp("rk-kubelet-private") else {
        return;
    };
    let root = base.join("root");
    let vol = root.join("pods/u/volumes/v");
    // Explicit 0755: never the host umask (a `002` one makes them
    // group-writable, which the walk below rightly refuses).
    crate::volumes::create_kubelet_dirs(&vol).expect("mkdir");
    chmod(&base, 0o755);
    chmod(&root, 0o700);
    check_private_path(&root, &vol).expect("private");
    // The private root must be 0700.
    chmod(&root, 0o750);
    assert!(check_private_path(&root, &vol).is_err());
    chmod(&root, 0o700);
    // No group/other-writable directory on the way.
    chmod(&root.join("pods"), 0o777);
    assert!(check_private_path(&root, &vol).is_err());
    chmod(&root.join("pods"), 0o755);
    chmod(&base, 0o777);
    assert!(check_private_path(&root, &vol).is_err(), "mutable ancestor");
    chmod(&base, 0o755);
    // Strictly beneath the root, canonical, symlink-free.
    assert!(check_private_path(&root, &root).is_err());
    assert!(check_private_path(&root, &base.join("elsewhere")).is_err());
    assert!(check_private_path(&root, &root.join("pods/../pods/u")).is_err());
    std::os::unix::fs::symlink(root.join("pods"), root.join("link")).expect("symlink");
    assert!(check_private_path(&root, &root.join("link/u/volumes/v")).is_err());
    // A private staging directory is created / tightened to 0700.
    let stage = base.join("stage/a");
    ensure_private_dir(&stage).expect("stage dir");
    let mode = std::fs::metadata(&stage)
        .expect("stat")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o700);
    chmod(&stage, 0o755);
    ensure_private_dir(&stage).expect("tightened");
    let parent = PrivateDir::open_root(&base.join("stage"), false)
        .expect("private")
        .expect("present");
    parent.remove_staging_child("a").expect("empty dir removed");
    assert!(!stage.exists());
    parent
        .remove_staging_child("a")
        .expect("missing is success");
    let _cleanup = std::fs::remove_dir_all(&base).is_err();
}

/// Astra R3 P1-7: staging setup and cleanup are anchored at verified
/// directory descriptors — a symlink anywhere in a pre-existing staging
/// hierarchy (root, pod or container level) or a group/other-writable
/// ancestor is refused before any `mkdir` / `chmod` / `unlink`, and no
/// entry outside the verified directory is ever removed or changed.
#[test]
fn staging_dirs_refuse_symlinks_and_mutable_ancestors_before_mutating() {
    use std::os::unix::fs::{PermissionsExt as _, symlink};
    let mode = |p: &Path| {
        std::fs::symlink_metadata(p)
            .expect("stat")
            .permissions()
            .mode()
            & 0o7777
    };
    let base = std::fs::canonicalize(std::env::temp_dir())
        .expect("tmp")
        .join(format!("rk-kubelet-stage-sym-{}", std::process::id()));
    let _fresh = std::fs::remove_dir_all(&base).is_err();
    std::fs::create_dir_all(&base).expect("mkdir");
    std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    // A victim directory outside the staging hierarchy, with entries
    // that a path-based cleanup following a symlink would delete.
    let victim = base.join("victim");
    std::fs::create_dir_all(victim.join("c1/0")).expect("victim");
    std::fs::write(victim.join("c1/keep"), b"x").expect("victim file");
    std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let intact = |why: &str| {
        assert!(victim.join("c1/0").is_dir(), "{why}: victim entry kept");
        assert!(victim.join("c1/keep").is_file(), "{why}: victim file kept");
        assert_eq!(mode(&victim), 0o755, "{why}: victim never chmodded");
    };

    // 1. The staging root itself is a symlink to the victim.
    let root_link = base.join("root-link");
    symlink(&victim, &root_link).expect("symlink");
    assert_eq!(
        PrivateDir::open_root(&root_link, true)
            .expect_err("symlinked root")
            .kind(),
        ErrorKind::Volume
    );
    assert!(PrivateDir::open_root(&root_link, false).is_err());
    assert!(ensure_private_dir(&root_link).is_err());
    intact("symlinked root");

    // 2. A symlinked ancestor of the staging root.
    let anc_link = base.join("anc-link");
    symlink(&base, &anc_link).expect("symlink");
    assert!(PrivateDir::open_root(&anc_link.join("victim"), true).is_err());
    intact("symlinked ancestor");

    // 3. A pod-level symlink inside a genuine private root.
    let root = base.join("staging");
    let pr = PrivateDir::open_root(&root, true)
        .expect("private root")
        .expect("created");
    assert_eq!(mode(&root), 0o700);
    symlink(&victim, root.join("pod")).expect("symlink");
    assert!(pr.child("pod", false).is_err(), "symlinked pod dir");
    assert!(pr.child("pod", true).is_err(), "never replaced or followed");
    assert!(pr.remove_staging_child("pod").is_err());
    intact("symlinked pod dir");

    // 4. A container-level symlink inside a genuine pod directory.
    let pod = pr.child("pod2", true).expect("pod").expect("created");
    symlink(victim.join("c1"), root.join("pod2/c1")).expect("symlink");
    assert!(pod.remove_staging_child("c1").is_err());
    intact("symlinked container dir");
    // Unstaging the pod directory's entries only unlinks the planted
    // symlink itself (never its target).
    pod.unstage_entries().expect("unlinks the link");
    assert!(std::fs::symlink_metadata(root.join("pod2/c1")).is_err());
    intact("unlinked symlink entry");

    // 5. A group/other-writable (non-sticky) ancestor: refused before
    // anything is created beneath it.
    let open = base.join("open");
    std::fs::create_dir_all(&open).expect("mkdir");
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).expect("chmod");
    assert!(PrivateDir::open_root(&open.join("staging"), true).is_err());
    assert!(!open.join("staging").exists(), "nothing created");
    assert_eq!(mode(&open), 0o777, "never chmodded");

    // 6. A non-private existing root is refused (never tightened)
    // without `create`.
    let loose = base.join("loose");
    std::fs::create_dir_all(&loose).expect("mkdir");
    std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o750)).expect("chmod");
    assert!(PrivateDir::open_root(&loose, false).is_err());
    assert_eq!(mode(&loose), 0o750, "cleanup never mutates");
    let _cleanup = std::fs::remove_dir_all(&base).is_err();
}

/// Astra R3 P2-3: credential material is scrubbed from runtime error
/// text — the known secret values, the base64 `user:pass` pair and any
/// `Basic` / `Bearer` token.
#[test]
fn pull_errors_are_scrubbed_of_credentials() {
    assert_eq!(base64_std(b"user:pass"), "dXNlcjpwYXNz");
    assert_eq!(base64_std(b"a"), "YQ==");
    assert_eq!(base64_std(b"ab"), "YWI=");
    let auth = RegistryAuth {
        username: "user".to_owned(),
        password: "pass".to_owned(),
        auth: "QUxMOlNFQ1JFVA==".to_owned(),
        server_address: String::new(),
        identity_token: "id-tok-123".to_owned(),
        registry_token: "reg.tok.456".to_owned(),
    };
    let msg = "pull failed: password pass, auth QUxMOlNFQ1JFVA==, identity id-tok-123, \
               token reg.tok.456, header Authorization: Basic dXNlcjpwYXNz; \
               www-authenticate: Bearer other.jwt.value done";
    let out = redact_credentials(msg, Some(&auth));
    for secret in [
        "pass,",
        "QUxMOlNFQ1JFVA",
        "id-tok-123",
        "reg.tok.456",
        "dXNlcjpwYXNz",
        "other.jwt.value",
    ] {
        assert!(!out.contains(secret), "{secret} leaked: {out}");
    }
    assert!(out.starts_with("pull failed: "), "{out}");
    assert!(out.ends_with(" done"), "{out}");
    assert!(out.contains(REDACTED));
    // Without a credential only authorization tokens are scrubbed.
    assert_eq!(
        redact_credentials("BEARER abc.def x", None),
        "BEARER <redacted> x"
    );
    assert_eq!(
        redact_credentials("no secrets here", None),
        "no secrets here"
    );
}

#[test]
fn container_ids_are_uid_scoped_and_round_trip_attempts() {
    let a = container_id("uid-1", "app", 0);
    let b = container_id("uid-2", "app", 0);
    assert_ne!(a, b, "same name, different pod UID must never alias");
    assert!(a.len() <= MAX_CONTAINER_ID);
    assert_eq!(parse_attempt(&container_id("u", "c", 17)), 17);
    assert_eq!(parse_attempt("foreign"), 0);
    assert!(a.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-'));
}
