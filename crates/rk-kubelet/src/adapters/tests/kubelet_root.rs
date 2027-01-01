//! Credentials, pull records and selective reclaim of the image service.

use super::super::kubelet_root::NODE_REGISTRY_CONFIG_FILE;
use super::*;

/// Node credentials come from the kubelet root's `config.json`, read at
/// every pull; a broken file supplies none.
#[test]
fn node_credentials_follow_the_kubelet_root() {
    let dir = scratch("node-auth");
    let mut configured = AuthStore::new();
    configured.insert("registry.local", RegistryCredentials::basic("flag", "p"));
    let cfg = RegistryConfig::default().with_auth_store(configured);
    let root = dir.join("kubelet");
    let svc = OciImageService::new(dir.join("store"), cfg)
        .and_then(|s| s.with_kubelet_root(&root))
        .expect("service");
    let user = |registry: &str| {
        let auth = svc.node_auth();
        auth.get(registry).map(|c| c.username.clone())
    };
    assert_eq!(user("registry.local").as_deref(), Some("flag"));
    assert_eq!(user("private.local"), None);

    // `auth` is `file:p`.
    let file = root.join(NODE_REGISTRY_CONFIG_FILE);
    std::fs::write(&file, r#"{"auths":{"private.local":{"auth":"ZmlsZTpw"}}}"#).expect("write");
    assert_eq!(user("private.local").as_deref(), Some("file"));
    assert_eq!(user("registry.local").as_deref(), Some("flag"));
    std::fs::write(&file, "{").expect("write");
    assert_eq!(user("private.local"), None);
    std::fs::remove_file(&file).expect("remove");
    assert_eq!(user("registry.local").as_deref(), Some("flag"));
    let _c = std::fs::remove_dir_all(&dir).is_err();
}

/// Pull records of the image store move to the kubelet root once.
#[test]
fn pull_records_move_to_the_kubelet_root() {
    let dir = scratch("records-move");
    let (store, root) = (dir.join("store"), dir.join("kubelet"));
    let open = || {
        OciImageService::new(&store, RegistryConfig::default())
            .and_then(|s| s.with_kubelet_root(&root))
            .expect("service")
    };
    OciImageService::new(&store, RegistryConfig::default())
        .expect("old service")
        .journal()
        .record("r/a@sha256:1", &[pod("x")])
        .expect("record");
    let want = ImageAccess::Credentials(vec![pod("x")]);
    assert_eq!(open().journal().access_of("r/a@sha256:1"), want);
    assert!(!store.join(PULL_RECORDS_FILE).exists());
    assert_eq!(open().journal().access_of("r/a@sha256:1"), want, "again");
    // A file left behind never replaces the current records.
    std::fs::write(store.join(PULL_RECORDS_FILE), "version: 3\n").expect("write");
    assert_eq!(open().journal().access_of("r/a@sha256:1"), want);
    assert!(!store.join(PULL_RECORDS_FILE).exists());
    let _c = std::fs::remove_dir_all(&dir).is_err();
}

/// Age GC removes the images it names, unless they are in use, and no
/// other unused image.
#[tokio::test]
async fn selective_reclaim_leaves_other_unused_images() {
    use std::collections::HashSet;
    let dir = scratch("selective");
    let svc = OciImageService::new(&dir, RegistryConfig::default()).expect("service");
    for (name, digit) in [("old", "1"), ("old-in-use", "2"), ("fresh", "3")] {
        let hex = digit.repeat(64);
        std::fs::create_dir_all(dir.join("layers/sha256").join(&hex)).expect("layer");
        std::fs::write(
            dir.join(format!("manifests/{name}.json")),
            format!(
                r#"{{"reference":"registry.local/{name}:1","manifest_digest":"sha256:{hex}","config_digest":"sha256:{hex}","diff_ids":["sha256:{hex}"]}}"#
            ),
        )
        .expect("manifest");
    }
    let set = |names: &[&str]| -> HashSet<String> {
        let image = |n: &&str| format!("registry.local/{n}:1");
        names.iter().map(image).collect()
    };
    let removed = svc
        .reclaim_images(&set(&["old", "old-in-use"]), &set(&["old-in-use"]))
        .await;
    assert_eq!(removed.expect("reclaim"), 1);
    for (name, digit, kept) in [
        ("old", "1", false),
        ("old-in-use", "2", true),
        ("fresh", "3", true),
    ] {
        assert_eq!(
            dir.join(format!("manifests/{name}.json")).exists(),
            kept,
            "{name}"
        );
        let layer = dir.join("layers/sha256").join(digit.repeat(64));
        assert_eq!(layer.exists(), kept, "{name}");
    }
    let _c = std::fs::remove_dir_all(&dir).is_err();
}
