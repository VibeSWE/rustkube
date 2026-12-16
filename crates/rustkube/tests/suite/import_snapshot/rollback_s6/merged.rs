use super::*;

#[test]
fn restored_map_cannot_exceed_one_mib() {
    let (mut source, mut live) = root_maps();
    source.binary_data = None;
    source
        .data
        .as_mut()
        .unwrap()
        .insert("source".to_owned(), "a".repeat(960 * 1024));
    live.binary_data = Some([("window".to_owned(), Some(vec![0; 96 * 1024]))].into());
    for map in [&source, &live] {
        assert!(rk_api_core::validation::validate_config_map(map).is_empty());
    }
    let out = published(
        "oversize-merge",
        &[(ROOT, pb(source.clone()))],
        &[(ROOT, pb(live.clone()))],
        true,
    );
    let available = 1024 * 1024 - 960 * 1024 - SOURCE_CA.len();
    live.binary_data = Some([("window".to_owned(), Some(vec![0; available]))].into());
    let good = published(
        "exact-merge",
        &[(ROOT, pb(source.clone()))],
        &[(ROOT, pb(live.clone()))],
        false,
    );
    let back = exported(&good, ROOT);
    assert_eq!(back.data, source.data);
    assert_eq!(back.binary_data, live.binary_data);
    let snap = out.with_file_name("window.rksnap");
    verify_retained_pair(&snap, &good);
    live.binary_data = Some([("source".to_owned(), Some(vec![1]))].into());
    let collision = published(
        "key-conflict",
        &[(ROOT, pb(source))],
        &[(ROOT, pb(live))],
        true,
    );
    verify_retained_pair(&collision.with_file_name("window.rksnap"), &good);
}

fn verify_retained_pair(snap: &std::path::Path, good: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt as _;
    let manifest = good.with_extension("db.manifest.json");
    let prior = || [fs::read(good).unwrap(), fs::read(&manifest).unwrap()];
    let bytes = prior();
    let config = snap.with_file_name("target.json");
    fs::write(&config,serde_json::to_vec(&serde_json::json!({
        "apiVersion":"apiserver.config.k8s.io/v1","kind":"EncryptionConfiguration",
        "resources":[{"resources":["*."],"providers":[{"aescbc":{"keys":[{"name":"synthetic","secret":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}]}}]}]
    })).unwrap()).unwrap();
    fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
    for flags in 0..8u8 {
        let mut args = vec![
            "migrate",
            "export-snapshot",
            s(snap),
            "--fence-rev",
            "1",
            "--out",
            s(good),
            "--k3s-encryption-config",
            s(&config),
            "-o",
            "json",
        ];
        for (mask, flag) in [(1, "--force"), (2, "--skip-rejects"), (4, "--dry-run")] {
            if flags & mask != 0 {
                args.push(flag);
            }
        }
        let out = cli(&args);
        assert_eq!(out.code, 6, "{out:?}");
        assert!(
            out.stdout.contains("restored ConfigMap is invalid"),
            "{out:?}"
        );
        assert!(
            bytes == prior(),
            "mandatory refusal changed published files"
        );
    }
}
