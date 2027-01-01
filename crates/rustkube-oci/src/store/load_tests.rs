use super::*;

#[test]
fn overlay_lower_dirs_preserve_topmost_repeated_layer() {
    let image = PulledImage {
        reference: ImageReference::parse("registry.local/app:1.0").unwrap(),
        manifest_digest: Digest::sha256(b"manifest"),
        config_digest: Digest::sha256(b"config"),
        config: serde_json::from_str(r#"{"rootfs":{"type":"layers","diff_ids":[]}}"#).unwrap(),
        layer_dirs: ["base", "repeat", "middle", "repeat", "top"]
            .map(PathBuf::from)
            .to_vec(),
    };
    assert_eq!(
        image.overlay_lower_dirs(),
        ["top", "repeat", "middle", "base"].map(PathBuf::from)
    );
    assert_eq!(image.layer_dirs.len(), 5);
}

#[test]
fn load_image_reads_persisted_record_and_fails_closed_on_missing_layers() {
    let root = std::env::temp_dir().join(format!(
        "rk-oci-load-{}-{}",
        std::process::id(),
        random_nonce_u64()
    ));
    let store = ImageStore::open(&root).expect("open");
    let reference = ImageReference::parse("registry.local/app:1.0").expect("ref");
    let platform = Platform::host_linux();
    assert!(
        store
            .load_image(&reference, &platform)
            .expect("absent")
            .is_none()
    );

    let diff_id = Digest::sha256(b"layer-0");
    let config = format!(
        "{{\"architecture\":\"{}\",\"os\":\"linux\",\"config\":{{\"User\":\"1000:1000\"}},\"rootfs\":{{\"type\":\"layers\",\"diff_ids\":[\"{diff_id}\"]}}}}",
        platform.architecture
    );
    let config_digest = Digest::sha256(config.as_bytes());
    store
        .write_blob_bytes(config_digest, config.as_bytes())
        .expect("config blob");
    let layer = VerifiedLayerDescriptor {
        blob_digest: Digest::sha256(b"blob-0"),
        diff_id,
        compression: LayerCompression::Gzip,
        compressed_size: 6,
    };
    let record = StoredManifestRecord {
        record_version: MANIFEST_RECORD_VERSION,
        reference: reference.canonical(),
        platform: Some(platform.clone()),
        manifest_digest: Digest::sha256(b"manifest"),
        config_digest,
        diff_ids: vec![diff_id],
        verified_layers: vec![layer],
    };
    store
        .write_manifest_record(
            &crate::pull::platform_record_key(&reference, &platform),
            &record,
        )
        .expect("record");
    assert!(
        store
            .load_image(&reference, &platform)
            .expect("load")
            .is_none(),
        "a missing layer bundle fails closed"
    );

    let bundle = store.layer_dir(diff_id);
    fs::create_dir_all(bundle.join("rootfs")).expect("rootfs");
    let meta = LayerMeta {
        privileged: false,
        has_fallback_whiteouts: false,
        uncompressed_bytes: 1,
    };
    fs::write(
        store.layer_meta_path(diff_id),
        meta.to_json_bytes().expect("meta"),
    )
    .expect("meta.json");
    assert!(
        store
            .load_image(&reference, &platform)
            .expect("load")
            .is_none(),
        "a layer without a verified blob_diff_links entry fails closed"
    );
    store.write_blob_diff_link(&layer).expect("link");
    let img = store
        .load_image(&reference, &platform)
        .expect("load")
        .expect("present after restart");
    assert_eq!(img.manifest_digest, record.manifest_digest);
    assert_eq!(img.layer_dirs, vec![store.layer_rootfs_dir(diff_id)]);
    assert_eq!(
        img.config.config.and_then(|c| c.user).as_deref(),
        Some("1000:1000")
    );
    fs::remove_dir_all(&root).ok();
}

/// R10 P2-5: a huge (1 GiB sparse) file at a blob's cache path is never
/// hashed before being replaced by the verified small download: its
/// length differs from the verified length, so `commit_blob` and
/// `write_blob_bytes` replace it in O(1). A symlink there is replaced
/// too (never followed), and an intact same-length blob is reused.
#[test]
fn commit_blob_replaces_oversized_sparse_file_without_hashing_it() {
    let root = std::env::temp_dir().join(format!(
        "rk-oci-sparse-{}-{}",
        std::process::id(),
        random_nonce_u64()
    ));
    let store = ImageStore::open(&root).expect("open");
    let bytes = b"small valid blob";
    let digest = Digest::sha256(bytes);
    let dst = store.blob_path(digest);
    let plant_sparse = || {
        let f = File::create(&dst).expect("plant");
        f.set_len(1 << 30).expect("1 GiB sparse");
    };

    plant_sparse();
    let (tmp, mut file) = store.create_temp_file("blob").expect("tmp");
    file.write_all(bytes).expect("write");
    drop(file);
    let start = std::time::Instant::now();
    let path = store.commit_blob(tmp, digest).expect("commit");
    let took = start.elapsed();
    assert_eq!(path, dst);
    assert_eq!(fs::read(&dst).expect("read"), bytes);
    assert!(
        took < std::time::Duration::from_millis(500),
        "never hashed the 1 GiB file: {took:?}"
    );

    plant_sparse();
    let start = std::time::Instant::now();
    store
        .write_blob_bytes(digest, bytes)
        .expect("write_blob_bytes");
    assert!(start.elapsed() < std::time::Duration::from_millis(500));
    assert_eq!(fs::read(&dst).expect("read"), bytes);

    // A symlink at the blob path (even to an intact copy) is replaced.
    let elsewhere = root.join("elsewhere");
    fs::write(&elsewhere, bytes).expect("elsewhere");
    fs::remove_file(&dst).expect("rm");
    std::os::unix::fs::symlink(&elsewhere, &dst).expect("symlink");
    store
        .write_blob_bytes(digest, bytes)
        .expect("replace symlink");
    assert!(
        fs::symlink_metadata(&dst).expect("lstat").is_file(),
        "symlink replaced by a regular file"
    );

    // Same-length corrupt content is hashed and replaced; intact reused.
    fs::write(&dst, b"SMALL VALID BLOB").expect("same-length corrupt");
    store.write_blob_bytes(digest, bytes).expect("heal");
    assert_eq!(fs::read(&dst).expect("read"), bytes);
    let (tmp, mut file) = store.create_temp_file("blob").expect("tmp");
    file.write_all(bytes).expect("write");
    drop(file);
    let tmp_path = tmp.path().to_path_buf();
    store.commit_blob(tmp, digest).expect("reuse");
    assert!(!tmp_path.exists(), "losing temp file cleaned up");
    assert_eq!(fs::read(&dst).expect("read"), bytes);
    fs::remove_dir_all(&root).ok();
}

/// R3 blocker 8A regression: `begin_pull_pin` holds `gc.lock` across
/// `.pin` creation AND its `flock`, so a GC pass holding `gc.lock` can
/// never observe an unlocked fresh `.pin` (and unlink it as stale).
#[test]
fn pull_pin_creation_is_serialized_with_gc_lock() {
    let root = std::env::temp_dir().join(format!(
        "rk-oci-pin-gc-{}-{}",
        std::process::id(),
        random_nonce_u64()
    ));
    let store = ImageStore::open(&root).expect("open");
    let pins_dir = root.join("pins");
    let pin_files = || -> Vec<PathBuf> {
        fs::read_dir(&pins_dir)
            .map(|rd| {
                rd.flatten()
                    .map(|e| e.path())
                    .filter(|p| p.extension().and_then(std::ffi::OsStr::to_str) == Some("pin"))
                    .collect()
            })
            .unwrap_or_default()
    };

    // GC holds the store-wide lock: a pull starting now must not create
    // its `.pin` until GC is done.
    let gc = store.acquire_gc_lock().expect("gc lock");
    let (tx, rx) = std::sync::mpsc::sync_channel(4);
    let store2 = store.clone();
    let puller = std::thread::spawn(move || {
        let pin = store2.begin_pull_pin();
        tx.send(()).ok();
        pin
    });
    assert!(
        rx.recv_timeout(std::time::Duration::from_millis(300))
            .is_err(),
        "begin_pull_pin must block while GC holds gc.lock"
    );
    assert!(
        pin_files().is_empty(),
        "no .pin may be visible to the GC pass holding gc.lock"
    );
    // Whatever GC does while holding the lock never sees (or reaps) it.
    assert!(gc.collect_pinned_hex().expect("scan").is_empty());
    drop(gc);

    let mut pin = puller.join().expect("join").expect("pin");
    let files = pin_files();
    assert_eq!(files.len(), 1, "pin created once GC released gc.lock");
    // The pin is flocked from the first moment GC can see it: a GC
    // pass classifies it live (never stale) and never unlinks it.
    let digest = Digest::sha256(b"layer-under-pull");
    pin.pin_digests(&[digest]).expect("pin digests");
    let gc = store.acquire_gc_lock().expect("gc lock 2");
    assert!(
        gc.collect_pinned_hex()
            .expect("scan")
            .contains(&digest.hex())
    );
    assert!(files.iter().all(|p| p.exists()), "live pin never reaped");
    drop(gc);
    drop(pin);
    assert!(pin_files().is_empty(), "pin removed on drop");
    fs::remove_dir_all(&root).ok();
}

#[test]
fn verify_cached_blob_fast_skips_rehash_until_stat_changes() {
    let root = std::env::temp_dir().join(format!(
        "rk-oci-fast-blob-{}-{}",
        std::process::id(),
        random_nonce_u64()
    ));
    let store = ImageStore::open(&root).expect("open");
    let payload = b"cached compressed layer payload for fast stat verify";
    let digest = Digest::sha256(payload);
    let path = store.write_blob_bytes(digest, payload).expect("write");

    // `commit_blob` recorded the verified stat stamp: first fast verify
    // hits without re-hashing.
    assert_eq!(store.blob_verify_counts(), (0, 0));
    let hit = store
        .verify_cached_blob_fast(digest, Some(payload.len() as u64), u64::MAX)
        .expect("fast verify");
    assert_eq!(hit, Some((path.clone(), payload.len() as u64)));
    assert_eq!(store.blob_verify_counts(), (1, 0));

    // Explicit `verify_cached_blob` always performs a full SHA-256 hash.
    let explicit = store
        .verify_cached_blob(digest, Some(payload.len() as u64), u64::MAX)
        .expect("explicit verify");
    assert_eq!(explicit, Some((path.clone(), payload.len() as u64)));
    assert_eq!(store.blob_verify_counts(), (1, 1));

    // Replacing the file (new inode) invalidates the stamp and detects corruption.
    let bad_tmp = root.join("bad-blob");
    let mut tampered = payload.to_vec();
    tampered[0] ^= 0xff;
    fs::write(&bad_tmp, &tampered).expect("write tampered");
    fs::rename(&bad_tmp, &path).expect("replace inode");
    let miss = store
        .verify_cached_blob_fast(digest, Some(payload.len() as u64), u64::MAX)
        .expect("tampered verify");
    assert_eq!(miss, None, "replaced corrupt inode must miss");
    assert_eq!(store.blob_verify_counts(), (1, 2));

    fs::remove_dir_all(&root).ok();
}
